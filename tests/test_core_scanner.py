from __future__ import annotations

import pytest

from anti_analysis.core.errors import ScanCancelled
from anti_analysis.core.models import ApiRef, BinarySnapshot, CodeRegion, Detection, Immediate, StringRef
from anti_analysis.core.rules import RuleSet
from anti_analysis.core.scanner import ScanOptions, ScanResult, finalize, scan, scan_buffer

BUILTIN = RuleSet.builtin()


def h(text):
    return bytes.fromhex(text)


def hits(result):
    return {(d.rule.id, d.offset) for d in result.detections}


def sample_snapshot():
    code = h("64 A1 30 00 00 00 0F B6 40 02 0F 31 CD 2D 6A 07 FF 15 00 00 00 00")
    return BinarySnapshot(
        regions=[CodeRegion(0x1000, code)],
        strings=[StringRef(0x3000, "VBoxService.exe"), StringRef(0x3020, "SbieDll.dll", "utf-16")],
        api_refs=[ApiRef(0x2000, "IsDebuggerPresent", "import"), ApiRef(0x1010, "NtQueryInformationProcess", "call")],
        immediates=[
            Immediate(0x1000, 0x30, "fs", True, "mov"),
            Immediate(0x1006, 2, None, True, "movzx"),
            Immediate(0x100E, 7, None, False, "push"),
        ],
    )


EXPECTED = {
    ("ins_peb_access", 0x1000),
    ("const_peb_being_debugged", 0x1006),
    ("ins_rdtsc", 0x100A),
    ("ins_int2d", 0x100C),
    ("const_process_debug_port", 0x100E),
    ("api_nt_query_information_process", 0x1010),
    ("api_is_debugger_present", 0x2000),
    ("str_virtualbox", 0x3000),
    ("str_sandboxie", 0x3020),
}


class TestOptions:
    def test_defaults(self):
        options = ScanOptions()
        assert (options.min_severity, options.min_confidence, options.categories) == (1, 0.0, None)

    def test_categories_are_normalised(self):
        assert ScanOptions(categories=["anti-vm", "ANTI_DEBUG"]).categories == frozenset({"ANTI_VM", "ANTI_DEBUG"})

    @pytest.mark.parametrize(
        "kwargs",
        [
            dict(min_severity=0),
            dict(min_severity=6),
            dict(min_severity=True),
            dict(min_confidence=-0.1),
            dict(min_confidence=1.1),
            dict(min_confidence="0.5"),
            dict(min_confidence=True),
            dict(max_per_rule=0),
            dict(max_detections=0),
            dict(max_detections=10**7),
            dict(max_per_rule=2.5),
        ],
    )
    def test_invalid(self, kwargs):
        with pytest.raises(ValueError):
            ScanOptions(**kwargs)

    def test_unknown_category(self):
        with pytest.raises(ValueError):
            ScanOptions(categories=["ANTI_EMU"])


class TestScan:
    def test_all_detection_types(self):
        result = scan(sample_snapshot())
        assert hits(result) == EXPECTED
        assert [d.offset for d in result.detections] == sorted(d.offset for d in result.detections)
        assert result.stats == {
            "rules": len(BUILTIN),
            "regions": 1,
            "bytes": 22,
            "strings": 2,
            "api_refs": 2,
            "immediates": 3,
            "raw_detections": 9,
        }
        assert result.truncated == {} and result.dropped == 0
        assert result.counts_by_category() == {"ANTI_DEBUG": 7, "ANTI_VM": 1, "ANTI_SANDBOX": 1}

    def test_explicit_ruleset(self):
        only_strings = BUILTIN.filter(detection_types=["STRING"])
        assert hits(scan(sample_snapshot(), only_strings)) == {("str_virtualbox", 0x3000), ("str_sandboxie", 0x3020)}

    def test_min_severity(self):
        result = scan(sample_snapshot(), options=ScanOptions(min_severity=4))
        assert result.detections and all(d.rule.severity >= 4 for d in result.detections)
        assert ("ins_rdtsc", 0x100A) not in hits(result)

    def test_min_confidence(self):
        result = scan(sample_snapshot(), options=ScanOptions(min_confidence=0.8))
        assert result.detections and all(d.confidence >= 0.8 for d in result.detections)
        assert ("ins_peb_access", 0x1000) not in hits(result)

    def test_categories(self):
        result = scan(sample_snapshot(), options=ScanOptions(categories=["ANTI_SANDBOX"]))
        assert hits(result) == {("str_sandboxie", 0x3020)}

    def test_instruction_filter(self):
        snapshot = sample_snapshot()
        snapshot.instruction_filter = lambda address: address != 0x100A
        assert ("ins_rdtsc", 0x100A) not in hits(scan(snapshot))

    def test_overlapping_regions_are_deduplicated(self):
        code = h("90 0F 31 90")
        snapshot = BinarySnapshot(regions=[CodeRegion(0x10, code), CodeRegion(0x11, code[1:])])
        result = scan(snapshot)
        assert hits(result) == {("ins_rdtsc", 0x11)}

    def test_per_rule_limit(self):
        snapshot = BinarySnapshot(regions=[CodeRegion(0, h("0F 31") * 10)])
        result = scan(snapshot, options=ScanOptions(max_per_rule=3))
        assert [d.offset for d in result.detections] == [0, 2, 4]
        assert result.truncated == {"ins_rdtsc": 7}
        assert result.dropped == 7

    def test_global_limit_keeps_most_severe(self):
        snapshot = BinarySnapshot(regions=[CodeRegion(0, h("0F A2") * 5 + h("CD 2D") * 5)])
        result = scan(snapshot, options=ScanOptions(max_detections=5))
        assert {d.rule.id for d in result.detections} == {"ins_int2d"}
        assert result.truncated == {"ins_cpuid": 5}

    def test_progress_and_cancellation(self):
        phases = []
        scan(sample_snapshot(), progress=phases.append)
        assert phases == ["matching byte patterns", "matching API references", "matching constants", "matching strings"]
        with pytest.raises(ScanCancelled):
            scan(sample_snapshot(), cancelled=lambda: True)
        calls = []

        def cancel_later():
            calls.append(1)
            return len(calls) > 3

        with pytest.raises(ScanCancelled):
            scan(sample_snapshot(), cancelled=cancel_later)

    def test_empty_snapshot(self):
        result = scan(BinarySnapshot())
        assert result.detections == [] and result.stats["bytes"] == 0


class TestFinalize:
    def test_keeps_best_duplicate(self):
        rule = BUILTIN.get("ins_rdtsc")
        weak = Detection(5, rule, "weak", 0.1)
        strong = Detection(5, rule, "strong", 0.9)
        result = finalize([weak, strong, weak], ScanOptions())
        assert [d.detail for d in result.detections] == ["strong"]
        assert isinstance(result, ScanResult)


class TestScanBuffer:
    def test_end_to_end(self):
        data = (
            h("0F 31")
            + b"\x00IsDebuggerPresent\x00"
            + b"Software\\Wine\x00"
            + "QEMU HARDDISK".encode("utf-16-le")
            + h("00 00 66 BA 58 56 EC")
        )
        result = scan_buffer(data, base=0x10000)
        assert hits(result) == {
            ("ins_rdtsc", 0x10000),
            ("api_is_debugger_present", 0x10003),
            ("str_wine", 0x10015),
            ("str_qemu", 0x10023),
            ("ins_vmware_backdoor", 0x10023 + 26 + 2),
        }
        string_hit = [d for d in result.detections if d.rule.id == "api_is_debugger_present"][0]
        assert string_hit.source == "string"

    def test_constants_never_match_raw_buffers(self):
        data = h("64 A1 30 00 00 00 0F B6 40 02 6A 07")
        assert all(d.rule.detection_type != "CONSTANT" for d in scan_buffer(data).detections)

    def test_options_and_rules(self):
        data = h("0F 31 CD 2D")
        result = scan_buffer(bytearray(data), ruleset=BUILTIN, options=ScanOptions(min_severity=3))
        assert hits(result) == {("ins_int2d", 2)}
        assert scan_buffer(memoryview(b"")).detections == []

    def test_type_checks(self):
        with pytest.raises(TypeError):
            scan_buffer("0F 31")
        with pytest.raises(TypeError):
            scan_buffer(5)
        with pytest.raises(ValueError):
            scan_buffer(b"", base=-1)


class TestCapsAndCancellation:
    def test_byte_pattern_caps_reach_the_result_notes(self, monkeypatch):
        from anti_analysis.core import matchers

        monkeypatch.setattr(matchers, "RAW_MATCH_LIMIT", 3)
        snapshot = BinarySnapshot(regions=[CodeRegion(0x1000, h("0F 31") * 5)])
        result = scan(snapshot, BUILTIN.filter(detection_types=["INSTRUCTION"]))
        assert result.notes == ["ins_rdtsc: pattern 0F 31 matched more than 3 times in the region at 0x1000; "
                                "later matches there were not examined"]
        assert scan(sample_snapshot()).notes == []

    def test_cancellation_inside_one_region_of_byte_patterns(self):
        rdtsc = RuleSet([BUILTIN.get("ins_rdtsc")])
        snapshot = BinarySnapshot(regions=[CodeRegion(0, h("0F 31") * 3000)])
        examined = []
        snapshot.instruction_filter = lambda address: examined.append(address) is None
        calls = []

        def cancel_on_third_poll():
            calls.append(1)
            return len(calls) >= 3

        with pytest.raises(ScanCancelled):
            scan(snapshot, rdtsc, cancelled=cancel_on_third_poll)
        # Polls: before the scan, before the pattern, after 1024 raw matches of the only region.
        assert len(examined) == 1024
        snapshot.instruction_filter = None
        assert len(scan(snapshot, rdtsc, options=ScanOptions(max_per_rule=5000)).detections) == 3000

    def test_cancellation_inside_string_matching(self):
        strings = [StringRef(0x1000 + index, "VBox%d" % index) for index in range(3000)]
        snapshot = BinarySnapshot(strings=strings)
        only_strings = BUILTIN.filter(detection_types=["STRING"])
        calls = []
        phases = []

        def cancel_while_matching_strings():
            calls.append(1)
            return bool(phases) and phases[-1] == "matching strings" and len(calls) > 4

        with pytest.raises(ScanCancelled):
            scan(snapshot, only_strings, progress=phases.append, cancelled=cancel_while_matching_strings)
        # Polls: before the scan, after the API and constant phases, then every 1024 strings.
        assert phases[-1] == "matching strings" and len(calls) == 5
        result = scan(snapshot, only_strings, options=ScanOptions(max_per_rule=5000), cancelled=lambda: False)
        assert len(result.detections) == 3000


# --------------------------------------------------------------------------
# caps and cancellation of the later phases
# --------------------------------------------------------------------------
def test_scan_buffer_notes_string_extraction_caps(monkeypatch):
    from anti_analysis.core import scanner as scanner_module

    original = scanner_module.extract_strings

    def capped(data, base=0, min_length=4, **kwargs):
        return original(data, base, min_length, max_strings=2, max_length=8, **kwargs)

    monkeypatch.setattr(scanner_module, "extract_strings", capped)
    data = b"VBoxService.exe\x00SbieDll.dll\x00vmtoolsd.exe\x00"
    result = scan_buffer(data, 0x5000)
    assert result.stats["strings"] == 2
    assert any("kept only the first 2 strings" in note and "at least 1 more" in note for note in result.notes)
    assert any("cut 2 strings to their first 8 characters" in note for note in result.notes)


def test_scan_buffer_rejects_a_buffer_past_2_64():
    from anti_analysis.core.models import MASK64

    with pytest.raises(ValueError, match="2\\*\\*64"):
        scan_buffer(b"\x0f\x31VBoxService", MASK64 - 3)


def test_scan_notes_strings_searched_only_in_part():
    snapshot = BinarySnapshot(regions=[], strings=[StringRef(0x10, "x" * 5000 + "VBoxService")], api_refs=[], immediates=[])
    result = scan(snapshot)
    assert result.detections == []
    assert any("searched only in their first 4096 characters" in note for note in result.notes)


def test_cancellation_inside_api_and_constant_matching():
    from anti_analysis.core.matchers import CANCEL_POLL_INTERVAL

    for phase, snapshot in (
        (
            "matching API references",
            BinarySnapshot(
                regions=[],
                strings=[],
                api_refs=[ApiRef(i, "Name%d" % i, "call") for i in range(2 * CANCEL_POLL_INTERVAL)],
                immediates=[],
            ),
        ),
        (
            "matching constants",
            BinarySnapshot(
                regions=[],
                strings=[],
                api_refs=[],
                immediates=[Immediate(i, 7, None, False, "push") for i in range(2 * CANCEL_POLL_INTERVAL)],
            ),
        ),
    ):
        phases = []

        def cancel_inside(phase=phase, phases=phases):
            return bool(phases) and phases[-1] == phase

        with pytest.raises(ScanCancelled):
            scan(snapshot, progress=phases.append, cancelled=cancel_inside)
        assert phases[-1] == phase
