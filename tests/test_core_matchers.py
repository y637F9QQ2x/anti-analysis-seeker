from __future__ import annotations

import pytest

from anti_analysis.core.matchers import (
    ApiNameMatcher,
    BytePatternMatcher,
    ConstantMatcher,
    StringArtifactMatcher,
    api_refs_from_strings,
    describe_immediate,
    extract_strings,
    find_artifact,
    hex_preview,
    printable,
)
from anti_analysis.core.models import ApiRef, Immediate, Rule, StringRef
from anti_analysis.core.names import is_identifier, normalize_api_name
from anti_analysis.core.patterns import parse_string_pattern
from anti_analysis.core.rules import RuleSet

BUILTIN = RuleSet.builtin()
FILLER = b"\x90" * 7


def h(text):
    return bytes.fromhex(text)


def custom_rule(rule_id, detection_type, patterns, **extra):
    fields = dict(
        id=rule_id,
        name=rule_id,
        category=extra.pop("category", "ANTI_DEBUG"),
        description="test rule",
        detection_type=detection_type,
        patterns=patterns,
        severity=extra.pop("severity", 3),
    )
    fields.update(extra)
    return Rule(**fields)


def rule_ids(detections):
    return {d.rule.id for d in detections}


def hits(detections):
    return {(d.rule.id, d.offset) for d in detections}


# --------------------------------------------------------------------------
# byte patterns
# --------------------------------------------------------------------------
BYTE_POSITIVES = [
    ("ins_rdtsc", "0F 31"),
    ("ins_rdtsc", "0F 01 F9"),
    ("ins_cpuid", "0F A2"),
    ("ins_int2d", "CD 2D"),
    ("ins_int3", "CC"),
    ("ins_int3_long", "CD 03"),
    ("ins_ud2", "0F 0B"),
    ("ins_vmware_backdoor", "66 BA 58 56 EC"),
    ("ins_vmware_backdoor", "66 BA 58 56 ED"),
    ("ins_vmware_backdoor", "BA 58 56 00 00 ED"),
    ("ins_vmware_backdoor", "BA 58 56 00 00 89 C0 66 ED"),
    ("ins_vmware_backdoor", "66 BA 58 56" + " 90" * 16 + " EC"),
    ("ins_vmware_magic", "B8 68 58 4D 56"),
    ("ins_vmware_magic", "B9 68 58 4D 56"),
    ("ins_vmware_magic", "BE 68 58 4D 56"),
    ("ins_cpuid_hypervisor_leaf", "B8 00 00 00 40 0F A2"),
    ("ins_cpuid_hypervisor_leaf", "B8 01 00 00 40 31 C9 0F A2"),
    ("ins_cpuid_hypervisor_bit", "0F A2 0F BA E1 1F"),
    ("ins_cpuid_hypervisor_bit", "0F A2 89 C3 F7 C1 00 00 00 80"),
    ("ins_cpuid_hypervisor_bit", "0F A2 81 E1 00 00 00 80"),
    ("ins_cpuid_hypervisor_bit", "0F A2 C1 E9 1F"),
    ("ins_peb_access", "64 A1 30 00 00 00"),
    ("ins_peb_access", "64 8B 0D 30 00 00 00"),
    ("ins_peb_access", "64 8B 35 30 00 00 00"),
    ("ins_peb_access", "64 A1 18 00 00 00 8B 40 30"),
    ("ins_peb_access", "65 48 8B 04 25 60 00 00 00"),
    ("ins_peb_access", "65 4C 8B 04 25 60 00 00 00"),
    ("ins_peb_access", "65 48 A1 60 00 00 00 00 00 00 00"),
    ("ins_peb_access", "65 48 8B 04 25 30 00 00 00 48 8B 40 60"),
]


@pytest.mark.parametrize("rule_id, code", BYTE_POSITIVES)
@pytest.mark.parametrize("position", ["start", "middle", "end"])
def test_instruction_patterns_detected(rule_id, code, position):
    rule = BUILTIN.get(rule_id)
    payload = h(code)
    before = {"start": b"", "middle": FILLER, "end": FILLER * 3}[position]
    after = {"start": FILLER, "middle": FILLER, "end": b""}[position]
    data = before + payload + after
    detections = BytePatternMatcher([rule]).scan(data, base=0x401000)
    assert (rule_id, 0x401000 + len(before)) in hits(detections)
    detection = [d for d in detections if d.offset == 0x401000 + len(before)][0]
    assert detection.source == "bytes"
    assert detection.confidence == rule.confidence
    assert hex_preview(payload[:2]) in detection.detail


BYTE_NEGATIVES = [
    ("ins_rdtsc", "0F 30"),
    ("ins_rdtsc", "0F 32"),
    ("ins_rdtsc", "0F 01 F8"),
    ("ins_rdtsc", "31 0F"),
    ("ins_cpuid", "0F A3"),
    ("ins_cpuid", "A2 0F"),
    ("ins_int2d", "CD 2E"),
    ("ins_int2d", "CD 2C"),
    ("ins_int2d", "2D CD"),
    ("ins_int3", "CC CC"),
    ("ins_int3", "CC CC CC CC"),
    ("ins_int3_long", "CD 04"),
    ("ins_ud2", "0F 0C"),
    ("ins_ud2", "0F 0A"),
    ("ins_vmware_backdoor", "66 BA 58 57 EC"),
    ("ins_vmware_backdoor", "66 BA 59 56 EC"),
    ("ins_vmware_backdoor", "66 BA 58 56" + " 90" * 17 + " EC"),
    ("ins_vmware_backdoor", "BA 58 56 00 01 ED"),
    ("ins_vmware_backdoor", "66 BA 58 56 EE"),
    ("ins_vmware_magic", "B8 68 58 4D 57"),
    ("ins_vmware_magic", "B0 68 58 4D 56"),
    ("ins_vmware_magic", "BC 68 58 4D 56"),
    ("ins_cpuid_hypervisor_leaf", "B8 00 00 00 41 0F A2"),
    ("ins_cpuid_hypervisor_leaf", "B8 10 00 00 40 0F A2"),
    ("ins_cpuid_hypervisor_leaf", "B8 00 00 00 40" + " 90" * 17 + " 0F A2"),
    ("ins_cpuid_hypervisor_bit", "0F A2 0F BA E1 1E"),
    ("ins_cpuid_hypervisor_bit", "0F A2" + " 90" * 25 + " 0F BA E1 1F"),
    ("ins_cpuid_hypervisor_bit", "0F A2 F7 C1 00 00 00 40"),
    ("ins_peb_access", "64 A1 30 00 00 01"),
    ("ins_peb_access", "64 A1 2C 00 00 00"),
    ("ins_peb_access", "65 48 8B 04 25 58 00 00 00"),
    ("ins_peb_access", "64 8B 0C 30 00 00 00"),
    ("ins_peb_access", "A1 30 00 00 00"),
    ("ins_peb_access", "64 A1 18 00 00 00 8B 40 34"),
]


@pytest.mark.parametrize("rule_id, code", BYTE_NEGATIVES)
def test_near_miss_bytes_do_not_match(rule_id, code):
    data = FILLER + h(code) + FILLER
    assert BytePatternMatcher([BUILTIN.get(rule_id)]).scan(data) == []


def test_byte_matcher_ignores_other_rule_types_and_reports_spans():
    matcher = BytePatternMatcher(BUILTIN)
    assert {r.detection_type for r in matcher.rules} == {"INSTRUCTION"}
    assert matcher.max_span >= 9
    assert BytePatternMatcher([]).max_span == 0
    assert BytePatternMatcher([]).scan(b"\x0f\x31") == []


def test_accept_callback_filters_matches():
    rule = BUILTIN.get("ins_rdtsc")
    data = h("0F 31 90 0F 31")
    seen = []

    def accept(address):
        seen.append(address)
        return address != 0x1000

    detections = BytePatternMatcher([rule]).scan(data, 0x1000, accept)
    assert hits(detections) == {("ins_rdtsc", 0x1003)}
    assert seen == [0x1000, 0x1003]


def test_overlapping_matches_of_one_rule_are_reported_once():
    rule = BUILTIN.get("ins_cpuid_hypervisor_bit")
    data = h("0F A2 0F BA E1 1F F7 C1 00 00 00 80")
    detections = BytePatternMatcher([rule]).scan(data)
    assert hits(detections) == {("ins_cpuid_hypervisor_bit", 0)}
    assert "0F BA E1 1F" in detections[0].detail


def test_distinct_rules_may_share_an_address():
    data = h("B8 00 00 00 40 0F A2")
    detections = BytePatternMatcher(BUILTIN.by_type("INSTRUCTION")).scan(data)
    assert hits(detections) == {("ins_cpuid_hypervisor_leaf", 0), ("ins_cpuid", 5)}


def test_max_matches_per_rule():
    rule = BUILTIN.get("ins_rdtsc")
    assert len(BytePatternMatcher([rule], max_matches_per_rule=3).scan(h("0F 31") * 10)) == 3
    for bad in (0, -1, True, 1.5):
        with pytest.raises(ValueError):
            BytePatternMatcher([rule], max_matches_per_rule=bad)


def test_pattern_level_confidence_and_bytes_like_input():
    rule = custom_rule("custom_bytes", "INSTRUCTION", [{"hex": "0F 31", "confidence": 0.33}, "CD 2D"])
    matcher = BytePatternMatcher([rule])
    detections = matcher.scan(bytearray(h("0F 31 CD 2D")))
    assert sorted((d.offset, d.confidence) for d in detections) == [(0, 0.33), (2, rule.confidence)]
    assert len(matcher.scan(memoryview(h("0F 31")))) == 1
    with pytest.raises(TypeError):
        matcher.scan("0F 31")
    with pytest.raises(ValueError):
        matcher.scan(b"", base=-1)


def test_long_match_detail_is_truncated():
    rule = BUILTIN.get("ins_cpuid_hypervisor_bit")
    detections = BytePatternMatcher([rule]).scan(h("0F A2" + " 90" * 24 + " 0F BA E1 1F"))
    assert detections[0].detail.startswith("bytes 0F A2 90")
    assert "90 ... match 0F A2 [0-24] 0F BA E1 1F" in detections[0].detail


# --------------------------------------------------------------------------
# API names
# --------------------------------------------------------------------------
@pytest.mark.parametrize(
    "raw, expected",
    [
        ("IsDebuggerPresent", "IsDebuggerPresent"),
        ("  IsDebuggerPresent  ", "IsDebuggerPresent"),
        ("__imp_IsDebuggerPresent", "IsDebuggerPresent"),
        ("__imp__IsDebuggerPresent@0", "IsDebuggerPresent"),
        ("_imp__IsDebuggerPresent", "IsDebuggerPresent"),
        ("_IsDebuggerPresent@0", "IsDebuggerPresent"),
        ("KERNEL32!IsDebuggerPresent", "IsDebuggerPresent"),
        ("kernel32.dll::IsDebuggerPresent", "IsDebuggerPresent"),
        ("KERNEL32:IsDebuggerPresent", "IsDebuggerPresent"),
        ("j_IsDebuggerPresent", "IsDebuggerPresent"),
        ("j___imp_IsDebuggerPresent", "IsDebuggerPresent"),
        ("IsDebuggerPresent@IAT", "IsDebuggerPresent"),
        ("ptrace@@GLIBC_2.2.5", "ptrace"),
        ("imp_", "imp_"),
        ("___", ""),
        ("", ""),
        (None, ""),
        (42, ""),
    ],
)
def test_normalize_api_name(raw, expected):
    assert normalize_api_name(raw) == expected


def test_is_identifier():
    assert is_identifier("IsDebuggerPresent")
    assert is_identifier("_init")
    for value in ("abc", "VBoxService.exe", "two words", "9lives", "x" * 129, None, ""):
        assert not is_identifier(value)


API = ApiNameMatcher(BUILTIN.by_type("API_CALL"))


@pytest.mark.parametrize(
    "name, rule_id, how",
    [
        ("IsDebuggerPresent", "api_is_debugger_present", "exact"),
        ("__imp_IsDebuggerPresent", "api_is_debugger_present", "exact"),
        ("KERNEL32!IsDebuggerPresent", "api_is_debugger_present", "exact"),
        ("isdebuggerpresent", "api_is_debugger_present", "case-insensitive"),
        ("ISDEBUGGERPRESENT", "api_is_debugger_present", "case-insensitive"),
        ("MyIsDebuggerPresentWrapper", "api_is_debugger_present", "substring"),
        ("IsDebuggerPresentStub", "api_is_debugger_present", "substring"),
        ("CheckRemoteDebuggerPresent", "api_check_remote_debugger_present", "exact"),
        ("ZwQueryInformationProcess", "api_nt_query_information_process", "exact"),
        ("NtSetInformationThread", "api_nt_set_information_thread", "exact"),
        ("OutputDebugStringW", "api_output_debug_string", "exact"),
        ("GetTickCount64", "api_get_tick_count", "exact"),
        ("QueryPerformanceCounter", "api_query_performance_counter", "exact"),
    ],
)
def test_api_classification(name, rule_id, how):
    results = API.classify(name)
    assert [(rule.id, kind) for rule, _pattern, kind in results] == [(rule_id, how)]


@pytest.mark.parametrize("name", ["IsDebuggerPresen", "DebuggerPresent", "GetTickCoun", "", "   ", None, "VirtualAlloc"])
def test_api_non_matches(name):
    assert API.classify(name) == []
    assert not API.matches(name)


def test_check_remote_does_not_match_is_debugger_present():
    ids = {rule.id for rule, _p, _k in API.classify("CheckRemoteDebuggerPresent")}
    assert ids == {"api_check_remote_debugger_present"}


def test_substring_can_be_disabled_and_has_minimum_length():
    strict = ApiNameMatcher(BUILTIN.by_type("API_CALL"), allow_substring=False)
    assert strict.classify("MyIsDebuggerPresentWrapper") == []
    assert strict.classify("isdebuggerpresent")[0][2] == "case-insensitive"
    short = ApiNameMatcher([custom_rule("beep", "API_CALL", ["Beep"])])
    assert short.classify("MyBeepHelper") == []
    assert short.classify("BEEP")[0][2] == "case-insensitive"
    assert len(short.rules) == 1


def test_api_match_prefers_call_sites():
    refs = [
        ApiRef(0x402000, "IsDebuggerPresent", "import"),
        ApiRef(0x401051, "IsDebuggerPresent", "call"),
        ApiRef(0x401090, "__imp_IsDebuggerPresent", "call"),
        ApiRef(0x403060, "IsDebuggerPresent", "string"),
    ]
    detections = API.match(refs)
    assert hits(detections) == {("api_is_debugger_present", 0x401051), ("api_is_debugger_present", 0x401090)}
    assert {d.source for d in detections} == {"call"}
    assert all(d.confidence == 0.9 for d in detections)
    assert detections[0].detail == "call to IsDebuggerPresent"


def test_api_import_and_string_evidence():
    imported = API.match([ApiRef(0x402010, "GetTickCount", "import")])
    assert hits(imported) == {("api_get_tick_count", 0x402010)}
    assert imported[0].confidence == round(0.25 * 0.95, 4)
    assert imported[0].detail == "imports GetTickCount"
    dynamic = API.match([ApiRef(0x403080, "CheckRemoteDebuggerPresent", "string")])
    assert dynamic[0].confidence == round(0.9 * 0.7, 4)
    assert dynamic[0].source == "string"
    assert dynamic[0].detail == 'string "CheckRemoteDebuggerPresent" names this API'
    folded = API.match([ApiRef(1, "checkremotedebuggerpresent", "string")])
    assert folded[0].confidence == round(0.9 * 0.9 * 0.7, 4)
    assert "case-insensitive" in folded[0].detail
    assert API.match([ApiRef(1, "xCheckRemoteDebuggerPresentx", "string")]) == []


def test_api_symbols_and_dedupe():
    refs = [
        ApiRef(0x401200, "j_IsDebuggerPresent", "symbol"),
        ApiRef(0x401010, "j_IsDebuggerPresent", "call"),
        ApiRef(0x401010, "j_IsDebuggerPresent", "call"),
    ]
    detections = API.match(refs)
    assert hits(detections) == {("api_is_debugger_present", 0x401010)}
    lonely = API.match([ApiRef(0x401200, "MyGetTickCountWrapper", "symbol")])
    assert lonely[0].detail == "symbol MyGetTickCountWrapper (contains GetTickCount)"
    assert lonely[0].confidence == round(0.25 * 0.6 * 0.85, 4)
    with pytest.raises(TypeError):
        API.match(["IsDebuggerPresent"])


# --------------------------------------------------------------------------
# constants
# --------------------------------------------------------------------------
CONST = ConstantMatcher(BUILTIN.by_type("CONSTANT"))


def imm(offset, value, segment=None, memory=False, mnemonic="", base=None, dest=None):
    return Immediate(offset, value, segment, memory, mnemonic, base, dest)


def call(offset, name):
    return ApiRef(offset, name, "call")


class TestConstants:
    def test_being_debugged_x86(self):
        found = CONST.match([imm(0x1000, 0x30, "fs", True, "mov"), imm(0x1006, 2, None, True, "movzx")])
        assert hits(found) == {("const_peb_being_debugged", 0x1006)}
        assert found[0].source == "immediate"
        assert found[0].detail == "[+0x2] (movzx) after fs:[0x30] (mov) at 0x1000"

    def test_being_debugged_x64_and_teb_routes(self):
        assert hits(CONST.match([imm(0x2000, 0x60, "gs", True), imm(0x2009, 2, None, True, "movzx")])) == {
            ("const_peb_being_debugged", 0x2009)
        }
        teb32 = [imm(0, 0x18, "fs", True), imm(6, 0x30, None, True), imm(9, 2, None, True, "cmp")]
        assert hits(CONST.match(teb32)) == {("const_peb_being_debugged", 9)}
        teb64 = [imm(0, 0x30, "gs", True), imm(9, 0x60, None, True), imm(13, 2, None, True, "test")]
        found = CONST.match(teb64)
        assert hits(found) == {("const_peb_being_debugged", 13)}
        assert "gs:[0x30]" in found[0].detail and "[+0x60]" in found[0].detail

    @pytest.mark.parametrize(
        "immediates",
        [
            [imm(0, 0x30, "gs", True), imm(6, 2, None, True)],
            [imm(0, 0x30, None, True), imm(6, 2, None, True)],
            [imm(0, 0x30, "fs", False), imm(6, 2, None, True)],
            [imm(0, 0x30, "fs", True), imm(6, 2, None, False)],
            [imm(0, 0x30, "fs", True), imm(25, 2, None, True)],
            [imm(10, 0x30, "fs", True), imm(6, 2, None, True)],
            [imm(6, 0x30, "fs", True), imm(6, 2, None, True)],
            [imm(0, 0x31, "fs", True), imm(6, 2, None, True)],
            [imm(0, 0x18, "fs", True), imm(30, 0x30, None, True), imm(33, 2, None, True)],
        ],
    )
    def test_being_debugged_negatives(self, immediates):
        assert CONST.match(immediates) == []

    def test_window_is_inclusive(self):
        assert hits(CONST.match([imm(0, 0x30, "fs", True), imm(24, 2, None, True, "movzx")])) == {
            ("const_peb_being_debugged", 24)
        }

    def test_nt_global_flag(self):
        x86 = [imm(0, 0x30, "fs", True), imm(6, 0x68, None, True), imm(9, 0x70, None, False, "and"),
               imm(12, 0x70, None, False, "cmp")]
        found = CONST.match(x86)
        assert hits(found) == {("const_nt_global_flag", 9)}
        assert found[0].confidence == 0.85
        x64 = [imm(0, 0x60, "gs", True), imm(9, 0xBC, None, True), imm(15, 0x70, None, False, "test")]
        assert hits(CONST.match(x64)) == {("const_nt_global_flag", 15)}

    def test_nt_global_flag_without_peb_anchor(self):
        found = CONST.match([imm(0, 0x68, None, True, "mov"), imm(3, 0x70, None, False, "test")])
        assert hits(found) == {("const_nt_global_flag", 3)}
        assert found[0].confidence == 0.5
        assert CONST.match([imm(0, 0x68, None, True), imm(3, 0x70, None, False, "add")]) == []
        assert CONST.match([imm(0, 0x68, None, True), imm(20, 0x70, None, False, "and")]) == []

    @pytest.mark.parametrize(
        "value, api, rule_id",
        [
            (7, "NtQueryInformationProcess", "const_process_debug_port"),
            (7, "ZwQueryInformationProcess", "const_process_debug_port"),
            (7, "__imp_NtQueryInformationProcess", "const_process_debug_port"),
            (0x1E, "NtQueryInformationProcess", "const_process_debug_object_handle"),
            (0x1F, "ntdll!NtQueryInformationProcess", "const_process_debug_flags"),
            (0x11, "NtSetInformationThread", "const_thread_hide_from_debugger"),
            (0x11, "ZwSetInformationThread", "const_thread_hide_from_debugger"),
        ],
    )
    def test_near_api_constants(self, value, api, rule_id):
        found = CONST.match([imm(0x10, value, None, False, "push")], [call(0x14, api)])
        assert hits(found) == {(rule_id, 0x10)}
        assert "4 bytes before call to" in found[0].detail

    @pytest.mark.parametrize(
        "immediates, refs",
        [
            ([imm(0x10, 7)], [call(0x10 + 49, "NtQueryInformationProcess")]),
            ([imm(0x10, 7)], [call(0x0C, "NtQueryInformationProcess")]),
            ([imm(0x10, 7)], [call(0x10, "NtQueryInformationProcess")]),
            ([imm(0x10, 7)], [call(0x14, "NtSetInformationThread")]),
            ([imm(0x10, 0x11)], [call(0x14, "NtQueryInformationProcess")]),
            ([imm(0x10, 7, None, True)], [call(0x14, "NtQueryInformationProcess")]),
            ([imm(0x10, 7)], [ApiRef(0x14, "NtQueryInformationProcess", "import")]),
            ([imm(0x10, 7)], [ApiRef(0x14, "NtQueryInformationProcess", "string")]),
            ([imm(0x10, 7)], []),
        ],
    )
    def test_near_api_negatives(self, immediates, refs):
        assert CONST.match(immediates, refs) == []

    def test_one_detection_per_call_site(self):
        found = CONST.match([imm(0x10, 7, mnemonic="push"), imm(0x12, 7, mnemonic="push")],
                            [call(0x20, "NtQueryInformationProcess")])
        assert hits(found) == {("const_process_debug_port", 0x10)}
        two_calls = CONST.match(
            [imm(0x10, 7, mnemonic="mov"), imm(0x40, 7, mnemonic="mov")],
            [call(0x20, "NtQueryInformationProcess"), call(0x50, "NtQueryInformationProcess")],
        )
        assert hits(two_calls) == {("const_process_debug_port", 0x10), ("const_process_debug_port", 0x40)}

    def test_register_flow_rejects_unrelated_offsets(self):
        # Synthetic case: a PEB load into rcx followed by unrelated `[reg*2+2]` arithmetic on other
        # registers, which is not a BeingDebugged read.
        peb = imm(0, 0x60, "gs", True, "mov", None, "rcx")
        assert CONST.match([peb, imm(9, 2, None, True, "lea", "r14", "r8")]) == []
        assert CONST.match([peb, imm(9, 2, None, True, "mov", "rsi", "r8")]) == []
        assert hits(CONST.match([peb, imm(9, 2, None, True, "movzx", "rcx", "rax")])) == {
            ("const_peb_being_debugged", 9)
        }
        assert hits(CONST.match([peb, imm(9, 2, None, True, "cmp", None, None)])) == {
            ("const_peb_being_debugged", 9)
        }

    def test_register_flow_through_a_chain(self):
        x86 = [imm(0, 0x30, "fs", True, "mov", None, "eax"), imm(6, 0x68, None, True, "mov", "eax", "al"),
               imm(9, 0x70, None, False, "and", None, "al")]
        assert hits(CONST.match(x86)) == {("const_nt_global_flag", 9)}
        broken = [imm(0, 0x30, "fs", True, "mov", None, "eax"), imm(6, 0x68, None, True, "mov", "ebx", "ecx"),
                  imm(9, 0x70, None, False, "and", None, "ecx")]
        assert hits(CONST.match(broken)) == {("const_nt_global_flag", 9)}
        assert CONST.match(broken)[0].confidence == 0.5  # only the PEB-less fallback pattern links
        unrelated = [imm(0, 0x68, None, True, "mov", "rbx", "rcx"), imm(3, 0x70, None, False, "and", None, "rdx")]
        assert CONST.match(unrelated) == []

    def test_compact_nt_global_flag_test_in_one_instruction(self):
        compact = [imm(0, 0x30, "fs", True, "mov", None, "eax"), imm(6, 0x68, None, True, "test", "eax", None),
                   imm(6, 0x70, None, False, "test", None, None)]
        found = CONST.match(compact)
        assert hits(found) == {("const_nt_global_flag", 6)}
        assert found[0].confidence == 0.85

    def test_argument_idioms(self):
        api = [call(0x14, "NtQueryInformationProcess")]
        assert hits(CONST.match([imm(0x10, 7, None, True, "lea", "rbx", "rdx")], api)) == {
            ("const_process_debug_port", 0x10)
        }
        assert hits(CONST.match([imm(0x10, 7, None, False, "mov", None, "rdx")], api)) == {
            ("const_process_debug_port", 0x10)
        }
        assert CONST.match([imm(0x10, 7, None, False, "cmp", None, "rdx")], api) == []
        assert CONST.match([imm(0x10, 0x1F, None, False, "shr", None, "rax")], api) == []
        assert CONST.match([imm(0x10, 7, None, True, "mov", "rbp", "rdx")], api) == []

    def test_registers_linked(self):
        from anti_analysis.core.matchers import registers_linked

        writer = imm(0, 0x30, "fs", True, "mov", None, "eax")
        assert registers_linked(writer, imm(1, 2, None, True, "movzx", "rax", "rcx"))
        assert not registers_linked(writer, imm(1, 2, None, True, "movzx", "rcx", "rcx"))
        assert registers_linked(writer, imm(1, 0x70, None, False, "and", None, "al"))
        assert not registers_linked(writer, imm(1, 0x70, None, False, "and", None, "dl"))
        assert registers_linked(imm(0, 1), imm(1, 2, None, True, "mov", "rbx"))

    def test_context_free_custom_rule(self):
        rule = custom_rule("magic", "CONSTANT", [0x564D5868], category="ANTI_VM")
        found = ConstantMatcher([rule]).match([imm(1, 0x564D5868), imm(1, 0x564D5868, None, False, "mov"), imm(9, 5)])
        assert hits(found) == {("magic", 1)}
        assert found[0].detail.startswith("0x564d5868")

    def test_chain_search_is_bounded(self):
        crowd = [imm(i, 0x30, "fs", True) for i in range(0, 5000)]
        crowd.append(imm(6000, 2, None, True, "movzx"))
        assert CONST.match(crowd) == []
        # Thousands of candidate middle anchors at the same offsets, none completing the chain.
        crowd = [imm(i % 20, 0x30, None, True, "m%d" % i) for i in range(10000)]
        crowd += [imm(100, 0x18, "fs", True), imm(25, 2, None, True, "movzx")]
        assert CONST.match(crowd) == []

    def test_type_checks_and_rules(self):
        assert {r.id for r in CONST.rules} == {r.id for r in BUILTIN.by_type("CONSTANT")}
        with pytest.raises(TypeError):
            CONST.match([(0, 7)])

    def test_describe_immediate(self):
        assert describe_immediate(imm(0x10, 0x30, "fs", True, "mov")) == "fs:[0x30] (mov) at 0x10"
        assert describe_immediate(imm(0x10, 7), with_address=False) == "0x7"
        assert describe_immediate(imm(0x10, 2, None, True)) == "[+0x2] at 0x10"


# --------------------------------------------------------------------------
# strings
# --------------------------------------------------------------------------
STRINGS = StringArtifactMatcher(BUILTIN.by_type("STRING"))


def string_hits(*values):
    refs = [StringRef(0x1000 + 0x100 * i, value) for i, value in enumerate(values)]
    return STRINGS.match_strings(refs)


@pytest.mark.parametrize(
    "value, rule_id",
    [
        ("VBoxService.exe", "str_virtualbox"),
        ("\\\\.\\VBoxMiniRdrDN", "str_virtualbox"),
        ("SYSTEM\\CurrentControlSet\\Services\\vboxguest", "str_virtualbox"),
        ("Oracle VM VirtualBox Guest Additions", "str_virtualbox"),
        ("VMware Tools", "str_vmware"),
        ("SOFTWARE\\VMware, Inc.\\VMware Tools", "str_vmware"),
        ("C:\\Program Files\\VMware\\vmtoolsd.exe", "str_vmware"),
        ("\\\\.\\HGFS (vmhgfs)", "str_vmware"),
        ("VMwareVMware", "str_vmware"),
        ("QEMU HARDDISK", "str_qemu"),
        ("qemu-ga.exe", "str_qemu"),
        ("KVMKVMKVM", "str_qemu"),
        ("Virtual HD", "str_virtual"),
        ("VMware Virtual Platform", "str_virtual"),
        ("VIRTUAL", "str_virtual"),
        ("Hyper-V Virtual_Machine", "str_virtual"),
        ("C:\\sandbox\\sample.exe", "str_sandbox"),
        ("SandboxieRpcSs.exe", "str_sandbox"),
        ("SbieDll.dll", "str_sandboxie"),
        ("sbiesvc.exe", "str_sandboxie"),
        ("wine_get_version", "str_wine"),
        ("wine_get_unix_file_name", "str_wine"),
        ("Software\\Wine", "str_wine"),
        ("prefix/.wine/drive_c", "str_wine"),
        ("Xen Platform Device", "str_xen"),
        ("XenVMMXenVMM", "str_xen"),
        ("xenservice.exe", "str_xen"),
        ("Microsoft Hyper-V", "str_hyperv"),
        ("hyper-v", "str_hyperv"),
        ("Microsoft Hv", "str_hyperv"),
    ],
)
def test_artifact_strings_detected(value, rule_id):
    assert rule_id in rule_ids(string_hits(value))


@pytest.mark.parametrize("keyword", ["VBox", "VMware", "QEMU", "Virtual", "Sandbox", "Sbiedll", "Wine", "Xen", "Hyper-V"])
@pytest.mark.parametrize("template", ["{k}", "{k} at start", "in the {k} middle", "at the end: {k}"])
@pytest.mark.parametrize("transform", [str, str.lower, str.upper])
def test_keywords_in_every_position_and_case(keyword, template, transform):
    value = transform(template.format(k=keyword))
    detections = string_hits(value)
    assert detections, value
    assert all(d.offset == 0x1000 for d in detections)


@pytest.mark.parametrize(
    "value",
    [
        "VirtualAlloc",
        "VirtualProtectEx",
        "R6025 - pure virtual function call",
        "Not enough virtual memory",
        "invalid virtual address",
        "Twine",
        "Xenon",
        "XENIX",
        "--no-sandbox",
        "Wineglass",
        "Hyper V",
        "KERNEL32.dll",
        "",
    ],
)
def test_benign_strings_do_not_match(value):
    assert string_hits(value) == []


def test_one_detection_per_rule_and_string():
    detections = string_hits("VirtualBox VBox vbox")
    assert hits(detections) == {("str_virtualbox", 0x1000)}
    assert detections[0].detail == 'string "VirtualBox VBox vbox" contains "VBox"'
    assert detections[0].source == "string"


def test_multiple_rules_can_match_one_string():
    assert rule_ids(string_hits("VMware Virtual Platform")) == {"str_vmware", "str_virtual"}


def test_case_sensitive_and_exclusion_options():
    rule = custom_rule("cs", "STRING", [{"text": "VBox", "case_sensitive": True, "exclude": ["VBoxTray"]}])
    matcher = StringArtifactMatcher([rule])
    assert len(matcher.match_strings([StringRef(0, "VBoxGuest")])) == 1
    assert matcher.match_strings([StringRef(0, "vboxguest")]) == []
    assert matcher.match_strings([StringRef(0, "VBoxGuest VBOXTRAY")]) == []
    spec = parse_string_pattern({"text": "Xen", "word": True})
    assert find_artifact(spec, "XenVMM Xen") == 7
    assert find_artifact(spec, "Xenon") == -1


def test_snippets_are_bounded_and_sanitised():
    value = "A" * 100 + "VBox\x01" + "B" * 100
    detail = string_hits(value)[0].detail
    assert detail.startswith('string "...') and detail.endswith('..." contains "VBox"')
    assert "\\x01" in detail
    assert len(detail) < 200


def test_max_string_length_limits_search():
    matcher = StringArtifactMatcher(BUILTIN.by_type("STRING"), max_string_length=10)
    assert matcher.match_strings([StringRef(0, "0123456789VBox")]) == []
    assert len(matcher.match_strings([StringRef(0, "VBox")])) == 1
    with pytest.raises(ValueError):
        StringArtifactMatcher([], max_string_length=0)
    with pytest.raises(TypeError):
        STRINGS.match_strings(["VBox"])


def test_scan_bytes_finds_ascii_and_utf16_anywhere():
    data = (
        b"VBoxGuest\x00"
        + b"\x01\x02junk\x00"
        + "SbieDll.dll".encode("utf-16-le")
        + b"\x00\x00\xff"
        + b"QEMU"
    )
    detections = STRINGS.scan_bytes(data, base=0x5000)
    # "junk\0" ends in what looks like a UTF-16 character; the wide string still starts at 17.
    assert hits(detections) == {
        ("str_virtualbox", 0x5000),
        ("str_sandboxie", 0x5000 + 17),
        ("str_qemu", 0x5000 + len(data) - 4),
    }


# --------------------------------------------------------------------------
# string extraction helpers
# --------------------------------------------------------------------------
class TestExtractStrings:
    def test_minimum_length(self):
        refs = extract_strings(b"abc\x00abcd\x00\tab\tcd\x01")
        assert [(r.offset, r.value) for r in refs] == [(4, "abcd"), (9, "\tab\tcd")]
        assert [r.value for r in extract_strings(b"abc", min_length=3)] == ["abc"]

    def test_utf16_after_ascii_is_trimmed(self):
        data = b"VBoxService.exe\x00" + "SbieDll.dll".encode("utf-16-le")
        refs = extract_strings(data, base=0x100)
        assert [(r.offset, r.value, r.encoding) for r in refs] == [
            (0x100, "VBoxService.exe", "ascii"),
            (0x110, "SbieDll.dll", "utf-16"),
        ]

    def test_utf16_trim_can_drop_short_strings(self):
        data = b"abcde\x00" + "xyz".encode("utf-16-le")
        assert [r.value for r in extract_strings(data)] == ["abcde"]

    def test_caps(self):
        data = b"\x00".join([b"string%d" % i for i in range(10)])
        assert len(extract_strings(data, max_strings=3)) == 3
        assert extract_strings(data, max_strings=0) == []
        assert extract_strings(b"A" * 100, max_length=10)[0].value == "A" * 10
        assert extract_strings("A".encode("utf-16-le") * 50, max_length=10)[0].value == "A" * 10

    @pytest.mark.parametrize(
        "kwargs",
        [dict(min_length=0), dict(min_length=257), dict(min_length=True), dict(max_strings=-1),
         dict(max_length=0), dict(base=-1)],
    )
    def test_invalid_arguments(self, kwargs):
        with pytest.raises(ValueError):
            extract_strings(b"abcd", **kwargs)

    def test_type_check(self):
        with pytest.raises(TypeError):
            extract_strings("abcd")

    def test_api_refs_from_strings(self):
        refs = api_refs_from_strings([StringRef(1, "IsDebuggerPresent"), StringRef(2, "VBox.exe"), StringRef(3, "abc")])
        assert refs == [ApiRef(1, "IsDebuggerPresent", "string")]


def test_text_helpers():
    assert hex_preview(b"\x0f\x31") == "0F 31"
    assert hex_preview(bytes(30)).endswith(" ...")
    assert printable("a\x00b\u200bc\U00010400") == "a\\x00b\\u200bc\U00010400"
    assert printable("\U000e0001") == "\\U000e0001"
    assert printable("abcdef", 3) == "abc..."


def test_matchers_ignore_rules_of_other_types():
    assert {r.detection_type for r in ApiNameMatcher(BUILTIN).rules} == {"API_CALL"}
    assert {r.detection_type for r in ConstantMatcher(BUILTIN).rules} == {"CONSTANT"}
    assert {r.detection_type for r in StringArtifactMatcher(BUILTIN).rules} == {"STRING"}


def test_wide_string_cap():
    data = b"".join(("wide%d" % i).encode("utf-16-le") + b"\x01\x01" for i in range(5))
    assert [r.value for r in extract_strings(data, max_strings=2)] == ["wide0", "wide1"]


def test_after_anchors_may_be_plain_integers():
    rule = custom_rule("bare_after", "CONSTANT", [{"value": 2, "after": [0x30], "window": 8}])
    found = ConstantMatcher([rule]).match([imm(0, 0x30, "fs", True), imm(4, 2, None, True)])
    assert hits(found) == {("bare_after", 4)}


def test_anchor_spec_rejects_other_values():
    from anti_analysis.core.patterns import AnchorSpec

    assert not AnchorSpec(5).accepts(imm(0, 6))
    assert AnchorSpec(5, mnemonics=("mov",)).accepts(imm(0, 5, None, False, "mov"))


def test_find_offsets_returns_offsets_per_rule():
    matcher = BytePatternMatcher(BUILTIN.by_type("INSTRUCTION"))
    data = h("90 0F 31 90 CD 2D 0F 31 66 BA 58 56 ED")
    assert matcher.find_offsets(data, base=0x1000) == {
        "ins_rdtsc": [0x1001, 0x1006],
        "ins_int2d": [0x1004],
        "ins_vmware_backdoor": [0x1008],
    }
    assert matcher.find_offsets(data, accept=lambda address: address != 1) == {
        "ins_rdtsc": [6], "ins_int2d": [4], "ins_vmware_backdoor": [8],
    }
    assert matcher.find_offsets(b"") == {}


# --------------------------------------------------------------------------
# windowed string extraction: exactly the strings of one scan over the whole buffer
# --------------------------------------------------------------------------
def whole_buffer_strings(data, base=0, min_length=4, max_strings=200_000, max_length=4096):
    """extract_strings as one regex call over the whole buffer finds the strings (the reference)."""
    import bisect
    import re

    ascii_re = re.compile(rb"[\x20-\x7e\t]{%d,}" % min_length)
    utf16_re = re.compile(rb"(?:[\x20-\x7e\t]\x00){%d,}" % min_length)
    narrow, starts, ends = [], [], []
    for found in ascii_re.finditer(data):
        start, end = found.span()
        narrow.append(StringRef(base + start, data[start:min(end, start + max_length)].decode("ascii"), "ascii"))
        starts.append(start)
        ends.append(end)
        if len(narrow) >= max_strings:
            break
    wide = []
    for found in utf16_re.finditer(data):
        start, end = found.span()
        slot = bisect.bisect_right(starts, start) - 1
        if slot >= 0 and start < ends[slot]:
            while start < ends[slot]:
                start += 2
            if (end - start) // 2 < min_length:
                continue
        wide.append(StringRef(base + start, data[start:min(end, start + 2 * max_length)].decode("utf-16-le"),
                              "utf-16"))
        if len(wide) >= max_strings:
            break
    return sorted(narrow + wide, key=lambda ref: (ref.offset, ref.encoding))[:max_strings]


@pytest.mark.parametrize("window", [9, 10, 11, 16, 33, 1 << 20])
def test_windowed_string_extraction_finds_what_one_scan_finds(monkeypatch, window):
    import random

    from anti_analysis.core import matchers

    monkeypatch.setattr(matchers, "STRING_SCAN_WINDOW", window)
    rng = random.Random(window)
    pieces = [b"\x00", b"\x01", b"\xff", b"a", b"Z", b"\t", b"a\x00", b"x\x00y\x00z\x00", b"VBox", b"..."]
    for _ in range(400):
        data = b"".join(rng.choice(pieces) for _ in range(rng.randrange(0, 60)))
        for min_length in (1, 2, 4):
            if window <= 2 * min_length:
                continue
            got = extract_strings(data, 0x40, min_length=min_length, max_length=5)
            assert got == whole_buffer_strings(data, 0x40, min_length=min_length, max_length=5), (window, data)
        assert extract_strings(data, max_strings=2) == whole_buffer_strings(data, max_strings=2)


def test_strings_longer_than_a_window_are_followed_whole(monkeypatch):
    from anti_analysis.core import matchers

    monkeypatch.setattr(matchers, "STRING_SCAN_WINDOW", 64)
    long_ascii = b"A" * 1000
    long_wide = "W".encode("utf-16-le") * 700
    data = b"\x01" * 50 + long_ascii + b"\x00\x01" + long_wide + b"\x02" + b"tail"
    refs = extract_strings(data, max_length=8000)
    assert [(ref.offset, len(ref.value), ref.encoding) for ref in refs] == [
        (50, 1000, "ascii"), (1052, 700, "utf-16"), (data.index(b"tail"), 4, "ascii")]
    assert refs == whole_buffer_strings(data, max_length=8000)


def test_string_runs_keep_every_regex_call_within_a_window():
    import re

    from anti_analysis.core import matchers

    class Counting:
        def __init__(self, real):
            self.real = real
            self.spans = []

        def finditer(self, data, position=0, endpos=None):
            end = len(data) if endpos is None else min(endpos, len(data))
            self.spans.append(end - position)
            return self.real.finditer(data, position, end)

        def match(self, data, position, endpos):
            self.spans.append(min(endpos, len(data)) - position)
            return self.real.match(data, position, endpos)

    found = Counting(re.compile(rb"(?:[\x20-\x7e\t]\x00){4,}"))
    run = Counting(re.compile(rb"(?:[\x20-\x7e\t]\x00)*"))
    data = bytes(5000) + "x".encode("utf-16-le") * 3000 + bytes(5000)
    assert list(matchers._runs(found, run, data, 2, 4, window=512)) == [(5000, 11000)]
    assert max(found.spans + run.spans) <= 512
    with pytest.raises(ValueError, match="window"):
        list(matchers._runs(found, run, data, 2, 4, window=8))  # a match of 8 bytes would never fit


# --------------------------------------------------------------------------
# caps are disclosed, and long scans can be cancelled
# --------------------------------------------------------------------------
def test_raw_match_limit_is_noted(monkeypatch):
    from anti_analysis.core import matchers

    monkeypatch.setattr(matchers, "RAW_MATCH_LIMIT", 3)
    rule = BUILTIN.get("ins_rdtsc")
    notes = []
    data = h("0F 31") * 5
    found = BytePatternMatcher([rule]).scan(data, 0x1000, accept=lambda address: address >= 0x1008, notes=notes)
    # The real match at 0x1008 lies past the first three raw matches: it is not examined, and the note says so.
    assert found == []
    assert notes == ["ins_rdtsc: pattern 0F 31 matched more than 3 times in the region at 0x1000; "
                     "later matches there were not examined"]
    quiet = []
    assert len(BytePatternMatcher([rule]).scan(h("0F 31") * 3, notes=quiet)) == 3
    assert quiet == []
    assert len(BytePatternMatcher([rule]).scan(data)) == 3  # without a notes list nothing is recorded


def test_per_rule_limit_is_noted():
    rule = BUILTIN.get("ins_rdtsc")
    notes = []
    found = BytePatternMatcher([rule], max_matches_per_rule=3).scan(h("0F 31") * 10, 0x2000, notes=notes)
    assert [d.offset for d in found] == [0x2000, 0x2002, 0x2004]
    assert notes == ["ins_rdtsc: only the first 3 matches in the region at 0x2000 were reported; "
                     "later matches there were not"]
    exact = []
    assert len(BytePatternMatcher([rule], max_matches_per_rule=3).scan(h("0F 31") * 3, notes=exact)) == 3
    assert exact == []
    # A later match overlapping the last reported one would not have been reported either.
    overlapping = custom_rule("custom_pair", "INSTRUCTION", ["41 41", "41"])
    nothing_lost = []
    assert len(BytePatternMatcher([overlapping], max_matches_per_rule=1).scan(h("41 41"), notes=nothing_lost)) == 1
    assert nothing_lost == []


def test_byte_scan_polls_cancellation_within_one_buffer():
    from anti_analysis.core.errors import ScanCancelled

    rule = BUILTIN.get("ins_rdtsc")
    data = h("0F 31") * 3000
    accepted = []
    calls = []

    def cancel_on_second_poll():
        calls.append(1)
        return len(calls) >= 2

    def accept(address):
        accepted.append(address)
        return True

    with pytest.raises(ScanCancelled):
        BytePatternMatcher([rule]).scan(data, accept=accept, cancelled=cancel_on_second_poll)
    assert len(calls) == 2 and len(accepted) == 1024  # polled before the pattern, then after 1024 raw matches
    assert len(BytePatternMatcher([rule]).scan(data, cancelled=lambda: False)) == 3000
    with pytest.raises(ScanCancelled):
        BytePatternMatcher([rule]).scan(b"", cancelled=lambda: True)  # polled before every pattern


def test_string_matching_polls_cancellation():
    from anti_analysis.core.errors import ScanCancelled

    refs = [StringRef(index, "VBox%d" % index) for index in range(3000)]
    calls = []

    def cancel_on_second_poll():
        calls.append(1)
        return len(calls) >= 2

    with pytest.raises(ScanCancelled):
        STRINGS.match_strings(refs, cancelled=cancel_on_second_poll)
    assert len(calls) == 2  # after 1024 and 2048 strings
    assert len(STRINGS.match_strings(refs, cancelled=lambda: False)) == 3000
    assert len(STRINGS.match_strings(refs)) == 3000
    assert STRINGS.match_strings(refs[:1024], cancelled=lambda: True) != []  # fewer strings than one poll interval


# --------------------------------------------------------------------------
# regression: cancellation inside a search, region context, large STRING rule sets
# --------------------------------------------------------------------------
def test_byte_scan_can_be_cancelled_while_a_pattern_finds_nothing():
    from anti_analysis.core.errors import ScanCancelled
    from anti_analysis.core.hexpattern import compile_hex_pattern

    rule = BUILTIN.get("ins_vmware_magic")
    window = compile_hex_pattern("(B8|B9|BA|BB|BE|BF) 68 58 4D 56").search_window
    data = bytes(8 * window)
    polls = []

    def cancel_on_second_poll():
        polls.append(1)
        return len(polls) >= 2

    with pytest.raises(ScanCancelled):
        BytePatternMatcher([rule]).scan(data, cancelled=cancel_on_second_poll)
    assert len(polls) == 2  # before the pattern, then after its first window without a match


def test_isolated_patterns_see_the_bytes_around_the_region():
    matcher = BytePatternMatcher([BUILTIN.get("ins_int3")])
    code = h("55 8B EC E8 00 00 00 00 CC")
    padding = b"\xcc" * 7
    assert matcher.find_offsets(code + padding, 0x1000) == {}
    assert matcher.find_offsets(code, 0x1000) == {"ins_int3": [0x1008]}  # alone, the edge looks isolated
    assert matcher.scan(code, 0x1000, after=padding) == []
    assert matcher.scan(h("CC 90"), 0x1009, before=h("90 CC")) == []
    found = matcher.scan(h("CC 90"), 0x1009, before=h("CC 90"), after=b"\xcc")
    assert [(d.offset, d.detail) for d in found] == [(0x1009, "bytes CC match CC")]
    seen = []
    matcher.scan(h("90 CC 90"), 0x2000, accept=lambda address: seen.append(address) is None, before=h("90"))
    assert seen == [0x2001]


def test_region_context_is_never_scanned_by_any_pattern():
    rules = [BUILTIN.get("ins_int3"), BUILTIN.get("ins_rdtsc"), BUILTIN.get("ins_int2d")]
    matcher = BytePatternMatcher(rules)
    data = h("90 0F 31 90 CC 90")
    plain = matcher.scan(data, 0x4000)
    with_context = matcher.scan(data, 0x4000, before=h("0F 31 CD 2D 90"), after=h("0F 31 90 CD 2D"))
    assert hits(with_context) == hits(plain) == {("ins_rdtsc", 0x4001), ("ins_int3", 0x4004)}
    # A match must lie wholly inside the region, even when the context completes it.
    assert matcher.scan(h("90 0F"), 0x4000, after=h("31 90")) == []
    assert matcher.scan(h("31 90"), 0x4000, before=h("90 0F")) == []
    ud2 = BytePatternMatcher([custom_rule("iso_ud2", "INSTRUCTION", [{"hex": "0F 0B", "isolated": True}])])
    assert ud2.find_offsets(h("90 0F 0B 90"), 0x4000) == {"iso_ud2": [0x4001]}
    assert ud2.scan(h("90 90 0F"), 0x4000, after=h("0B 90")) == []  # straddles the region's end
    assert hits(ud2.scan(h("90 0F 0B"), 0x4000, after=h("0F 0B"))) == set()  # not isolated: followed by a copy


def _many_string_rules(count, per_rule, seed=7):
    import random

    rng = random.Random(seed)
    alphabet = "abcdefghijklmnopqrstuvwxyz0123456789_"
    rules = []
    for index in range(count):
        patterns = ["".join(rng.choice(alphabet) for _ in range(12)) for _ in range(per_rule)]
        if index % 7 == 0:
            patterns[0] = {"text": patterns[0].upper(), "case_sensitive": True}
        if index % 11 == 0:
            patterns[-1] = {"text": patterns[-1], "word": True, "exclude": ["skipme"]}
        rules.append(custom_rule("big_%d" % index, "STRING", patterns, confidence=0.5))
    return rules


def _brute_force_strings(rules, refs):
    """What the per-spec loop of match_strings reports, without any prefilter."""
    found = []
    entries = [(rule, [parse_string_pattern(p) for p in rule.patterns]) for rule in rules]
    for ref in refs:
        value = ref.value[:4096]
        folded = value.lower()
        for rule, specs in entries:
            for spec in specs:
                index = find_artifact(spec, value, folded)
                if index >= 0:
                    found.append((ref.offset, rule.id))
                    break
    return found


def test_large_string_rule_sets_match_exactly_like_the_per_spec_loop():
    import random

    rules = _many_string_rules(40, 16)
    matcher = StringArtifactMatcher(rules)
    rng = random.Random(3)
    needles = [p if isinstance(p, str) else p["text"] for rule in rules for p in rule.patterns]
    refs = []
    for offset in range(600):
        text = "".join(rng.choice("abcdefghij_ ") for _ in range(rng.randrange(0, 60)))
        if offset % 3 == 0:
            needle = rng.choice(needles)
            needle = needle.upper() if offset % 2 else needle
            cut = rng.randrange(len(text) + 1)
            text = text[:cut] + needle + text[cut:] + (" skipme" if offset % 5 == 0 else "")
        if offset % 13 == 0:
            text = needles[offset % len(needles)] + needles[(offset * 7) % len(needles)]
        refs.append(StringRef(offset, text))
    expected = _brute_force_strings(rules, refs)
    assert len(expected) > 100
    assert [(d.offset, d.rule.id) for d in matcher.match_strings(refs)] == expected
    for size in (5, 10):  # small rule sets (regex prefilter) agree as well
        subset = rules[:size]
        assert [(d.offset, d.rule.id) for d in StringArtifactMatcher(subset).match_strings(refs)] == (
            _brute_force_strings(subset, refs)
        )


def test_large_string_rule_sets_stay_fast():
    import os
    import random
    import time

    rules = _many_string_rules(1024, 64)
    started = time.perf_counter()
    matcher = StringArtifactMatcher(rules)
    rng = random.Random(5)
    refs = [StringRef(index, "".join(rng.choice("abcdefghijklmnopqrstuvwxyz ") for _ in range(40)))
            for index in range(3000)]
    found = matcher.match_strings(refs)
    assert all(0 <= d.offset < len(refs) for d in found)
    # Algorithmic bound only: one regex alternation of all 65,536 needles takes about 13 ms per string.
    # The clock compare is opt-in (shared CI runners are several times slower).
    if os.environ.get("ANTI_ANALYSIS_PERF"):
        assert time.perf_counter() - started < 15.0


def test_large_string_rule_sets_poll_cancellation_between_candidates():
    from anti_analysis.core.errors import ScanCancelled

    shared = "vboxguest"
    rules = [custom_rule("dup_%d" % index, "STRING", [shared + "%04d" % index]) for index in range(2000)]
    matcher = StringArtifactMatcher(rules)
    polls = []

    def cancel_on_first_poll():
        polls.append(1)
        return True

    # Every needle shares the string's prefix: its 2000 candidates are polled after 1024 of them.
    with pytest.raises(ScanCancelled):
        matcher.match_strings([StringRef(0, shared + "1999")], cancelled=cancel_on_first_poll)
    assert polls == [1]
    assert [d.rule.id for d in matcher.match_strings([StringRef(0, shared + "1999")])] == ["dup_1999"]


# --------------------------------------------------------------------------
# caps are reported, not silent
# --------------------------------------------------------------------------
def test_extract_strings_notes_the_string_count_cap():
    data = b"\x00".join(b"str%04d" % index for index in range(10))
    notes = []
    found = extract_strings(data, 0x400, max_strings=4, notes=notes)
    assert len(found) == 4
    assert len(notes) == 1
    assert "kept only the first 4 strings" in notes[0] and "at least 1 more" in notes[0]
    assert "0x400" in notes[0]
    # Without a cap hit there is no note, and leaving notes out keeps the old behaviour.
    quiet = []
    assert extract_strings(data, 0x400, max_strings=10, notes=quiet) == extract_strings(data, 0x400, max_strings=10)
    assert quiet == []


def test_extract_strings_notes_merged_list_cut():
    ascii_part = b"\x00".join(b"narrow%d" % index for index in range(3))
    wide_part = "".join("wide%04d\x00" % index for index in range(3)).encode("utf-16-le")
    notes = []
    found = extract_strings(ascii_part + b"\x00\x00" + wide_part, max_strings=3, notes=notes)
    assert len(found) == 3
    assert len(notes) == 1 and "at least 3 more were not extracted" in notes[0]


def test_extract_strings_notes_cut_strings():
    long_ascii = b"A" * 50
    long_wide = ("B" * 40).encode("utf-16-le")
    notes = []
    found = extract_strings(long_ascii + b"\x00\x00" + long_wide + b"\x00\x00short1", max_length=10, notes=notes)
    assert [len(ref.value) for ref in found] == [10, 10, 6]
    assert notes == [
        "string extraction in the region at 0x0 cut 2 strings to their first 10 characters; "
        "the rest of them was not searched"
    ]


def test_extract_strings_rejects_a_buffer_past_2_64():
    from anti_analysis.core.models import MASK64

    with pytest.raises(ValueError, match="2\\*\\*64"):
        extract_strings(b"abcdefgh", MASK64 - 3)
    assert extract_strings(b"abcd", MASK64 - 3)[0].offset == MASK64 - 3  # ends exactly at 2**64


def test_match_strings_notes_strings_searched_only_in_part():
    rule = custom_rule("str_tail", "STRING", ["vboxservice"])
    matcher = StringArtifactMatcher([rule], max_string_length=32)
    refs = [StringRef(0, "x" * 40 + "vboxservice"), StringRef(0x10, "vboxservice"), StringRef(0x20, "y" * 33)]
    notes = []
    found = matcher.match_strings(refs, notes=notes)
    assert [d.offset for d in found] == [0x10]
    assert notes == ["at least 2 strings longer than 32 characters were searched only in their first 32 characters"]
    quiet = []
    matcher.match_strings(refs[1:2], notes=quiet)
    assert quiet == []


# --------------------------------------------------------------------------
# API_CALL and CONSTANT matching poll cancellation
# --------------------------------------------------------------------------
def _cancel_after(polls_before_cancel):
    polls = []

    def cancelled():
        polls.append(1)
        return len(polls) > polls_before_cancel

    return cancelled, polls


def test_api_matcher_polls_cancellation():
    from anti_analysis.core.errors import ScanCancelled
    from anti_analysis.core.matchers import CANCEL_POLL_INTERVAL

    matcher = ApiNameMatcher([custom_rule("api_sleep", "API_CALL", ["SleepEx"])])
    refs = [ApiRef(index, "Name%d" % index, "call") for index in range(4 * CANCEL_POLL_INTERVAL)]
    cancelled, polls = _cancel_after(0)
    with pytest.raises(ScanCancelled):
        matcher.match(refs, cancelled)
    assert polls == [1]
    never, never_polls = _cancel_after(10 ** 9)
    assert matcher.match(refs, never) == []
    assert len(never_polls) >= 2
    # Substring patterns count as work: many of them make every reference a poll.
    many = ApiNameMatcher(
        [custom_rule("api_m%d" % r, "API_CALL", ["Pattern%02d%04d" % (r, i) for i in range(64)]) for r in range(16)]
    )
    counting, counted = _cancel_after(10 ** 9)
    many.match(refs[:8], counting)
    assert len(counted) == 8


def _dense_chain_case(count):
    """A CONSTANT rule whose chain search visits about count**2 / 2 anchors and finds no chain.

    ``count`` value-2 anchors each have up to ``count`` value-3 immediates in front of them, but
    every one has the wrong mnemonic, so each is visited and rejected.
    """
    rule = custom_rule(
        "con_dense",
        "CONSTANT",
        [{"value": 1, "after": [{"value": 3, "mnemonics": ["cmp"]}, {"value": 2}], "window": 4096}],
    )
    base = 0x10000
    immediates = [Immediate(base + 2 * k, 2) for k in range(count)]
    immediates += [Immediate(base + 2 * k + 1, 3, None, False, "mov") for k in range(count)]
    immediates.append(Immediate(base + 2 * count + 2, 1))
    return rule, immediates


def test_constant_matcher_polls_cancellation_inside_dense_chain_searches():
    from anti_analysis.core.errors import ScanCancelled

    rule, immediates = _dense_chain_case(2000)
    cancelled, polls = _cancel_after(0)
    with pytest.raises(ScanCancelled):
        ConstantMatcher([rule]).match(immediates, (), cancelled)
    assert polls == [1]
    never, never_polls = _cancel_after(10 ** 9)
    assert ConstantMatcher([rule]).match(immediates, (), never) == []
    assert never_polls
    # A real anchor right in front of the target is still found.
    found = ConstantMatcher([rule]).match(immediates + [Immediate(0x10000 + 3998, 3, None, False, "cmp")], ())
    assert [d.offset for d in found] == [0x10000 + 4002]


def test_constant_matcher_notes_exhausted_chain_budget():
    from anti_analysis.core.matchers import CHAIN_SEARCH_BUDGET

    rule, immediates = _dense_chain_case(2000)
    notes = []
    assert ConstantMatcher([rule]).match(immediates, (), notes=notes) == []
    assert len(notes) == 1
    assert notes[0].startswith("con_dense: ") and "at least 1 candidate" in notes[0]
    assert str(CHAIN_SEARCH_BUDGET) in notes[0]
    # "Not found" with budget to spare is not noted.
    small_rule, small = _dense_chain_case(8)
    quiet = []
    assert ConstantMatcher([small_rule]).match(small, (), notes=quiet) == []
    assert quiet == []


# --------------------------------------------------------------------------
# TEB-route PEB loads through any base register (step 1 destination = step 2 base)
# --------------------------------------------------------------------------
TEB_ROUTE_POSITIVES = [
    # x86: mov ecx, fs:[18h]; mov ecx, [ecx+30h]
    "64 8B 0D 18 00 00 00 8B 49 30",
    # x86: mov esi, fs:[18h]; nop; mov eax, [esi+30h]
    "64 8B 35 18 00 00 00 90 8B 46 30",
    # x86: mov eax, fs:[18h] (8B /r form); mov edx, [eax+30h]
    "64 8B 05 18 00 00 00 8B 50 30",
    # x86: mov ebp, fs:[18h]; mov edi, [ebp+30h]
    "64 8B 2D 18 00 00 00 8B 7D 30",
    # x64: mov rcx, gs:[30h]; mov rcx, [rcx+60h]
    "65 48 8B 0C 25 30 00 00 00 48 8B 49 60",
    # x64: mov rdx, gs:[30h]; xor eax, eax; mov r8, [rdx+60h]
    "65 48 8B 14 25 30 00 00 00 31 C0 4C 8B 42 60",
    # x64: mov rbx, gs:[30h]; mov rax, [rbx+60h]
    "65 48 8B 1C 25 30 00 00 00 48 8B 43 60",
    # x64: mov r8, gs:[30h]; mov rax, [r8+60h]
    "65 4C 8B 04 25 30 00 00 00 49 8B 40 60",
    # x64: mov r13, gs:[30h]; mov r9, [r13+60h]
    "65 4C 8B 2C 25 30 00 00 00 4D 8B 4D 60",
]

TEB_ROUTE_NEAR_MISSES = [
    # base register differs from the register loaded from the TEB
    "64 8B 0D 18 00 00 00 8B 4A 30",
    "65 48 8B 0C 25 30 00 00 00 48 8B 4A 60",
    "65 4C 8B 04 25 30 00 00 00 49 8B 41 60",
    # r8 loaded, but the second step reads [rax+60h] (no REX.B)
    "65 4C 8B 04 25 30 00 00 00 48 8B 40 60",
    # wrong displacement in either step
    "64 8B 0D 18 00 00 00 8B 49 34",
    "64 8B 0D 1C 00 00 00 8B 49 30",
    "65 48 8B 0C 25 30 00 00 00 48 8B 49 68",
    "65 48 8B 0C 25 38 00 00 00 48 8B 49 60",
    # second step too far away (more than 8 bytes in between)
    "64 8B 0D 18 00 00 00" + " 90" * 9 + " 8B 49 30",
    # no segment prefix
    "8B 0D 18 00 00 00 8B 49 30",
    # ESP/R12 bases need a SIB byte: not a mod=01 [reg+disp8] form
    "64 8B 25 18 00 00 00 8B 44 30",
]


@pytest.mark.parametrize("code", TEB_ROUTE_POSITIVES)
def test_teb_route_through_any_register(code):
    rule = BUILTIN.get("ins_peb_access")
    detections = BytePatternMatcher([rule]).scan(FILLER + h(code) + FILLER, base=0x1000)
    assert hits(detections) == {("ins_peb_access", 0x1000 + len(FILLER))}


@pytest.mark.parametrize("code", TEB_ROUTE_NEAR_MISSES)
def test_teb_route_near_misses(code):
    assert BytePatternMatcher([BUILTIN.get("ins_peb_access")]).scan(FILLER + h(code) + FILLER) == []


@pytest.mark.parametrize("direct, pattern_index", [
    ("64 A1 30 00 00 00", 0),        # mov eax, fs:[30h]
    ("64 8B 15 30 00 00 00", 1),     # mov edx, fs:[30h]
])
def test_teb_route_gap_does_not_swallow_a_direct_peb_load(direct, pattern_index):
    """A direct fs:[30h] load between the two TEB-route steps keeps its 1.0.5 address and detail."""
    rule = BUILTIN.get("ins_peb_access")
    code = h("64 8B 0D 18 00 00 00 " + direct + " 8B 49 30")
    detections = BytePatternMatcher([rule]).scan(code, base=0x1000)
    assert [(d.offset, d.detail) for d in detections] == [
        (0x1007, "bytes " + direct + " match " + rule.patterns[pattern_index])
    ]


def test_teb_route_patterns_keep_the_earlier_ones_first():
    """The 1.0.5 patterns come first, so a site they matched keeps the same detail (and tag text)."""
    patterns = BUILTIN.get("ins_peb_access").patterns
    assert patterns[:7] == [
        "64 A1 30 00 00 00",
        "64 8B (05|0D|15|1D|25|2D|35|3D) 30 00 00 00",
        "64 A1 18 00 00 00 [0-8] 8B (40|48|50|58|70|78) 30",
        "65 48 8B (04|0C|14|1C|24|2C|34|3C) 25 60 00 00 00",
        "65 4C 8B (04|0C|14|1C|24|2C|34|3C) 25 60 00 00 00",
        "65 48 A1 60 00 00 00 00 00 00 00",
        "65 48 8B (04|0C|14|1C|24|2C|34|3C) 25 30 00 00 00 [0-8] 48 8B (40|48|50|58|70|78) 60",
    ]
    assert len(patterns) == 7 + 20
    data = h("65 48 8B 04 25 30 00 00 00 48 8B 40 60")
    detection = BytePatternMatcher([BUILTIN.get("ins_peb_access")]).scan(data)[0]
    assert detection.detail.endswith("match " + patterns[6])
