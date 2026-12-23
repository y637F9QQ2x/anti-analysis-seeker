from __future__ import annotations

import pytest

import binaryninja

from anti_analysis import bn_adapter
from anti_analysis.core.errors import ScanCancelled
from anti_analysis.core.models import BinarySnapshot, CodeRegion, Detection, Rule
from anti_analysis.core.rules import RuleSet
from anti_analysis.core.scanner import ScanOptions, scan

ST = binaryninja.SymbolType
RX = binaryninja.SegmentFlag.SegmentReadable | binaryninja.SegmentFlag.SegmentExecutable
RO = binaryninja.SegmentFlag.SegmentReadable


def hits(detections):
    return {(d.rule.id, d.offset) for d in detections}


def by_rule(detections, rule_id):
    return [d for d in detections if d.rule.id == rule_id]


# --------------------------------------------------------------------------
# full and function scans of the x86 sample (see conftest.build_x86_sample)
# --------------------------------------------------------------------------
def test_full_scan_finds_exactly_the_expected_checks(x86_sample, x86_expected):
    bv, _functions = x86_sample
    result = bn_adapter.scan_view(bv)
    assert hits(result.detections) == x86_expected
    assert result.notes == []
    assert result.stats["regions"] == 1 and result.stats["bytes"] == 0x1000


def test_details_and_confidences(x86_sample):
    bv, _functions = x86_sample
    detections = bn_adapter.scan_view(bv).detections
    port = by_rule(detections, "const_process_debug_port")[0]
    assert port.detail == "0x7 (push) 4 bytes before call to NtQueryInformationProcess at 0x40101c"
    flag = by_rule(detections, "const_nt_global_flag")[0]
    assert flag.detail == "0x70 (and) after fs:[0x30] (mov) at 0x401000, [+0x68] (mov) at 0x40100a"
    assert by_rule(detections, "str_virtualbox")[0].confidence == 0.7
    sandboxie = by_rule(detections, "str_sandboxie")[0]
    assert sandboxie.confidence == round(0.9 * 0.75, 4)
    assert sandboxie.detail.endswith("(no code references)")
    dynamic = by_rule(detections, "api_check_remote_debugger_present")[0]
    assert dynamic.source == "string" and dynamic.confidence == round(0.9 * 0.7 * 0.75, 4)
    assert by_rule(detections, "api_get_tick_count")[0].source == "import"
    assert {d.source for d in by_rule(detections, "api_is_debugger_present")} == {"call"}


def test_misaligned_and_unanalyzed_bytes_need_alignment_off(x86_sample, x86_expected):
    bv, _functions = x86_sample
    relaxed = bn_adapter.scan_view(bv, require_alignment=False)
    assert hits(relaxed.detections) - x86_expected == {("ins_rdtsc", 0x401058), ("ins_int2d", 0x401100)}


def test_alignment_fallback_without_block_probe(x86_sample, x86_expected, monkeypatch):
    monkeypatch.delattr(binaryninja.BasicBlock, "get_instruction_containing_address")
    bv, _functions = x86_sample
    assert hits(bn_adapter.scan_view(bv).detections) == x86_expected


@pytest.mark.parametrize(
    "name, expected",
    [
        ("vm", {
            ("ins_vmware_magic", 0x401030), ("ins_vmware_backdoor", 0x40103F),
            ("ins_cpuid_hypervisor_leaf", 0x401045), ("ins_cpuid", 0x40104A),
            ("api_is_debugger_present", 0x401051), ("ins_int3", 0x40105C), ("str_virtualbox", 0x403010),
        }),
        ("debug", {
            ("ins_peb_access", 0x401000), ("const_peb_being_debugged", 0x401006),
            ("const_nt_global_flag", 0x40100D), ("const_process_debug_port", 0x401018),
            ("api_nt_query_information_process", 0x40101C), ("ins_rdtsc", 0x401022), ("ins_int2d", 0x401024),
        }),
        ("thread", {
            ("const_thread_hide_from_debugger", 0x401074), ("api_nt_set_information_thread", 0x401078),
        }),
    ],
)
def test_function_scope(x86_sample, name, expected):
    bv, functions = x86_sample
    result = bn_adapter.scan_view(bv, function=getattr(functions, name))
    assert hits(result.detections) == expected


def build_many_strings(asm, count=250):
    """``count`` VirtualBox strings: all but the last are referenced by ``elsewhere``, the last by ``target``."""
    I, A = asm.I, asm.A
    bv = binaryninja.BinaryView(b"\x00" * 0x5000, start=0x400000)
    bv.add_segment(0x401000, 0x1000, RX)
    bv.add_segment(0x402000, 0x3000, RO)
    addresses = [0x402000 + index * 0x20 for index in range(count)]
    for address in addresses:
        bv.add_string(address, "VBoxGuest%x.sys" % address)
    bv.add_function(0x401000, [[I("90", "nop"), I("C3", "retn")]], name="elsewhere")
    for address in addresses[:-1]:
        bv.add_code_ref(0x401000, address)
    target = bv.add_function(0x401010, [[I("68 20 3F 40 00", "push", A(addresses[-1])), I("C3", "retn")]],
                             name="target")
    bv.add_code_ref(0x401010, addresses[-1])
    return bv, target, addresses


def test_function_scan_limits_count_only_in_scope_evidence(asm):
    """Strings referenced only by other functions must not use up the limits of a function scan."""
    bv, target, addresses = build_many_strings(asm)
    expected = {("str_virtualbox", addresses[-1])}
    result = bn_adapter.scan_view(bv, function=target)
    assert hits(result.detections) == expected and result.truncated == {}
    tight = bn_adapter.scan_view(bv, function=target, options=ScanOptions(max_detections=1))
    assert hits(tight.detections) == expected and tight.truncated == {}
    whole = bn_adapter.scan_view(bv)
    assert len(whole.detections) == 200 and whole.truncated == {"str_virtualbox": 50}


def test_total_limit_ranks_post_processed_confidences(x86_sample):
    """The detection limit keeps the most severe and most confident evidence *after* down-weighting."""
    bv, functions = x86_sample
    functions.vm.symbol = binaryninja.CoreSymbol(ST.LibraryFunctionSymbol, "__scrt_vm_probe", 0x401030)
    result = bn_adapter.scan_view(bv, options=ScanOptions(max_detections=1))
    assert hits(result.detections) == {("const_thread_hide_from_debugger", 0x401074)}
    assert result.dropped == 18


def test_per_rule_limit_counts_evidence_left_after_the_confidence_filter(asm):
    """Down-weighted library evidence that falls below the minimum must not fill the per-rule limit."""
    I = asm.I
    bv = binaryninja.BinaryView(b"\x00" * 0x2000, start=0x400000)
    bv.add_segment(0x401000, 0x1000, RX)
    library = bv.add_function(0x401000, [[I("0F 0B", "ud2") for _ in range(100)]], name="__crt_trap")
    library.symbol = binaryninja.CoreSymbol(ST.LibraryFunctionSymbol, "__crt_trap", 0x401000)
    bv.add_function(0x401100, [[I("0F 0B", "ud2") for _ in range(250)]], name="traps")
    result = bn_adapter.scan_view(bv, options=ScanOptions(min_confidence=0.15))
    assert len(result.detections) == 200 and result.truncated == {"ins_ud2": 50}
    assert min(d.offset for d in result.detections) == 0x401100
    unfiltered = bn_adapter.scan_view(bv)
    assert len(unfiltered.detections) == 200 and unfiltered.truncated == {"ins_ud2": 150}


def test_function_scan_checks_every_reference_of_a_string(x86_sample):
    bv, functions = x86_sample
    for index in range(80):
        bv.add_code_ref(0x401100 + index, 0x403030)  # outside check_vm
    bv.add_code_ref(0x401040, 0x403030)  # inside check_vm, after more than 64 other references
    result = bn_adapter.scan_view(bv, function=functions.vm)
    assert ("str_sandboxie", 0x403030) in hits(result.detections)


def test_options_are_applied_after_post_processing(x86_sample):
    bv, _functions = x86_sample
    result = bn_adapter.scan_view(bv, options=ScanOptions(min_confidence=0.69))
    ids = {d.rule.id for d in result.detections}
    assert "str_virtualbox" in ids and "str_sandboxie" not in ids
    assert all(d.confidence >= 0.69 for d in result.detections)
    vm_only = bn_adapter.scan_view(bv, options=ScanOptions(categories=["ANTI_VM"]))
    assert {d.rule.category for d in vm_only.detections} == {"ANTI_VM"}
    severe = bn_adapter.scan_view(bv, options=ScanOptions(min_severity=5))
    assert hits(severe.detections) == {("ins_vmware_backdoor", 0x40103F), ("const_thread_hide_from_debugger", 0x401074)}


def test_custom_ruleset_without_constants(x86_sample):
    bv, _functions = x86_sample
    strings_only = RuleSet.builtin().filter(detection_types=["STRING"])
    result = bn_adapter.scan_view(bv, strings_only)
    assert hits(result.detections) == {("str_virtualbox", 0x403010), ("str_sandboxie", 0x403030)}
    assert result.stats["immediates"] == 0 and result.stats["api_refs"] == 0


def test_progress_and_cancellation(x86_sample):
    bv, _functions = x86_sample
    phases = []
    bn_adapter.scan_view(bv, progress=phases.append)
    assert phases[:4] == ["reading code", "collecting strings", "collecting API references", "collecting instruction operands"]
    with pytest.raises(ScanCancelled):
        bn_adapter.scan_view(bv, cancelled=lambda: True)


def test_post_processing_reports_progress_and_honours_cancellation(x86_sample):
    bv, _functions = x86_sample
    phases = []
    detections = bn_adapter.scan_view(bv, progress=phases.append).detections
    assert phases[-1] == "checking references"
    with pytest.raises(ScanCancelled):
        bn_adapter._post_process(bv, detections, None, 0.0, cancelled=lambda: True)


# --------------------------------------------------------------------------
# x64 sample: GS based PEB access across blocks, TEB route, mov edx before a call
# --------------------------------------------------------------------------
def build_x64_sample(asm):
    I, R, N, A, M, T, IMP = asm.I, asm.R, asm.N, asm.A, asm.M, asm.T, asm.IMP
    arch = binaryninja.Architecture("x86_64", 15, 8)
    bv = binaryninja.BinaryView(b"\x00" * 0x4000, start=0x140000000, filename="/tmp/sample64", arch=arch, view_type="ELF")
    bv.add_segment(0x140001000, 0x1000, RX)
    bv.add_segment(0x140003000, 0x1000, RO)
    bv.add_function(0x140001000, [
        [I("65 48 8B 04 25 60 00 00 00", "mov", R("rax"), M(R("gs"), T(":"), A(0x60), size="qword"))],
        [
            I("0F B6 40 02", "movzx", R("eax"), M(R("rax"), T("+"), N(2), size="byte")),
            I("85 C0", "test", R("eax"), R("eax")),
            I("C3", "retn"),
        ],
    ], name="peb_x64")
    bv.add_function(0x140001020, [[
        I("65 48 8B 04 25 30 00 00 00", "mov", R("rax"), M(R("gs"), T(":"), A(0x30), size="qword")),
        I("48 8B 40 60", "mov", R("rax"), M(R("rax"), T("+"), N(0x60), size="qword")),
        I("80 78 02 00", "cmp", M(R("rax"), T("+"), N(2), size="byte"), N(0)),
        I("C3", "retn"),
    ]], name="teb_x64")
    bv.add_function(0x140001040, [[
        I("BA 1E 00 00 00", "mov", R("edx"), N(0x1E)),
        I("48 83 C9 FF", "or", R("rcx"), N(0xFFFFFFFFFFFFFFFF)),
        I("E8 00 00 00 00", "call", A(0x140001060)),
        I("C3", "retn"),
    ]], name="debug_object")
    bv.add_function(0x140001060, [[
        I("FF 25 9A 1F 00 00", "jmp", M(IMP("NtQueryInformationProcess", 0x140003000), size="qword")),
    ]], name="j_NtQueryInformationProcess")
    bv.add_symbol(ST.ImportAddressSymbol, "NtQueryInformationProcess", 0x140003000)
    bv.add_symbol(ST.FunctionSymbol, "j_NtQueryInformationProcess", 0x140001060)
    bv.add_code_ref(0x140001049, 0x140001060)
    bv.add_code_ref(0x140001060, 0x140003000)
    return bv


def test_x64_sample(asm):
    bv = build_x64_sample(asm)
    result = bn_adapter.scan_view(bv)
    found = hits(result.detections)
    assert {
        ("ins_peb_access", 0x140001000),
        ("const_peb_being_debugged", 0x140001009),
        ("ins_peb_access", 0x140001020),
        ("const_peb_being_debugged", 0x14000102D),
        ("const_process_debug_object_handle", 0x140001040),
        ("api_nt_query_information_process", 0x140001049),
        ("api_nt_query_information_process", 0x140001060),
    } == found
    teb = [d for d in result.detections if d.offset == 0x14000102D][0]
    assert "gs:[0x30]" in teb.detail and "[+0x60]" in teb.detail


# --------------------------------------------------------------------------
# building blocks
# --------------------------------------------------------------------------
def test_instruction_index(x86_sample):
    bv, functions = x86_sample
    index = bn_adapter.InstructionIndex(bv)
    assert index.is_instruction_start(0x401057)
    assert not index.is_instruction_start(0x401058)
    assert not index.is_instruction_start(0x401100)
    assert index.is_instruction_start(0x401057)  # cached
    after = [a for a, _t in index.instructions_after(0x40101C, 16)]
    assert after == [0x40101C, 0x401022, 0x401024, 0x401026, 0x401027]
    before = [a for a, _t in index.instructions_before(0x401024, 8)]
    assert before == [0x40101C, 0x401022]
    assert index.instructions_before(0x401024, 8, function_start=0x401030) == []
    assert index.instructions_after(0x401100, 8) == []
    block = functions.debug.basic_blocks[0]
    assert len(index.instructions(block)) == 11


def test_convert_tokens():
    TT = binaryninja.InstructionTextTokenType
    Token = binaryninja.InstructionTextToken
    tokens = [
        Token(TT.InstructionToken, "mov"),
        Token(TT.RegisterToken, "eax"),
        Token(TT.OperandSeparatorToken, ", "),
        Token(TT.BeginMemoryOperandToken, "["),
        Token(TT.PossibleAddressToken, "0x30", 0x30),
        Token(TT.EndMemoryOperandToken, "]"),
        Token(TT.CodeSymbolToken, "sub_1", 0x1),
        Token(int(TT.IntegerToken), "0x5", 5),
        Token("weird", None, None),
    ]
    assert bn_adapter.convert_tokens(tokens) == [
        ("instruction", "mov", 0),
        ("register", "eax", 0),
        ("separator", ", ", 0),
        ("begin_mem", "[", 0),
        ("address", "0x30", 0x30),
        ("end_mem", "]", 0),
        ("other", "sub_1", 1),
        ("integer", "0x5", 5),
        ("other", "", 0),
    ]
    assert bn_adapter.convert_tokens(None) == []


def test_collect_code_regions_chunks_and_fallbacks(x86_sample):
    bv, _functions = x86_sample
    regions, notes = bn_adapter.collect_code_regions(bv, chunk=0x300, overlap=0x10)
    assert [(r.start, len(r.data)) for r in regions] == [(0x401000, 0x310), (0x401300, 0x310), (0x401600, 0x310),
                                                         (0x401900, 0x310), (0x401C00, 0x310), (0x401F00, 0x100)]
    assert notes == []
    chunked = scan(BinarySnapshot(regions=regions), RuleSet.builtin().filter(detection_types=["INSTRUCTION"]))
    whole = scan(BinarySnapshot(regions=[CodeRegion(0x401000, bv.read(0x401000, 0x1000))]),
                 RuleSet.builtin().filter(detection_types=["INSTRUCTION"]))
    assert hits(chunked.detections) == hits(whole.detections)
    capped, notes = bn_adapter.collect_code_regions(bv, max_bytes=0x200)
    assert sum(len(r.data) for r in capped) <= 0x200 + bn_adapter.CHUNK_OVERLAP
    assert notes and "not scanned" in notes[0]


def test_collect_code_regions_without_executable_segments(x86_sample):
    bv, functions = x86_sample
    bv._segments = []
    regions, notes = bn_adapter.collect_code_regions(bv)
    assert [(r.start, r.end) for r in regions] == [(0x401000, 0x401028), (0x401030, 0x40105E), (0x401070, 0x40107F)]
    assert "function ranges" in notes[0]
    empty = binaryninja.BinaryView(b"\x90" * 16, start=0x1000)
    regions, notes = bn_adapter.collect_code_regions(empty)
    assert [(r.start, r.end) for r in regions] == [(0x1000, 0x1010)]
    assert "whole view" in notes[0]
    assert bn_adapter.collect_code_regions(binaryninja.BinaryView(b"")) == ([], [])


def test_view_without_functions_reports_unverified_bytes():
    bv = binaryninja.BinaryView(bytes.fromhex("90 0F 31 90 CD 2D"), start=0x1000)
    bv.add_segment(0x1000, 6, RX)
    result = bn_adapter.scan_view(bv)
    assert hits(result.detections) == {("ins_rdtsc", 0x1001), ("ins_int2d", 0x1004)}
    assert any("instruction boundaries" in note for note in result.notes)


def test_collect_strings(x86_sample, monkeypatch):
    bv, _functions = x86_sample
    strings = bn_adapter.collect_strings(bv)
    assert [(s.offset, s.encoding) for s in strings][:2] == [(0x403010, "ascii"), (0x403030, "utf-16")]
    assert len(bn_adapter.collect_strings(bv, max_strings=2)) == 2
    assert bn_adapter.collect_strings(bv, max_chars=4)[0].value == "VBox"

    class Broken:
        start = 5
        type = binaryninja.StringType.AsciiString

        @property
        def value(self):
            raise UnicodeDecodeError("ascii", b"", 0, 1, "bad")

    class Empty:
        start = 6
        value = ""
        type = None

    monkeypatch.setattr(binaryninja.BinaryView, "strings", property(lambda self: [Broken(), Empty()]))
    assert bn_adapter.collect_strings(bv) == []


def test_collect_strings_notes_its_caps(x86_sample):
    bv, _functions = x86_sample
    everything = bn_adapter.collect_strings(bv)
    assert len(everything) > 2
    notes = []
    assert bn_adapter.collect_strings(bv, notes=notes) == everything
    assert notes == []
    notes = []
    kept = bn_adapter.collect_strings(bv, max_strings=2, notes=notes)
    assert kept == everything[:2]
    assert notes == ["Binary Ninja found more than 2 strings: only the first 2 were scanned, up to %d more were not"
                     % (len(everything) - 2)]
    notes = []
    short = bn_adapter.collect_strings(bv, max_chars=4, notes=notes)
    longer = sum(1 for s in everything if len(s.value) > 4)
    assert longer and all(len(s.value) <= 4 for s in short)
    assert notes == ["at least %d strings longer than 4 characters were searched only in their first 4 characters"
                     % longer]
    # Without a notes list, the caps apply all the same.
    assert bn_adapter.collect_strings(bv, max_strings=2) == kept


def test_collect_strings_stops_reading_at_the_cap(monkeypatch):
    """Entries past max_strings are counted, not read: each .value is a core call on a real view."""
    reads = []

    class Counted:
        type = binaryninja.StringType.AsciiString

        def __init__(self, index):
            self.start = 0x1000 + 16 * index
            self._index = index

        @property
        def value(self):
            reads.append(self._index)
            return "string%05d" % self._index

    bv = binaryninja.BinaryView(b"\x00" * 16, start=0x1000)
    monkeypatch.setattr(binaryninja.BinaryView, "strings", property(lambda self: [Counted(i) for i in range(10000)]))
    notes = []
    kept = bn_adapter.collect_strings(bv, max_strings=100, notes=notes)
    assert [s.value for s in kept] == ["string%05d" % i for i in range(100)]
    assert reads == list(range(100))
    assert notes == ["Binary Ninja found more than 100 strings: only the first 100 were scanned, "
                     "up to 9900 more were not"]
    # Exactly max_strings entries: nothing dropped, no note.
    monkeypatch.setattr(binaryninja.BinaryView, "strings", property(lambda self: [Counted(i) for i in range(100)]))
    notes = []
    assert len(bn_adapter.collect_strings(bv, max_strings=100, notes=notes)) == 100
    assert notes == []


def test_function_scan_string_notes_name_the_whole_view(x86_sample, monkeypatch):
    bv, functions = x86_sample
    monkeypatch.setattr(bn_adapter.collect_strings, "__defaults__", (1, bn_adapter.MAX_STRING_CHARS, None))
    whole = bn_adapter.scan_view(bv)
    capped = [note for note in whole.notes if note.startswith("Binary Ninja found more than 1 strings")]
    assert len(capped) == 1 and "whole view" not in capped[0]
    scoped = bn_adapter.scan_view(bv, function=bv.functions[0])
    assert [note for note in scoped.notes if note.startswith("Binary Ninja found more than 1 strings")] == [
        capped[0] + " (counted over the whole view's string list)"
    ]


def test_short_chunk_reads_are_noted(x86_sample, monkeypatch):
    """A read that returns fewer bytes than the chunk leaves the rest unscanned: the note says so."""
    bv, _functions = x86_sample
    original = bv.read

    def short_read(addr, length):
        data = original(addr, length)
        return data[:0x100] if addr == 0x401300 else data

    monkeypatch.setattr(bv, "read", short_read)
    regions, notes = bn_adapter.collect_code_regions(bv, chunk=0x300, overlap=0x10)
    assert [(r.start, len(r.data)) for r in regions][:3] == [(0x401000, 0x310), (0x401300, 0x100), (0x401600, 0x310)]
    assert notes == ["Reading code failed for 1 chunk(s) (512 byte(s), the first at 0x401400): they were not scanned"]
    # A short read that still covers the whole chunk (only the overlap is missing) is not a gap.
    monkeypatch.setattr(bv, "read", lambda addr, length: original(addr, length)[:0x300])
    regions, notes = bn_adapter.collect_code_regions(bv, chunk=0x300, overlap=0x10)
    assert notes == []


def test_string_caps_reach_the_scan_notes(x86_sample, monkeypatch):
    bv, _functions = x86_sample
    monkeypatch.setattr(bn_adapter, "MAX_STRING_CHARS", 4)
    monkeypatch.setattr(bn_adapter.collect_strings, "__defaults__", (bn_adapter.MAX_STRINGS, 4, None))
    result = bn_adapter.scan_view(bv)
    assert any("longer than 4 characters were searched only in their first 4" in note for note in result.notes)


def test_collect_api_refs(x86_sample):
    bv, _functions = x86_sample
    refs, calls = bn_adapter.collect_api_refs(bv, RuleSet.builtin().api_names())
    kinds = {(r.name, r.kind, r.offset) for r in refs}
    assert ("IsDebuggerPresent", "import", 0x402000) in kinds
    assert ("IsDebuggerPresent", "call", 0x401051) in kinds
    assert not any(r.name == "CloseHandle" for r in refs)
    assert (0x40101C, 0x401000, "NtQueryInformationProcess") in calls
    assert bn_adapter.collect_api_refs(bv, set()) == ([], [])


def test_collect_api_refs_symbol_name_fallback():
    bv = binaryninja.BinaryView(b"\x00" * 0x100, start=0x1000)
    symbol = bv.add_symbol(ST.ImportedFunctionSymbol, "", 0x1010)
    symbol.full_name = "libc!ptrace_IsDebuggerPresent"
    bv.add_code_ref(0x1000, 0x1010)
    refs, calls = bn_adapter.collect_api_refs(bv, {"isdebuggerpresent"})
    assert {(r.kind, r.offset) for r in refs} == {("import", 0x1010), ("call", 0x1000)}
    assert calls == [(0x1000, None, "libc!ptrace_IsDebuggerPresent")]


def test_has_functions_and_ranges(x86_sample):
    bv, functions = x86_sample
    assert bn_adapter.has_functions(bv)
    assert not bn_adapter.has_functions(binaryninja.BinaryView(b""))
    assert bn_adapter.function_ranges(functions.debug) == [(0x401000, 0x401028)]

    class NoRanges:
        address_ranges = []
        basic_blocks = functions.vm.basic_blocks

    assert bn_adapter.function_ranges(NoRanges()) == [(0x401030, 0x40105E)]


# --------------------------------------------------------------------------
# tags
# --------------------------------------------------------------------------
def test_tags_are_idempotent_and_removable(x86_sample):
    bv, functions = x86_sample
    detections = bn_adapter.scan_view(bv).detections
    assert bn_adapter.apply_tags(bv, detections) == len(detections)
    assert bn_adapter.apply_tags(bv, detections) == 0
    tag_type = bv.get_tag_type(bn_adapter.TAG_TYPE_NAME)
    assert tag_type is not None and tag_type.icon == bn_adapter.TAG_ICON
    data_tags = {addr for addr, _tag in bv.tags}
    assert data_tags == {0x402010, 0x403010, 0x403030, 0x403080}
    code_tags = {addr for _arch, addr, _tag in functions.debug.tags}
    assert 0x401000 in code_tags and 0x401006 in code_tags
    text = functions.debug.get_tags_at(0x401006)[0].data
    assert text.startswith("PEB.BeingDebugged check: [+0x2] (movzx)")
    assert "[const_peb_being_debugged, severity 4, confidence 0.85]" in text
    assert bn_adapter.remove_tags(bv) is True
    assert bv.all_tags() == []
    assert bn_adapter.remove_tags(bv) is False
    assert bn_adapter.apply_tags(bv, []) == 0


def test_tag_text_is_bounded():
    rule = RuleSet.builtin().get("str_vmware")
    detection = Detection(0x10, rule, "x" * 1000, 0.5, "string")
    text = bn_adapter.tag_text(detection)
    assert len(text) == bn_adapter.MAX_TAG_TEXT and text.endswith("...")


def test_post_process_keeps_referenced_strings_for_functions(x86_sample):
    bv, functions = x86_sample
    scope = bn_adapter.function_ranges(functions.vm)
    rule = RuleSet.builtin().get("str_virtualbox")
    referenced = Detection(0x403010, rule, "d", 0.7, "string")
    unreferenced = Detection(0x403030, rule, "d", 0.7, "string")
    outside = Detection(0x401000, RuleSet.builtin().get("ins_rdtsc"), "d", 0.4, "bytes")
    kept = bn_adapter._post_process(bv, [referenced, unreferenced, outside], scope, 0.0)
    assert kept == [referenced]


# --------------------------------------------------------------------------
# robustness: Binary Ninja API calls that fail or return odd values
# --------------------------------------------------------------------------
class HostileView(binaryninja.BinaryView):
    """A view whose analysis APIs raise, as can happen while analysis is being torn down."""

    @property
    def segments(self):
        raise RuntimeError("segments unavailable")

    @property
    def functions(self):
        raise RuntimeError("functions unavailable")

    @property
    def strings(self):
        raise RuntimeError("strings unavailable")

    def get_symbols_of_type(self, *args, **kwargs):
        raise RuntimeError("symbols unavailable")

    def get_basic_blocks_at(self, addr):
        raise RuntimeError("blocks unavailable")


def test_scan_survives_failing_api():
    bv = HostileView(bytes.fromhex("90 0F 31 90 CD 2D"), start=0x1000)
    result = bn_adapter.scan_view(bv)
    assert hits(result.detections) == {("ins_rdtsc", 0x1001), ("ins_int2d", 0x1004)}
    assert any("whole view" in note for note in result.notes)
    assert any("instruction boundaries" in note for note in result.notes)


def test_unreadable_regions_are_skipped(x86_sample, monkeypatch):
    bv, _functions = x86_sample

    def failing_read(addr, length):
        raise RuntimeError("read failed")

    # Nothing is scanned, and (since the reviewed improvements) the report says so.
    unread = ["Reading code failed for 1 chunk(s) (4096 byte(s), the first at 0x401000): they were not scanned"]
    monkeypatch.setattr(bv, "read", failing_read)
    assert bn_adapter.collect_code_regions(bv) == ([], unread)
    monkeypatch.setattr(bv, "read", lambda addr, length: b"")
    assert bn_adapter.collect_code_regions(bv) == ([], unread)

    class NoBounds:
        segments = []
        functions = []

        @property
        def start(self):
            raise RuntimeError("no start")

    assert bn_adapter.collect_code_regions(NoBounds()) == ([], [])


def test_failed_chunk_reads_are_noted_and_the_rest_is_scanned(x86_sample, monkeypatch):
    bv, _functions = x86_sample
    original = bv.read

    def flaky_read(addr, length):
        if 0x401300 <= addr < 0x401900:
            raise RuntimeError("read failed")
        return original(addr, length)

    monkeypatch.setattr(bv, "read", flaky_read)
    regions, notes = bn_adapter.collect_code_regions(bv, chunk=0x300, overlap=0x10)
    assert [r.start for r in regions] == [0x401000, 0x401900, 0x401C00, 0x401F00]
    assert notes == ["Reading code failed for 2 chunk(s) (1536 byte(s), the first at 0x401300): "
                     "they were not scanned"]
    # Hitting the byte cap still reports the chunks that failed before it.
    capped, notes = bn_adapter.collect_code_regions(bv, chunk=0x300, overlap=0x10, max_bytes=0x700)
    assert [r.start for r in capped] == [0x401000]
    assert len(notes) == 2 and "not scanned" in notes[0] and notes[1].startswith("Reading code failed for 2 chunk(s)")


def test_failed_reads_reach_the_scan_notes(x86_sample, monkeypatch):
    bv, _functions = x86_sample
    monkeypatch.setattr(bv, "read", lambda addr, length: b"")
    result = bn_adapter.scan_view(bv)
    assert any(note.startswith("Reading code failed for") for note in result.notes)


class OddBlock:
    def __init__(self, start, end, items, probe=None):
        self.start, self.end, self._items, self.function = start, end, items, None
        if probe is not None:
            self.get_instruction_containing_address = probe

    def __iter__(self):
        for item in self._items:
            if isinstance(item, Exception):
                raise item
            yield item


class BlockView:
    def __init__(self, blocks):
        self.blocks = blocks

    def get_basic_blocks_at(self, addr):
        return [b for b in self.blocks if b.start <= addr < b.end]


def test_block_iteration_edge_cases():
    def raising_probe(addr):
        raise RuntimeError("probe failed")

    zero = OddBlock(0x10, 0x20, [([], 2), ([], 0), ([], 2)])
    broken = OddBlock(0x20, 0x30, [([], 4), RuntimeError("decode failed")], probe=raising_probe)
    missing = OddBlock(0x30, 0x40, [([], 3), ([], 3)], probe=lambda addr: (False, 0))
    index = bn_adapter.InstructionIndex(BlockView([zero, broken, missing]))
    assert [a for a, _t in index.instructions(zero)] == [0x10]
    assert [a for a, _t in index.instructions(broken)] == [0x20]
    assert index.is_instruction_start(0x20) and not index.is_instruction_start(0x24)
    assert index.is_instruction_start(0x33) and not index.is_instruction_start(0x34)
    # Without a function object only the containing block can be used.
    assert [a for a, _t in index.instructions_after(0x12, 40)] == []
    assert [a for a, _t in index.instructions_after(0x30, 3)] == [0x30]
    assert [a for a, _t in index.instructions_before(0x36, 8)] == [0x30, 0x33]


def build_branch_over_return(asm):
    """Synthetic layout: PEB load, a branch over an early `add rsp; ret` exit, int3 padding, then the check."""
    I, R, N, A, M, T = asm.I, asm.R, asm.N, asm.A, asm.M, asm.T
    bv = binaryninja.BinaryView(bytes([0xCC]) * 0x100, start=0x1000, arch=binaryninja.Architecture("x86_64", 15, 8))
    bv.add_segment(0x1000, 0x100, RX)
    function = bv.add_function(0x1000, [
        [I("65 48 8B 04 25 60 00 00 00", "mov", R("rax"), M(R("gs"), T(":"), A(0x60), size="qword")),
         I("75 06", "jne", A(0x1011))],
        [I("48 83 C4 38", "add", R("rsp"), N(0x38)), I("C3", "retn")],
        (0x1011, [I("80 78 02 00", "cmp", M(R("rax"), T("+"), N(2), size="byte"), N(0)), I("C3", "retn")]),
    ], name="is_being_debugged")
    return bv, function


def test_window_includes_branch_targets_across_padding(asm):
    bv, function = build_branch_over_return(asm)
    assert [(b.start, b.end) for b in function.basic_blocks] == [(0x1000, 0x100B), (0x100B, 0x1010), (0x1011, 0x1016)]
    index = bn_adapter.InstructionIndex(bv)
    assert [a for a, _t in index.instructions_after(0x1000, 0x20)] == [0x1000, 0x1009, 0x100B, 0x100F, 0x1011, 0x1015]
    assert [a for a, _t in index.instructions_before(0x1011, 0x10)] == [0x1009, 0x100B, 0x100F]
    result = bn_adapter.scan_view(bv)
    assert ("const_peb_being_debugged", 0x1011) in hits(result.detections)
    assert ("ins_peb_access", 0x1000) in hits(result.detections)


def test_checks_past_the_cached_part_of_a_long_block(asm):
    """A basic block longer than MAX_BLOCK_INSTRUCTIONS (e.g. junk-padded code) is still searched."""
    I, R, N, A, M, T, IMP = asm.I, asm.R, asm.N, asm.A, asm.M, asm.T, asm.IMP
    padding = bn_adapter.MAX_BLOCK_INSTRUCTIONS + 10
    bv = binaryninja.BinaryView(b"\x00" * 0x5000, start=0x400000)
    bv.add_segment(0x401000, 0x2000, RX)
    bv.add_segment(0x404000, 0x1000, RO)
    bv.add_function(0x401000, [[I("90", "nop") for _ in range(padding)] + [
        I("64 A1 30 00 00 00", "mov", R("eax"), M(R("fs"), T(":"), A(0x30), size="dword")),
        I("0F B6 48 02", "movzx", R("ecx"), M(R("eax"), T("+"), N(2), size="byte")),
        I("6A 00", "push", N(0)),
        I("6A 00", "push", N(0)),
        I("6A 11", "push", N(0x11)),
        I("6A FE", "push", N(0xFFFFFFFE)),
        I("FF 15 00 40 40 00", "call", M(IMP("NtSetInformationThread", 0x404000), size="dword")),
        I("C3", "retn"),
    ]], name="junk_padded")
    bv.add_symbol(ST.ImportAddressSymbol, "NtSetInformationThread", 0x404000)
    bv.add_code_ref(0x40201C, 0x404000)
    check = 0x401000 + padding
    assert check == 0x40200A
    assert hits(bn_adapter.scan_view(bv).detections) == {
        ("ins_peb_access", check),
        ("const_peb_being_debugged", check + 6),
        ("const_thread_hide_from_debugger", check + 14),
        ("api_nt_set_information_thread", check + 18),
    }


def test_decode_range_edge_cases(x86_sample):
    bv, functions = x86_sample
    index = bn_adapter.InstructionIndex(bv)
    block = functions.vm.basic_blocks[0]
    assert [a for a, _t in index._decode_range(block, 0x401031, 0x40103A)] == [0x401035]
    assert index._decode_range(block, 0x401060, 0x401070) == []  # past the block end

    class NoText:
        max_instr_length = 15

        def get_instruction_text(self, data, addr):
            return None

    class Stub:
        def __init__(self, arch, probe, start=0x401030, end=0x40105E):
            self.arch, self.start, self.end = arch, start, end
            self.get_instruction_containing_address = probe

    assert index._decode_range(Stub(NoText(), lambda addr: (True, addr)), 0x401030, 0x401040) == []
    undecodable = Stub(block.arch, lambda addr: (True, addr), 0x401100, 0x401104)  # bytes outside any function
    assert index._decode_range(undecodable, 0x401100, 0x401104) == []
    assert index._decode_range(Stub(block.arch, lambda addr: (False, 0)), 0x401030, 0x401040) == []
    assert index._decode_range(OddBlock(0x401030, 0x40105E, []), 0x401030, 0x401040) == []
    bad_width = binaryninja.Architecture("x86", 0, 4)
    assert index._decode_range(Stub(bad_width, lambda addr: (True, addr)), 0x401030, 0x401040) == []


def test_enum_names_and_range_merging():
    assert bn_adapter._enum_name(binaryninja.InstructionTextTokenType.RegisterToken) == "RegisterToken"
    assert bn_adapter._enum_name(3) == "RegisterToken"
    assert bn_adapter._enum_name(12345) == ""
    assert bn_adapter._merge_ranges([(5, 10), (0, 6), (20, 30), (30, 31), (40, 40)]) == [(0, 10), (20, 31)]


def test_odd_symbols_and_references(monkeypatch):
    bv = binaryninja.BinaryView(b"\x00" * 0x100, start=0x1000)

    class NamelessSymbol:
        type = ST.ImportAddressSymbol
        address = 0x1010

        @property
        def name(self):
            raise RuntimeError("no name")

        full_name = ""
        short_name = ""

    class AddresslessSymbol:
        type = ST.ImportAddressSymbol
        name = "IsDebuggerPresent"
        address = None

    real = bv.add_symbol(ST.ImportAddressSymbol, "IsDebuggerPresent", 0x1020)
    bv._symbols.extend([NamelessSymbol(), AddresslessSymbol()])
    for source in (0x1000, 0x1000, 0x1004, 0x1008):
        bv.add_code_ref(source, real.address)
    original = binaryninja.BinaryView.get_code_refs

    def refs_with_garbage(self, addr, length=None, max_items=None):
        yield binaryninja.ReferenceSource(None, None, "not an address")
        yield from original(self, addr, length, max_items)

    monkeypatch.setattr(binaryninja.BinaryView, "get_code_refs", refs_with_garbage)
    monkeypatch.setattr(bn_adapter, "MAX_REFS_PER_SYMBOL", 4)
    monkeypatch.setattr(bn_adapter, "_FUNCTION_SYMBOL_TYPES", ("FunctionSymbol", "SymbolTypeFromTheFuture"))
    refs, calls = bn_adapter.collect_api_refs(bv, {"isdebuggerpresent"})
    assert [(r.kind, r.offset) for r in refs] == [("import", 0x1020), ("call", 0x1000), ("call", 0x1004)]
    assert [c[0] for c in calls] == [0x1000, 0x1004]
    assert bn_adapter._code_ref_addresses(bv, 0x1020, limit=1) == [0x1000]
    assert bn_adapter._symbol_name(NamelessSymbol()) == ""


def test_seed_limits_and_unaligned_seeds(x86_sample, monkeypatch):
    bv, functions = x86_sample
    bv.write(0x401200, bytes.fromhex("64 A1 30 00 00 00 0F B6 40 02"))  # outside every function
    ruleset = RuleSet.builtin()
    regions, _notes = bn_adapter.collect_code_regions(bv)
    index = bn_adapter.InstructionIndex(bv)
    immediates = bn_adapter.collect_immediates(index, ruleset, regions, [])
    assert {i.offset for i in immediates} >= {0x401000, 0x401006}
    assert not any(i.offset >= 0x401200 for i in immediates)
    scoped = bn_adapter.collect_immediates(
        bn_adapter.InstructionIndex(bv), ruleset, regions,
        [(0x40101C, 0x401000, "NtQueryInformationProcess")], function_start=0x401030,
    )
    assert scoped == []
    monkeypatch.setattr(bn_adapter, "MAX_SEEDS", 0)
    assert bn_adapter.collect_immediates(bn_adapter.InstructionIndex(bv), ruleset, regions, []) == []


def test_segments_with_failing_flags_are_ignored():
    class BrokenSegment:
        start, end = 0x1000, 0x2000

        @property
        def executable(self):
            raise RuntimeError("flags unavailable")

    class View:
        segments = [BrokenSegment()]

    assert bn_adapter.executable_ranges(View()) == []


def test_detections_in_library_functions_are_down_weighted(x86_sample):
    bv, functions = x86_sample
    functions.vm.symbol = binaryninja.CoreSymbol(ST.LibraryFunctionSymbol, "__scrt_vm_probe", 0x401030)
    detections = bn_adapter.scan_view(bv).detections
    backdoor = by_rule(detections, "ins_vmware_backdoor")[0]
    assert backdoor.confidence == round(0.95 * bn_adapter.LIBRARY_CODE_FACTOR, 4)
    assert backdoor.detail.endswith("(in library function __scrt_vm_probe)")
    assert by_rule(detections, "api_is_debugger_present")[0].confidence == 0.45
    assert by_rule(detections, "ins_int2d")[0].confidence == 0.85  # other functions are unaffected
    assert by_rule(detections, "str_virtualbox")[0].confidence == 0.7  # strings are judged by their references


def test_library_function_name_fallbacks(x86_sample):
    bv, functions = x86_sample
    assert bn_adapter.library_function_name(bv, 0x401030) is None
    functions.vm.symbol = binaryninja.CoreSymbol(ST.LibraryFunctionSymbol, "", 0x401030)
    assert bn_adapter.library_function_name(bv, 0x401031) == "check_vm"
    functions.vm.name = ""
    assert bn_adapter.library_function_name(bv, 0x401031) == "library code"
    assert bn_adapter.library_function_name(bv, 0x402000) is None

    class NoSymbol:
        name = "broken"

        @property
        def symbol(self):
            raise RuntimeError("symbol unavailable")

    class View:
        def get_functions_containing(self, address):
            return [NoSymbol()]

    assert bn_adapter.library_function_name(View(), 0x10) is None


# --------------------------------------------------------------------------
# limits are disclosed in the notes
# --------------------------------------------------------------------------
def _peb_check(asm):
    I, R, N, A, M, T = asm.I, asm.R, asm.N, asm.A, asm.M, asm.T
    return [
        I("64 A1 30 00 00 00", "mov", R("eax"), M(R("fs"), T(":"), A(0x30), size="dword")),
        I("0F B6 40 02", "movzx", R("eax"), M(R("eax"), T("+"), N(2), size="byte")),
        I("C3", "retn"),
    ]


def build_candidate_flood(asm, copies=3):
    """Unaligned copies of an FS:[30h] read (outside every function) before a real PEB check."""
    bv = binaryninja.BinaryView(b"\x00" * 0x2000, start=0x400000)
    bv.add_segment(0x401000, 0x1000, RX)
    bv.write(0x401000, bytes.fromhex("64 A1 30 00 00 00") * copies)
    bv.add_function(0x401100, [_peb_check(asm)], name="peb_check")
    return bv


def test_the_candidate_limit_is_noted(asm, monkeypatch):
    bv = build_candidate_flood(asm)
    uncapped = bn_adapter.scan_view(bv)
    assert {("ins_peb_access", 0x401100), ("const_peb_being_debugged", 0x401106)} <= hits(uncapped.detections)
    assert not any(note.startswith("FS/GS reads") for note in uncapped.notes)
    monkeypatch.setattr(bn_adapter, "MAX_CANDIDATES", 2)
    capped = bn_adapter.scan_view(bv)
    # The junk fills the candidate limit, so the real check is not followed - and the report says so.
    assert ("const_peb_being_debugged", 0x401106) not in hits(capped.detections)
    assert ("ins_peb_access", 0x401100) in hits(capped.detections)
    assert "FS/GS reads: more than 2 candidates in the region at 0x401000; later ones were not examined" in capped.notes


def test_the_seed_limit_is_noted(x86_sample, monkeypatch):
    bv, _functions = x86_sample
    monkeypatch.setattr(bn_adapter, "MAX_SEEDS", 1)
    result = bn_adapter.scan_view(bv)
    assert ("FS/GS reads: only the first 1 aligned reads were followed; later PEB/TEB checks may be missed"
            in result.notes)
    assert ("const_peb_being_debugged", 0x401006) in hits(result.detections)


def build_two_peb_regions(asm):
    bv = binaryninja.BinaryView(b"\x00" * 0x4000, start=0x400000)
    for base in (0x401000, 0x403000):
        bv.add_segment(base, 0x100, RX)
        bv.add_function(base, [_peb_check(asm)], name="peb_%x" % base)
    return bv


def test_seeding_stops_at_the_seed_limit(asm, monkeypatch):
    bv = build_two_peb_regions(asm)
    regions, _notes = bn_adapter.collect_code_regions(bv)
    assert [region.start for region in regions] == [0x401000, 0x403000]
    ruleset = RuleSet.builtin()
    full = bn_adapter.collect_immediates(bn_adapter.InstructionIndex(bv), ruleset, regions, [])
    assert {i.offset for i in full} >= {0x401000, 0x401006, 0x403000, 0x403006}
    calls = []
    original = bn_adapter.find_segment_access_candidates

    def spy(*args, **kwargs):
        calls.append(args)
        return original(*args, **kwargs)

    monkeypatch.setattr(bn_adapter, "find_segment_access_candidates", spy)
    monkeypatch.setattr(bn_adapter, "MAX_SEEDS", 1)
    notes = []
    limited = bn_adapter.collect_immediates(bn_adapter.InstructionIndex(bv), ruleset, regions, [], notes=notes)
    assert len(calls) == 1  # the second region is not searched once the limit is reached
    assert {i.offset for i in limited} >= {0x401000, 0x401006}
    assert not any(i.offset >= 0x403000 for i in limited)
    assert notes == ["FS/GS reads: only the first 1 aligned reads were followed; later PEB/TEB checks may be missed"]


def test_seeding_honours_cancellation(asm, monkeypatch):
    bv = build_two_peb_regions(asm)
    regions, _notes = bn_adapter.collect_code_regions(bv)
    calls = []
    original = bn_adapter.find_segment_access_candidates

    def spy(*args, **kwargs):
        calls.append(args)
        return original(*args, **kwargs)

    monkeypatch.setattr(bn_adapter, "find_segment_access_candidates", spy)

    def never():
        return False

    bn_adapter.collect_immediates(bn_adapter.InstructionIndex(bv), RuleSet.builtin(), regions, [], cancelled=never)
    assert calls and all(args[3] is never for args in calls)  # the candidate search polls the same callback
    phases = []

    def cancel_while_seeding():
        return bool(phases) and phases[-1] == "collecting instruction operands"

    with pytest.raises(ScanCancelled):
        bn_adapter.scan_view(bv, progress=phases.append, cancelled=cancel_while_seeding)
    assert phases[-1] == "collecting instruction operands"


def test_wide_constant_windows_are_noted(x86_sample):
    bv, _functions = x86_sample
    note = ("CONSTANT rules with a window above 512 bytes are matched only within 512 bytes of call sites "
            "and FS/GS reads")
    assert note not in bn_adapter.scan_view(bv).notes
    wide = Rule(id="custom_wide", name="Wide window", category="ANTI_DEBUG", description="test rule",
                detection_type="CONSTANT", severity=3,
                patterns=[{"value": 7, "near_api": ["NtQueryInformationProcess"], "window": 2000}])
    result = bn_adapter.scan_view(bv, RuleSet.builtin().merged(RuleSet([wide])))
    assert note in result.notes


def test_scanned_bytes_count_overlapping_chunks_once(x86_sample, monkeypatch):
    bv, _functions = x86_sample
    original = bn_adapter.collect_code_regions

    def small_chunks(view, ranges=None):
        return original(view, ranges, chunk=0x300, overlap=0x10)

    monkeypatch.setattr(bn_adapter, "collect_code_regions", small_chunks)
    result = bn_adapter.scan_view(bv)
    assert result.stats["regions"] == 6 and result.stats["bytes"] == 0x1000


# --------------------------------------------------------------------------
# other architectures
# --------------------------------------------------------------------------
def build_arm_lookalike(asm, arch_name):
    """Aligned 4-byte words whose first bytes look like rdtsc and int 2d, plus an IsDebuggerPresent call."""
    I, A = asm.I, asm.A
    arch = binaryninja.Architecture(arch_name, 4, 8)
    bv = binaryninja.BinaryView(b"\x00" * 0x3000, start=0x400000, arch=arch, view_type="ELF")
    bv.add_segment(0x401000, 0x1000, RX)
    bv.add_segment(0x402000, 0x1000, RO)
    bv.add_function(0x401000, [[
        I("0F 31 00 94", "bl", A(0x401100)),
        I("CD 2D 00 94", "bl", A(0x402000)),
        I("C0 03 5F D6", "ret"),
    ]], name="checks")
    bv.add_symbol(ST.ImportAddressSymbol, "IsDebuggerPresent", 0x402000)
    bv.add_code_ref(0x401004, 0x402000)
    return bv


def test_non_x86_views_skip_the_byte_rules_and_the_segment_search(asm, monkeypatch):
    x86_view = build_arm_lookalike(asm, "x86")
    assert {("ins_rdtsc", 0x401000), ("ins_int2d", 0x401004)} <= hits(bn_adapter.scan_view(x86_view).detections)
    calls = []
    original = bn_adapter.find_segment_access_candidates

    def spy(*args, **kwargs):
        calls.append(args)
        return original(*args, **kwargs)

    monkeypatch.setattr(bn_adapter, "find_segment_access_candidates", spy)
    bv = build_arm_lookalike(asm, "aarch64")
    result = bn_adapter.scan_view(bv)
    found = hits(result.detections)
    assert not any(rule_id.startswith("ins_") for rule_id, _address in found)
    assert ("api_is_debugger_present", 0x401004) in found
    assert "Byte-pattern rules skipped: architecture aarch64 is not x86" in result.notes
    assert calls == []
    function_scan = bn_adapter.scan_view(bv, function=bv.functions[0])
    assert not any(d.rule.id.startswith("ins_") for d in function_scan.detections)
    assert "Byte-pattern rules skipped: architecture aarch64 is not x86" in function_scan.notes


def test_architecture_helpers():
    assert bn_adapter._is_x86(None) and bn_adapter._is_x86("x86") and bn_adapter._is_x86("x86_16")
    assert bn_adapter._is_x86("x86_64") and not bn_adapter._is_x86("aarch64") and not bn_adapter._is_x86("armv7")
    bv = binaryninja.BinaryView(b"")
    assert bn_adapter._architecture_name(bv) == "x86"
    bv.arch = None
    assert bn_adapter._architecture_name(bv) is None

    class NoArchitecture:
        @property
        def arch(self):
            raise RuntimeError("no architecture")

    assert bn_adapter._architecture_name(NoArchitecture()) is None
    assert bn_adapter._architecture_name(bv, NoArchitecture()) is None


# --------------------------------------------------------------------------
# a seed in a long basic block decodes only its window
# --------------------------------------------------------------------------
def test_a_seed_in_a_long_block_decodes_only_its_window(asm, monkeypatch):
    I = asm.I
    padding = 5000
    bv = binaryninja.BinaryView(b"\x00" * 0x4000, start=0x400000)
    bv.add_segment(0x401000, 0x2000, RX)
    bv.add_function(0x401000, [[I("90", "nop") for _ in range(padding)] + _peb_check(asm)], name="long_block")
    check = 0x401000 + padding
    decoded = []
    text = binaryninja.Architecture.get_instruction_text
    iterate = binaryninja.BasicBlock.__iter__

    def counting_text(self, data, addr):
        decoded.append(addr)
        return text(self, data, addr)

    def counting_iter(self):
        for item in iterate(self):
            decoded.append(None)
            yield item

    monkeypatch.setattr(binaryninja.Architecture, "get_instruction_text", counting_text)
    monkeypatch.setattr(binaryninja.BasicBlock, "__iter__", counting_iter)
    index = bn_adapter.InstructionIndex(bv)
    assert [a for a, _t in index.instructions_after(check, 144)] == [check, check + 6, check + 10]
    assert len(decoded) < 600  # iterating the block would decode thousands of instructions
    decoded.clear()
    result = bn_adapter.scan_view(bv)
    assert {("ins_peb_access", check), ("const_peb_being_debugged", check + 6)} <= hits(result.detections)
    assert len(decoded) < 600


# --------------------------------------------------------------------------
# tagging is one undo step
# --------------------------------------------------------------------------
def test_tags_are_one_undo_step(x86_sample):
    bv, _functions = x86_sample
    detections = bn_adapter.scan_view(bv).detections
    assert bv.undo_groups == []
    added = bn_adapter.apply_tags(bv, detections)
    assert added == len(detections) >= 3
    assert len(bv.undo_groups) == 1
    (group,) = bv.undo_groups
    assert {kind for kind, _address, _data in group} == {"function_tag", "data_tag"}
    assert sorted(address for _kind, address, _data in group) == sorted(d.offset for d in detections)


def test_undo_group_fallbacks_and_revert(x86_sample, monkeypatch):
    bv, _functions = x86_sample
    detections = bn_adapter.scan_view(bv).detections[:3]
    monkeypatch.setattr(bv, "undoable_transaction", None)  # older API: begin/commit only
    assert bn_adapter.apply_tags(bv, detections) == 3
    assert len(bv.undo_groups) == 1 and len(bv.undo_groups[0]) == 3
    for transactional in (False, True):
        if transactional:
            monkeypatch.undo()
        with pytest.raises(RuntimeError, match="tagging failed"):
            with bn_adapter._undo_group(bv):
                bv.add_tag(0x403010, bn_adapter.TAG_TYPE_NAME, "partial")
                raise RuntimeError("tagging failed")
        assert bv.reverted_undo_groups[-1] == [("data_tag", 0x403010, "partial")]
    assert len(bv.reverted_undo_groups) == 2 and len(bv.undo_groups) == 1

    class NoUndo:
        pass

    with bn_adapter._undo_group(NoUndo()):
        pass


# --------------------------------------------------------------------------
# regression: region edges, scoped reference caps, overlapping blocks
# --------------------------------------------------------------------------
def _int3_edge_view(asm):
    """A function ending in int3 at 0x401008, followed by CC padding outside the function."""
    I = asm.I
    bv = binaryninja.BinaryView(b"\x00" * 0x2000, start=0x400000)
    bv.add_segment(0x401000, 0x1000, RX)
    bv.write(0x401000, b"\xcc" * 0x40)
    function = bv.add_function(0x401000, [[
        I("55", "push", asm.R("ebp")),
        I("8B EC", "mov", asm.R("ebp"), asm.R("esp")),
        I("E8 00 00 00 00", "call", asm.A(0x401008)),
        I("CC", "int3"),
    ]])
    return bv, function


def test_isolated_pattern_at_a_function_edge_sees_the_bytes_outside_it(asm):
    bv, function = _int3_edge_view(asm)
    regions, _notes = bn_adapter.collect_code_regions(bv, bn_adapter.function_ranges(function))
    assert [(r.start, r.end) for r in regions] == [(0x401000, 0x401009)]
    assert regions[0].after.startswith(b"\xcc")
    int3 = RuleSet([RuleSet.builtin().get("ins_int3")])
    # The int3 at 0x401008 is the first byte of a CC run: neither scan may call it isolated.
    assert by_rule(bn_adapter.scan_view(bv, int3).detections, "ins_int3") == []
    assert by_rule(bn_adapter.scan_view(bv, int3, function=function).detections, "ins_int3") == []
    # A truly single CC right at the function's end is still reported.
    bv.write(0x401009, b"\x90" * 0x37)
    assert [d.offset for d in by_rule(bn_adapter.scan_view(bv, int3, function=function).detections, "ins_int3")] == [0x401008]


def test_isolated_pattern_at_a_chunk_start_sees_the_previous_chunk():
    data = b"\x90" * 0x2FF + b"\xcc\xcc" + b"\x90" * 0x2FF + b"\xcc" + b"\x90" * 0x100
    bv = binaryninja.BinaryView(data, start=0x1000)
    bv.add_segment(0x1000, len(data), RX)
    regions, _notes = bn_adapter.collect_code_regions(bv, chunk=0x300, overlap=0x10)
    assert regions[1].start == 0x1300 and regions[1].data[:1] == b"\xcc" and regions[1].before[-1:] == b"\xcc"
    int3 = RuleSet([RuleSet.builtin().get("ins_int3")])
    chunked = scan(BinarySnapshot(regions=regions), int3)
    whole = scan(BinarySnapshot(regions=[CodeRegion(0x1000, data)]), int3)
    assert hits(whole.detections) == {("ins_int3", 0x1000 + 0x2FF + 2 + 0x2FF)}
    assert hits(chunked.detections) == hits(whole.detections)


def test_region_context_is_only_taken_when_it_adjoins_the_region():
    bv = binaryninja.BinaryView(b"\xcc" * 0x40, start=0x1000)
    assert bn_adapter._region_context(bv, 0x1000, 0x1040, 16) == (b"", b"")  # nothing mapped around it
    assert bn_adapter._region_context(bv, 0x1008, 0x1010, 16) == (b"", b"\xcc" * 16)  # short read in front

    class Broken:
        def read(self, addr, length):
            raise RuntimeError("unreadable")

    assert bn_adapter._region_context(Broken(), 0x1000, 0x1010, 16) == (b"", b"")


def test_function_scan_finds_its_own_call_past_the_reference_cap(x86_sample):
    bv, functions = x86_sample
    for index in range(bn_adapter.MAX_REFS_PER_SYMBOL + 904):
        bv.add_code_ref(0x300000 + 8 * index, 0x402010)  # GetTickCount, called from elsewhere
    bv.add_code_ref(0x401035, 0x402010)  # ... and from check_vm, after all the others
    result = bn_adapter.scan_view(bv, function=functions.vm)
    assert 0x401035 in [d.offset for d in by_rule(result.detections, "api_get_tick_count")]
    notes = []
    refs, _calls = bn_adapter.collect_api_refs(bv, {"gettickcount"}, None, notes)
    assert sum(1 for ref in refs if ref.kind == "call") == bn_adapter.MAX_REFS_PER_SYMBOL
    assert any("GetTickCount" in note and "%d code references" % bn_adapter.MAX_REFS_PER_SYMBOL in note
               for note in notes)


def test_function_scan_keeps_a_string_referenced_after_many_other_references(x86_sample):
    bv, functions = x86_sample
    full = bn_adapter.scan_view(bv)
    string = next(d for d in full.detections if d.source == "string")
    bv._code_refs[string.offset] = []
    for index in range(bn_adapter.MAX_REFS_PER_SYMBOL + 10):
        bv.add_code_ref(0x300000 + 8 * index, string.offset)
    assert string.offset not in [d.offset for d in bn_adapter.scan_view(bv, function=functions.vm).detections]
    bv.add_code_ref(0x401040, string.offset)  # the one reference from check_vm comes last
    assert string.offset in [d.offset for d in bn_adapter.scan_view(bv, function=functions.vm).detections]


def test_window_includes_an_earlier_block_that_overlaps_it(asm):
    I = asm.I
    bv = binaryninja.BinaryView(b"\x00" * 0x1000, start=0x400000)
    bv.add_segment(0x400000, 0x1000, RX)
    nop = I("90", "nop")
    function = bv.add_function(0x400000, [
        [nop] * 0x70 + [I("6A 07", "push", asm.N(7))] + [nop] * 0x2E + [I("C3", "retn")],
        # Anti-disassembly: a second block decodes the same bytes from inside them, one byte
        # before the push and then from the middle of it.
        (0x40006F, [I("90 6A", "?"), I("07", "pop", asm.R("es"))] + [nop] * 0xE),
    ])
    first, second = sorted(function.basic_blocks, key=lambda block: block.start)
    assert (first.start, first.end, second.start, second.end) == (0x400000, 0x4000A1, 0x40006F, 0x400080)
    bv.write(0x400070, bytes.fromhex("6A 07"))
    index = bn_adapter.InstructionIndex(bv)
    before = dict(index.instructions_before(0x4000A0, 48, function.start))
    assert 0x400070 in before and before[0x400070][0].text == "push"


# --------------------------------------------------------------------------
# tag type creation joins the undo step; tagging is serialized
# --------------------------------------------------------------------------
def test_tag_type_creation_is_inside_the_undo_step(x86_sample, monkeypatch):
    bv, _functions = x86_sample
    detections = bn_adapter.scan_view(bv).detections
    original = bv.create_tag_type
    seen = []

    def create_tag_type(name, icon):
        seen.append((bv._undo_open is not None, bn_adapter._TAG_LOCK._is_owned()))
        return original(name, icon)

    monkeypatch.setattr(bv, "create_tag_type", create_tag_type)
    assert bn_adapter.apply_tags(bv, detections) == len(detections)
    assert seen == [(True, True)]
    assert len(bv.undo_groups) == 1
    assert bn_adapter.apply_tags(bv, detections) == 0
    assert seen == [(True, True)]  # the type exists now: not created again


def test_tag_type_creation_is_reverted_with_a_failed_batch(x86_sample, monkeypatch):
    bv, functions = x86_sample
    detections = bn_adapter.scan_view(bv).detections
    created = []
    original = bv.create_tag_type

    def create_tag_type(name, icon):
        created.append(bv._undo_open is not None)
        return original(name, icon)

    def fail(*_args, **_kwargs):
        raise RuntimeError("tagging failed")

    monkeypatch.setattr(bv, "create_tag_type", create_tag_type)
    monkeypatch.setattr(bv, "add_tag", fail)
    for function in vars(functions).values():
        monkeypatch.setattr(function, "add_tag", fail)
    with pytest.raises(RuntimeError, match="tagging failed"):
        bn_adapter.apply_tags(bv, detections)
    assert created == [True]  # created inside the step that was reverted
    assert len(bv.reverted_undo_groups) == 1 and bv.undo_groups == []


def test_concurrent_apply_tags_create_one_tag_type(x86_sample, monkeypatch):
    import threading

    bv, _functions = x86_sample
    detections = bn_adapter.scan_view(bv).detections
    created = []
    original_get = bv.get_tag_type
    original_create = bv.create_tag_type
    first_check = threading.Event()

    def get_tag_type(name):
        found = original_get(name)
        first_check.set()
        return found

    def create_tag_type(name, icon):
        created.append(name)
        return original_create(name, icon)

    monkeypatch.setattr(bv, "get_tag_type", get_tag_type)
    monkeypatch.setattr(bv, "create_tag_type", create_tag_type)
    results = []
    workers = [threading.Thread(target=lambda: results.append(bn_adapter.apply_tags(bv, detections))) for _ in range(4)]
    for worker in workers:
        worker.start()
    for worker in workers:
        worker.join(60)
    assert first_check.is_set()
    assert created == [bn_adapter.TAG_TYPE_NAME]
    assert sorted(results) == [0, 0, 0, len(detections)]


def test_remove_tags_removes_duplicate_tag_types(x86_sample, monkeypatch):
    bv, _functions = x86_sample
    duplicates = [object(), object(), object()]
    removed = []
    monkeypatch.setattr(bv, "get_tag_type", lambda name: duplicates[0] if duplicates else None)

    def remove_tag_type(name):
        removed.append(name)
        duplicates.pop(0)

    monkeypatch.setattr(bv, "remove_tag_type", remove_tag_type)
    assert bn_adapter.remove_tags(bv) is True
    assert removed == [bn_adapter.TAG_TYPE_NAME] * 3
    assert bn_adapter.remove_tags(bv) is False


def test_remove_tags_is_bounded_when_the_type_never_goes_away(x86_sample, monkeypatch):
    bv, _functions = x86_sample
    removed = []
    monkeypatch.setattr(bv, "get_tag_type", lambda name: object())
    monkeypatch.setattr(bv, "remove_tag_type", removed.append)
    assert bn_adapter.remove_tags(bv) is True
    assert len(removed) == bn_adapter._MAX_TAG_TYPE_REMOVALS
