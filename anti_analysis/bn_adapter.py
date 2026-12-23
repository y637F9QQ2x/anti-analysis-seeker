"""Binary Ninja adapter: turns a BinaryView into core models and runs scans.

Only this module and :mod:`.plugin` import ``binaryninja``.  All detection
logic lives in :mod:`.core`.
"""

from __future__ import annotations

import bisect
import contextlib
import dataclasses
import threading
from typing import Any, Callable, Dict, Iterable, Iterator, List, Optional, Sequence, Set, Tuple

import binaryninja as bn

from .core.disasm import parse_instruction_tokens
from .core.hexpattern import MAX_PATTERN_BYTES
from .core.errors import ScanCancelled
from .core.matchers import api_refs_from_strings
from .core.models import ApiRef, BinarySnapshot, CodeRegion, Detection, DetectionType, Immediate, StringRef
from .core.names import normalize_api_name
from .core.rules import RuleSet
from .core.scanner import HARD_MAX_DETECTIONS, ScanOptions, ScanResult, finalize, scan
from .core.x86 import MAX_CANDIDATES, find_segment_access_candidates

TAG_TYPE_NAME = "Anti-Analysis"
TAG_ICON = "AA"

CHUNK_BYTES = 64 * 1024 * 1024
CHUNK_OVERLAP = 512
# Bytes read in front of and behind each region so that an isolated byte pattern (at most
# MAX_PATTERN_BYTES literal bytes) sees the real neighbours of a byte at the region's edge.
REGION_CONTEXT = MAX_PATTERN_BYTES
MAX_CODE_BYTES = 512 * 1024 * 1024
MAX_STRINGS = 500_000
MAX_STRING_CHARS = 4096
MAX_SEEDS = 20_000
MAX_WINDOW = 512
MAX_FUNCTION_BLOCKS = 200_000
MAX_BLOCK_INSTRUCTIONS = 4096
MAX_REFS_PER_SYMBOL = 4096
MAX_TAG_TEXT = 300
UNREFERENCED_STRING_FACTOR = 0.75
LIBRARY_CODE_FACTOR = 0.5

_TOKEN_KINDS = {
    "InstructionToken": "instruction",
    "RegisterToken": "register",
    "IntegerToken": "integer",
    "PossibleAddressToken": "address",
    "BeginMemoryOperandToken": "begin_mem",
    "EndMemoryOperandToken": "end_mem",
    "TextToken": "text",
    "OperandSeparatorToken": "separator",
}
_STRING_ENCODINGS = {
    "AsciiString": "ascii",
    "Utf8String": "utf-8",
    "Utf16String": "utf-16",
    "Utf32String": "utf-32",
}
_IMPORT_SYMBOL_TYPES = ("ImportAddressSymbol", "ImportedFunctionSymbol", "ExternalSymbol")
_FUNCTION_SYMBOL_TYPES = ("FunctionSymbol", "LibraryFunctionSymbol")
# Architectures whose encodings the INSTRUCTION rules and the FS/GS read search describe.
_X86_ARCHITECTURES = frozenset({"x86", "x86_16", "x86_64"})

ProgressCallback = Callable[[str], None]
CancelCallback = Callable[[], bool]
Range = Tuple[int, int]
CallSite = Tuple[int, Optional[int], str]


# --------------------------------------------------------------------------
# small helpers
# --------------------------------------------------------------------------
def _safe_list(producer: Callable[[], Any]) -> List[Any]:
    try:
        return list(producer() or [])
    except Exception:
        return []


def _enum_name(value: Any) -> str:
    name = getattr(value, "name", None)
    if isinstance(name, str):
        return name
    try:
        return bn.InstructionTextTokenType(value).name
    except Exception:
        return ""


def _function_start(obj: Any) -> Optional[int]:
    function = getattr(obj, "function", None)
    if function is None:
        return None
    start = getattr(function, "start", None)
    return start if isinstance(start, int) else None


def _merge_ranges(ranges: Iterable[Range]) -> List[Range]:
    merged: List[List[int]] = []
    for start, end in sorted((s, e) for s, e in ranges if e > s):
        if merged and start <= merged[-1][1]:
            merged[-1][1] = max(merged[-1][1], end)
        else:
            merged.append([start, end])
    return [(start, end) for start, end in merged]


def _in_ranges(address: int, ranges: Sequence[Range]) -> bool:
    return any(start <= address < end for start, end in ranges)


def _check(cancelled: Optional[CancelCallback]) -> None:
    if cancelled is not None and cancelled():
        raise ScanCancelled("scan cancelled")


def _report(progress: Optional[ProgressCallback], text: str) -> None:
    if progress is not None:
        progress(text)


def _note(notes: Optional[List[str]], text: str) -> None:
    if notes is not None:
        notes.append(text)


def _architecture_name(bv: Any, function: Any = None) -> Optional[str]:
    """Name of the architecture of ``function`` (when given) or of ``bv``; ``None`` when unknown."""
    owner = function if function is not None else bv
    try:
        name = getattr(owner.arch, "name", None)
    except Exception:
        return None
    return name if isinstance(name, str) and name else None


def _is_x86(name: Optional[str]) -> bool:
    """True for the x86 family.  A view without a known architecture (raw data) is treated as x86."""
    return name is None or name in _X86_ARCHITECTURES


def convert_tokens(tokens: Iterable[Any]) -> List[Tuple[str, str, int]]:
    """Convert ``InstructionTextToken`` objects to the core ``(kind, text, value)`` form."""
    converted = []
    for token in tokens or ():
        kind = _TOKEN_KINDS.get(_enum_name(getattr(token, "type", None)), "other")
        text = getattr(token, "text", "")
        value = getattr(token, "value", 0)
        converted.append((kind, text if isinstance(text, str) else "", value if isinstance(value, int) else 0))
    return converted


def function_ranges(function: Any) -> List[Range]:
    """Address ranges covered by ``function`` (falls back to its basic blocks)."""
    ranges = [(r.start, r.end) for r in _safe_list(lambda: function.address_ranges)]
    if not ranges:
        ranges = [(b.start, b.end) for b in _safe_list(lambda: function.basic_blocks)]
    return _merge_ranges(ranges)


def has_functions(bv: Any) -> bool:
    try:
        for _function in bv.functions:
            return True
    except Exception:
        return False
    return False


# --------------------------------------------------------------------------
# instruction access
# --------------------------------------------------------------------------
class InstructionIndex:
    """Cached access to basic blocks, instruction boundaries and tokens."""

    def __init__(self, bv: Any) -> None:
        self._bv = bv
        self._instructions: Dict[Tuple[int, int], List[Tuple[int, Any]]] = {}
        self._reached: Dict[Tuple[int, int], int] = {}
        self._aligned: Dict[int, bool] = {}
        self._function_blocks: Dict[Any, Tuple[List[int], List[Any], List[int]]] = {}

    def blocks_at(self, address: int) -> List[Any]:
        return _safe_list(lambda: self._bv.get_basic_blocks_at(address))

    def instructions(self, block: Any) -> List[Tuple[int, Any]]:
        """``(address, tokens)`` for the instructions of ``block``.

        At most MAX_BLOCK_INSTRUCTIONS instructions are cached from the block
        start; windows past them are decoded on demand (:meth:`_decode_range`).
        """
        key = (block.start, block.end)
        cached = self._instructions.get(key)
        if cached is None:
            cached = []
            address = block.start
            try:
                for tokens, length in block:
                    if not isinstance(length, int) or length <= 0:
                        break
                    cached.append((address, tokens))
                    address += length
                    if address >= block.end or len(cached) >= MAX_BLOCK_INSTRUCTIONS:
                        break
            except Exception:
                pass
            self._instructions[key] = cached
            self._reached[key] = address
        return cached

    def _decode_range(self, block: Any, low: int, high: int) -> List[Tuple[int, Any]]:
        """Decode the instructions of ``block`` that start in ``[low, high)`` directly.

        Iterating a ``BasicBlock`` always starts at the block start, so a window is
        decoded with the block's architecture, beginning at the instruction that
        contains ``low``.  Returns ``[]`` when the block cannot be decoded that way.
        """
        decoded = self._decode_window(block, low, high)
        return [] if decoded is None else decoded

    def _decode_window(self, block: Any, low: int, high: int) -> Optional[List[Tuple[int, Any]]]:
        """Like :meth:`_decode_range`, but ``None`` when the block cannot be decoded directly
        (no usable architecture, or no instruction of the block contains the window start)."""
        start, end = max(low, block.start), min(high, block.end)
        if start >= end:
            return []
        try:
            arch = block.arch
            width = arch.max_instr_length
            found, address = block.get_instruction_containing_address(start)
        except Exception:
            return None
        if not found or not isinstance(address, int) or not isinstance(width, int) or width <= 0:
            return None
        decoded: List[Tuple[int, Any]] = []
        while address < end and len(decoded) < MAX_WINDOW:
            try:
                tokens, length = arch.get_instruction_text(self._bv.read(address, width), address)
            except Exception:
                break
            if not isinstance(length, int) or length <= 0:
                break
            if address >= start:
                decoded.append((address, tokens))
            address += length
        return decoded

    def is_instruction_start(self, address: int) -> bool:
        """True if an analyzed basic block has an instruction starting at ``address``."""
        cached = self._aligned.get(address)
        if cached is not None:
            return cached
        result = False
        for block in self.blocks_at(address):
            probe = getattr(block, "get_instruction_containing_address", None)
            if callable(probe):
                try:
                    found, start = probe(address)
                except Exception:
                    found, start = False, None
                if found:
                    if start == address:
                        result = True
                        break
                    continue
            if any(start == address for start, _tokens in self.instructions(block)):
                result = True
                break
        self._aligned[address] = result
        return result

    def _block_containing(self, address: int, function_start: Optional[int]) -> Any:
        for block in self.blocks_at(address):
            if function_start is None or _function_start(block) == function_start:
                return block
        return None

    def _sorted_blocks(self, function: Any) -> Tuple[List[int], List[Any], List[int]]:
        """Block starts, blocks (sorted by start) and the running maximum of their ends."""
        key = getattr(function, "start", None)
        cached = self._function_blocks.get(key)
        if cached is None:
            blocks = sorted(_safe_list(lambda: function.basic_blocks), key=lambda b: (b.start, b.end))
            blocks = blocks[:MAX_FUNCTION_BLOCKS]
            ends: List[int] = []
            for block in blocks:
                ends.append(max(ends[-1], block.end) if ends else block.end)
            cached = ([b.start for b in blocks], blocks, ends)
            self._function_blocks[key] = cached
        return cached[0], cached[1], cached[2]

    def _window_blocks(self, address: int, low: int, high: int, function_start: Optional[int]) -> List[Any]:
        """Blocks of the function containing ``address`` that intersect ``[low, high)``.

        Taking every block in the byte range (not only fall-through neighbours)
        also covers code reached by a branch, e.g. ``jne`` over a ``ret``.
        """
        owner = self._block_containing(address, function_start)
        if owner is None:
            return []
        function = getattr(owner, "function", None)
        if function is None:
            return [owner]
        starts, blocks, ends = self._sorted_blocks(function)
        # Blocks may overlap (anti-disassembly code): a block starting well before ``low`` can
        # still cover it.  Every block in front of ``first`` ends at or before ``low``.
        first = bisect.bisect_right(ends, low)
        last = bisect.bisect_left(starts, high)
        return [block for block in blocks[first:last] if block.end > low] or [owner]

    def _instructions_in(self, address: int, low: int, high: int, function_start: Optional[int]) -> List[Tuple[int, Any]]:
        found: Dict[int, Any] = {}
        for block in self._window_blocks(address, low, high, function_start):
            decoded: Optional[List[Tuple[int, Any]]] = None
            if callable(getattr(block, "get_instruction_containing_address", None)):
                # Only the window is decoded: a seed in a long block must not decode (and cache)
                # every instruction from the block start.
                decoded = self._decode_window(block, low, high)
            if decoded is None:
                decoded = [(start, tokens) for start, tokens in self.instructions(block) if low <= start < high]
                reached = self._reached.get((block.start, block.end), block.end)
                if reached < min(high, block.end):
                    decoded.extend(self._decode_range(block, max(low, reached), high))
            for start, tokens in decoded:
                found.setdefault(start, tokens)
        return sorted(found.items(), key=lambda item: item[0])

    def instructions_after(self, address: int, length: int, function_start: Optional[int] = None) -> List[Tuple[int, Any]]:
        """Instructions of the same function in ``[address, address + length)``."""
        return self._instructions_in(address, address, address + length, function_start)

    def instructions_before(self, address: int, length: int, function_start: Optional[int] = None) -> List[Tuple[int, Any]]:
        """Instructions of the same function in ``[address - length, address)``."""
        return self._instructions_in(address, max(0, address - length), address, function_start)


# --------------------------------------------------------------------------
# collection
# --------------------------------------------------------------------------
def executable_ranges(bv: Any) -> List[Range]:
    ranges = []
    for segment in _safe_list(lambda: bv.segments):
        try:
            if segment.executable and segment.end > segment.start:
                ranges.append((segment.start, segment.end))
        except Exception:
            continue
    return _merge_ranges(ranges)


def collect_code_regions(
    bv: Any,
    ranges: Optional[Sequence[Range]] = None,
    max_bytes: int = MAX_CODE_BYTES,
    chunk: int = CHUNK_BYTES,
    overlap: int = CHUNK_OVERLAP,
    context: int = REGION_CONTEXT,
) -> Tuple[List[CodeRegion], List[str]]:
    """Read the bytes to scan for byte patterns.

    Defaults to the executable segments; falls back to function ranges and
    finally to the whole view.  Large ranges are read in overlapping chunks.
    Each region also carries up to ``context`` bytes from directly in front of
    and behind it (outside the scanned ranges too), for isolated patterns.
    """
    notes: List[str] = []
    if ranges is None:
        ranges = executable_ranges(bv)
        if not ranges:
            ranges = _merge_ranges(r for f in _safe_list(lambda: bv.functions) for r in function_ranges(f))
            if ranges:
                notes.append("No executable segments: scanned the analyzed function ranges")
        if not ranges:
            try:
                start, end = int(bv.start), int(bv.end)
            except Exception:
                start, end = 0, 0
            if end > start:
                ranges = [(start, end)]
                notes.append("No executable segments or functions: scanned the whole view")
    regions: List[CodeRegion] = []
    total = 0
    failed: List[Range] = []
    for start, end in _merge_ranges(ranges):
        position = start
        while position < end:
            if total >= max_bytes:
                notes.append("Code larger than %d bytes: the remainder was not scanned" % max_bytes)
                _note_failed_reads(notes, failed)
                return regions, notes
            size = min(chunk, end - position, max_bytes - total)
            read_end = min(end, position + size + overlap)
            try:
                data = bv.read(position, read_end - position)
            except Exception:
                data = b""
            if data:
                before, after = _region_context(bv, position, position + len(data), context)
                regions.append(CodeRegion(position, bytes(data), before, after))
                if len(data) < size:
                    # A short read: the rest of this chunk was not read, so it was not scanned.
                    failed.append((position + len(data), position + size))
            else:
                failed.append((position, position + size))
            total += size
            position += size
    _note_failed_reads(notes, failed)
    return regions, notes


def _note_failed_reads(notes: List[str], failed: Sequence[Range]) -> None:
    """One note for the chunks whose read raised or returned nothing (they were not scanned)."""
    if not failed:
        return
    notes.append(
        "Reading code failed for %d chunk(s) (%d byte(s), the first at %#x): they were not scanned"
        % (len(failed), sum(end - start for start, end in failed), failed[0][0])
    )


def _region_context(bv: Any, start: int, end: int, length: int) -> Tuple[bytes, bytes]:
    """Up to ``length`` bytes directly in front of ``start`` and directly behind ``end``."""
    size = max(0, min(length, start))
    try:
        before = bytes(bv.read(start - size, size)) if size else b""
    except Exception:
        before = b""
    if len(before) != size:
        before = b""  # a short read stopped before reaching ``start``: not adjacent to the region
    try:
        after = bytes(bv.read(end, length)) if length > 0 else b""
    except Exception:
        after = b""
    return before, after[: max(0, length)]


def collect_strings(
    bv: Any,
    max_strings: int = MAX_STRINGS,
    max_chars: int = MAX_STRING_CHARS,
    notes: Optional[List[str]] = None,
) -> List[StringRef]:
    """Strings found by Binary Ninja's string analysis.

    At most ``max_strings`` strings are kept and each is cut to ``max_chars``
    characters.  When ``notes`` is given, a line is appended for each of these
    caps that dropped or shortened a string.  Entries past the cap are counted
    without being read (each read is a core call), so the dropped count is an
    upper bound: it may include entries that would have been skipped as invalid.
    """
    result: List[StringRef] = []
    dropped = 0
    shortened = 0
    strings = _safe_list(lambda: bv.strings)
    for index, ref in enumerate(strings):
        if len(result) >= max_strings:
            dropped = len(strings) - index
            break
        try:
            value = ref.value
            start = ref.start
        except Exception:
            continue
        if not isinstance(value, str) or not value or not isinstance(start, int) or start < 0:
            continue
        if len(value) > max_chars:
            shortened += 1
        encoding = _STRING_ENCODINGS.get(_enum_name(getattr(ref, "type", None)), "ascii")
        result.append(StringRef(start, value[:max_chars], encoding))
    if dropped:
        _note(
            notes,
            "Binary Ninja found more than %d strings: only the first %d were scanned, up to %d more were not"
            % (max_strings, max_strings, dropped),
        )
    if shortened:
        _note(
            notes,
            "at least %d strings longer than %d characters were searched only in their first %d characters"
            % (shortened, max_chars, max_chars),
        )
    return result


def _symbol_name(symbol: Any) -> str:
    for attribute in ("name", "full_name", "short_name"):
        try:
            value = getattr(symbol, attribute)
        except Exception:
            continue
        if isinstance(value, str) and value:
            return value
    return ""


def collect_api_refs(
    bv: Any,
    names: Set[str],
    scope: Optional[Sequence[Range]] = None,
    notes: Optional[List[str]] = None,
) -> Tuple[List[ApiRef], List[CallSite]]:
    """API references for symbols whose normalised name contains one of ``names``.

    Returns the references (imports, function symbols and the code locations
    referencing them) and the call sites as ``(address, function start, name)``.
    With ``scope``, only code locations inside it are collected, so the
    ``MAX_REFS_PER_SYMBOL`` cap counts those alone; a note is added to
    ``notes`` whenever the cap leaves references of a symbol uncollected.
    """
    refs: List[ApiRef] = []
    calls: List[CallSite] = []
    if not names:
        return refs, calls
    seen: Set[Tuple[int, str, str]] = set()

    def wanted(name: str) -> bool:
        normalized = normalize_api_name(name).lower()
        return bool(normalized) and any(api in normalized for api in names)

    def add(offset: int, name: str, kind: str) -> bool:
        key = (offset, name, kind)
        if key in seen or not isinstance(offset, int) or offset < 0:
            return False
        seen.add(key)
        refs.append(ApiRef(offset, name, kind))
        return True

    groups = [(type_name, "import") for type_name in _IMPORT_SYMBOL_TYPES]
    groups += [(type_name, "symbol") for type_name in _FUNCTION_SYMBOL_TYPES]
    for type_name, kind in groups:
        symbol_type = getattr(bn.SymbolType, type_name, None)
        if symbol_type is None:
            continue
        for symbol in _safe_list(lambda: bv.get_symbols_of_type(symbol_type)):
            name = _symbol_name(symbol)
            if not name or not wanted(name):
                continue
            address = getattr(symbol, "address", None)
            if not isinstance(address, int):
                continue
            add(address, name, kind)
            count = 0
            for ref in _safe_list(lambda: bv.get_code_refs(address)):
                ref_address = getattr(ref, "address", None)
                valid = isinstance(ref_address, int)
                if valid and scope is not None and not _in_ranges(ref_address, scope):
                    continue  # outside the scanned code: does not count toward the cap
                if count >= MAX_REFS_PER_SYMBOL:
                    _note(
                        notes,
                        "%s has more than %d code references in the scanned code: only %d were examined"
                        % (name, MAX_REFS_PER_SYMBOL, MAX_REFS_PER_SYMBOL),
                    )
                    break
                count += 1
                if valid and add(ref_address, name, "call"):
                    calls.append((ref_address, _function_start(ref), name))
    return refs, calls


def _chain_length(ruleset: RuleSet) -> int:
    lengths = [len(spec.after) for rule in ruleset.by_type(DetectionType.CONSTANT) for spec in ruleset.constant_specs(rule)]
    return max(lengths) if lengths else 0


def collect_immediates(
    index: InstructionIndex,
    ruleset: RuleSet,
    regions: Sequence[CodeRegion],
    call_sites: Sequence[CallSite],
    function_start: Optional[int] = None,
    cancelled: Optional[CancelCallback] = None,
    notes: Optional[List[str]] = None,
    segment_reads: bool = True,
) -> List[Immediate]:
    """Disassemble only where CONSTANT rules can match.

    * before calls to APIs named in ``near_api`` constraints, and
    * after FS/GS absolute reads of the displacements used by segment anchors
      (an x86 encoding search, skipped when ``segment_reads`` is false).

    ``notes`` (optional) receives a line for every limit that left something
    unexamined: windows wider than MAX_WINDOW, MAX_CANDIDATES and MAX_SEEDS.
    """
    if not ruleset.by_type(DetectionType.CONSTANT):
        return []
    widest = ruleset.max_constant_window()
    chain = _chain_length(ruleset)
    window = min(max(widest, 1), MAX_WINDOW)
    forward = min(window * (chain + 1), MAX_WINDOW)
    if widest > MAX_WINDOW or window * (chain + 1) > MAX_WINDOW:
        _note(
            notes,
            "CONSTANT rules with a window above %d bytes are matched only within %d bytes of call sites "
            "and FS/GS reads" % (MAX_WINDOW, MAX_WINDOW),
        )
    near = ruleset.near_api_names()
    displacements = ruleset.segment_anchor_values() if segment_reads else set()
    visited: Set[int] = set()
    immediates: List[Immediate] = []

    def take(instructions: Iterable[Tuple[int, Any]]) -> None:
        for address, tokens in instructions:
            if address in visited:
                continue
            visited.add(address)
            immediates.extend(parse_instruction_tokens(address, convert_tokens(tokens)))

    for address, call_function, name in call_sites:
        if normalize_api_name(name).lower() in near:
            if function_start is not None and call_function not in (None, function_start):
                continue
            take(index.instructions_before(address, window, call_function))
    _check(cancelled)
    if displacements:
        seeds = 0
        for region in regions:
            candidates = find_segment_access_candidates(region.data, displacements, MAX_CANDIDATES + 1, cancelled)
            if len(candidates) > MAX_CANDIDATES:
                candidates = candidates[:MAX_CANDIDATES]
                _note(
                    notes,
                    "FS/GS reads: more than %d candidates in the region at %#x; later ones were not examined"
                    % (MAX_CANDIDATES, region.start),
                )
            for count, offset in enumerate(candidates):
                if count % 256 == 0:
                    _check(cancelled)
                if seeds >= MAX_SEEDS:
                    break
                address = region.start + offset
                if not index.is_instruction_start(address):
                    continue
                seeds += 1
                for block in index.blocks_at(address):
                    owner = _function_start(block)
                    if function_start is not None and owner != function_start:
                        continue
                    take(index.instructions_after(address, forward, owner))
                    break
            _check(cancelled)
            if seeds >= MAX_SEEDS:
                # Saturated: searching the remaining regions for candidates would be wasted work.
                _note(
                    notes,
                    "FS/GS reads: only the first %d aligned reads were followed; later PEB/TEB checks may be missed"
                    % MAX_SEEDS,
                )
                break
    return immediates


# --------------------------------------------------------------------------
# scanning
# --------------------------------------------------------------------------
def _code_ref_addresses(bv: Any, address: int, limit: int = 64) -> List[int]:
    result = []
    for ref in _safe_list(lambda: bv.get_code_refs(address)):
        ref_address = getattr(ref, "address", None)
        if isinstance(ref_address, int):
            result.append(ref_address)
            if len(result) >= limit:
                break
    return result


def _has_code_ref_in(bv: Any, address: int, scope: Sequence[Range]) -> bool:
    """Whether any code reference to ``address`` lies inside ``scope``."""
    for ref in _safe_list(lambda: bv.get_code_refs(address)):
        ref_address = getattr(ref, "address", None)
        if isinstance(ref_address, int) and _in_ranges(ref_address, scope):
            return True
    return False


def build_snapshot(
    bv: Any,
    ruleset: RuleSet,
    function: Any = None,
    require_alignment: bool = True,
    progress: Optional[ProgressCallback] = None,
    cancelled: Optional[CancelCallback] = None,
    segment_reads: bool = True,
) -> Tuple[BinarySnapshot, List[str], Optional[List[Range]]]:
    """Collect everything the core scanner needs from ``bv``.

    ``segment_reads=False`` skips the x86 FS/GS read search (see :func:`collect_immediates`).
    """
    notes: List[str] = []
    index = InstructionIndex(bv)
    scope = function_ranges(function) if function is not None else None
    scope_start = getattr(function, "start", None) if function is not None else None

    _report(progress, "reading code")
    regions, region_notes = collect_code_regions(bv, scope)
    notes.extend(region_notes)
    _check(cancelled)

    _report(progress, "collecting strings")
    string_notes: List[str] = []
    strings = collect_strings(bv, notes=string_notes)
    if scope is not None:
        # The caps apply to the view's string list before the scope filter; say so.
        string_notes = [note + " (counted over the whole view's string list)" for note in string_notes]
    notes.extend(string_notes)
    _check(cancelled)

    _report(progress, "collecting API references")
    api_refs, call_sites = collect_api_refs(bv, ruleset.api_names(), scope, notes)
    if ruleset.by_type(DetectionType.API_CALL):
        api_refs.extend(api_refs_from_strings(strings))
    if scope is not None:
        api_refs = [r for r in api_refs if r.kind == "string" or (r.kind == "call" and _in_ranges(r.offset, scope))]
        call_sites = [c for c in call_sites if _in_ranges(c[0], scope)]
    _check(cancelled)

    _report(progress, "collecting instruction operands")
    immediates = collect_immediates(index, ruleset, regions, call_sites, scope_start, cancelled, notes, segment_reads)

    instruction_filter = None
    if require_alignment:
        if has_functions(bv):
            instruction_filter = index.is_instruction_start
        else:
            notes.append("No analyzed functions: byte patterns were not checked against instruction boundaries")
    snapshot = BinarySnapshot(regions, strings, api_refs, immediates, instruction_filter)
    return snapshot, notes, scope


def library_function_name(bv: Any, address: int) -> Optional[str]:
    """Name of the library function containing ``address``, if any.

    Binary Ninja marks functions recognised from signature libraries (compiler
    runtimes such as the MSVC CRT) with ``LibraryFunctionSymbol``.
    """
    for function in _safe_list(lambda: bv.get_functions_containing(address)):
        try:
            symbol = function.symbol
        except Exception:
            continue
        if _enum_name(getattr(symbol, "type", None)) == "LibraryFunctionSymbol":
            name = getattr(symbol, "name", None) or getattr(function, "name", None)
            return str(name) if name else "library code"
    return None


def _post_process(
    bv: Any,
    detections: Sequence[Detection],
    scope: Optional[Sequence[Range]],
    min_confidence: float,
    cancelled: Optional[CancelCallback] = None,
) -> List[Detection]:
    result: List[Detection] = []
    for count, detection in enumerate(detections):
        if count % 256 == 0:
            _check(cancelled)
        if detection.source == "string":
            if scope is not None:
                # Look at every reference: the one from the scanned function may come after many others.
                if not _has_code_ref_in(bv, detection.offset, scope):
                    continue
            elif not _code_ref_addresses(bv, detection.offset, 1):
                detection = dataclasses.replace(
                    detection,
                    confidence=detection.confidence * UNREFERENCED_STRING_FACTOR,
                    detail=detection.detail + " (no code references)",
                )
        else:
            if scope is not None and not _in_ranges(detection.offset, scope):
                continue
            library = library_function_name(bv, detection.offset)
            if library is not None:
                detection = dataclasses.replace(
                    detection,
                    confidence=detection.confidence * LIBRARY_CODE_FACTOR,
                    detail=detection.detail + " (in library function " + library + ")",
                )
        if detection.confidence + 1e-9 < min_confidence:
            continue
        result.append(detection)
    return result


def scan_view(
    bv: Any,
    ruleset: Optional[RuleSet] = None,
    options: Optional[ScanOptions] = None,
    function: Any = None,
    require_alignment: bool = True,
    progress: Optional[ProgressCallback] = None,
    cancelled: Optional[CancelCallback] = None,
) -> ScanResult:
    """Scan a BinaryView (or only ``function``) and return the result.

    The limits of ``options`` count reported evidence only: they are applied after
    out-of-scope evidence was dropped and confidences were adjusted.

    The INSTRUCTION rules and the FS/GS read search describe x86 encodings: on
    another architecture they are skipped, and the notes say so.
    """
    rules = RuleSet.builtin() if ruleset is None else ruleset
    opts = ScanOptions() if options is None else options
    active = rules.filter(categories=opts.categories, min_severity=opts.min_severity)
    arch_notes: List[str] = []
    architecture = _architecture_name(bv, function)
    x86 = _is_x86(architecture)
    if not x86 and active.by_type(DetectionType.INSTRUCTION):
        instruction = DetectionType.INSTRUCTION.value
        active = RuleSet([rule for rule in active if rule.detection_type != instruction], validate=False)
        arch_notes.append("Byte-pattern rules skipped: architecture %s is not x86" % architecture)
    snapshot, notes, scope = build_snapshot(
        bv, active, function, require_alignment, progress, cancelled, segment_reads=x86
    )
    # Post-processing drops strings referenced outside a scanned function and, with a minimum
    # confidence, down-weighted evidence.  Only when it cannot drop anything is the per-rule limit
    # (lowest addresses first) exact before it; it is applied early then, to bound the work.  The
    # total limit always comes last because it ranks by the adjusted confidence.
    exact_early = scope is None and opts.min_confidence <= 0.0
    early = dataclasses.replace(
        opts,
        max_per_rule=opts.max_per_rule if exact_early else HARD_MAX_DETECTIONS,
        max_detections=HARD_MAX_DETECTIONS,
    )
    result = scan(snapshot, active, early, progress, cancelled)
    # Chunks of one range overlap: count every scanned code byte once.
    result.stats["bytes"] = sum(end - start for start, end in _merge_ranges((r.start, r.end) for r in snapshot.regions))
    _report(progress, "checking references")
    final = finalize(_post_process(bv, result.detections, scope, opts.min_confidence, cancelled), opts)
    for rule_id, count in final.truncated.items():
        result.truncated[rule_id] = result.truncated.get(rule_id, 0) + count
    result.detections = final.detections
    result.notes = arch_notes + notes + result.notes
    return result


# --------------------------------------------------------------------------
# tags
# --------------------------------------------------------------------------
def tag_text(detection: Detection) -> str:
    rule = detection.rule
    text = "%s: %s [%s, severity %d, confidence %.2f]" % (
        rule.name,
        detection.detail,
        rule.id,
        rule.severity,
        detection.confidence,
    )
    return text if len(text) <= MAX_TAG_TEXT else text[: MAX_TAG_TEXT - 3] + "..."


def _has_tag(tags: Iterable[Any], type_name: str, data: str) -> bool:
    for tag in tags:
        tag_type = getattr(tag, "type", None)
        if getattr(tag_type, "name", None) == type_name and getattr(tag, "data", None) == data:
            return True
    return False


# Serializes tagging and tag removal: concurrent scans could otherwise both create the tag type
# (Binary Ninja makes a new one on every create_tag_type call) or add the same tag twice.
_TAG_LOCK = threading.RLock()
# Upper bound for removing duplicate tag types of the same name (left by older versions).
_MAX_TAG_TYPE_REMOVALS = 64


@contextlib.contextmanager
def _undo_group(bv: Any) -> Iterator[None]:
    """Make the edits inside one undo step; an exception inside reverts them."""
    transaction = getattr(bv, "undoable_transaction", None)
    if callable(transaction):
        with transaction():
            yield
        return
    begin = getattr(bv, "begin_undo_actions", None)
    state = begin() if callable(begin) else None
    try:
        yield
    except BaseException:
        revert = getattr(bv, "revert_undo_actions", None)
        if callable(revert):
            revert(state)
        raise
    commit = getattr(bv, "commit_undo_actions", None)
    if callable(commit):
        commit(state)


def apply_tags(bv: Any, detections: Sequence[Detection], type_name: str = TAG_TYPE_NAME, icon: str = TAG_ICON) -> int:
    """Tag each detection address once, as one undo step; returns the number of tags added."""
    if not detections:
        return 0
    added = 0
    with _TAG_LOCK, _undo_group(bv):
        if bv.get_tag_type(type_name) is None:
            bv.create_tag_type(type_name, icon)
        for detection in detections:
            data = tag_text(detection)
            address = detection.offset
            functions = _safe_list(lambda: bv.get_functions_containing(address))
            if functions:
                function = functions[0]
                if _has_tag(_safe_list(lambda: function.get_tags_at(address)), type_name, data):
                    continue
                function.add_tag(type_name, data, address)
            else:
                if _has_tag(_safe_list(lambda: bv.get_tags_at(address)), type_name, data):
                    continue
                bv.add_tag(address, type_name, data)
            added += 1
    return added


def remove_tags(bv: Any, type_name: str = TAG_TYPE_NAME) -> bool:
    """Remove the tag type created by this plugin (and with it all its tags).

    Duplicate tag types of the same name are removed as well.
    """
    with _TAG_LOCK:
        if bv.get_tag_type(type_name) is None:
            return False
        for _attempt in range(_MAX_TAG_TYPE_REMOVALS):
            bv.remove_tag_type(type_name)
            if bv.get_tag_type(type_name) is None:
                break
        return True
