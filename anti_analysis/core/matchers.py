"""Detection logic: byte patterns, API names, constants and artifact strings."""

from __future__ import annotations

import bisect
import functools
import re
from types import MappingProxyType
from typing import Callable, Dict, FrozenSet, Iterable, Iterator, List, Optional, Sequence, Set, Tuple

from .errors import ScanCancelled
from .models import MASK64, ApiRef, Detection, DetectionType, Immediate, Rule, StringRef
from .names import is_identifier, normalize_api_name
from .patterns import (
    AnchorSpec,
    BytePatternSpec,
    ConstantSpec,
    StringSpec,
    parse_api_pattern,
    parse_constant_pattern,
    parse_instruction_pattern,
    parse_string_pattern,
)

DEFAULT_MAX_MATCHES_PER_RULE = 10_000
RAW_MATCH_LIMIT = 100_000
MAX_DETAIL_BYTES = 24
MAX_STRING_CHARS = 4096
MAX_EXTRACTED_STRINGS = 200_000
MIN_SUBSTRING_LENGTH = 6
CHAIN_SEARCH_BUDGET = 4096
# Above this many distinct STRING needles, the one-regex prefilter (whose cost grows with the
# needle count, as ``re`` tries every alternative at every position) gives way to an index of
# needle prefixes, whose cost per string does not grow with the needle count.
MAX_PREFILTER_NEEDLES = 256
NEEDLE_PREFIX = 8

MATCH_EXACT = "exact"
MATCH_CASE_INSENSITIVE = "case-insensitive"
MATCH_SUBSTRING = "substring"
_MATCH_FACTORS = MappingProxyType({MATCH_EXACT: 1.0, MATCH_CASE_INSENSITIVE: 0.9, MATCH_SUBSTRING: 0.6})
# How much an API reference of each kind says about actual use of the API.
_KIND_FACTORS = MappingProxyType({"call": 1.0, "import": 0.95, "symbol": 0.85, "string": 0.7})
# Raw matches (byte patterns) or strings processed between two polls of a cancellation callback.
CANCEL_POLL_INTERVAL = 1024

_API = DetectionType.API_CALL.value
_INS = DetectionType.INSTRUCTION.value
_CON = DetectionType.CONSTANT.value
_STR = DetectionType.STRING.value


def _as_bytes(data: object) -> bytes:
    if isinstance(data, bytes):
        return data
    if isinstance(data, (bytearray, memoryview)):
        return bytes(data)
    raise TypeError("data must be bytes, bytearray or memoryview")


def _check_base(base: object) -> int:
    if isinstance(base, bool) or not isinstance(base, int) or base < 0:
        raise ValueError("base must be a non-negative integer")
    return base


def _check_cancelled(cancelled: Optional[Callable[[], bool]]) -> None:
    if cancelled is not None and cancelled():
        raise ScanCancelled("scan cancelled")


def hex_preview(data: bytes, limit: int = MAX_DETAIL_BYTES) -> str:
    """``0F 31`` style rendering of ``data`` (cut after ``limit`` bytes)."""
    text = " ".join("%02X" % value for value in data[:limit])
    if len(data) > limit:
        text += " ..."
    return text


def printable(text: str, limit: int = 80) -> str:
    """Escape non-printable characters and cut ``text`` to ``limit`` characters."""
    out = []
    for char in text[:limit]:
        code = ord(char)
        if char.isprintable():
            out.append(char)
        elif code < 0x100:
            out.append("\\x%02x" % code)
        elif code < 0x10000:
            out.append("\\u%04x" % code)
        else:
            out.append("\\U%08x" % code)
    result = "".join(out)
    if len(text) > limit:
        result += "..."
    return result


# --------------------------------------------------------------------------
# Byte patterns
# --------------------------------------------------------------------------
class BytePatternMatcher:
    """Scans raw bytes for the hex patterns of ``INSTRUCTION`` rules.

    ``scan`` returns one detection per non-overlapping match and rule.  When an
    ``accept`` callback is given it receives the virtual address of each match
    and can veto it (used to require instruction alignment).
    """

    def __init__(self, rules: Iterable[Rule], max_matches_per_rule: int = DEFAULT_MAX_MATCHES_PER_RULE) -> None:
        if isinstance(max_matches_per_rule, bool) or not isinstance(max_matches_per_rule, int) or max_matches_per_rule < 1:
            raise ValueError("max_matches_per_rule must be a positive integer")
        self.max_matches_per_rule = max_matches_per_rule
        self._entries: List[Tuple[Rule, List[BytePatternSpec]]] = []
        for rule in rules:
            if rule.detection_type == _INS:
                self._entries.append((rule, [parse_instruction_pattern(p) for p in rule.patterns]))

    @property
    def rules(self) -> List[Rule]:
        return [rule for rule, _specs in self._entries]

    @property
    def max_span(self) -> int:
        """Longest byte span any pattern can match (0 without rules)."""
        spans = [spec.pattern.max_length for _rule, specs in self._entries for spec in specs]
        return max(spans) if spans else 0

    def scan(
        self,
        data: object,
        base: int = 0,
        accept: Optional[Callable[[int], bool]] = None,
        notes: Optional[List[str]] = None,
        cancelled: Optional[Callable[[], bool]] = None,
        before: object = b"",
        after: object = b"",
    ) -> List[Detection]:
        """Detections of every rule in ``data`` (the bytes at virtual address ``base``).

        ``before`` and ``after`` are the bytes directly in front of and behind
        ``data``.  They are not scanned: only matches lying wholly inside
        ``data`` are reported, but an isolated pattern's lookbehind and
        lookahead see them, so a byte next to the edge of ``data`` is judged by
        its real neighbours.  Other patterns see ``data`` alone.

        Each pattern examines at most ``RAW_MATCH_LIMIT`` raw matches and each
        rule reports at most ``max_matches_per_rule`` matches.  When ``notes`` is
        given, a line is appended whenever one of these caps leaves later matches
        unexamined or unreported.  ``cancelled`` is polled before each pattern and
        every ``CANCEL_POLL_INTERVAL`` raw matches, and while a pattern
        searches, once per search window; :class:`ScanCancelled` is raised
        when it returns true.
        """
        buffer = _as_bytes(data)
        base = _check_base(base)
        prefix = _as_bytes(before)
        suffix = _as_bytes(after)
        context = buffer
        if (prefix or suffix) and any(spec.pattern.isolated for _rule, specs in self._entries for spec in specs):
            context = prefix + buffer + suffix
        else:
            prefix = b""
        raw_limit = RAW_MATCH_LIMIT
        results: List[Detection] = []
        for rule, specs in self._entries:
            spans: List[Tuple[int, int, int, BytePatternSpec]] = []
            for order, spec in enumerate(specs):
                _check_cancelled(cancelled)
                isolated = spec.pattern.isolated
                searched, low = (context, len(prefix)) if isolated else (buffer, 0)
                high = low + len(buffer)
                # Matches ending past ``high`` are skipped; at most max_length of them start before it.
                found = spec.pattern.finditer(searched, raw_limit + 2 + spec.pattern.max_length, low, cancelled)
                count = -1
                for start, end in found:
                    if start >= high:
                        break
                    if end > high:
                        continue
                    count += 1
                    if count == raw_limit:
                        if notes is not None:
                            notes.append(
                                "%s: pattern %s matched more than %d times in the region at %#x; "
                                "later matches there were not examined" % (rule.id, spec.pattern.text, raw_limit, base)
                            )
                        break
                    if count and not count % CANCEL_POLL_INTERVAL:
                        _check_cancelled(cancelled)
                    if accept is not None and not accept(base + start - low):
                        continue
                    spans.append((start - low, order, end - low, spec))
            if not spans:
                continue
            spans.sort(key=lambda item: (item[0], item[1]))
            last_end = -1
            emitted = 0
            for start, _order, end, spec in spans:
                if start < last_end:
                    continue
                last_end = end
                confidence = rule.confidence if spec.confidence is None else spec.confidence
                detail = "bytes " + hex_preview(buffer[start:end]) + " match " + spec.pattern.text
                results.append(Detection(base + start, rule, detail, confidence, "bytes"))
                emitted += 1
                if emitted >= self.max_matches_per_rule:
                    # Spans are sorted by start: a later one that would have been reported exists
                    # exactly when the last span starts at or after the end of this match.
                    if notes is not None and spans[-1][0] >= last_end:
                        notes.append(
                            "%s: only the first %d matches in the region at %#x were reported; "
                            "later matches there were not" % (rule.id, self.max_matches_per_rule, base)
                        )
                    break
        return results

    def find_offsets(
        self,
        data: object,
        base: int = 0,
        accept: Optional[Callable[[int], bool]] = None,
    ) -> Dict[str, List[int]]:
        """Rule id -> sorted match offsets (``base``-relative addresses), from :meth:`scan`."""
        found: Dict[str, List[int]] = {}
        for detection in self.scan(data, base, accept):
            found.setdefault(detection.rule.id, []).append(detection.offset)
        return {rule_id: sorted(offsets) for rule_id, offsets in found.items()}


# --------------------------------------------------------------------------
# API names
# --------------------------------------------------------------------------
class ApiNameMatcher:
    """Matches API/symbol names against ``API_CALL`` rules.

    Names are normalised first (module qualifiers, ``__imp_``/``j_``
    prefixes, ``@N`` suffixes are removed).  A name matches a pattern exactly,
    case-insensitively, or - if enabled and the pattern is at least six
    characters long - when the pattern is a case-insensitive substring of the
    name.  ``string`` references only use exact and case-insensitive matching.

    ``match`` also removes redundant evidence: import/symbol references are
    dropped when call sites of the same API were found, and string references
    are dropped when the API is imported or called.
    """

    def __init__(
        self,
        rules: Iterable[Rule],
        allow_substring: bool = True,
        min_substring_length: int = MIN_SUBSTRING_LENGTH,
    ) -> None:
        self.allow_substring = bool(allow_substring)
        self.min_substring_length = max(1, int(min_substring_length))
        self._rules: List[Rule] = []
        self._exact: Dict[str, List[Tuple[Rule, str]]] = {}
        self._folded: Dict[str, List[Tuple[Rule, str]]] = {}
        self._substrings: List[Tuple[Rule, str, str]] = []
        for rule in rules:
            if rule.detection_type != _API:
                continue
            self._rules.append(rule)
            for raw in rule.patterns:
                pattern = parse_api_pattern(raw)
                normalized = normalize_api_name(pattern) or pattern
                self._exact.setdefault(normalized, []).append((rule, pattern))
                self._folded.setdefault(normalized.lower(), []).append((rule, pattern))
                if len(normalized) >= self.min_substring_length:
                    self._substrings.append((rule, pattern, normalized.lower()))

    @property
    def rules(self) -> List[Rule]:
        return list(self._rules)

    def classify(self, name: str, allow_substring: Optional[bool] = None) -> List[Tuple[Rule, str, str]]:
        """Return ``(rule, pattern, match_kind)`` for every rule matching ``name``."""
        normalized = normalize_api_name(name)
        if not normalized:
            return []
        use_substring = self.allow_substring if allow_substring is None else allow_substring
        found: Dict[str, Tuple[Rule, str, str]] = {}
        for rule, pattern in self._exact.get(normalized, ()):
            found.setdefault(rule.id, (rule, pattern, MATCH_EXACT))
        folded = normalized.lower()
        for rule, pattern in self._folded.get(folded, ()):
            found.setdefault(rule.id, (rule, pattern, MATCH_CASE_INSENSITIVE))
        if use_substring:
            for rule, pattern, needle in self._substrings:
                if rule.id not in found and needle in folded:
                    found[rule.id] = (rule, pattern, MATCH_SUBSTRING)
        return list(found.values())

    def matches(self, name: str) -> bool:
        return bool(self.classify(name))

    def match(self, refs: Iterable[ApiRef], cancelled: Optional[Callable[[], bool]] = None) -> List[Detection]:
        """Detections for ``refs``.

        ``cancelled`` is polled about every ``CANCEL_POLL_INTERVAL`` units of
        work (one per reference plus one per substring pattern it is checked
        against); :class:`ScanCancelled` is raised when it returns true.
        """
        entries: List[Tuple[ApiRef, Rule, str, str, Tuple[str, str]]] = []
        work = 0
        for ref in refs:
            if not isinstance(ref, ApiRef):
                raise TypeError("expected ApiRef, got " + type(ref).__name__)
            allow_substring = False if ref.kind == "string" else None
            work += 1 + (len(self._substrings) if self.allow_substring and ref.kind != "string" else 0)
            if work >= CANCEL_POLL_INTERVAL:
                work = 0
                _check_cancelled(cancelled)
            for rule, pattern, how in self.classify(ref.name, allow_substring):
                key = (rule.id, normalize_api_name(ref.name).lower())
                entries.append((ref, rule, pattern, how, key))
        called = {key for ref, _r, _p, _h, key in entries if ref.kind == "call"}
        resolved = {key for ref, _r, _p, _h, key in entries if ref.kind != "string"}
        results: List[Detection] = []
        seen: Set[Tuple[str, int]] = set()
        for ref, rule, pattern, how, key in entries:
            if ref.kind in ("import", "symbol") and key in called:
                continue
            if ref.kind == "string" and key in resolved:
                continue
            marker = (rule.id, ref.offset)
            if marker in seen:
                continue
            seen.add(marker)
            confidence = rule.confidence * _MATCH_FACTORS[how] * _KIND_FACTORS[ref.kind]
            results.append(Detection(ref.offset, rule, _api_detail(ref, pattern, how), confidence, ref.kind))
        return results


def _api_detail(ref: ApiRef, pattern: str, how: str) -> str:
    name = printable(ref.name, 80)
    if ref.kind == "call":
        text = "call to " + name
    elif ref.kind == "import":
        text = "imports " + name
    elif ref.kind == "symbol":
        text = "symbol " + name
    else:
        text = 'string "' + name + '" names this API'
    if how == MATCH_CASE_INSENSITIVE:
        text += " (case-insensitive match of " + pattern + ")"
    elif how == MATCH_SUBSTRING:
        text += " (contains " + pattern + ")"
    return text


# --------------------------------------------------------------------------
# Constants
# --------------------------------------------------------------------------
class _ImmediateIndex:
    """Immediates grouped by value and sorted by offset, for windowed lookups."""

    def __init__(self, immediates: Iterable[Immediate]) -> None:
        grouped: Dict[int, Set[Immediate]] = {}
        for immediate in immediates:
            if not isinstance(immediate, Immediate):
                raise TypeError("expected Immediate, got " + type(immediate).__name__)
            grouped.setdefault(immediate.value, set()).add(immediate)
        self._items: Dict[int, List[Immediate]] = {}
        self._offsets: Dict[int, List[int]] = {}
        # Set by find_chain: candidates it visited, and whether its search budget ran out.
        self.last_visits = 0
        self.last_exhausted = False
        for value, items in grouped.items():
            ordered = sorted(
                items, key=lambda i: (i.offset, i.memory, i.segment or "", i.mnemonic, i.base or "", i.dest or "")
            )
            self._items[value] = ordered
            self._offsets[value] = [i.offset for i in ordered]

    def with_value(self, value: int) -> List[Immediate]:
        return self._items.get(value, [])

    def find_chain(
        self,
        anchors: Sequence[AnchorSpec],
        target: Immediate,
        window: int,
        same_register: bool = False,
    ) -> Optional[List[Immediate]]:
        """Find immediates matching ``anchors`` in order, each <= ``window`` bytes before the next.

        With ``same_register`` every element must use the register written by
        the element before it (see :func:`registers_linked`).

        At most ``CHAIN_SEARCH_BUDGET`` candidates are visited.  Afterwards
        ``last_visits`` holds the number visited and ``last_exhausted`` is true
        when the budget ran out, so a ``None`` result means "not fully
        examined" rather than "no chain exists".
        """
        budget = [CHAIN_SEARCH_BUDGET]
        self.last_exhausted = False

        def search(level: int, following: Immediate) -> Optional[List[Immediate]]:
            spec = anchors[level]
            items = self._items.get(spec.value)
            if not items:
                return None
            offsets = self._offsets[spec.value]
            low = bisect.bisect_left(offsets, following.offset - window)
            # Anchors may share the instruction of the element that follows them
            # (``test byte [eax+0x68], 0x70``), but an element is never its own anchor.
            high = bisect.bisect_right(offsets, following.offset)
            for index in range(high - 1, low - 1, -1):
                budget[0] -= 1
                if budget[0] < 0:
                    return None
                candidate = items[index]
                if candidate == following or not spec.accepts(candidate):
                    continue
                if same_register and not registers_linked(candidate, following):
                    continue
                if level == 0:
                    return [candidate]
                prefix = search(level - 1, candidate)
                if prefix is not None:
                    return prefix + [candidate]
            return None

        chain = search(len(anchors) - 1, target)
        self.last_visits = CHAIN_SEARCH_BUDGET - max(budget[0], -1)
        self.last_exhausted = chain is None and budget[0] < 0
        return chain


def registers_linked(previous: Immediate, current: Immediate) -> bool:
    """True if ``current`` uses the register that ``previous`` wrote.

    A displacement uses its memory base register, a plain immediate the
    instruction's destination register (``and eax, 0x70`` after
    ``mov eax, [eax+0x68]``).  Unknown registers (``None``) do not reject.
    """
    produced = previous.dest
    used = current.base if current.memory else current.dest
    if produced is None or used is None:
        return True
    return produced == used


def describe_immediate(immediate: Immediate, with_address: bool = True) -> str:
    if immediate.memory:
        if immediate.segment:
            text = "%s:[%#x]" % (immediate.segment, immediate.value)
        else:
            text = "[+%#x]" % immediate.value
    else:
        text = "%#x" % immediate.value
    if immediate.mnemonic:
        text += " (" + immediate.mnemonic + ")"
    if with_address:
        text += " at %#x" % immediate.offset
    return text


class ConstantMatcher:
    """Matches instruction immediates/displacements against ``CONSTANT`` rules.

    Context constraints (``after`` chains, ``near_api`` calls) are checked
    against the other immediates and the ``call`` API references.  Evidence is
    reported once per rule and context: two values relying on the same nearest
    anchor or the same call site produce a single detection.
    """

    def __init__(self, rules: Iterable[Rule]) -> None:
        self._entries: List[Tuple[Rule, List[Tuple[ConstantSpec, FrozenSet[str]]]]] = []
        for rule in rules:
            if rule.detection_type != _CON:
                continue
            specs = []
            for raw in rule.patterns:
                spec = parse_constant_pattern(raw)
                near = frozenset(normalize_api_name(name).lower() for name in spec.near_api)
                specs.append((spec, near))
            self._entries.append((rule, specs))

    @property
    def rules(self) -> List[Rule]:
        return [rule for rule, _specs in self._entries]

    def match(
        self,
        immediates: Iterable[Immediate],
        api_refs: Iterable[ApiRef] = (),
        cancelled: Optional[Callable[[], bool]] = None,
        notes: Optional[List[str]] = None,
    ) -> List[Detection]:
        """Detections for ``immediates`` (``api_refs`` supply the ``near_api`` calls).

        ``cancelled`` is polled about every ``CANCEL_POLL_INTERVAL`` units of
        work (one per candidate immediate plus one per anchor candidate an
        ``after`` chain search visits).  When ``notes`` is given, a line is
        appended for every rule whose chain search ran out of its budget of
        ``CHAIN_SEARCH_BUDGET`` visits for some candidates, which were then not
        reported.
        """
        index = _ImmediateIndex(immediates)
        calls = sorted(
            (
                (ref.offset, normalize_api_name(ref.name).lower(), ref.name)
                for ref in api_refs
                if isinstance(ref, ApiRef) and ref.kind == "call" and ref.name
            ),
            key=lambda item: (item[0], item[1]),
        )
        call_offsets = [item[0] for item in calls]
        results: List[Detection] = []
        work = 0
        for rule, specs in self._entries:
            used_offsets: Set[int] = set()
            used_contexts: Set[Tuple[str, int]] = set()
            exhausted = 0
            for spec, near in specs:
                for immediate in index.with_value(spec.value):
                    work += 1
                    if work >= CANCEL_POLL_INTERVAL:
                        work = 0
                        _check_cancelled(cancelled)
                    if immediate.offset in used_offsets or not spec.anchor.accepts(immediate):
                        continue
                    parts: List[str] = []
                    contexts: List[Tuple[str, int]] = []
                    if spec.after:
                        chain = index.find_chain(spec.after, immediate, spec.window, spec.same_register)
                        work += index.last_visits
                        if work >= CANCEL_POLL_INTERVAL:
                            work = 0
                            _check_cancelled(cancelled)
                        if chain is None:
                            if index.last_exhausted:
                                exhausted += 1
                            continue
                        contexts.append(("anchor", chain[-1].offset))
                        parts.append("after " + ", ".join(describe_immediate(item) for item in chain))
                    if near:
                        call = _find_call(calls, call_offsets, near, immediate.offset, spec.window)
                        if call is None:
                            continue
                        contexts.append(("call", call[0]))
                        parts.append(
                            "%d bytes before call to %s at %#x"
                            % (call[0] - immediate.offset, printable(call[2], 60), call[0])
                        )
                    if any(context in used_contexts for context in contexts):
                        continue
                    used_contexts.update(contexts)
                    used_offsets.add(immediate.offset)
                    detail = describe_immediate(immediate, with_address=False)
                    if parts:
                        detail += " " + "; ".join(parts)
                    confidence = rule.confidence if spec.confidence is None else spec.confidence
                    results.append(Detection(immediate.offset, rule, detail, confidence, "immediate"))
            if exhausted and notes is not None:
                notes.append(
                    "%s: the anchor search ran out of its budget of %d visits for at least %d candidate "
                    "immediates; they were not fully examined and not reported" % (rule.id, CHAIN_SEARCH_BUDGET, exhausted)
                )
        return results


def _find_call(
    calls: Sequence[Tuple[int, str, str]],
    call_offsets: Sequence[int],
    names: FrozenSet[str],
    offset: int,
    window: int,
) -> Optional[Tuple[int, str, str]]:
    low = bisect.bisect_right(call_offsets, offset)
    high = bisect.bisect_right(call_offsets, offset + window)
    for index in range(low, high):
        if calls[index][1] in names:
            return calls[index]
    return None


# --------------------------------------------------------------------------
# Strings
# --------------------------------------------------------------------------
# Bytes one regex call of the string extraction examines (plus what a string
# reaching past them needs).  Python's regex engine holds the GIL for a whole
# call, and a buffer without strings is one long call otherwise.
STRING_SCAN_WINDOW = 1 << 20
# The character runs the string regexes repeat: ASCII characters, and UTF-16LE
# units (an ASCII character followed by a zero byte).
_ASCII_RUN = re.compile(rb"[\x20-\x7e\t]*")
_UTF16_RUN = re.compile(rb"(?:[\x20-\x7e\t]\x00)*")


@functools.lru_cache(maxsize=256)
def _string_regexes(min_length: int) -> Tuple["re.Pattern[bytes]", "re.Pattern[bytes]"]:
    ascii_re = re.compile(rb"[\x20-\x7e\t]{%d,}" % min_length)
    utf16_re = re.compile(rb"(?:[\x20-\x7e\t]\x00){%d,}" % min_length)
    return ascii_re, utf16_re


def _runs(
    found_re: "re.Pattern[bytes]",
    run_re: "re.Pattern[bytes]",
    buffer: bytes,
    width: int,
    min_units: int,
    window: Optional[int] = None,
) -> Iterator[Tuple[int, int]]:
    """``(start, end)`` of every match ``found_re.finditer(buffer)`` yields, from calls that each examine about
    ``window`` bytes.

    ``found_re`` repeats a ``width``-byte unit at least ``min_units`` times
    and ``run_re`` any number of times, so a match is a maximal run of units.
    A match ending less than one unit before the end of a window may go on:
    it is followed window by window with ``run_re``.  A match that starts
    less than ``min_units`` units before the end of a window is not seen in
    it, so the next window starts there.  Anything else is exactly what one
    call over the whole buffer finds.  ``window`` defaults to
    ``STRING_SCAN_WINDOW`` and must exceed ``width * min_units``.
    """
    if window is None:
        window = STRING_SCAN_WINDOW
    shortest = width * min_units
    if window <= shortest:
        raise ValueError("the scan window must be longer than the shortest match")
    size = len(buffer)
    position = 0
    while position < size:
        end = position + window
        if end >= size:
            for found in found_re.finditer(buffer, position):
                yield found.span()
            return
        resume = max(position, end - shortest + 1)
        for found in found_re.finditer(buffer, position, end):
            start, stop = found.span()
            if stop + width > end:
                while True:  # the run reaches the end of the window: follow it
                    limit = min(size, stop + window)
                    stop = run_re.match(buffer, stop, limit).end()  # type: ignore[union-attr]
                    if stop + width <= limit or limit >= size:
                        break
                yield start, stop
                resume = stop
                break
            yield start, stop
            resume = max(stop, end - shortest + 1)
        position = resume


def extract_strings(
    data: object,
    base: int = 0,
    min_length: int = 4,
    max_strings: int = MAX_EXTRACTED_STRINGS,
    max_length: int = MAX_STRING_CHARS,
    notes: Optional[List[str]] = None,
) -> List[StringRef]:
    """Extract printable ASCII and UTF-16LE strings of at least ``min_length`` characters.

    At most ``max_strings`` strings are returned and each is cut to
    ``max_length`` characters.  When ``notes`` is given, a line is appended
    whenever one of these caps drops strings or characters.
    """
    buffer = _as_bytes(data)
    base = _check_base(base)
    if base + len(buffer) > MASK64 + 1:
        raise ValueError("base + len(data) must not exceed 2**64")
    if isinstance(min_length, bool) or not isinstance(min_length, int) or not 1 <= min_length <= 256:
        raise ValueError("min_length must be an integer from 1 to 256")
    if isinstance(max_strings, bool) or not isinstance(max_strings, int) or max_strings < 0:
        raise ValueError("max_strings must be a non-negative integer")
    if isinstance(max_length, bool) or not isinstance(max_length, int) or max_length < 1:
        raise ValueError("max_length must be a positive integer")
    if max_strings == 0:
        return []
    ascii_re, utf16_re = _string_regexes(min_length)
    narrow: List[StringRef] = []
    narrow_starts: List[int] = []
    narrow_ends: List[int] = []
    cut: Set[Tuple[int, str]] = set()
    unextracted = 0
    ascii_runs = _runs(ascii_re, _ASCII_RUN, buffer, 1, min_length)
    for start, end in ascii_runs:
        text = buffer[start : min(end, start + max_length)].decode("ascii")
        narrow.append(StringRef(base + start, text, "ascii"))
        if end - start > max_length:
            cut.add((base + start, "ascii"))
        narrow_starts.append(start)
        narrow_ends.append(end)
        if len(narrow) >= max_strings:
            if next(ascii_runs, None) is not None:
                unextracted += 1
            break
    wide: List[StringRef] = []
    wide_runs = _runs(utf16_re, _UTF16_RUN, buffer, 2, min_length)
    for start, end in wide_runs:
        # "abc.exe\0" followed by a UTF-16 string makes the last ASCII character
        # look like the first UTF-16 one; skip characters inside an ASCII string.
        slot = bisect.bisect_right(narrow_starts, start) - 1
        if slot >= 0 and start < narrow_ends[slot]:
            while start < narrow_ends[slot]:
                start += 2
            if (end - start) // 2 < min_length:
                continue
        text = buffer[start : min(end, start + 2 * max_length)].decode("utf-16-le")
        wide.append(StringRef(base + start, text, "utf-16"))
        if (end - start) // 2 > max_length:
            cut.add((base + start, "utf-16"))
        if len(wide) >= max_strings:
            # Not counted exactly: a later run may still lie inside an ASCII string.
            if next(wide_runs, None) is not None:
                unextracted += 1
            break
    merged = sorted(narrow + wide, key=lambda ref: (ref.offset, ref.encoding))
    kept = merged[:max_strings]
    if notes is not None:
        dropped = len(merged) - len(kept) + unextracted
        if dropped:
            notes.append(
                "string extraction in the region at %#x kept only the first %d strings; "
                "at least %d more were not extracted" % (base, max_strings, dropped)
            )
        shortened = sum(1 for ref in kept if (ref.offset, ref.encoding) in cut)
        if shortened:
            notes.append(
                "string extraction in the region at %#x cut %d strings to their first %d characters; "
                "the rest of them was not searched" % (base, shortened, max_length)
            )
    return kept


def api_refs_from_strings(strings: Iterable[StringRef]) -> List[ApiRef]:
    """Turn identifier-like strings into ``string`` API references."""
    return [ApiRef(ref.offset, ref.value, "string") for ref in strings if is_identifier(ref.value)]


def _word_bounded(haystack: str, index: int, length: int) -> bool:
    before = haystack[index - 1] if index > 0 else ""
    after_index = index + length
    after = haystack[after_index] if after_index < len(haystack) else ""
    return not (before and before.isalnum()) and not (after and after.isalnum())


def find_artifact(spec: StringSpec, value: str, folded: Optional[str] = None) -> int:
    """Index of the first acceptable match of ``spec`` in ``value`` or -1."""
    if folded is None:
        folded = value.lower()
    if spec.exclude and any(phrase in folded for phrase in spec.exclude):
        return -1
    haystack = value if spec.case_sensitive else folded
    needle = spec.needle
    start = 0
    while True:
        index = haystack.find(needle, start)
        if index < 0:
            return -1
        if not spec.word or _word_bounded(haystack, index, len(needle)):
            return index
        start = index + 1


def _string_detail(value: str, folded: str, index: int, spec: StringSpec) -> str:
    source = value if len(value) == len(folded) else folded
    start = max(0, index - 24)
    end = min(len(source), index + len(spec.text) + 40)
    snippet = ("..." if start > 0 else "") + printable(source[start:end], 120) + ("..." if end < len(source) else "")
    return 'string "' + snippet + '" contains "' + printable(spec.text, 60) + '"'


_NeedleIndex = Dict[int, Dict[str, List[int]]]


def _needle_index(needles: Iterable[Tuple[int, str]]) -> _NeedleIndex:
    """Prefix length -> needle prefix -> ids (ascending) of the specs with that needle."""
    index: _NeedleIndex = {}
    for entry, needle in needles:
        prefix = needle[:NEEDLE_PREFIX]
        index.setdefault(len(prefix), {}).setdefault(prefix, []).append(entry)
    return index


def _index_hits(index: _NeedleIndex, haystack: str, found: Set[int]) -> None:
    """Add to ``found`` the ids of every needle whose prefix occurs in ``haystack``."""
    for length, table in index.items():
        seen: Set[str] = set()
        for position in range(len(haystack) - length + 1):
            prefix = haystack[position : position + length]
            if prefix in seen:
                continue
            seen.add(prefix)
            entries = table.get(prefix)
            if entries:
                found.update(entries)


class StringArtifactMatcher:
    """Finds VM/sandbox artifact strings (``STRING`` rules), case-insensitively by default."""

    def __init__(self, rules: Iterable[Rule], max_string_length: int = MAX_STRING_CHARS) -> None:
        if isinstance(max_string_length, bool) or not isinstance(max_string_length, int) or max_string_length < 1:
            raise ValueError("max_string_length must be a positive integer")
        self.max_string_length = max_string_length
        self._entries: List[Tuple[Rule, List[StringSpec]]] = []
        for rule in rules:
            if rule.detection_type == _STR:
                self._entries.append((rule, [parse_string_pattern(p) for p in rule.patterns]))
        # One regex per case mode rejects strings that cannot match any rule in a single
        # C-level pass; most strings in a binary contain none of the artifact texts.
        folded = sorted({s.needle for _r, specs in self._entries for s in specs if not s.case_sensitive})
        exact = sorted({s.text for _r, specs in self._entries for s in specs if s.case_sensitive})
        self._prefilter_folded: Optional["re.Pattern[str]"] = None
        self._prefilter_exact: Optional["re.Pattern[str]"] = None
        # Every spec in rule order: (rule position, rule, spec); a spec's id is its index here.
        self._flat: List[Tuple[int, Rule, StringSpec]] = [
            (position, rule, spec) for position, (rule, specs) in enumerate(self._entries) for spec in specs
        ]
        self._index: Optional[Tuple[_NeedleIndex, _NeedleIndex]] = None
        if len(folded) + len(exact) > MAX_PREFILTER_NEEDLES:
            self._index = (
                _needle_index((e, spec.needle) for e, (_p, _r, spec) in enumerate(self._flat) if not spec.case_sensitive),
                _needle_index((e, spec.needle) for e, (_p, _r, spec) in enumerate(self._flat) if spec.case_sensitive),
            )
        else:
            self._prefilter_folded = re.compile("|".join(map(re.escape, folded))) if folded else None
            self._prefilter_exact = re.compile("|".join(map(re.escape, exact))) if exact else None

    def _may_match(self, value: str, folded: str) -> bool:
        if self._prefilter_folded is not None and self._prefilter_folded.search(folded):
            return True
        return self._prefilter_exact is not None and self._prefilter_exact.search(value) is not None

    @property
    def rules(self) -> List[Rule]:
        return [rule for rule, _specs in self._entries]

    def match_strings(
        self,
        strings: Iterable[StringRef],
        cancelled: Optional[Callable[[], bool]] = None,
        notes: Optional[List[str]] = None,
    ) -> List[Detection]:
        """Detections for ``strings``.  ``cancelled`` is polled every ``CANCEL_POLL_INTERVAL`` strings.

        Only the first ``max_string_length`` characters of a string are
        searched.  When ``notes`` is given and a string was longer, a line
        with the number of such strings is appended.
        """
        results: List[Detection] = []
        shortened = 0
        for count, ref in enumerate(strings):
            if count and not count % CANCEL_POLL_INTERVAL:
                _check_cancelled(cancelled)
            if not isinstance(ref, StringRef):
                raise TypeError("expected StringRef, got " + type(ref).__name__)
            if len(ref.value) > self.max_string_length:
                shortened += 1
            value = ref.value[: self.max_string_length]
            if not value:
                continue
            folded = value.lower()
            if self._index is not None:
                self._match_indexed(ref, value, folded, results, cancelled)
                continue
            if not self._may_match(value, folded):
                continue
            for rule, specs in self._entries:
                for spec in specs:
                    index = find_artifact(spec, value, folded)
                    if index < 0:
                        continue
                    confidence = rule.confidence if spec.confidence is None else spec.confidence
                    detail = _string_detail(value, folded, index, spec)
                    results.append(Detection(ref.offset, rule, detail, confidence, "string"))
                    break
        if shortened and notes is not None:
            notes.append(
                "at least %d strings longer than %d characters were searched only in their first %d characters"
                % (shortened, self.max_string_length, self.max_string_length)
            )
        return results

    def _match_indexed(
        self,
        ref: StringRef,
        value: str,
        folded: str,
        results: List[Detection],
        cancelled: Optional[Callable[[], bool]],
    ) -> None:
        """The per-spec search of :meth:`match_strings`, limited to specs whose needle prefix occurs.

        A spec whose needle prefix is absent cannot match, so visiting the candidates in
        rule and spec order yields exactly the detections of the full per-spec loop.
        ``cancelled`` is polled every ``CANCEL_POLL_INTERVAL`` candidates.
        """
        assert self._index is not None
        found: Set[int] = set()
        _index_hits(self._index[0], folded, found)
        _index_hits(self._index[1], value, found)
        matched_rule = -1
        for count, entry in enumerate(sorted(found)):
            if count and not count % CANCEL_POLL_INTERVAL:
                _check_cancelled(cancelled)
            position, rule, spec = self._flat[entry]
            if position == matched_rule:
                continue
            index = find_artifact(spec, value, folded)
            if index < 0:
                continue
            matched_rule = position
            confidence = rule.confidence if spec.confidence is None else spec.confidence
            detail = _string_detail(value, folded, index, spec)
            results.append(Detection(ref.offset, rule, detail, confidence, "string"))

    def scan_bytes(self, data: object, base: int = 0, min_length: int = 4) -> List[Detection]:
        """Extract ASCII/UTF-16LE strings from raw bytes and match them."""
        return self.match_strings(extract_strings(data, base, min_length))
