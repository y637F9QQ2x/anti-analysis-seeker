"""Hex byte pattern language: a small, bounded subset of YARA hex strings.

Syntax (whitespace between tokens is optional)::

    0F          literal byte (two hex digits)
    ??          any byte
    4? / ?4     byte with one fixed nibble
    [n]         skip exactly n bytes
    [n-m]       skip n to m bytes (m <= 64)
    (EC|ED)     one of 2-16 alternative byte sequences of 1-16 bytes each
                (no jumps or nested groups inside an alternative)

Hard limits: at most 512 characters, 128 byte positions, 4 jumps; a pattern
cannot start or end with a jump, cannot contain two consecutive jumps and must
contain at least one non-wildcard nibble.

Matching semantics are deterministic and linear in the input size: a jump
resolves to the *nearest* position at which the following bytes match, and a
group uses the *first listed* alternative that matches; neither choice is
revisited if a later part of the pattern fails.  For patterns with a single
jump (all built-in rules) this is identical to full backtracking.

Patterns are compiled into ``re`` byte regexes assembled exclusively from
escaped byte values, so no user-controlled regex syntax reaches the engine.
"""

from __future__ import annotations

import functools
import re
from dataclasses import dataclass
from typing import Callable, Iterator, List, Optional, Tuple, Union

from .errors import PatternError, ScanCancelled

MAX_PATTERN_TEXT = 512
MAX_PATTERN_BYTES = 128
MAX_JUMP = 64
MAX_JUMPS = 4
MAX_ALTERNATIVES = 16
MAX_ALTERNATIVE_BYTES = 16
DEFAULT_MATCH_LIMIT = 100_000
# Start positions one regex search covers.  Python's regex engine holds the GIL
# for a whole call, and a pattern without a literal prefix (such as
# "(B8|B9) 68 58 4D 56") is tried at every position: one search over a large
# buffer would block every other Python thread for a long time.
SEARCH_WINDOW = 1 << 20
# A start position can cost far more than one step: a jump retries the bytes after it once
# per length it allows.  One search may do about SEARCH_WINDOW * SEARCH_COST_BUDGET steps of
# that estimated cost (see ``_search_cost``), so a costly pattern searches fewer start
# positions per call, but never fewer than MIN_SEARCH_WINDOW.
SEARCH_COST_BUDGET = 32
MIN_SEARCH_WINDOW = 4096

_HEX_DIGITS = "0123456789abcdefABCDEF"
_WHITESPACE = " \t\r\n"
_JUMP_RE = re.compile(r"[ \t\r\n]*([0-9]{1,3})[ \t\r\n]*(?:-[ \t\r\n]*([0-9]{1,3})[ \t\r\n]*)?")


@dataclass(frozen=True)
class _Byte:
    high: Optional[int]
    low: Optional[int]

    @property
    def literal(self) -> Optional[int]:
        if self.high is None or self.low is None:
            return None
        return (self.high << 4) | self.low

    @property
    def is_wildcard(self) -> bool:
        return self.high is None and self.low is None

    def regex(self) -> str:
        high, low = self.high, self.low
        if high is not None and low is not None:
            return "\\x%02x" % ((high << 4) | low)
        if high is None and low is None:
            return "."
        if high is not None:
            base = high << 4
            return "[\\x%02x-\\x%02x]" % (base, base | 0x0F)
        assert low is not None
        return "[" + "".join("\\x%02x" % ((nibble << 4) | low) for nibble in range(16)) + "]"

    def text(self) -> str:
        high = "?" if self.high is None else "%X" % self.high
        low = "?" if self.low is None else "%X" % self.low
        return high + low


@dataclass(frozen=True)
class _Jump:
    low: int
    high: int

    def regex(self) -> str:
        if self.low == self.high:
            return ".{%d}" % self.low
        return ".{%d,%d}?" % (self.low, self.high)

    def text(self) -> str:
        if self.low == self.high:
            return "[%d]" % self.low
        return "[%d-%d]" % (self.low, self.high)


@dataclass(frozen=True)
class _Group:
    alternatives: Tuple[Tuple[_Byte, ...], ...]

    def regex(self) -> str:
        return "|".join("".join(b.regex() for b in alt) for alt in self.alternatives)

    def text(self) -> str:
        return "(" + "|".join(" ".join(b.text() for b in alt) for alt in self.alternatives) + ")"

    @property
    def min_length(self) -> int:
        return min(len(alt) for alt in self.alternatives)

    @property
    def max_length(self) -> int:
        return max(len(alt) for alt in self.alternatives)


_Element = Union[_Byte, _Jump, _Group]


def _nibble(char: str, position: int) -> Optional[int]:
    if char == "?":
        return None
    if char in _HEX_DIGITS:
        return int(char, 16)
    raise PatternError("invalid hex digit %r at position %d" % (char, position))


def _parse_byte(text: str, position: int) -> Tuple[_Byte, int]:
    if position + 1 >= len(text):
        raise PatternError("incomplete byte at position %d" % position)
    high = _nibble(text[position], position)
    low = _nibble(text[position + 1], position + 1)
    return _Byte(high, low), position + 2


def _parse_jump(text: str, position: int) -> Tuple[_Jump, int]:
    close = text.find("]", position + 1)
    if close == -1:
        raise PatternError("unterminated jump at position %d" % position)
    body = text[position + 1 : close]
    match = _JUMP_RE.fullmatch(body) if len(body) <= 16 else None
    if match is None:
        raise PatternError("malformed jump at position %d" % position)
    low = int(match.group(1))
    high = int(match.group(2)) if match.group(2) is not None else low
    if low > high:
        raise PatternError("jump lower bound exceeds upper bound at position %d" % position)
    if high > MAX_JUMP:
        raise PatternError("jump at position %d exceeds the maximum of %d bytes" % (position, MAX_JUMP))
    if high == 0:
        raise PatternError("empty jump at position %d" % position)
    return _Jump(low, high), close + 1


def _parse_group(text: str, position: int) -> Tuple[_Group, int]:
    index = position + 1
    length = len(text)
    alternatives: List[List[_Byte]] = [[]]
    while True:
        while index < length and text[index] in _WHITESPACE:
            index += 1
        if index >= length:
            raise PatternError("unterminated group at position %d" % position)
        char = text[index]
        if char == "|":
            if not alternatives[-1]:
                raise PatternError("empty alternative at position %d" % index)
            if len(alternatives) >= MAX_ALTERNATIVES:
                raise PatternError("a group may have at most %d alternatives" % MAX_ALTERNATIVES)
            alternatives.append([])
            index += 1
        elif char == ")":
            if not alternatives[-1]:
                raise PatternError("empty alternative at position %d" % index)
            index += 1
            break
        elif char == "?" or char in _HEX_DIGITS:
            byte, index = _parse_byte(text, index)
            if len(alternatives[-1]) >= MAX_ALTERNATIVE_BYTES:
                raise PatternError("an alternative may have at most %d bytes" % MAX_ALTERNATIVE_BYTES)
            alternatives[-1].append(byte)
        elif char in "[(":
            raise PatternError("jumps and nested groups are not allowed inside a group (position %d)" % index)
        else:
            raise PatternError("unexpected character %r at position %d" % (char, index))
    if len(alternatives) < 2:
        raise PatternError("a group needs at least two alternatives (position %d)" % position)
    return _Group(tuple(tuple(alt) for alt in alternatives)), index


def _validate(elements: List[_Element]) -> None:
    if not elements:
        raise PatternError("empty pattern")
    if isinstance(elements[0], _Jump) or isinstance(elements[-1], _Jump):
        raise PatternError("a pattern cannot start or end with a jump")
    for previous, current in zip(elements, elements[1:]):
        if isinstance(previous, _Jump) and isinstance(current, _Jump):
            raise PatternError("consecutive jumps are not allowed")
    jumps = sum(1 for element in elements if isinstance(element, _Jump))
    if jumps > MAX_JUMPS:
        raise PatternError("a pattern may contain at most %d jumps" % MAX_JUMPS)
    positions = 0
    concrete = False
    for element in elements:
        if isinstance(element, _Byte):
            positions += 1
            concrete = concrete or not element.is_wildcard
        elif isinstance(element, _Group):
            positions += element.max_length
            concrete = concrete or any(not b.is_wildcard for alt in element.alternatives for b in alt)
    if positions > MAX_PATTERN_BYTES:
        raise PatternError("a pattern may describe at most %d bytes" % MAX_PATTERN_BYTES)
    if not concrete:
        raise PatternError("a pattern must contain at least one non-wildcard nibble")


def _parse(text: str) -> List[_Element]:
    elements: List[_Element] = []
    index = 0
    length = len(text)
    while True:
        while index < length and text[index] in _WHITESPACE:
            index += 1
        if index >= length:
            break
        char = text[index]
        element: _Element
        if char == "?" or char in _HEX_DIGITS:
            element, index = _parse_byte(text, index)
        elif char == "[":
            element, index = _parse_jump(text, index)
        elif char == "(":
            element, index = _parse_group(text, index)
        else:
            raise PatternError("unexpected character %r at position %d" % (char, index))
        elements.append(element)
    _validate(elements)
    return elements


def _search_cost(elements: List[_Element]) -> int:
    """Upper estimate of the regex steps one start position can take.

    A byte costs one step and a group one step per alternative byte.  A jump
    is atomic together with the bytes up to the next jump (see
    ``_build_regex``), and it tries each length it allows against them.
    """

    def cost(element: _Element) -> int:
        if isinstance(element, _Group):
            return sum(len(alternative) for alternative in element.alternatives)
        return 1

    total = 0
    for index, element in enumerate(elements):
        if not isinstance(element, _Jump):
            total += cost(element)
            continue
        end = index + 1
        while end < len(elements) and not isinstance(elements[end], _Jump):
            end += 1
        following = sum(cost(item) for item in elements[index + 1 : end])
        total += (element.high - element.low + 1) * (following + 1)
    return max(1, total)


def _build_regex(elements: List[_Element]) -> str:
    """Assemble the regex source; jumps and groups are made atomic (see module doc)."""
    parts: List[str] = []
    counter = 0

    def atomic(body: str) -> str:
        nonlocal counter
        name = "a%d" % counter
        counter += 1
        # A lookahead is atomic in ``re``; the backreference then consumes
        # exactly what it matched.  Works on every supported Python version.
        return "(?=(?P<%s>%s))(?P=%s)" % (name, body, name)

    def segment(items: List[_Element]) -> str:
        out = []
        for item in items:
            if isinstance(item, _Group):
                out.append(atomic(item.regex()))
            else:
                out.append(item.regex())
        return "".join(out)

    index = 0
    while index < len(elements):
        element = elements[index]
        if isinstance(element, _Jump):
            end = index + 1
            while end < len(elements) and not isinstance(elements[end], _Jump):
                end += 1
            parts.append(atomic(element.regex() + segment(elements[index + 1 : end])))
            index = end
        else:
            parts.append(segment([element]))
            index += 1
    return "".join(parts)


class HexPattern:
    """A compiled hex byte pattern.  Use :func:`compile_hex_pattern` to create one."""

    __slots__ = ("text", "isolated", "fixed", "prefix", "min_length", "max_length", "cost", "_regex")

    def __init__(self, elements: List[_Element], isolated: bool = False) -> None:
        self.text = " ".join(element.text() for element in elements)
        self.isolated = isolated
        literals = [e.literal if isinstance(e, _Byte) else None for e in elements]
        self.fixed: Optional[bytes] = (
            bytes(v for v in literals if v is not None) if all(v is not None for v in literals) else None
        )
        prefix = bytearray()
        for value in literals:
            if value is None:
                break
            prefix.append(value)
        self.prefix = bytes(prefix)
        self.min_length = 0
        self.max_length = 0
        for element in elements:
            if isinstance(element, _Byte):
                self.min_length += 1
                self.max_length += 1
            elif isinstance(element, _Jump):
                self.min_length += element.low
                self.max_length += element.high
            else:
                self.min_length += element.min_length
                self.max_length += element.max_length
        # The isolated form evaluates the body three times (lookbehind, match, lookahead).
        self.cost = _search_cost(elements) * (3 if isolated else 1)
        body = _build_regex(elements)
        if isolated:
            if self.fixed is None:
                raise PatternError("'isolated' requires a pattern made only of literal bytes")
            body = "(?<!%s)%s(?!%s)" % (body, body, body)
        self._regex = re.compile(body.encode("ascii"), re.DOTALL)

    @property
    def search_window(self) -> int:
        """Start positions one regex search covers, smaller for a costly pattern."""
        budget = SEARCH_WINDOW * SEARCH_COST_BUDGET // self.cost
        return max(1, min(SEARCH_WINDOW, max(MIN_SEARCH_WINDOW, budget)))

    def finditer(
        self,
        data: bytes,
        limit: int = DEFAULT_MATCH_LIMIT,
        start: int = 0,
        cancelled: Optional[Callable[[], bool]] = None,
    ) -> Iterator[Tuple[int, int]]:
        """Yield ``(start, end)`` for every start offset where the pattern matches.

        Matches may overlap.  At most ``limit`` matches are produced.  The scan
        restarts one byte after each match start, so rejected candidates never
        cost a Python-level iteration (``re`` skips them, using its fast
        literal-prefix search when the pattern starts with literal bytes).

        Each search covers at most ``search_window`` start positions and sees
        the pattern's reach past them (its longest match, twice that for an
        isolated pattern, whose lookahead reads one more copy), so it finds
        exactly what one search over the whole buffer would, without holding
        the GIL for longer than one window takes.

        Only matches starting at or after ``start`` are produced; the bytes
        before it are still visible to an isolated pattern's lookbehind.
        ``cancelled`` is polled whenever the search has moved one more window of
        start positions past the last poll (not at ``start``: the caller polls
        before it searches); :class:`ScanCancelled` is raised when it returns true.
        """
        if not isinstance(data, bytes):
            data = bytes(data)
        search = self._regex.search
        size = len(data)
        reach = self.max_length * (2 if self.isolated else 1)
        step = self.search_window
        produced = 0
        position = max(0, start)
        next_poll = position + step  # the caller polls before the search starts
        while produced < limit:
            if cancelled is not None and position >= next_poll:
                if cancelled():
                    raise ScanCancelled("scan cancelled")
                next_poll = position + step
            window = position + step
            last = window >= size
            found = search(data, position) if last else search(data, position, window + reach)
            if found is None or (not last and found.start() >= window):
                if last:
                    return
                position = window  # no match starts in this window
                continue
            start = found.start()
            produced += 1
            yield start, found.end()
            position = start + 1

    def match_at(self, data: bytes, position: int) -> Optional[int]:
        """Return the end offset if the pattern matches at ``position``, else ``None``."""
        if not isinstance(data, bytes):
            data = bytes(data)
        if position < 0 or position > len(data):
            return None
        found = self._regex.match(data, position)
        return None if found is None else found.end()

    def offsets(self, data: bytes, limit: int = DEFAULT_MATCH_LIMIT) -> List[int]:
        """Return all (possibly overlapping) start offsets."""
        return [start for start, _end in self.finditer(data, limit)]

    def __repr__(self) -> str:
        suffix = ", isolated=True" if self.isolated else ""
        return "HexPattern(%r%s)" % (self.text, suffix)

    def __eq__(self, other: object) -> bool:
        if not isinstance(other, HexPattern):
            return NotImplemented
        return self.text == other.text and self.isolated == other.isolated

    def __hash__(self) -> int:
        return hash((self.text, self.isolated))


@functools.lru_cache(maxsize=512)
def _compile_cached(text: str, isolated: bool) -> HexPattern:
    return HexPattern(_parse(text), isolated)


def compile_hex_pattern(text: str, isolated: bool = False) -> HexPattern:
    """Parse and compile ``text``.  Raises :class:`PatternError` on any problem."""
    if not isinstance(text, str):
        raise PatternError("pattern must be a string")
    if not isinstance(isolated, bool):
        raise PatternError("'isolated' must be a boolean")
    if len(text) > MAX_PATTERN_TEXT:
        raise PatternError("pattern longer than %d characters" % MAX_PATTERN_TEXT)
    return _compile_cached(text, isolated)
