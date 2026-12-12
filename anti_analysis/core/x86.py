"""Minimal x86/x86-64 decoding used to find FS/GS absolute memory reads.

The Binary Ninja adapter uses :func:`find_segment_access_candidates` to locate
the few instructions worth disassembling for PEB/TEB based checks, instead of
disassembling every instruction of the binary.  Candidates are only hints;
the adapter confirms each one against Binary Ninja's own analysis.
"""

from __future__ import annotations

import re
from types import MappingProxyType
from typing import Callable, Iterable, Iterator, List, Optional, Tuple

from .errors import ScanCancelled

_SEGMENT_PREFIXES = MappingProxyType({0x64: "fs", 0x65: "gs"})
_OTHER_PREFIXES = frozenset({0x66, 0x67, 0xF2, 0xF3})
_MOFFS_OPCODES = frozenset({0xA0, 0xA1})
# One-byte opcodes that read a ModRM memory operand (mov/add/or/adc/sbb/and/
# sub/xor/cmp/test and the 80/81/83, F6/F7, FF groups).  Stores are excluded on
# purpose: SEH prologues write FS:[0] in almost every 32-bit function.
_MODRM_OPCODES = frozenset(
    {0x02, 0x03, 0x0A, 0x0B, 0x12, 0x13, 0x1A, 0x1B, 0x22, 0x23, 0x2A, 0x2B, 0x32, 0x33,
     0x38, 0x39, 0x3A, 0x3B, 0x80, 0x81, 0x83, 0x84, 0x85, 0x8A, 0x8B, 0xF6, 0xF7, 0xFF}
)
# Two-byte (0F xx) opcodes with a ModRM memory read: movzx, movsx, bt.
_TWO_BYTE_OPCODES = frozenset({0xB6, 0xB7, 0xBE, 0xBF, 0xA3, 0xBA})
_MAX_PREFIXES = 4
MAX_CANDIDATES = 100_000
# Start positions one regex call of the candidate search covers.  Python's regex
# engine holds the GIL for a whole call, and the candidate pattern (a lookahead
# without a literal prefix) is tried at every position: one call over a large
# code region would block every other Python thread for a long time.
SEARCH_WINDOW = 1 << 20
# The lookahead reads at most 4 bytes (segment prefix, one 66/67/F2/F3 prefix,
# REX, opcode), so a window's call must see 3 bytes past the window end.
_CANDIDATE_REACH = 3

_CANDIDATE_RE = re.compile(
    b"(?=[\\x64\\x65][\\x66\\x67\\xf2\\xf3]?[\\x40-\\x4f]?["
    + b"".join(b"\\x%02x" % op for op in sorted(_MODRM_OPCODES | _MOFFS_OPCODES | {0x0F}))
    + b"])"
)


def _candidate_offsets(data: bytes, cancelled: Optional[Callable[[], bool]] = None) -> Iterator[int]:
    """Start offsets of every ``_CANDIDATE_RE`` match in ``data``, in increasing order.

    Each regex call covers at most ``SEARCH_WINDOW`` start positions and sees the
    ``_CANDIDATE_REACH`` bytes the lookahead reads past them, so the offsets are
    exactly those of one call over the whole buffer without holding the GIL for
    longer than one window takes.  ``cancelled`` is polled before each window;
    :class:`ScanCancelled` is raised when it returns true.
    """
    size = len(data)
    for position in range(0, size, SEARCH_WINDOW):
        if cancelled is not None and cancelled():
            raise ScanCancelled("scan cancelled")
        stop = min(size, position + SEARCH_WINDOW)
        for match in _CANDIDATE_RE.finditer(data, position, min(size, stop + _CANDIDATE_REACH)):
            if match.start() >= stop:
                break
            yield match.start()


def decode_segment_access(data: bytes, position: int) -> Optional[Tuple[str, int]]:
    """Decode an absolute FS/GS memory read at ``position``.

    Returns ``(segment, displacement)`` when the bytes form a read with an
    FS/GS override and an absolute 32-bit displacement (``moffs``,
    ``[disp32]`` or SIB ``[disp32]`` without base and index), else ``None``.
    Never raises for any input.
    """
    length = len(data)
    if position < 0 or position >= length:
        return None
    index = position
    segment = None
    for _ in range(_MAX_PREFIXES):
        if index >= length:
            return None
        value = data[index]
        if value in _SEGMENT_PREFIXES:
            segment = _SEGMENT_PREFIXES[value]
        elif value not in _OTHER_PREFIXES:
            break
        index += 1
    if segment is None or index >= length:
        return None
    rex = 0
    if 0x40 <= data[index] <= 0x4F:
        rex = data[index]
        index += 1
        if index >= length:
            return None
    opcode = data[index]
    index += 1
    if opcode in _MOFFS_OPCODES:
        if index + 4 > length:
            return None
        return segment, int.from_bytes(data[index : index + 4], "little")
    if opcode == 0x0F:
        if index >= length or data[index] not in _TWO_BYTE_OPCODES:
            return None
        index += 1
    elif opcode not in _MODRM_OPCODES:
        return None
    if index >= length:
        return None
    modrm = data[index]
    index += 1
    if modrm >> 6 != 0:
        return None
    rm = modrm & 7
    if rm == 4:
        if index >= length:
            return None
        sib = data[index]
        index += 1
        no_index = ((sib >> 3) & 7) == 4 and not rex & 0x02
        if (sib & 7) != 5 or not no_index:
            return None
    elif rm != 5:
        return None
    if index + 4 > length:
        return None
    return segment, int.from_bytes(data[index : index + 4], "little")


def find_segment_access_candidates(
    data: bytes,
    displacements: Optional[Iterable[int]] = None,
    limit: int = MAX_CANDIDATES,
    cancelled: Optional[Callable[[], bool]] = None,
) -> List[int]:
    """Offsets of instructions that may read FS/GS:[disp32].

    When ``displacements`` is given, only reads of those displacements are
    returned.  An instruction may start up to two operand/address-size or REP
    prefixes before the segment prefix; every plausible start is returned.
    ``cancelled`` is polled once per ``SEARCH_WINDOW`` bytes and aborts the
    search with :class:`ScanCancelled`.
    """
    if not isinstance(data, bytes):
        data = bytes(data)
    wanted = None if displacements is None else frozenset(displacements)
    found = set()
    for segment_at in _candidate_offsets(data, cancelled):
        starts = [segment_at]
        for back in (1, 2):
            before = segment_at - back
            if before < 0 or data[before] not in _OTHER_PREFIXES:
                break
            starts.append(before)
        for start in starts:
            decoded = decode_segment_access(data, start)
            if decoded is not None and (wanted is None or decoded[1] in wanted):
                found.add(start)
        if len(found) >= limit:
            break
    return sorted(found)[:limit]
