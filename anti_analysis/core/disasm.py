"""Extraction of immediates from disassembly tokens.

Tokens are plain ``(kind, text, value)`` tuples so this module stays
independent of Binary Ninja; the adapter converts ``InstructionTextToken``
objects into this form.  Recognised kinds: ``instruction``, ``register``,
``integer``, ``address``, ``begin_mem``, ``end_mem``, ``text``,
``separator``; anything else is treated as ``other`` and ignored.
"""

from __future__ import annotations

import re
from typing import Any, Iterable, List, Optional

from .models import MASK64, SEGMENT_REGISTERS, Immediate

TOKEN_KINDS = frozenset(
    {"instruction", "register", "integer", "address", "begin_mem", "end_mem", "text", "separator", "other"}
)
MAX_TOKENS_PER_INSTRUCTION = 256
_SEGMENT_TEXT_RE = re.compile(r"(?<![A-Za-z0-9_])([cdefgsCDEFGS][sS])\s*:")


def _segment_in_text(text: str) -> Optional[str]:
    match = _SEGMENT_TEXT_RE.search(text)
    if match is None:
        return None
    segment = match.group(1).lower()
    return segment if segment in SEGMENT_REGISTERS else None


def parse_instruction_tokens(address: int, tokens: Iterable[Any]) -> List[Immediate]:
    """Return the integer operands of one instruction.

    Integers inside ``[...]`` are reported as memory displacements together
    with the segment override of that operand (``[fs:0x30]`` and
    ``fs:[0x30]`` are both understood) and the first register inside the
    brackets (``base``).  Every immediate also carries the instruction's
    destination register (``dest``: a register first operand).  A ``-``
    directly before an integer makes it negative (whether the token value
    itself is signed or not).  Malformed tokens are skipped; this function
    never raises for token content.
    """
    mnemonic = ""
    in_memory = False
    segment: Optional[str] = None
    pending_segment: Optional[str] = None
    base: Optional[str] = None
    dest: Optional[str] = None
    operand = 0
    negate = False
    result: List[Immediate] = []
    for count, token in enumerate(tokens):
        if count >= MAX_TOKENS_PER_INSTRUCTION:
            break
        try:
            kind, text, value = token
        except (TypeError, ValueError):
            continue
        if not isinstance(text, str):
            text = ""
        if kind not in TOKEN_KINDS:
            kind = "other"
        if kind == "instruction":
            if not mnemonic:
                mnemonic = text.strip().lower()
            continue
        if kind == "begin_mem":
            in_memory = True
            segment = pending_segment
            pending_segment = None
            base = None
            negate = False
            continue
        if kind == "end_mem":
            in_memory = False
            segment = None
            base = None
            negate = False
            continue
        if kind == "register":
            register = text.strip().lower()
            if register in SEGMENT_REGISTERS:
                if in_memory:
                    segment = register
                else:
                    pending_segment = register
            elif in_memory:
                if base is None and register:
                    base = register
            elif operand == 0 and dest is None and register:
                dest = register
            negate = False
            continue
        if kind in ("integer", "address"):
            if isinstance(value, bool) or not isinstance(value, int):
                negate = False
                continue
            # "-" followed by 0x4 or by -4 both mean -4 (never negate twice).
            number = (-abs(value) if negate else value) & MASK64
            if in_memory:
                result.append(Immediate(address, number, segment, True, mnemonic, base, dest))
            elif pending_segment is not None:
                result.append(Immediate(address, number, pending_segment, True, mnemonic, None, dest))
                pending_segment = None
            else:
                result.append(Immediate(address, number, None, False, mnemonic, None, dest))
            negate = False
            continue
        # text, separator, other
        found = _segment_in_text(text)
        if found is not None:
            if in_memory:
                segment = found
            else:
                pending_segment = found
        elif kind == "separator":
            pending_segment = None
            if not in_memory:
                operand += 1
        negate = text.strip().endswith("-")
    return result
