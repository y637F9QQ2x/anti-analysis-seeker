from __future__ import annotations

import pytest

from anti_analysis.core.disasm import MAX_TOKENS_PER_INSTRUCTION, parse_instruction_tokens
from anti_analysis.core.models import MASK64, Immediate, register_family


def ins(mnemonic):
    return ("instruction", mnemonic, 0)


def reg(name):
    return ("register", name, 0)


def num(value, kind="integer"):
    return (kind, hex(value), value)


def text(value):
    return ("text", value, 0)


SEP = ("separator", ", ", 0)
BEGIN = ("begin_mem", "[", 0)
END = ("end_mem", "]", 0)


def test_binja_style_segment_inside_brackets():
    tokens = [ins("mov"), text("     "), reg("eax"), SEP, text("dword "), BEGIN, reg("fs"), text(":"),
              num(0x30, "address"), END]
    assert parse_instruction_tokens(0x401000, tokens) == [
        Immediate(0x401000, 0x30, "fs", True, "mov", None, "rax")
    ]


def test_intel_style_segment_before_brackets():
    tokens = [ins("MOV"), reg("rax"), SEP, reg("gs"), text(":"), BEGIN, num(0x60), END]
    assert parse_instruction_tokens(1, tokens) == [Immediate(1, 0x60, "gs", True, "mov", None, "rax")]


def test_segment_in_text_token():
    tokens = [ins("mov"), reg("eax"), SEP, text("dword fs:"), BEGIN, num(0x18), END]
    assert parse_instruction_tokens(2, tokens)[0].segment == "fs"
    tokens = [ins("mov"), reg("eax"), SEP, BEGIN, text("gs:"), num(0x30), END]
    assert parse_instruction_tokens(2, tokens)[0].segment == "gs"


def test_displacements_base_and_negation():
    tokens = [ins("movzx"), reg("ecx"), SEP, text("byte "), BEGIN, reg("eax"), text("+"), num(2), END]
    assert parse_instruction_tokens(3, tokens) == [Immediate(3, 2, None, True, "movzx", "rax", "rcx")]
    tokens = [ins("lea"), reg("edx"), SEP, BEGIN, reg("ebp"), text("-"), num(4), END]
    assert parse_instruction_tokens(3, tokens)[0].value == (-4) & MASK64
    signed = [ins("mov"), reg("ecx"), SEP, BEGIN, reg("ebp"), text(" - "), ("integer", "0x2", -2), END]
    assert parse_instruction_tokens(3, signed)[0].value == (-2) & MASK64
    plain_signed = [ins("mov"), reg("ecx"), SEP, BEGIN, reg("ebp"), ("integer", "-0x2", -2), END]
    assert parse_instruction_tokens(3, plain_signed)[0].value == (-2) & MASK64


def test_base_is_the_first_register_inside_the_brackets():
    tokens = [ins("lea"), reg("r8"), SEP, BEGIN, reg("r14"), text("*"), num(2), text("+"), num(2), END]
    result = parse_instruction_tokens(4, tokens)
    assert [(i.value, i.base, i.dest) for i in result] == [(2, "r14", "r8"), (2, "r14", "r8")]


def test_plain_immediates_and_multiple_operands():
    assert parse_instruction_tokens(4, [ins("push"), text(" "), num(7)]) == [Immediate(4, 7, None, False, "push")]
    tokens = [ins("mov"), text("dword "), BEGIN, reg("eax"), text("+"), num(0x68), END, SEP, num(0x70)]
    assert parse_instruction_tokens(4, tokens) == [
        Immediate(4, 0x68, None, True, "mov", "rax", None),
        Immediate(4, 0x70, None, False, "mov", None, None),
    ]
    tokens = [ins("and"), reg("al"), SEP, num(0x70)]
    assert parse_instruction_tokens(4, tokens) == [Immediate(4, 0x70, None, False, "and", None, "rax")]


def test_segment_does_not_leak_between_operands():
    tokens = [ins("mov"), BEGIN, reg("fs"), text(":"), num(0x30), END, SEP, num(5)]
    result = parse_instruction_tokens(5, tokens)
    assert [(i.segment, i.memory) for i in result] == [("fs", True), (None, False)]
    tokens = [ins("mov"), reg("fs"), SEP, num(5)]
    assert parse_instruction_tokens(5, tokens) == [Immediate(5, 5, None, False, "mov")]


def test_segment_prefixed_absolute_without_brackets():
    tokens = [ins("mov"), reg("eax"), SEP, reg("fs"), text(":"), num(0x30)]
    assert parse_instruction_tokens(6, tokens) == [Immediate(6, 0x30, "fs", True, "mov", None, "rax")]


def test_malformed_tokens_are_ignored():
    tokens = [
        None,
        ("integer",),
        ("integer", "x", "not-an-int"),
        ("integer", "x", True),
        (5, "unknown kind", 1),
        ("text", None, 0),
        ins("cmp"),
        ins("ignored second mnemonic"),
        ("register", "", 0),
        num(9),
    ]
    assert parse_instruction_tokens(7, tokens) == [Immediate(7, 9, None, False, "cmp")]


def test_token_cap():
    tokens = [ins("db")] + [num(i) for i in range(MAX_TOKENS_PER_INSTRUCTION + 50)]
    assert len(parse_instruction_tokens(8, tokens)) == MAX_TOKENS_PER_INSTRUCTION - 1


def test_no_tokens():
    assert parse_instruction_tokens(9, []) == []
    assert parse_instruction_tokens(9, iter([ins("nop")])) == []


@pytest.mark.parametrize(
    "name, family",
    [
        ("eax", "rax"), ("AL", "rax"), ("ah", "rax"), ("ax", "rax"), ("rax", "rax"),
        ("sil", "rsi"), ("edi", "rdi"), ("bp", "rbp"), ("spl", "rsp"),
        ("r8", "r8"), ("r8d", "r8"), ("r15w", "r15"), ("r12b", "r12"),
        ("xmm0", "xmm0"), ("  ", None), (None, None),
    ],
)
def test_register_family(name, family):
    assert register_family(name) == family


def test_register_family_type_check():
    with pytest.raises(TypeError):
        register_family(5)
