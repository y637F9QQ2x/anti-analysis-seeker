from __future__ import annotations

import random

import pytest

from anti_analysis.core.x86 import decode_segment_access, find_segment_access_candidates


def h(text):
    return bytes.fromhex(text)


# Encodings verified with a disassembler while writing the tests.
POSITIVES = [
    ("64 A1 30 00 00 00", ("fs", 0x30)),  # mov eax, dword fs:[0x30]
    ("64 8B 0D 30 00 00 00", ("fs", 0x30)),  # mov ecx, dword fs:[0x30]
    ("64 8B 35 18 00 00 00", ("fs", 0x18)),  # mov esi, dword fs:[0x18]
    ("65 48 8B 04 25 60 00 00 00", ("gs", 0x60)),  # mov rax, qword gs:[0x60]
    ("65 4C 8B 04 25 60 00 00 00", ("gs", 0x60)),  # mov r8, qword gs:[0x60]
    ("65 48 A1 60 00 00 00 00 00 00 00", ("gs", 0x60)),  # movabs rax, qword gs:[0x60]
    ("66 64 A1 30 00 00 00", ("fs", 0x30)),  # operand-size prefix first
    ("64 0F B6 05 30 00 00 00", ("fs", 0x30)),  # movzx eax, byte fs:[0x30]
    ("64 80 3D 02 00 00 00 00", ("fs", 2)),  # cmp byte fs:[2], 0
    ("64 FF 35 30 00 00 00", ("fs", 0x30)),  # push dword fs:[0x30]
    ("65 8B 04 25 30 00 00 00", ("gs", 0x30)),  # mov eax, dword gs:[0x30]
    ("65 48 8B 04 65 60 00 00 00", ("gs", 0x60)),  # SIB index field 100 = no index (riz*2)
    ("64 65 66 67 A1 30 00 00 00", ("gs", 0x30)),  # the last segment prefix wins
]

NEGATIVES = [
    "64 89 25 00 00 00 00",  # mov fs:[0], esp (store)
    "64 C7 05 00 00 00 00 01 00 00 00",  # mov dword fs:[0], 1 (store)
    "64 8B 00",  # mov eax, fs:[eax]
    "64 8B 40 30",  # mov eax, fs:[eax+0x30]
    "65 48 8B 04 24",  # SIB with a base register
    "65 4A 8B 04 25 60 00 00 00",  # REX.X selects r12 as index
    "65 48 8B 04 05 60 00 00 00",  # SIB with an index register (rax)
    "8B 0D 30 00 00 00",  # no segment override
    "64 A1 30 00",  # truncated moffs
    "64 8B 0D 30 00",  # truncated disp32
    "64 8B",  # truncated ModRM
    "65 48 8B 04",  # truncated SIB
    "64 0F",  # truncated two-byte opcode
    "64 0F 0B",  # ud2 with a prefix
    "64 48",  # REX at the end of the buffer
    "64 66 66 66 66 A1 30 00 00 00",  # more prefixes than the decoder accepts
    "64",
    "",
    "90 90",
]


@pytest.mark.parametrize("code, expected", POSITIVES)
def test_decode_positive(code, expected):
    assert decode_segment_access(h(code), 0) == expected


@pytest.mark.parametrize("code", NEGATIVES)
def test_decode_negative(code):
    assert decode_segment_access(h(code), 0) is None


def test_decode_position_bounds():
    data = h("90 64 A1 30 00 00 00")
    assert decode_segment_access(data, 1) == ("fs", 0x30)
    assert decode_segment_access(data, -1) is None
    assert decode_segment_access(data, len(data)) is None


def test_find_candidates_reports_every_plausible_start():
    data = (
        h("90 90")
        + h("64 A1 30 00 00 00")  # 2
        + h("64 89 25 00 00 00 00")  # 8, store: ignored
        + h("66 64 A1 18 00 00 00")  # 15 (and 16 decodes as well)
        + h("65 48 8B 04 25 60 00 00 00")  # 22
        + h("64 A1 00 00 00 00")  # 31, fs:[0]
    )
    assert find_segment_access_candidates(data) == [2, 15, 16, 22, 31]
    assert find_segment_access_candidates(data, {0x30, 0x60}) == [2, 22]
    assert find_segment_access_candidates(bytearray(data), [0x18]) == [15, 16]
    assert find_segment_access_candidates(data, limit=2) == [2, 15]
    assert find_segment_access_candidates(b"") == []


def test_every_candidate_decodes():
    rng = random.Random(1234)
    alphabet = [0x64, 0x65, 0x66, 0x67, 0x48, 0x4C, 0x8B, 0xA1, 0x0F, 0xB6, 0x05, 0x04, 0x25, 0x30, 0x60, 0x00]
    for _ in range(200):
        data = bytes(rng.choice(alphabet) for _ in range(rng.randint(0, 64)))
        for offset in find_segment_access_candidates(data):
            assert decode_segment_access(data, offset) is not None


def test_agrees_with_capstone():
    capstone = pytest.importorskip("capstone")
    from capstone import x86_const as x86

    modes = {
        32: capstone.Cs(capstone.CS_ARCH_X86, capstone.CS_MODE_32),
        64: capstone.Cs(capstone.CS_ARCH_X86, capstone.CS_MODE_64),
    }
    for md in modes.values():
        md.detail = True
    segment_ids = {"fs": x86.X86_REG_FS, "gs": x86.X86_REG_GS}
    opcodes = [0x8B, 0x8A, 0x03, 0x33, 0x3B, 0x85, 0xA1, 0xFF, 0x80, 0x83]
    rng = random.Random(4321)
    checked = 0
    for _ in range(3000):
        rex = rng.choice([None, 0x48, 0x4C, 0x40])
        prefix = [rng.choice([0x64, 0x65])] + ([rng.choice([0x66, 0x67])] if rng.random() < 0.2 else [])
        rng.shuffle(prefix)
        opcode = rng.choice(opcodes)
        body = [opcode]
        if opcode != 0xA1:
            mod_rm = rng.choice([0x05, 0x0D, 0x04, 0x0C, 0x00, 0x45, 0x84]) if rex is None else rng.choice([0x04, 0x0C, 0x14])
            body.append(mod_rm)
            if mod_rm & 7 == 4:
                body.append(rng.choice([0x25, 0x24, 0x65]))
        body += [rng.randrange(256) for _ in range(4)] + [0] * 8
        code = bytes(prefix + ([rex] if rex is not None else []) + body)
        decoded = decode_segment_access(code, 0)
        if decoded is None:
            continue
        mode = 64 if rex is not None else 32
        if opcode == 0xA1 and mode == 64:
            continue  # 64-bit moffs: only the low 32 bits are decoded
        if 0x67 in prefix:
            continue  # address-size override changes the operand form
        insn = next(modes[mode].disasm(code, 0), None)
        assert insn is not None, code.hex()
        memory = [op for op in insn.operands if op.type == x86.X86_OP_MEM]
        assert memory, (code.hex(), insn.mnemonic, insn.op_str)
        operand = memory[0].mem
        assert operand.segment == segment_ids[decoded[0]], code.hex()
        no_index = (0, x86.X86_REG_EIZ, x86.X86_REG_RIZ)
        assert operand.base == 0 and operand.index in no_index, (code.hex(), insn.op_str)
        assert operand.disp & 0xFFFFFFFF == decoded[1], (code.hex(), insn.op_str)
        checked += 1
    assert checked > 300
