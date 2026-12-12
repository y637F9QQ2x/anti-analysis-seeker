"""Shared test setup.

The fake ``binaryninja`` package is put at the front of ``sys.path`` before
anything else is imported, so neither the plugin nor the tests can pick up a
real Binary Ninja installation.
"""

from __future__ import annotations

import os
import sys

_TESTS_DIR = os.path.dirname(os.path.abspath(__file__))
_REPO_ROOT = os.path.dirname(_TESTS_DIR)
_FAKE_DIR = os.path.join(_TESTS_DIR, "fake_binaryninja")
for _path in (_REPO_ROOT, _FAKE_DIR):  # _FAKE_DIR ends up first
    while _path in sys.path:
        sys.path.remove(_path)
    sys.path.insert(0, _path)
_loaded = sys.modules.get("binaryninja")
if _loaded is not None and not getattr(_loaded, "FAKE", False):
    del sys.modules["binaryninja"]

from types import SimpleNamespace  # noqa: E402

import pytest  # noqa: E402

import binaryninja  # noqa: E402

assert getattr(binaryninja, "FAKE", False), "tests must run against the fake binaryninja package"

REPO_ROOT = _REPO_ROOT
TT = binaryninja.InstructionTextTokenType
_Token = binaryninja.InstructionTextToken


# --------------------------------------------------------------------------
# tiny "assembler": (bytes, tokens) pairs in Binary Ninja's token layout
# --------------------------------------------------------------------------
def T(text):
    return [_Token(TT.TextToken, text)]


def R(name):
    return [_Token(TT.RegisterToken, name)]


def N(value):
    return [_Token(TT.IntegerToken, hex(value), value)]


def A(value):
    return [_Token(TT.PossibleAddressToken, hex(value), value)]


def IMP(name, value):
    return [_Token(TT.IndirectImportToken, name, value)]


def M(*parts, size=None):
    tokens = T(size + " ") if size else []
    tokens.append(_Token(TT.BeginMemoryOperandToken, "["))
    for part in parts:
        tokens.extend(part)
    tokens.append(_Token(TT.EndMemoryOperandToken, "]"))
    return tokens


def I(code_hex, mnemonic, *operands):
    tokens = [_Token(TT.InstructionToken, mnemonic)]
    if operands:
        tokens.append(_Token(TT.TextToken, " " * max(1, 7 - len(mnemonic))))
    for index, operand in enumerate(operands):
        if index:
            tokens.append(_Token(TT.OperandSeparatorToken, ", "))
        tokens.extend(operand)
    return bytes.fromhex(code_hex.replace(" ", "")), tokens


ASM = SimpleNamespace(T=T, R=R, N=N, A=A, IMP=IMP, M=M, I=I)

RX = binaryninja.SegmentFlag.SegmentReadable | binaryninja.SegmentFlag.SegmentExecutable
RO = binaryninja.SegmentFlag.SegmentReadable


def build_x86_sample():
    """A 32-bit PE-like view with one example of most checks.

    Layout (see tests/test_adapter.py for the expected detections)::

        0x401000 check_debugger  PEB/BeingDebugged/NtGlobalFlag, ProcessDebugPort, rdtsc, int 2d
        0x401030 check_vm        VMXh magic, VX port IN, CPUID leaf 0x40000000, IsDebuggerPresent,
                                 misaligned 0F 31 inside an immediate, single int3
        0x401070 hide_thread     ThreadHideFromDebugger + NtSetInformationThread
        0x401100                 CD 2D outside any function (unanalyzed bytes)
        0x402000                 IAT
        0x403000                 strings
    """
    bv = binaryninja.BinaryView(b"\x00" * 0x4000, start=0x400000, filename="C:/samples/sample.exe")
    bv.add_segment(0x401000, 0x1000, RX)
    bv.add_segment(0x402000, 0x2000, RO)
    bv.write(0x401000, b"\xcc" * 0x200)  # inter-function padding
    f_debug = bv.add_function(0x401000, [
        [
            I("64 A1 30 00 00 00", "mov", R("eax"), M(R("fs"), T(":"), A(0x30), size="dword")),
            I("0F B6 48 02", "movzx", R("ecx"), M(R("eax"), T("+"), N(2), size="byte")),
            I("8B 40 68", "mov", R("eax"), M(R("eax"), T("+"), N(0x68), size="dword")),
            I("83 E0 70", "and", R("eax"), N(0x70)),
            I("6A 00", "push", N(0)),
            I("6A 04", "push", N(4)),
            I("8D 55 FC", "lea", R("edx"), M(R("ebp"), T("-"), N(4))),
            I("52", "push", R("edx")),
            I("6A 07", "push", N(7)),
            I("6A FF", "push", N(0xFFFFFFFF)),
            I("FF 15 08 20 40 00", "call", M(IMP("NtQueryInformationProcess", 0x402008), size="dword")),
        ],
        [
            I("0F 31", "rdtsc"),
            I("CD 2D", "int", N(0x2D)),
            I("90", "nop"),
            I("C3", "retn"),
        ],
    ], name="check_debugger")
    f_vm = bv.add_function(0x401030, [[
        I("B8 68 58 4D 56", "mov", R("eax"), N(0x564D5868)),
        I("BB 00 00 00 00", "mov", R("ebx"), N(0)),
        I("B9 0A 00 00 00", "mov", R("ecx"), N(0xA)),
        I("BA 58 56 00 00", "mov", R("edx"), N(0x5658)),
        I("ED", "in", R("eax"), R("dx")),
        I("B8 00 00 00 40", "mov", R("eax"), N(0x40000000)),
        I("0F A2", "cpuid"),
        I("68 10 30 40 00", "push", A(0x403010)),
        I("FF 15 00 20 40 00", "call", M(IMP("IsDebuggerPresent", 0x402000), size="dword")),
        I("B8 0F 31 00 00", "mov", R("eax"), N(0x310F)),
        I("CC", "int3"),
        I("C3", "retn"),
    ]], name="check_vm")
    f_thread = bv.add_function(0x401070, [[
        I("6A 00", "push", N(0)),
        I("6A 00", "push", N(0)),
        I("6A 11", "push", N(0x11)),
        I("6A FE", "push", N(0xFFFFFFFE)),
        I("FF 15 0C 20 40 00", "call", M(IMP("NtSetInformationThread", 0x40200C), size="dword")),
        I("C3", "retn"),
    ]], name="hide_thread")
    bv.write(0x401100, bytes.fromhex("CD 2D"))  # not part of any function
    bv.write(0x401102, b"\x00\x00")
    IAS = binaryninja.SymbolType.ImportAddressSymbol
    bv.add_symbol(IAS, "IsDebuggerPresent", 0x402000, "KERNEL32!IsDebuggerPresent")
    bv.add_symbol(IAS, "NtQueryInformationProcess", 0x402008, "ntdll!NtQueryInformationProcess")
    bv.add_symbol(IAS, "NtSetInformationThread", 0x40200C, "ntdll!NtSetInformationThread")
    bv.add_symbol(IAS, "GetTickCount", 0x402010, "KERNEL32!GetTickCount")
    bv.add_symbol(IAS, "CloseHandle", 0x402014, "KERNEL32!CloseHandle")
    bv.add_code_ref(0x40101C, 0x402008)
    bv.add_code_ref(0x401051, 0x402000)
    bv.add_code_ref(0x401078, 0x40200C)
    bv.add_code_ref(0x40104C, 0x403010)
    ascii_type = binaryninja.StringType.AsciiString
    bv.add_string(0x403010, "VBoxService.exe", ascii_type)
    bv.add_string(0x403030, "SbieDll.dll", binaryninja.StringType.Utf16String)
    bv.add_string(0x403060, "IsDebuggerPresent", ascii_type)
    bv.add_string(0x403080, "CheckRemoteDebuggerPresent", ascii_type)
    bv.add_string(0x4030C0, "R6025 - pure virtual function call", ascii_type)
    functions = SimpleNamespace(debug=f_debug, vm=f_vm, thread=f_thread)
    return bv, functions


# Expected (rule id, address) pairs for a full scan of build_x86_sample().
X86_SAMPLE_EXPECTED = {
    ("ins_peb_access", 0x401000),
    ("const_peb_being_debugged", 0x401006),
    ("const_nt_global_flag", 0x40100D),
    ("const_process_debug_port", 0x401018),
    ("api_nt_query_information_process", 0x40101C),
    ("ins_rdtsc", 0x401022),
    ("ins_int2d", 0x401024),
    ("ins_vmware_magic", 0x401030),
    ("ins_vmware_backdoor", 0x40103F),
    ("ins_cpuid_hypervisor_leaf", 0x401045),
    ("ins_cpuid", 0x40104A),
    ("api_is_debugger_present", 0x401051),
    ("ins_int3", 0x40105C),
    ("const_thread_hide_from_debugger", 0x401074),
    ("api_nt_set_information_thread", 0x401078),
    ("api_get_tick_count", 0x402010),
    ("str_virtualbox", 0x403010),
    ("str_sandboxie", 0x403030),
    ("api_check_remote_debugger_present", 0x403080),
}


@pytest.fixture(autouse=True)
def fresh_fake_state():
    """Every test starts with empty fake registries, settings, logs and reports."""
    binaryninja.reset()
    yield
    binaryninja.reset()


@pytest.fixture
def asm():
    return ASM


@pytest.fixture
def x86_sample():
    return build_x86_sample()


@pytest.fixture
def x86_expected():
    return set(X86_SAMPLE_EXPECTED)


@pytest.fixture
def repo_root():
    return REPO_ROOT
