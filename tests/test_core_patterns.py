"""Known answers and rejected inputs of the rule pattern parsers."""

from __future__ import annotations

import pytest

from anti_analysis.core import patterns
from anti_analysis.core.errors import ParseError, RuleError
from anti_analysis.core.models import MASK64, DetectionType, Immediate
from anti_analysis.core.patterns import (
    DEFAULT_WINDOW,
    AnchorSpec,
    ConstantSpec,
    StringSpec,
    parse_api_pattern,
    parse_constant_pattern,
    parse_instruction_pattern,
    parse_pattern,
    parse_string_pattern,
)


# --------------------------------------------------------------------------
# API_CALL
# --------------------------------------------------------------------------
@pytest.mark.parametrize("name", ["IsDebuggerPresent", "_Foo@4", "?Foo@@YAXXZ", "kernel32.dll", "a" * 128])
def test_api_pattern_accepts_identifier_like_names(name):
    assert parse_api_pattern(name) == name


@pytest.mark.parametrize("name", ["", "a" * 129, "1abc", "Is Debugger", "Is-Debugger", None, 5, b"Sleep"])
def test_api_pattern_rejects_other_values(name):
    with pytest.raises(RuleError, match="API pattern"):
        parse_api_pattern(name)


# --------------------------------------------------------------------------
# INSTRUCTION
# --------------------------------------------------------------------------
def test_instruction_pattern_known_answers():
    plain = parse_instruction_pattern("0f31")
    assert (plain.pattern.text, plain.isolated, plain.confidence) == ("0F 31", False, None)
    isolated = parse_instruction_pattern({"hex": "CC", "isolated": True})
    assert (isolated.pattern.text, isolated.isolated, isolated.pattern.isolated) == ("CC", True, True)
    weighted = parse_instruction_pattern({"hex": "0F 31", "confidence": 1})
    assert weighted.confidence == 1.0 and isinstance(weighted.confidence, float)


@pytest.mark.parametrize(
    "pattern, message",
    [
        (["0F 31"], "must be an object"),
        ({"isolated": True}, "'hex'"),
        ({"hex": 5}, "'hex' must be a string"),
        ({"hex": "0F 31", "isolated": 1}, "isolated"),
        ({"hex": "0F 31", "extra": 1}, "unknown key"),
        ({"hex": "0F 3"}, "invalid hex pattern"),
        ({"hex": "CC ??", "isolated": True}, "isolated"),
        ({"hex": "0F 31", "confidence": 0}, "confidence"),
        ({"hex": "0F 31", "confidence": True}, "confidence must be a number"),
        ({"hex": "0F 31", "confidence": 10 ** 400}, "confidence must be in the range"),
    ],
)
def test_instruction_pattern_rejections(pattern, message):
    with pytest.raises(RuleError, match=message):
        parse_instruction_pattern(pattern)


# --------------------------------------------------------------------------
# CONSTANT
# --------------------------------------------------------------------------
def test_constant_pattern_known_answers():
    assert parse_constant_pattern(0x30) == ConstantSpec(AnchorSpec(0x30))
    assert parse_constant_pattern(MASK64).value == MASK64
    spec = parse_constant_pattern({
        "value": 2, "memory": True, "mnemonics": ["MOVZX", " mov "], "same_register": True, "window": 24,
        "after": {"value": 0x30, "segment": "FS"},
    })
    assert spec.anchor == AnchorSpec(2, None, True, ("movzx", "mov"))
    assert spec.after == (AnchorSpec(0x30, "fs"),)
    assert (spec.window, spec.same_register, spec.near_api, spec.confidence) == (24, True, (), None)
    assert spec.has_context
    chained = parse_constant_pattern({"value": 1, "after": [5, {"value": 6, "memory": False}]})
    assert chained.after == (AnchorSpec(5), AnchorSpec(6, None, False)) and chained.window == DEFAULT_WINDOW
    near = parse_constant_pattern({"value": 7, "near_api": ["NtQueryInformationProcess"], "confidence": 0.5})
    assert near.near_api == ("NtQueryInformationProcess",) and near.confidence == 0.5 and near.has_context
    assert not parse_constant_pattern(7).has_context


@pytest.mark.parametrize(
    "pattern, message",
    [
        (True, "must be an object"),
        (-1, "between"),
        (2 ** 64, "between"),
        ({"memory": True}, "'value'"),
        ({"value": "7"}, "must be an integer"),
        ({"value": 1, "segment": "xs"}, "segment"),
        ({"value": 1, "memory": "yes"}, "memory"),
        ({"value": 1, "mnemonics": []}, "non-empty"),
        ({"value": 1, "mnemonics": ["mov eax"]}, "mnemonic"),
        ({"value": 1, "after": [1] * 5}, "at most"),
        ({"value": 1, "after": {"value": 1, "near_api": ["Sleep"]}}, "unknown key"),
        ({"value": 1, "near_api": []}, "non-empty"),
        ({"value": 1, "near_api": ["bad name"]}, "API pattern"),
        ({"value": 1, "window": 0}, "window"),
        ({"value": 1, "window": 4097}, "window"),
        ({"value": 1, "same_register": True}, "needs an 'after'"),
        ({"value": 1, "confidence": 10 ** 400}, "confidence must be in the range"),
    ],
)
def test_constant_pattern_rejections(pattern, message):
    with pytest.raises(RuleError, match=message):
        parse_constant_pattern(pattern)


def test_anchor_accepts_known_answers():
    anchor = AnchorSpec(0x30, "fs", True, ("mov",))
    assert anchor.accepts(Immediate(0, 0x30, "fs", True, "mov"))
    assert not anchor.accepts(Immediate(0, 0x31, "fs", True, "mov"))
    assert not anchor.accepts(Immediate(0, 0x30, "gs", True, "mov"))
    assert not anchor.accepts(Immediate(0, 0x30, "fs", False, "mov"))
    assert not anchor.accepts(Immediate(0, 0x30, "fs", True, "add"))
    assert AnchorSpec(0x30).accepts(Immediate(0, 0x30, None, False, "push"))


# --------------------------------------------------------------------------
# STRING
# --------------------------------------------------------------------------
def test_string_pattern_known_answers():
    assert parse_string_pattern("VBox") == StringSpec("VBox")
    assert parse_string_pattern("VBox").needle == "vbox"
    spec = parse_string_pattern({"text": "Xen", "word": True, "case_sensitive": True, "exclude": ["XenServer"],
                                 "confidence": 0.25})
    assert spec == StringSpec("Xen", True, True, ("xenserver",), 0.25)
    assert spec.needle == "Xen"


@pytest.mark.parametrize(
    "pattern, message",
    [
        ("", "printable"),
        ("x" * 257, "printable"),
        ("a\tb", "printable"),
        (5, "must be an object"),
        ({"word": True}, "'text'"),
        ({"text": "x", "exclude": []}, "non-empty"),
        ({"text": "x", "exclude": [""]}, "exclude"),
        ({"text": "x", "case_sensitive": "no"}, "case_sensitive"),
        ({"text": "x", "extra": 1}, "unknown key"),
        ({"text": "x", "confidence": 10 ** 400}, "confidence must be in the range"),
    ],
)
def test_string_pattern_rejections(pattern, message):
    with pytest.raises(RuleError, match=message):
        parse_string_pattern(pattern)


# --------------------------------------------------------------------------
# dispatch
# --------------------------------------------------------------------------
def test_dispatch_by_detection_type():
    assert parse_pattern("api_call", "Sleep") == "Sleep"
    assert parse_pattern(DetectionType.INSTRUCTION, "CC").pattern.text == "CC"
    assert parse_pattern("constant", 7).value == 7
    assert parse_pattern("String", "VBox").text == "VBox"
    with pytest.raises(RuleError):
        parse_pattern("YARA", "x")


def test_parser_table_is_read_only():
    assert set(patterns._PARSERS) == {t.value for t in DetectionType}
    with pytest.raises(TypeError):
        patterns._PARSERS["YARA"] = parse_api_pattern  # type: ignore[index]


def test_every_rejection_is_a_parse_error():
    for parser, value in ((parse_api_pattern, ""), (parse_instruction_pattern, "zz"),
                          (parse_constant_pattern, -1), (parse_string_pattern, "")):
        with pytest.raises(ParseError):
            parser(value)
