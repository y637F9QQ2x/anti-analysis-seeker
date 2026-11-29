from __future__ import annotations

import pytest

from anti_analysis.core.errors import ParseError, PatternError
from anti_analysis.core.hexpattern import MAX_PATTERN_TEXT, HexPattern, compile_hex_pattern


def h(text):
    return bytes.fromhex(text)


# (pattern, data, expected start offsets)
KNOWN_ANSWERS = [
    ("0F 31", "90 0F 31 90 0F 31", [1, 4]),
    ("0F31", "0F 31", [0]),
    ("cd 2d", "CD 2D CD 2D", [0, 2]),
    ("CC", "CC CC", [0, 1]),
    ("41 41", "41 41 41", [0, 1]),
    ("41 42 43", "41 42 41 42 43", [2]),
    ("0F ?? 31", "0F 00 31 0F FF 31 0F 31", [0, 3]),
    ("4? 8B", "40 8B 4F 8B 50 8B", [0, 2]),
    ("?5 8B", "05 8B 15 8B F5 8B 16 8B", [0, 2, 4]),
    ("0A ?? 0D", "0A 0A 0D", [0]),
    ("?? 0A", "0A 0A", [0]),
    ("41 [2] 42", "41 00 00 42 41 00 42", [0]),
    ("41 [1-2] 42", "41 42 41 00 42 41 00 00 42 41 00 00 00 42", [2, 5]),
    ("66 BA 58 56 [0-16] (EC|ED)", "66 BA 58 56 EC", [0]),
    ("66 BA 58 56 [0-16] (EC|ED)", "66 BA 58 56 90 90 ED", [0]),
    ("66 BA 58 56 [0-2] (EC|ED)", "66 BA 58 56 90 90 90 ED", []),
    ("(0F B6 40 02|80 78 02 00)", "80 78 02 00 0F B6 40 02", [0, 4]),
    ("41 (42|43) 44", "41 42 44 41 43 44 41 44 44", [0, 3]),
    ("(EC|ED) 4?", "EC 41 ED 50 ED 4F", [0, 4]),
    ("0F A2 [0-24] 0F BA E1 1F", "0F A2 89 C1 0F BA E1 1F", [0]),
    ("B8 0? 00 00 40 [0-16] 0F A2", "B8 01 00 00 40 31 C9 0F A2 B8 10 00 00 40 0F A2", [0]),
]


@pytest.mark.parametrize("pattern, data, expected", KNOWN_ANSWERS)
def test_known_answers(pattern, data, expected):
    compiled = compile_hex_pattern(pattern)
    assert compiled.offsets(h(data)) == expected
    for start in expected:
        assert compiled.match_at(h(data), start) is not None


def test_spans_are_shortest_for_single_jump():
    compiled = compile_hex_pattern("66 BA 58 56 [0-16] (EC|ED)")
    data = h("66 BA 58 56 90 EC 90 ED")
    assert list(compiled.finditer(data)) == [(0, 6)]


def test_text_is_normalised():
    assert compile_hex_pattern("0f31").text == "0F 31"
    assert compile_hex_pattern("66ba5856[0-16](ec|ed)").text == "66 BA 58 56 [0-16] (EC|ED)"
    assert compile_hex_pattern("41 [ 3 - 3 ] 42").text == "41 [3] 42"
    assert compile_hex_pattern("4? ?f").text == "4? ?F"


@pytest.mark.parametrize(
    "pattern, fixed, prefix, min_length, max_length",
    [
        ("0F 31", b"\x0f\x31", b"\x0f\x31", 2, 2),
        ("0F ?? 31", None, b"\x0f", 3, 3),
        ("(EC|ED) 41", None, b"", 2, 2),
        ("41 [1-4] 42", None, b"\x41", 3, 6),
        ("41 (42|43 44)", None, b"\x41", 2, 3),
        ("4? 41", None, b"", 2, 2),
    ],
)
def test_metadata(pattern, fixed, prefix, min_length, max_length):
    compiled = compile_hex_pattern(pattern)
    assert compiled.fixed == fixed
    assert compiled.prefix == prefix
    assert (compiled.min_length, compiled.max_length) == (min_length, max_length)


def test_isolated_matches_skip_runs():
    single = compile_hex_pattern("CC", isolated=True)
    assert single.offsets(h("CC 90 CC CC 90 CC")) == [0, 5]
    assert single.offsets(h("CC CC CC")) == []
    double = compile_hex_pattern("0F 0B", isolated=True)
    assert double.offsets(h("0F 0B 0F 0B 90 0F 0B")) == [5]
    assert repr(single) == "HexPattern('CC', isolated=True)"


def test_isolated_requires_literal_bytes():
    with pytest.raises(PatternError):
        compile_hex_pattern("CC ??", isolated=True)
    with pytest.raises(PatternError):
        compile_hex_pattern("CC", isolated=1)


def test_jumps_resolve_to_nearest_match():
    # Documented, linear-time semantics: the first 42 after 41 is used.
    compiled = compile_hex_pattern("41 [0-8] 42 [0-1] 43")
    assert compiled.offsets(h("41 42 00 00 42 43")) == []
    assert compile_hex_pattern("41 [0-8] 42 [0-3] 43").offsets(h("41 42 00 00 42 43")) == [0]


def test_groups_use_first_matching_alternative():
    assert compile_hex_pattern("(41|41 42) 43").offsets(h("41 42 43")) == []
    assert compile_hex_pattern("(41 42|41) 43").offsets(h("41 42 43")) == [0]


def test_match_at_bounds():
    compiled = compile_hex_pattern("0F 31")
    data = h("90 0F 31")
    assert compiled.match_at(data, 1) == 3
    assert compiled.match_at(data, 0) is None
    assert compiled.match_at(data, -1) is None
    assert compiled.match_at(data, 10) is None
    assert compiled.match_at(bytearray(data), 1) == 3


def test_limit_and_bytes_like_input():
    assert compile_hex_pattern("41").offsets(b"\x41" * 100, limit=10) == list(range(10))
    assert compile_hex_pattern("(41|42)").offsets(b"\x41" * 100, limit=5) == list(range(5))
    assert compile_hex_pattern("41").offsets(bytearray(b"\x41\x41")) == [0, 1]
    assert compile_hex_pattern("41").offsets(memoryview(b"\x00\x41")) == [1]


def test_equality_hash_and_cache():
    first = compile_hex_pattern("0F 31")
    assert first is compile_hex_pattern("0F 31")
    assert first == compile_hex_pattern("0f31")
    assert hash(first) == hash(compile_hex_pattern("0f31"))
    assert first != compile_hex_pattern("0F 31", isolated=True)
    assert first != "0F 31"
    assert isinstance(first, HexPattern)
    assert repr(first) == "HexPattern('0F 31')"


INVALID = [
    "",
    "   ",
    "0",
    "0F 3",
    "0G",
    "ZZ",
    "0F 31 ]",
    "0F 31 )",
    "0F 31 |",
    "[1]",
    "0F [1]",
    "[1] 0F",
    "0F [1][2] 31",
    "0F [2-1] 31",
    "0F [0] 31",
    "0F [0-0] 31",
    "0F [65] 31",
    "0F [1-65] 31",
    "0F [x] 31",
    "0F [1 31",
    "0F [-3] 31",
    "0F [1-] 31",
    "0F [" + "1" * 20 + "] 31",
    "0F [١] 31",
    "0F (31",
    "0F (31|) 32",
    "0F (|31) 32",
    "0F (31) 32",
    "0F (31|(32|33)) 34",
    "0F (31|[1]) 34",
    "0F (31|3) 32",
    "0F (31|x) 32",
    "?? ??",
    "(??|??)",
    "0F" + " [1] 0F" * 5,
    "0F" * 129,
    "0" * (MAX_PATTERN_TEXT + 1),
    "0F (" + "|".join(["31"] * 17) + ")",
    "0F (" + "31" * 17 + "|32)",
    "0F\x0031",
    "０F",
]


@pytest.mark.parametrize("pattern", INVALID)
def test_invalid_patterns(pattern):
    with pytest.raises(PatternError):
        compile_hex_pattern(pattern)


@pytest.mark.parametrize("pattern", [None, 123, b"0F 31", ["0F"]])
def test_non_string_patterns(pattern):
    with pytest.raises(PatternError) as info:
        compile_hex_pattern(pattern)
    assert isinstance(info.value, ParseError)


def test_limits_are_inclusive():
    assert compile_hex_pattern("0F" * 128).max_length == 128
    assert compile_hex_pattern("0F [64] 31").max_length == 66
    assert compile_hex_pattern("0F" + " [1] 0F" * 4).min_length == 9
    assert compile_hex_pattern("0F (" + "|".join(["31"] * 16) + ")").max_length == 2
    assert compile_hex_pattern("0F (" + "31" * 16 + "|32)").max_length == 17
