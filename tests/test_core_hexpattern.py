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


# --------------------------------------------------------------------------
# windowed searching: exactly the matches of one search over the whole buffer
# --------------------------------------------------------------------------
def whole_buffer_matches(pattern, data, limit=10_000):
    """The matches of the pattern found by searches over the whole buffer (finditer without windows)."""
    found = []
    position = 0
    while len(found) < limit:
        match = pattern._regex.search(data, position)
        if match is None:
            return found
        found.append(match.span())
        position = match.start() + 1
    return found


class _CountingRegex:
    """Stands in for a compiled pattern and records how many bytes each search may examine."""

    def __init__(self, real):
        self.real = real
        self.spans = []

    def search(self, data, position, endpos=None):
        end = len(data) if endpos is None else min(endpos, len(data))
        self.spans.append(end - position)
        return self.real.search(data, position, end)


WINDOWED_PATTERNS = [
    ("0F 31", False),
    ("(B8|B9|BA|BB|BE|BF) 68 58 4D 56", False),  # no literal prefix: tried at every position
    ("?5 8B", False),
    ("41 [1-2] 42", False),
    ("66 BA 58 56 [0-16] (EC|ED)", False),
    ("CC", True),  # isolated: lookbehind and lookahead around the match
    ("0F 0B", True),
]


@pytest.mark.parametrize("window", [1, 2, 3, 5, 8, 64])
@pytest.mark.parametrize("text, isolated", WINDOWED_PATTERNS)
def test_windowed_search_finds_what_one_search_finds(monkeypatch, window, text, isolated):
    import random

    from anti_analysis.core import hexpattern

    pattern = compile_hex_pattern(text, isolated=isolated)
    rng = random.Random(f"{text}-{window}")
    alphabet = bytes.fromhex("0F 31 0B 05 15 8B 41 42 00 66 BA 58 56 EC ED B8 BF 68 4D CC 90")
    expected = {}
    for trial in range(60):
        data = bytes(rng.choice(alphabet) for _ in range(rng.randrange(0, 120)))
        expected[trial] = whole_buffer_matches(pattern, data)
    monkeypatch.setattr(hexpattern, "SEARCH_WINDOW", window)
    rng = random.Random(f"{text}-{window}")
    for trial in range(60):
        data = bytes(rng.choice(alphabet) for _ in range(rng.randrange(0, 120)))
        assert list(pattern.finditer(data)) == expected[trial], (text, window, data.hex())
        assert list(pattern.finditer(data, limit=2)) == expected[trial][:2]


def test_every_search_examines_one_window_and_the_reach_past_it(monkeypatch):
    from anti_analysis.core import hexpattern

    monkeypatch.setattr(hexpattern, "SEARCH_WINDOW", 4096)
    pattern = compile_hex_pattern("(B8|B9|BA|BB|BE|BF) 68 58 4D 56")
    counting = _CountingRegex(pattern._regex)
    pattern._regex = counting
    data = bytes(100_000) + bytes.fromhex("B9 68 58 4D 56") + bytes(50_000)
    assert list(pattern.finditer(data)) == [(100_000, 100_005)]
    assert max(counting.spans) <= 4096 + pattern.max_length
    assert len(counting.spans) >= 150_000 // 4096

    isolated = compile_hex_pattern("CC", isolated=True)
    counting = _CountingRegex(isolated._regex)
    isolated._regex = counting
    data = b"\x90" * 9000 + b"\xcc" + b"\x90" * 9000 + b"\xcc\xcc"
    assert list(isolated.finditer(data)) == [(9000, 9001)]  # the doubled CC at the end is not isolated
    assert max(counting.spans) <= 4096 + 2 * isolated.max_length


# A valid pattern whose every start position costs thousands of regex steps: the jump retries
# the 127 bytes after it once per length it allows.
COSTLY = "01 [0-64] " + "?? " * 126 + "00"


def test_a_costly_pattern_searches_fewer_start_positions_per_call():
    from anti_analysis.core import hexpattern

    costly = compile_hex_pattern(COSTLY)
    assert costly.cost >= 65 * 127
    assert costly.search_window == hexpattern.MIN_SEARCH_WINDOW
    for text in ("0F 31", "(B8|B9|BA|BB|BE|BF) 68 58 4D 56", "64 A1 30 00 00 00"):
        assert compile_hex_pattern(text).search_window == hexpattern.SEARCH_WINDOW, text
    assert compile_hex_pattern("CC", isolated=True).search_window == hexpattern.SEARCH_WINDOW
    from anti_analysis.core.matchers import BytePatternMatcher
    from anti_analysis.core.rules import RuleSet

    builtin = BytePatternMatcher(RuleSet.builtin().rules)
    windows = [spec.pattern.search_window for _rule, specs in builtin._entries for spec in specs]
    assert min(windows) >= hexpattern.SEARCH_WINDOW // 8  # built-in jumps are short: windows stay large
    data = b"\x01" * (48 * 1024) + b"\x00" * 200
    expected = whole_buffer_matches(costly, data)
    real = costly._regex
    counting = _CountingRegex(real)
    costly._regex = counting
    try:
        assert list(costly.finditer(data)) == expected
    finally:
        costly._regex = real
    assert expected and max(counting.spans) <= costly.search_window + costly.max_length


def test_finditer_polls_cancellation_once_per_window():
    from anti_analysis.core.errors import ScanCancelled

    pattern = compile_hex_pattern("(B8|B9|BA|BB|BE|BF) 68 58 4D 56")
    data = bytes(4 * pattern.search_window + 10)
    polls = []

    def never():
        polls.append(1)
        return False

    assert list(pattern.finditer(data, cancelled=never)) == []
    assert len(polls) == 4  # one per window after the first (the caller polls before searching)
    with pytest.raises(ScanCancelled):
        list(pattern.finditer(data, cancelled=lambda: True))
    assert list(pattern.finditer(data[: pattern.search_window], cancelled=lambda: True)) == []


def test_finditer_from_a_start_offset_keeps_the_lookbehind():
    isolated = compile_hex_pattern("CC", isolated=True)
    data = b"\x90\xcc\xcc\x90\xcc\x90"
    assert list(isolated.finditer(data)) == [(4, 5)]
    assert list(isolated.finditer(data, start=2)) == [(4, 5)]  # the CC at 2 follows a CC before ``start``
    assert list(isolated.finditer(data, start=5)) == []
    assert list(compile_hex_pattern("CC").finditer(data, start=2)) == [(2, 3), (4, 5)]
