"""Known answers for the API/symbol name helpers."""

from __future__ import annotations

import pytest

from anti_analysis.core.names import MAX_NAME_LENGTH, is_identifier, normalize_api_name


@pytest.mark.parametrize(
    "raw, expected",
    [
        ("ntdll!ZwQueryInformationProcess", "ZwQueryInformationProcess"),
        ("a!b::c:d", "d"),  # every qualifier style, the last one wins
        ("__imp_j_Sleep", "Sleep"),  # prefixes are removed repeatedly
        ("j_", "j_"),  # a bare prefix is kept
        ("_Sleep@4", "Sleep"),
        ("Sleep@", "Sleep"),
        ("IsDebuggerPresent@@", "IsDebuggerPresent"),
        ("@4", ""),
        ("@KfAcquireSpinLock@4", "KfAcquireSpinLock"),  # fastcall decoration
        ("hal!@KfReleaseSpinLock@8", "KfReleaseSpinLock"),
        ("@_Foo@12", "_Foo"),
        ("@", ""),
        ("  GetTickCount64\t", "GetTickCount64"),
        (b"Sleep", ""),
        (["Sleep"], ""),
    ],
)
def test_normalize_api_name_known_answers(raw, expected):
    assert normalize_api_name(raw) == expected


def test_normalize_api_name_is_bounded():
    assert len(normalize_api_name("x" * (MAX_NAME_LENGTH + 100))) == MAX_NAME_LENGTH
    assert normalize_api_name("KERNEL32!" + "y" * 1000) == "y" * (MAX_NAME_LENGTH - len("KERNEL32!"))


@pytest.mark.parametrize(
    "text, expected",
    [
        ("Sleep", True),
        ("abcd", True),
        ("_x_y", True),
        ("a" * 128, True),
        ("abc", False),  # shorter than four characters
        ("a" * 129, False),
        ("1abc", False),
        ("Get-Tick", False),
        ("VBox.exe", False),
        ("Sbie Dll", False),
        ("", False),
        (None, False),
        (5, False),
    ],
)
def test_is_identifier_known_answers(text, expected):
    assert is_identifier(text) is expected


def test_fastcall_rule_patterns_match():
    from anti_analysis.core.matchers import ApiNameMatcher
    from anti_analysis.core.models import ApiRef, Rule

    rule = Rule(
        id="api_fastcall",
        name="fastcall",
        category="ANTI_DEBUG",
        description="test rule",
        detection_type="API_CALL",
        patterns=["@KfAcquireSpinLock@4"],
        severity=3,
    )
    matcher = ApiNameMatcher([rule], allow_substring=False)
    for name in ("@KfAcquireSpinLock@4", "KfAcquireSpinLock", "__imp_@KfAcquireSpinLock@4"):
        assert [found.rule.id for found in matcher.match([ApiRef(0x10, name, "import")])] == ["api_fastcall"], name
