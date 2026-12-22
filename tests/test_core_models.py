from __future__ import annotations

import math

import pytest

from anti_analysis.core.errors import ParseError, PatternError, RuleError, ScanCancelled
from anti_analysis.core.models import (
    API_REF_KINDS,
    CATEGORY_ORDER,
    MASK64,
    SEVERITY_LABELS,
    ApiRef,
    BinarySnapshot,
    Category,
    CodeRegion,
    Detection,
    DetectionType,
    Immediate,
    Rule,
    StringRef,
    clamp_confidence,
    short_repr,
    validate_confidence,
)


def make_rule(**overrides):
    fields = dict(
        id="test_rule",
        name="Test rule",
        category="ANTI_DEBUG",
        description="A rule used by the tests.",
        detection_type="API_CALL",
        patterns=["IsDebuggerPresent"],
        severity=3,
    )
    fields.update(overrides)
    return Rule(**fields)


class TestErrors:
    def test_hierarchy(self):
        assert issubclass(PatternError, ParseError)
        assert issubclass(RuleError, ParseError)
        assert issubclass(ParseError, ValueError)
        assert not issubclass(ScanCancelled, ParseError)


class TestEnums:
    def test_category_values(self):
        assert [c.value for c in Category] == ["ANTI_DEBUG", "ANTI_VM", "ANTI_SANDBOX"]
        assert CATEGORY_ORDER == (Category.ANTI_DEBUG, Category.ANTI_VM, Category.ANTI_SANDBOX)

    def test_detection_type_values(self):
        assert [t.value for t in DetectionType] == ["API_CALL", "INSTRUCTION", "CONSTANT", "STRING"]

    def test_labels(self):
        assert [c.label for c in CATEGORY_ORDER] == ["Anti-Debug", "Anti-VM", "Anti-Sandbox"]

    @pytest.mark.parametrize(
        "text, expected",
        [
            ("ANTI_DEBUG", Category.ANTI_DEBUG),
            ("anti-vm", Category.ANTI_VM),
            (" Anti Sandbox ", Category.ANTI_SANDBOX),
            (Category.ANTI_VM, Category.ANTI_VM),
        ],
    )
    def test_category_parse(self, text, expected):
        assert Category.parse(text) is expected

    @pytest.mark.parametrize("bad", ["", "ANTI", "debug", 3, None, b"ANTI_DEBUG", ["ANTI_VM"]])
    def test_category_parse_rejects(self, bad):
        with pytest.raises(RuleError):
            Category.parse(bad)

    @pytest.mark.parametrize(
        "text, expected",
        [
            ("api_call", DetectionType.API_CALL),
            ("Instruction", DetectionType.INSTRUCTION),
            ("constant", DetectionType.CONSTANT),
            (DetectionType.STRING, DetectionType.STRING),
        ],
    )
    def test_detection_type_parse(self, text, expected):
        assert DetectionType.parse(text) is expected

    @pytest.mark.parametrize("bad", ["API", "bytes", 0, None])
    def test_detection_type_parse_rejects(self, bad):
        with pytest.raises(RuleError):
            DetectionType.parse(bad)


class TestRule:
    def test_normalises_enums_and_patterns(self):
        rule = make_rule(category=Category.ANTI_VM, detection_type="string", patterns=("VBox",))
        assert rule.category == "ANTI_VM"
        assert rule.detection_type == "STRING"
        assert rule.patterns == ["VBox"]
        assert rule.category_enum is Category.ANTI_VM
        assert rule.type_enum is DetectionType.STRING

    def test_defaults(self):
        rule = make_rule()
        assert rule.confidence == 0.7
        assert rule.severity_label == "medium"
        assert make_rule(severity=5).severity_label == "critical"
        assert SEVERITY_LABELS == {1: "info", 2: "low", 3: "medium", 4: "high", 5: "critical"}

    def test_empty_description_allowed(self):
        assert make_rule(description="").description == ""

    @pytest.mark.parametrize(
        "field_name, value",
        [
            ("id", ""),
            ("id", "Upper"),
            ("id", "-leading"),
            ("id", "a" * 65),
            ("id", "trailing\n"),
            ("id", "space id"),
            ("id", 5),
            ("name", ""),
            ("name", "   "),
            ("name", "x" * 129),
            ("name", "tab\tname"),
            ("name", None),
            ("description", 5),
            ("description", "line\nbreak"),
            ("description", "d" * 1025),
            ("category", "NOPE"),
            ("detection_type", "NOPE"),
            ("severity", 0),
            ("severity", 6),
            ("severity", True),
            ("severity", 3.0),
            ("severity", "3"),
            ("patterns", []),
            ("patterns", "IsDebuggerPresent"),
            ("patterns", None),
            ("patterns", ["x"] * 65),
            ("confidence", 0),
            ("confidence", -0.1),
            ("confidence", 1.5),
            ("confidence", float("nan")),
            ("confidence", float("inf")),
            ("confidence", True),
            ("confidence", "0.5"),
        ],
    )
    def test_invalid_fields(self, field_name, value):
        with pytest.raises(RuleError):
            make_rule(**{field_name: value})

    def test_to_dict_round_trip(self):
        rule = make_rule(patterns=[{"text": "VBox"}], detection_type="STRING", confidence=0.5)
        data = rule.to_dict()
        assert data == {
            "id": "test_rule",
            "name": "Test rule",
            "category": "ANTI_DEBUG",
            "description": "A rule used by the tests.",
            "detection_type": "STRING",
            "patterns": [{"text": "VBox"}],
            "severity": 3,
            "confidence": 0.5,
        }
        assert Rule(**data) == rule
        data["patterns"][0]["text"] = "changed"
        assert rule.patterns == [{"text": "VBox"}]


class TestDetection:
    def test_fields_and_dict(self):
        rule = make_rule()
        detection = Detection(0x401000, rule, "call to IsDebuggerPresent", 0.5, "call")
        assert detection.category == "ANTI_DEBUG"
        assert detection.severity == 3
        assert detection.detection_type == "API_CALL"
        assert detection.to_dict() == {
            "offset": 0x401000,
            "address": "0x401000",
            "rule_id": "test_rule",
            "rule_name": "Test rule",
            "category": "ANTI_DEBUG",
            "detection_type": "API_CALL",
            "severity": 3,
            "confidence": 0.5,
            "source": "call",
            "detail": "call to IsDebuggerPresent",
        }

    @pytest.mark.parametrize(
        "value, expected",
        [
            (1.5, 1.0),
            (-1, 0.0),
            (float("nan"), 0.0),
            (float("inf"), 1.0),
            (float("-inf"), 0.0),
            ("0.25", 0.25),
            (None, 0.0),
            ("bad", 0.0),
            (0.123456, 0.1235),
            (10**400, 0.0),
        ],
    )
    def test_confidence_is_clamped(self, value, expected):
        assert Detection(0, make_rule(), "x", value).confidence == expected

    @pytest.mark.parametrize("offset", [-1, MASK64 + 1, True, "0x10", 1.0, None])
    def test_invalid_offset(self, offset):
        with pytest.raises(ValueError):
            Detection(offset, make_rule(), "x", 0.5)

    def test_rule_type_checked(self):
        with pytest.raises(TypeError):
            Detection(0, "rule", "x", 0.5)

    def test_detail_and_source_coerced(self):
        detection = Detection(MASK64, make_rule(), 123, 0.5, 7)
        assert detection.detail == "123"
        assert detection.source == "7"
        assert detection.offset == MASK64


class TestInputModels:
    def test_code_region(self):
        assert CodeRegion(0x1000, bytearray(b"ab")).data == b"ab"
        region = CodeRegion(0x1000, memoryview(b"abc"))
        assert region.data == b"abc"
        assert region.end == 0x1003
        with pytest.raises(TypeError):
            CodeRegion(0, "text")
        with pytest.raises(ValueError):
            CodeRegion(-1, b"")

    def test_code_region_must_end_within_64_bits(self):
        assert CodeRegion(MASK64 - 3, b"abcd").end == MASK64 + 1  # the last byte is at 2**64 - 1
        with pytest.raises(ValueError, match="2\\*\\*64"):
            CodeRegion(MASK64 - 3, b"abcde")
        with pytest.raises(ValueError, match="2\\*\\*64"):
            CodeRegion(MASK64, b"ab")

    def test_code_region_context(self):
        region = CodeRegion(0x1000, b'ab', bytearray(b'C'), memoryview(b'NN'))
        assert (region.before, region.after, region.end) == (b'C', b'NN', 0x1002)
        assert CodeRegion(0x1000, b'ab').before == CodeRegion(0x1000, b'ab').after == b''
        assert region == CodeRegion(0x1000, b'ab')  # the context is not part of the region
        assert 'before' not in repr(region)
        with pytest.raises(TypeError):
            CodeRegion(0x1000, b'ab', 'cc')
        with pytest.raises(TypeError):
            CodeRegion(0x1000, b'ab', b'', None)
        with pytest.raises(ValueError):
            CodeRegion(1, b'ab', b'CC')  # would start below address 0
        assert CodeRegion(2, b'ab', b'CC').before == b'CC'

    def test_string_ref(self):
        ref = StringRef(1, "VBox")
        assert ref.encoding == "ascii"
        with pytest.raises(TypeError):
            StringRef(1, b"VBox")
        with pytest.raises(TypeError):
            StringRef(1, "VBox", None)
        with pytest.raises(ValueError):
            StringRef(-5, "x")

    def test_api_ref(self):
        for kind in API_REF_KINDS:
            assert ApiRef(0, "IsDebuggerPresent", kind).kind == kind
        assert ApiRef(0, "x").kind == "call"
        with pytest.raises(ValueError):
            ApiRef(0, "x", "jump")
        with pytest.raises(TypeError):
            ApiRef(0, None)

    def test_immediate_normalisation(self):
        assert Immediate(1, -1).value == MASK64
        assert Immediate(1, MASK64 + 5).value == 4
        imm = Immediate(1, 2, " FS ", True, " MOVZX ")
        assert (imm.segment, imm.memory, imm.mnemonic) == ("fs", True, "movzx")
        assert Immediate(1, 2) == Immediate(1, 2, None, False, "")
        assert len({Immediate(1, 2), Immediate(1, 2)}) == 1

    @pytest.mark.parametrize(
        "kwargs, error",
        [
            (dict(value=True), TypeError),
            (dict(value=1.0), TypeError),
            (dict(segment="xs"), ValueError),
            (dict(segment=5), TypeError),
            (dict(memory=1), TypeError),
            (dict(mnemonic=None), TypeError),
            (dict(offset=-1), ValueError),
        ],
    )
    def test_immediate_rejects(self, kwargs, error):
        args = dict(offset=0, value=1)
        args.update(kwargs)
        with pytest.raises(error):
            Immediate(**args)

    def test_snapshot_defaults_are_independent(self):
        first, second = BinarySnapshot(), BinarySnapshot()
        first.regions.append(CodeRegion(0, b"x"))
        assert second.regions == []
        assert first.instruction_filter is None


class TestHelpers:
    def test_short_repr(self):
        assert short_repr("a" * 100, 10) == "'aaaaaa..."
        assert short_repr(5) == "5"

    def test_validate_confidence(self):
        assert validate_confidence(1) == 1.0
        assert validate_confidence(0.25) == 0.25
        for bad in (0, 2, "x", None, True, math.nan):
            with pytest.raises(RuleError):
                validate_confidence(bad)

    def test_clamp_confidence(self):
        assert clamp_confidence(0.55556) == 0.5556
        assert clamp_confidence(object()) == 0.0
