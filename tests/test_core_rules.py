from __future__ import annotations

import copy
import json

import pytest

from anti_analysis.core.errors import ParseError, RuleError
from anti_analysis.core.models import Category, DetectionType, Rule
from anti_analysis.core.patterns import (
    parse_api_pattern,
    parse_constant_pattern,
    parse_instruction_pattern,
    parse_pattern,
    parse_string_pattern,
)
from anti_analysis.core.rules import (
    BUILTIN_RULES,
    MAX_RULES,
    MAX_RULES_JSON_BYTES,
    RuleSet,
    loads_rules_json,
    rule_from_dict,
    validate_rule,
)

VALID_RULE = {
    "id": "custom_vbox_guest",
    "name": "VirtualBox guest additions",
    "category": "ANTI_VM",
    "description": "Looks for the guest additions service name.",
    "detection_type": "STRING",
    "patterns": ["VBoxTray"],
    "severity": 3,
}


def document(*rules, **top):
    data = {"version": 1, "rules": list(rules)}
    data.update(top)
    return json.dumps(data)


# --------------------------------------------------------------------------
# built-in rules
# --------------------------------------------------------------------------
class TestBuiltinRules:
    def test_all_valid_and_unique(self):
        ruleset = RuleSet.builtin()
        assert len(ruleset) == len(BUILTIN_RULES) >= 30
        assert len(set(ruleset.ids())) == len(ruleset)
        for rule in BUILTIN_RULES:
            validate_rule(rule)

    def test_every_category_and_type_is_used(self):
        ruleset = RuleSet.builtin()
        for category in Category:
            assert ruleset.by_category(category)
        for detection_type in DetectionType:
            assert ruleset.by_type(detection_type)

    def test_required_api_patterns(self):
        names = {p for rule in RuleSet.builtin().by_type("API_CALL") for p in rule.patterns}
        for required in (
            "IsDebuggerPresent",
            "CheckRemoteDebuggerPresent",
            "NtQueryInformationProcess",
            "NtSetInformationThread",
            "OutputDebugStringA",
            "OutputDebugStringW",
            "GetTickCount",
            "QueryPerformanceCounter",
        ):
            assert required in names

    def test_required_instruction_patterns(self):
        texts = set()
        isolated = set()
        for rule in RuleSet.builtin().by_type("INSTRUCTION"):
            for pattern in rule.patterns:
                spec = parse_instruction_pattern(pattern)
                texts.add(spec.pattern.text)
                if spec.isolated:
                    isolated.add(spec.pattern.text)
        for required in ("0F 31", "0F A2", "CD 2D", "0F 0B", "66 BA 58 56 [0-16] (EC|ED)"):
            assert required in texts
        assert "CC" in isolated

    def test_required_constants(self):
        ruleset = RuleSet.builtin()
        specs = {rule.id: ruleset.constant_specs(rule) for rule in ruleset.by_type("CONSTANT")}
        being_debugged = specs["const_peb_being_debugged"]
        anchors = {(s.after[0].segment, s.after[0].value) for s in being_debugged}
        assert ("fs", 0x30) in anchors and ("gs", 0x60) in anchors
        assert all(s.value == 2 and s.anchor.memory for s in being_debugged)
        assert {s.value for s in specs["const_nt_global_flag"]} == {0x70}
        assert specs["const_process_debug_port"][0].value == 7
        assert specs["const_process_debug_object_handle"][0].value == 0x1E
        assert specs["const_process_debug_flags"][0].value == 0x1F
        hide = specs["const_thread_hide_from_debugger"][0]
        assert hide.value == 0x11 and "NtSetInformationThread" in hide.near_api
        assert "NtQueryInformationProcess" in specs["const_process_debug_port"][0].near_api

    def test_required_strings(self):
        texts = []
        for rule in RuleSet.builtin().by_type("STRING"):
            texts.extend(parse_string_pattern(p).text.lower() for p in rule.patterns)
        for required in ("VBox", "VMware", "QEMU", "Virtual", "Sandbox", "Sbiedll", "Wine", "Xen", "Hyper-V"):
            assert required.lower() in texts

    def test_categories_of_string_rules(self):
        ruleset = RuleSet.builtin()
        assert ruleset.get("str_sandbox").category == "ANTI_SANDBOX"
        assert ruleset.get("str_sandboxie").category == "ANTI_SANDBOX"
        assert ruleset.get("str_vmware").category == "ANTI_VM"

    def test_helpers(self):
        ruleset = RuleSet.builtin()
        assert "isdebuggerpresent" in ruleset.api_names()
        assert ruleset.near_api_names() == {
            "ntqueryinformationprocess",
            "zwqueryinformationprocess",
            "ntsetinformationthread",
            "zwsetinformationthread",
        }
        assert ruleset.near_api_names() <= ruleset.api_names()
        assert ruleset.segment_anchor_values() == {0x18, 0x30, 0x60}
        assert ruleset.max_constant_window() == 48
        empty = RuleSet()
        assert empty.max_constant_window() == 0
        assert empty.api_names() == set()

    def test_builtin_is_cached(self):
        assert RuleSet.builtin() is RuleSet.builtin()

    def test_builtin_tables_are_immutable(self):
        assert isinstance(BUILTIN_RULES, tuple)
        assert RuleSet.builtin().rules == list(BUILTIN_RULES)


# --------------------------------------------------------------------------
# rule set API
# --------------------------------------------------------------------------
class TestRuleSetApi:
    def test_access(self):
        ruleset = RuleSet.builtin()
        assert "ins_rdtsc" in ruleset
        assert "missing" not in ruleset
        assert ruleset.get("ins_rdtsc").name.startswith("RDTSC")
        assert ruleset.get("missing") is None
        assert [r.id for r in ruleset] == ruleset.ids()
        assert ruleset.rules == list(ruleset)
        assert repr(ruleset) == "RuleSet(%d rules)" % len(ruleset)
        assert list(ruleset.iter_category("anti-vm")) == ruleset.by_category(Category.ANTI_VM)
        assert list(ruleset.iter_type("string")) == ruleset.by_type(DetectionType.STRING)

    def test_by_category_rejects_unknown(self):
        with pytest.raises(RuleError):
            RuleSet.builtin().by_category("ANTI_EMULATION")
        with pytest.raises(RuleError):
            RuleSet.builtin().by_type("YARA")

    def test_filter(self):
        ruleset = RuleSet.builtin()
        high = ruleset.filter(min_severity=4)
        assert len(high) > 0 and all(r.severity >= 4 for r in high)
        vm = ruleset.filter(categories=["ANTI_VM"])
        assert {r.category for r in vm} == {"ANTI_VM"}
        strings = ruleset.filter(detection_types=["STRING"], categories=[Category.ANTI_SANDBOX])
        assert {r.id for r in strings} == {"str_sandbox", "str_sandboxie"}
        assert len(ruleset.filter()) == len(ruleset)

    def test_merged(self):
        base = RuleSet.builtin()
        replacement = Rule(**dict(base.get("ins_rdtsc").to_dict(), severity=5, name="Strict RDTSC"))
        extra = rule_from_dict(VALID_RULE)
        merged = base.merged(RuleSet([replacement, extra]))
        assert len(merged) == len(base) + 1
        assert merged.get("ins_rdtsc").severity == 5
        assert merged.ids().index("ins_rdtsc") == base.ids().index("ins_rdtsc")
        assert merged.ids()[-1] == "custom_vbox_guest"
        assert base.get("ins_rdtsc").severity == 2

    def test_duplicate_ids_rejected(self):
        rule = rule_from_dict(VALID_RULE)
        with pytest.raises(RuleError, match="duplicate rule id"):
            RuleSet([rule, rule])

    def test_invalid_members(self):
        with pytest.raises(RuleError):
            RuleSet(["not a rule"])
        with pytest.raises(RuleError):
            RuleSet(["not a rule"], validate=False)
        with pytest.raises(RuleError):
            validate_rule("not a rule")

    def test_validate_rule_reports_pattern_errors(self):
        rule = rule_from_dict(VALID_RULE)
        rule.patterns = ["VBox", ""]
        with pytest.raises(RuleError, match="pattern #1"):
            validate_rule(rule)

    def test_too_many_rules(self):
        rules = []
        for index in range(MAX_RULES + 1):
            data = dict(VALID_RULE, id="r%d" % index)
            rules.append(data)
        with pytest.raises(RuleError, match="at most"):
            RuleSet.from_dict(rules)
        with pytest.raises(RuleError, match="at most"):
            RuleSet([rule_from_dict(r) for r in rules], validate=False)

    def test_json_round_trip(self):
        builtin = RuleSet.builtin()
        reloaded = RuleSet.from_json(builtin.to_json())
        assert reloaded.to_dict() == builtin.to_dict()
        assert json.loads(builtin.to_json())["version"] == 1


# --------------------------------------------------------------------------
# loading rule files
# --------------------------------------------------------------------------
class TestLoading:
    def test_valid_document(self):
        ruleset = RuleSet.from_json(document(VALID_RULE))
        rule = ruleset.get("custom_vbox_guest")
        assert rule.detection_type == "STRING"
        assert rule.confidence == 0.7

    def test_bare_list_and_bytes(self):
        assert len(RuleSet.from_json(json.dumps([VALID_RULE]))) == 1
        assert len(RuleSet.from_json(b"\xef\xbb\xbf" + document(VALID_RULE).encode("utf-8"))) == 1
        assert len(RuleSet.from_json(bytearray(document(VALID_RULE).encode()))) == 1
        assert len(RuleSet.from_json(document())) == 0

    def test_every_pattern_form(self):
        rules = [
            dict(VALID_RULE, id="a", detection_type="API_CALL", patterns=["IsDebuggerPresent", "_Foo@4"]),
            dict(VALID_RULE, id="b", detection_type="INSTRUCTION",
                 patterns=["0F 31", {"hex": "CC", "isolated": True, "confidence": 0.3}]),
            dict(VALID_RULE, id="c", detection_type="CONSTANT",
                 patterns=[7, {"value": 2, "memory": True, "segment": "GS", "mnemonics": ["MOVZX"],
                               "after": {"value": 96}, "near_api": ["NtQueryInformationProcess"],
                               "window": 4096, "confidence": 1}]),
            dict(VALID_RULE, id="d", detection_type="STRING",
                 patterns=["VBox", {"text": "Xen", "word": True, "case_sensitive": True,
                                    "exclude": ["Xenon"], "confidence": 0.2}]),
        ]
        ruleset = RuleSet.from_json(document(*rules))
        assert ruleset.ids() == ["a", "b", "c", "d"]
        spec = parse_constant_pattern(ruleset.get("c").patterns[1])
        assert (spec.anchor.segment, spec.anchor.mnemonics, spec.after[0].value) == ("gs", ("movzx",), 96)
        assert spec.window == 4096 and spec.confidence == 1.0 and spec.has_context

    @pytest.mark.parametrize("missing", ["id", "name", "category", "description", "detection_type", "patterns", "severity"])
    def test_missing_fields(self, missing):
        rule = dict(VALID_RULE)
        del rule[missing]
        with pytest.raises(RuleError, match=missing):
            RuleSet.from_json(document(rule))

    @pytest.mark.parametrize(
        "changes, message",
        [
            ({"extra": 1}, "unknown field"),
            ({"id": 5}, "'id' must be a string"),
            ({"name": ["x"]}, "'name' must be a string"),
            ({"category": None}, "'category' must be a string"),
            ({"description": 1}, "'description'"),
            ({"detection_type": 1}, "'detection_type'"),
            ({"patterns": "VBox"}, "'patterns' must be a list"),
            ({"patterns": []}, "non-empty"),
            ({"severity": "3"}, "severity"),
            ({"severity": 9}, "severity"),
            ({"confidence": 0}, "confidence"),
            ({"category": "ANTI_EMU"}, "unknown category"),
            ({"detection_type": "YARA"}, "unknown detection type"),
            ({"id": "Bad Id"}, "invalid rule id"),
            ({"patterns": [""]}, "pattern #0"),
            ({"patterns": [5]}, "pattern #0"),
            ({"detection_type": "API_CALL", "patterns": ["Is Debugger"]}, "API pattern"),
            ({"detection_type": "INSTRUCTION", "patterns": ["0F 3"]}, "invalid hex pattern"),
            ({"detection_type": "INSTRUCTION", "patterns": [{"hex": "0F 31", "bad": 1}]}, "unknown key"),
            ({"detection_type": "INSTRUCTION", "patterns": [{"isolated": True}]}, "'hex'"),
            ({"detection_type": "INSTRUCTION", "patterns": [{"hex": 5}]}, "'hex' must be a string"),
            ({"detection_type": "INSTRUCTION", "patterns": [{"hex": "CC", "isolated": "yes"}]}, "isolated"),
            ({"detection_type": "INSTRUCTION", "patterns": [{"hex": "CC ??", "isolated": True}]}, "isolated"),
            ({"detection_type": "CONSTANT", "patterns": [{"memory": True}]}, "'value'"),
            ({"detection_type": "CONSTANT", "patterns": [{"value": -1}]}, "between"),
            ({"detection_type": "CONSTANT", "patterns": [{"value": 2 ** 64}]}, "between"),
            ({"detection_type": "CONSTANT", "patterns": [{"value": True}]}, "integer"),
            ({"detection_type": "CONSTANT", "patterns": [True]}, "object"),
            ({"detection_type": "CONSTANT", "patterns": [{"value": 1, "segment": "xs"}]}, "segment"),
            ({"detection_type": "CONSTANT", "patterns": [{"value": 1, "memory": 1}]}, "memory"),
            ({"detection_type": "CONSTANT", "patterns": [{"value": 1, "mnemonics": []}]}, "non-empty"),
            ({"detection_type": "CONSTANT", "patterns": [{"value": 1, "mnemonics": ["mov eax"]}]}, "mnemonic"),
            ({"detection_type": "CONSTANT", "patterns": [{"value": 1, "after": []}]}, "non-empty"),
            ({"detection_type": "CONSTANT", "patterns": [{"value": 1, "after": [{"value": 1}] * 5}]}, "at most"),
            ({"detection_type": "CONSTANT", "patterns": [{"value": 1, "after": {"segment": "fs"}}]}, "'value'"),
            ({"detection_type": "CONSTANT", "patterns": [{"value": 1, "after": {"value": 1, "window": 3}}]},
             "unknown key"),
            ({"detection_type": "CONSTANT", "patterns": [{"value": 1, "near_api": "NtQuery"}]}, "non-empty list"),
            ({"detection_type": "CONSTANT", "patterns": [{"value": 1, "near_api": ["bad name"]}]}, "API pattern"),
            ({"detection_type": "CONSTANT", "patterns": [{"value": 1, "window": 0}]}, "window"),
            ({"detection_type": "CONSTANT", "patterns": [{"value": 1, "window": 4097}]}, "window"),
            ({"detection_type": "CONSTANT", "patterns": [{"value": 1, "confidence": 2}]}, "confidence"),
            ({"detection_type": "CONSTANT", "patterns": [{"value": 1, "same_register": True}]}, "needs an 'after'"),
            ({"detection_type": "CONSTANT", "patterns": [{"value": 1, "after": {"value": 2}, "same_register": 1}]},
             "same_register"),
            ({"detection_type": "STRING", "patterns": [{"word": True}]}, "'text'"),
            ({"detection_type": "STRING", "patterns": [{"text": "x\ny"}]}, "printable"),
            ({"detection_type": "STRING", "patterns": [{"text": "x" * 257}]}, "printable"),
            ({"detection_type": "STRING", "patterns": [{"text": "x", "word": "no"}]}, "word"),
            ({"detection_type": "STRING", "patterns": [{"text": "x", "exclude": [""]}]}, "exclude"),
            ({"detection_type": "STRING", "patterns": [{"text": "x", "exclude": ["a"] * 17}]}, "at most"),
        ],
    )
    def test_invalid_rules(self, changes, message):
        rule = dict(VALID_RULE)
        rule.update(changes)
        with pytest.raises(RuleError, match=message):
            RuleSet.from_json(document(rule))

    @pytest.mark.parametrize(
        "text, message",
        [
            ("", "invalid JSON"),
            ("{", "invalid JSON"),
            ("[1, 2", "invalid JSON"),
            ('"rules"', "object or list"),
            ("42", "object or list"),
            ("null", "object or list"),
            ('{"rules": [], "extra": 1}', "unknown top-level"),
            ('{"version": 2, "rules": []}', "version"),
            ('{"version": "1", "rules": []}', "version"),
            ('{"version": true, "rules": []}', "version"),
            ('{"version": 1.0, "rules": []}', "version"),
            ('{"version": 1}', "missing top-level key"),
            ('{"rules": {}}', "must be a list"),
            ('{"rules": [1]}', "expected an object"),
            ('{"rules": [], "rules": []}', "duplicate JSON key"),
            ('{"rules": [NaN]}', "invalid JSON constant"),
            ('{"rules": [Infinity]}', "invalid JSON constant"),
            ("[" * 100000 + "]" * 100000, "invalid JSON"),
            ('{"rules": [{"id": ' + "9" * 5000 + "}]}", "invalid JSON"),
        ],
    )
    def test_invalid_documents(self, text, message):
        with pytest.raises(RuleError, match=message):
            RuleSet.from_json(text)

    def test_size_and_encoding_limits(self):
        with pytest.raises(RuleError, match="larger than"):
            RuleSet.from_json(" " * (MAX_RULES_JSON_BYTES + 1))
        with pytest.raises(RuleError, match="larger than"):
            RuleSet.from_json(b" " * (MAX_RULES_JSON_BYTES + 1))
        with pytest.raises(RuleError, match="UTF-8"):
            RuleSet.from_json(b'{"rules": ["\xff"]}')
        with pytest.raises(RuleError, match="str or bytes"):
            loads_rules_json(None)

    def test_duplicate_ids_in_file(self):
        with pytest.raises(RuleError, match="duplicate rule id"):
            RuleSet.from_json(document(VALID_RULE, VALID_RULE))

    @pytest.mark.parametrize("value", [10 ** 400, -(10 ** 400)])
    def test_integer_confidence_too_large_for_a_float(self, value):
        """json.loads accepts a 401-digit integer; float() of it raises OverflowError, which must not leak."""
        with pytest.raises(RuleError, match="rule confidence must be in the range"):
            RuleSet.from_json(document(dict(VALID_RULE, confidence=value)))

    @pytest.mark.parametrize(
        "detection_type, pattern",
        [
            ("INSTRUCTION", {"hex": "0F 31", "confidence": 10 ** 400}),
            ("CONSTANT", {"value": 7, "confidence": 10 ** 400}),
            ("STRING", {"text": "VBox", "confidence": 10 ** 400}),
        ],
    )
    def test_huge_pattern_confidence_is_a_rule_error(self, detection_type, pattern):
        rule = dict(VALID_RULE, detection_type=detection_type, patterns=[pattern])
        with pytest.raises(RuleError, match="pattern confidence must be in the range"):
            RuleSet.from_json(document(rule))

    def test_from_dict_rejects_other_types(self):
        with pytest.raises(RuleError):
            RuleSet.from_dict("rules")

    def test_errors_carry_rule_context(self):
        bad = dict(VALID_RULE, severity=0)
        with pytest.raises(RuleError) as info:
            RuleSet.from_json(document(VALID_RULE | {"id": "first"}, bad))
        assert "rule #1" in str(info.value) and "custom_vbox_guest" in str(info.value)

    def test_input_is_not_mutated(self):
        rule = dict(VALID_RULE, patterns=[{"text": "VBoxTray"}])
        snapshot = copy.deepcopy(rule)
        RuleSet.from_dict([rule])
        assert rule == snapshot


# --------------------------------------------------------------------------
# pattern parsers
# --------------------------------------------------------------------------
class TestPatternParsers:
    def test_api(self):
        assert parse_api_pattern("IsDebuggerPresent") == "IsDebuggerPresent"
        for bad in ("", "a b", "1abc", None, "x" * 129, "Is\nDebugger"):
            with pytest.raises(RuleError):
                parse_api_pattern(bad)

    def test_instruction(self):
        spec = parse_instruction_pattern({"hex": "cc", "isolated": True, "confidence": 0.25})
        assert (spec.pattern.text, spec.isolated, spec.confidence) == ("CC", True, 0.25)
        assert parse_instruction_pattern("0F 31").confidence is None
        with pytest.raises(RuleError):
            parse_instruction_pattern(["0F 31"])

    def test_constant_shorthand(self):
        spec = parse_constant_pattern(0x30)
        assert spec.value == 0x30 and not spec.has_context and spec.window == 64
        with pytest.raises(RuleError):
            parse_constant_pattern(-1)

    def test_string(self):
        spec = parse_string_pattern({"text": "VBox", "exclude": ["VBoxTray"]})
        assert spec.needle == "vbox" and spec.exclude == ("vboxtray",)
        assert parse_string_pattern({"text": "VBox", "case_sensitive": True}).needle == "VBox"

    def test_dispatch(self):
        assert parse_pattern("api_call", "IsDebuggerPresent") == "IsDebuggerPresent"
        assert parse_pattern(DetectionType.CONSTANT, 7).value == 7
        with pytest.raises(RuleError):
            parse_pattern("YARA", "x")

    def test_errors_are_parse_errors(self):
        with pytest.raises(ParseError):
            parse_pattern("INSTRUCTION", "nope")
