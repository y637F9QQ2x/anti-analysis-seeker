from __future__ import annotations

import json

import pytest

from anti_analysis import __version__
from anti_analysis.core.models import Detection, Rule
from anti_analysis.core.reporter import (
    DEFAULT_TITLE,
    REPORT_FORMAT,
    md_escape,
    sort_detections,
    summarize,
    to_json,
    to_markdown,
)


def rule(rule_id, name, category, detection_type, severity, confidence=0.7):
    patterns = {"API_CALL": ["IsDebuggerPresent"], "INSTRUCTION": ["0F 31"], "STRING": ["Sbiedll"]}[detection_type]
    return Rule(
        id=rule_id,
        name=name,
        category=category,
        description="golden test rule",
        detection_type=detection_type,
        patterns=patterns,
        severity=severity,
        confidence=confidence,
    )


AD_HIGH = rule("ad_high", "Debugger check", "ANTI_DEBUG", "API_CALL", 4, 0.9)
AD_LOW = rule("ad_low", "Timing", "ANTI_DEBUG", "INSTRUCTION", 2, 0.4)
VM_MAGIC = rule("vm_magic", "VMware | magic", "ANTI_VM", "INSTRUCTION", 5, 0.95)
SB_STR = rule("sb_str", "Sandboxie_string", "ANTI_SANDBOX", "STRING", 3)


def golden_detections():
    return [
        Detection(0x401020, AD_LOW, "bytes 0F 31 match 0F 31", 0.4, "bytes"),
        Detection(0x401000, AD_HIGH, "call to IsDebuggerPresent", 0.9, "call"),
        Detection(0x401010, AD_LOW, "bytes 0F 31 match 0F 31", 0.4, "bytes"),
        Detection(0x401100, VM_MAGIC, "bytes B8 68 58 4D 56 match (B8|B9) 68 58 4D 56", 0.95, "bytes"),
        Detection(0x403000, SB_STR, 'string "C:\\x\\SbieDll.dll" contains "Sbiedll" <b>', 0.66, "string"),
    ]


GOLDEN_MARKDOWN = r"""# Golden Report

**Total detections:** 5

| Category | Detections |
|---|---:|
| Anti-Debug | 3 |
| Anti-VM | 1 |
| Anti-Sandbox | 1 |

**Notes:**

- Scanned \*everything\*

## Anti-Debug (3)

| Address | Severity | Confidence | Rule | Type | Detail |
|---|---|---|---|---|---|
| `0x401000` | 4 (high) | 0.90 | Debugger check (`ad_high`) | API_CALL | call to IsDebuggerPresent |
| `0x401010` | 2 (low) | 0.40 | Timing (`ad_low`) | INSTRUCTION | bytes 0F 31 match 0F 31 |
| `0x401020` | 2 (low) | 0.40 | Timing (`ad_low`) | INSTRUCTION | bytes 0F 31 match 0F 31 |

## Anti-VM (1)

| Address | Severity | Confidence | Rule | Type | Detail |
|---|---|---|---|---|---|
| `0x401100` | 5 (critical) | 0.95 | VMware \| magic (`vm_magic`) | INSTRUCTION | bytes B8 68 58 4D 56 match (B8\|B9) 68 58 4D 56 |

## Anti-Sandbox (1)

| Address | Severity | Confidence | Rule | Type | Detail |
|---|---|---|---|---|---|
| `0x403000` | 3 (medium) | 0.66 | Sandboxie\_string (`sb_str`) | STRING | string "C:\\x\\SbieDll.dll" contains "Sbiedll" &lt;b&gt; |
"""

EMPTY_MARKDOWN = """# Anti-Analysis Seeker Report

**Total detections:** 0

| Category | Detections |
|---|---:|
| Anti-Debug | 0 |
| Anti-VM | 0 |
| Anti-Sandbox | 0 |

No anti-analysis indicators were detected.
"""


def test_markdown_golden():
    assert to_markdown(golden_detections(), title="Golden Report", notes=["Scanned *everything*"]) == GOLDEN_MARKDOWN


def test_markdown_empty():
    assert to_markdown([]) == EMPTY_MARKDOWN
    assert DEFAULT_TITLE == "Anti-Analysis Seeker Report"


def test_markdown_omits_empty_categories_and_escapes_title():
    text = to_markdown([golden_detections()[3]], title="A|B <x>")
    assert text.startswith("# A\\|B &lt;x&gt;\n")
    assert "## Anti-VM (1)" in text
    assert "## Anti-Debug" not in text and "## Anti-Sandbox" not in text


def test_markdown_is_deterministic_regardless_of_input_order():
    detections = golden_detections()
    assert to_markdown(detections) == to_markdown(list(reversed(detections)))


def test_sort_and_summary():
    ordered = sort_detections(golden_detections())
    assert [(d.rule.id, d.offset) for d in ordered] == [
        ("vm_magic", 0x401100),
        ("ad_high", 0x401000),
        ("sb_str", 0x403000),
        ("ad_low", 0x401010),
        ("ad_low", 0x401020),
    ]
    assert summarize(golden_detections()) == {"ANTI_DEBUG": 3, "ANTI_VM": 1, "ANTI_SANDBOX": 1}
    assert summarize([]) == {"ANTI_DEBUG": 0, "ANTI_VM": 0, "ANTI_SANDBOX": 0}


@pytest.mark.parametrize(
    "raw, escaped",
    [
        ("plain text 0x401000", "plain text 0x401000"),
        ("a|b", "a\\|b"),
        ("`code`", "\\`code\\`"),
        ("*bold* _it_ ~s~", "\\*bold\\* \\_it\\_ \\~s\\~"),
        ("[link](x)", "\\[link\\](x)"),
        ("back\\slash", "back\\\\slash"),
        ("<script>&", "&lt;script&gt;&amp;"),
        ("two\nlines\r\tend", "two lines  end"),
        ("nul\x00bell\x07", "nul\\\\x00bell\\\\x07"),
        ("zero\u200bwidth", "zero\\\\u200bwidth"),
        ("tag\U000e0001end", "tag\\\\U000e0001end"),  # above U+FFFF: all bits are kept
        (42, "42"),
    ],
)
def test_md_escape(raw, escaped):
    assert md_escape(raw) == escaped


GOLDEN_JSON = """{
  "format": "anti-analysis-seeker/1",
  "tool_version": "%s",
  "detection_count": 1,
  "summary": {
    "ANTI_DEBUG": 1,
    "ANTI_VM": 0,
    "ANTI_SANDBOX": 0
  },
  "notes": [
    "n\\u00e9"
  ],
  "detections": [
    {
      "offset": 4198400,
      "address": "0x401000",
      "rule_id": "ad_high",
      "rule_name": "Debugger check",
      "category": "ANTI_DEBUG",
      "detection_type": "API_CALL",
      "severity": 4,
      "confidence": 0.9,
      "source": "call",
      "detail": "call to IsDebuggerPresent"
    }
  ]
}
""" % __version__


def test_json_golden():
    assert to_json([golden_detections()[1]], notes=["n\u00e9"]) == GOLDEN_JSON


def test_json_structure():
    payload = json.loads(to_json(golden_detections()))
    assert payload["format"] == REPORT_FORMAT
    assert payload["tool_version"] == __version__
    assert payload["detection_count"] == 5
    assert payload["summary"] == {"ANTI_DEBUG": 3, "ANTI_VM": 1, "ANTI_SANDBOX": 1}
    assert payload["notes"] == []
    assert [d["offset"] for d in payload["detections"]] == [0x401000, 0x401010, 0x401020, 0x401100, 0x403000]
    first = payload["detections"][0]
    assert set(first) == {
        "offset", "address", "rule_id", "rule_name", "category", "detection_type",
        "severity", "confidence", "source", "detail",
    }
    assert to_json(golden_detections()) == to_json(list(reversed(golden_detections())))
    assert to_json([]).endswith("}\n")
    assert json.loads(to_json([]))["detections"] == []
