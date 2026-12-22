"""Report generation: Markdown (grouped by category) and JSON."""

from __future__ import annotations

import json
from types import MappingProxyType
from typing import Dict, Iterable, List, Sequence

from .. import __version__
from .models import CATEGORY_ORDER, SEVERITY_LABELS, Detection

REPORT_FORMAT = "anti-analysis-seeker/1"
DEFAULT_TITLE = "Anti-Analysis Seeker Report"

_BACKSLASH_ESCAPED = frozenset("\\`*_[]|~")
_HTML_ESCAPES = MappingProxyType({"&": "&amp;", "<": "&lt;", ">": "&gt;"})


def md_escape(text: object) -> str:
    """Escape ``text`` for use inside a Markdown table cell or list item.

    Markdown control characters are backslash-escaped, ``& < >`` become HTML
    entities (Binary Ninja renders reports as HTML), line breaks become spaces
    and other non-printable characters are shown as ``\\xNN``.
    """
    out: List[str] = []
    for char in str(text):
        if char in "\r\n\t":
            out.append(" ")
        elif char in _HTML_ESCAPES:
            out.append(_HTML_ESCAPES[char])
        elif char in _BACKSLASH_ESCAPED:
            out.append("\\" + char)
        elif not char.isprintable():
            code = ord(char)
            if code < 0x100:
                out.append("\\\\x%02x" % code)
            elif code < 0x10000:
                out.append("\\\\u%04x" % code)
            else:
                out.append("\\\\U%08x" % code)
        else:
            out.append(char)
    return "".join(out)


def sort_detections(detections: Iterable[Detection]) -> List[Detection]:
    """Order by severity (highest first), then address, then rule id."""
    return sorted(detections, key=lambda d: (-d.rule.severity, d.offset, d.rule.id))


def summarize(detections: Iterable[Detection]) -> Dict[str, int]:
    """Number of detections per category value (every category present)."""
    counts = {category.value: 0 for category in CATEGORY_ORDER}
    for detection in detections:
        counts[detection.rule.category] = counts.get(detection.rule.category, 0) + 1
    return counts


def to_markdown(
    detections: Sequence[Detection],
    title: str = DEFAULT_TITLE,
    notes: Sequence[str] = (),
) -> str:
    """Render detections as Markdown, grouped by category and sorted by severity."""
    items = list(detections)
    counts = summarize(items)
    lines: List[str] = ["# " + md_escape(title), ""]
    lines.append("**Total detections:** %d" % len(items))
    lines.append("")
    lines.append("| Category | Detections |")
    lines.append("|---|---:|")
    for category in CATEGORY_ORDER:
        lines.append("| %s | %d |" % (category.label, counts[category.value]))
    lines.append("")
    if notes:
        lines.append("**Notes:**")
        lines.append("")
        for note in notes:
            lines.append("- " + md_escape(note))
        lines.append("")
    if not items:
        lines.append("No anti-analysis indicators were detected.")
        return "\n".join(lines) + "\n"
    for category in CATEGORY_ORDER:
        group = [d for d in items if d.rule.category == category.value]
        if not group:
            continue
        lines.append("## %s (%d)" % (category.label, len(group)))
        lines.append("")
        lines.append("| Address | Severity | Confidence | Rule | Type | Detail |")
        lines.append("|---|---|---|---|---|---|")
        for detection in sort_detections(group):
            rule = detection.rule
            lines.append(
                "| `%#x` | %d (%s) | %.2f | %s (`%s`) | %s | %s |"
                % (
                    detection.offset,
                    rule.severity,
                    SEVERITY_LABELS[rule.severity],
                    detection.confidence,
                    md_escape(rule.name),
                    rule.id,
                    rule.detection_type,
                    md_escape(detection.detail),
                )
            )
        lines.append("")
    return "\n".join(lines).rstrip("\n") + "\n"


def to_json(detections: Sequence[Detection], notes: Sequence[str] = ()) -> str:
    """Render detections as a JSON document (ordered by address, then rule id)."""
    items = sorted(detections, key=lambda d: (d.offset, d.rule.id))
    payload = {
        "format": REPORT_FORMAT,
        "tool_version": __version__,
        "detection_count": len(items),
        "summary": summarize(items),
        "notes": [str(note) for note in notes],
        "detections": [detection.to_dict() for detection in items],
    }
    return json.dumps(payload, indent=2, ensure_ascii=True) + "\n"


__all__ = ["DEFAULT_TITLE", "REPORT_FORMAT", "md_escape", "sort_detections", "summarize", "to_json", "to_markdown"]
