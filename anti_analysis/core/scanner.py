"""Scan orchestration: run every matcher over a :class:`BinarySnapshot`."""

from __future__ import annotations

from dataclasses import dataclass, field
from typing import Any, Callable, Dict, FrozenSet, Iterable, List, Optional

from .errors import ScanCancelled
from .matchers import (
    ApiNameMatcher,
    BytePatternMatcher,
    ConstantMatcher,
    StringArtifactMatcher,
    api_refs_from_strings,
    extract_strings,
)
from .models import (
    SEVERITY_MAX,
    SEVERITY_MIN,
    BinarySnapshot,
    Category,
    CodeRegion,
    Detection,
    DetectionType,
    short_repr,
)
from .rules import RuleSet

DEFAULT_MAX_PER_RULE = 200
DEFAULT_MAX_DETECTIONS = 5000
HARD_MAX_DETECTIONS = 1_000_000

ProgressCallback = Callable[[str], None]
CancelCallback = Callable[[], bool]


@dataclass
class ScanOptions:
    """Filters and limits applied by :func:`scan`."""

    min_severity: int = SEVERITY_MIN
    min_confidence: float = 0.0
    categories: Optional[FrozenSet[str]] = None
    max_per_rule: int = DEFAULT_MAX_PER_RULE
    max_detections: int = DEFAULT_MAX_DETECTIONS

    def __post_init__(self) -> None:
        if (
            isinstance(self.min_severity, bool)
            or not isinstance(self.min_severity, int)
            or not SEVERITY_MIN <= self.min_severity <= SEVERITY_MAX
        ):
            raise ValueError("min_severity must be an integer from 1 to 5")
        if isinstance(self.min_confidence, bool) or not isinstance(self.min_confidence, (int, float)):
            raise ValueError("min_confidence must be a number")
        if not 0.0 <= float(self.min_confidence) <= 1.0:
            raise ValueError("min_confidence must be between 0 and 1")
        self.min_confidence = float(self.min_confidence)
        if self.categories is not None:
            self.categories = frozenset(Category.parse(c).value for c in self.categories)
        for name in ("max_per_rule", "max_detections"):
            value = getattr(self, name)
            if isinstance(value, bool) or not isinstance(value, int) or not 1 <= value <= HARD_MAX_DETECTIONS:
                raise ValueError(name + " must be an integer from 1 to %d, got %s" % (HARD_MAX_DETECTIONS, short_repr(value)))


@dataclass
class ScanResult:
    """Detections plus bookkeeping about what was scanned and what was dropped."""

    detections: List[Detection] = field(default_factory=list)
    truncated: Dict[str, int] = field(default_factory=dict)
    stats: Dict[str, int] = field(default_factory=dict)
    notes: List[str] = field(default_factory=list)

    @property
    def dropped(self) -> int:
        return sum(self.truncated.values())

    def counts_by_category(self) -> Dict[str, int]:
        counts = {category.value: 0 for category in Category}
        for detection in self.detections:
            counts[detection.rule.category] += 1
        return counts


def _check(cancelled: Optional[CancelCallback]) -> None:
    if cancelled is not None and cancelled():
        raise ScanCancelled("scan cancelled")


def _report(progress: Optional[ProgressCallback], text: str) -> None:
    if progress is not None:
        progress(text)


def finalize(detections: Iterable[Detection], options: ScanOptions) -> ScanResult:
    """Filter by confidence, de-duplicate, order by address and apply the limits."""
    best: Dict[Any, Detection] = {}
    for detection in detections:
        if detection.confidence + 1e-9 < options.min_confidence:
            continue
        key = (detection.rule.id, detection.offset)
        current = best.get(key)
        if current is None or detection.confidence > current.confidence:
            best[key] = detection
    ordered = sorted(best.values(), key=lambda d: (d.offset, d.rule.id))
    truncated: Dict[str, int] = {}
    per_rule: Dict[str, int] = {}
    kept: List[Detection] = []
    for detection in ordered:
        rule_id = detection.rule.id
        per_rule[rule_id] = per_rule.get(rule_id, 0) + 1
        if per_rule[rule_id] > options.max_per_rule:
            truncated[rule_id] = truncated.get(rule_id, 0) + 1
            continue
        kept.append(detection)
    if len(kept) > options.max_detections:
        ranked = sorted(kept, key=lambda d: (-d.rule.severity, -d.confidence, d.offset, d.rule.id))
        survivors = {id(d) for d in ranked[: options.max_detections]}
        for detection in kept:
            if id(detection) not in survivors:
                truncated[detection.rule.id] = truncated.get(detection.rule.id, 0) + 1
        kept = [d for d in kept if id(d) in survivors]
    return ScanResult(detections=kept, truncated=truncated)


def scan(
    snapshot: BinarySnapshot,
    ruleset: Optional[RuleSet] = None,
    options: Optional[ScanOptions] = None,
    progress: Optional[ProgressCallback] = None,
    cancelled: Optional[CancelCallback] = None,
) -> ScanResult:
    """Run all matchers over ``snapshot`` and return the filtered detections.

    ``result.notes`` names every byte-pattern cap that left matches unexamined
    or unreported (see :meth:`BytePatternMatcher.scan`), every constant rule
    whose anchor search ran out of budget (see :meth:`ConstantMatcher.match`)
    and strings searched only in part (see
    :meth:`StringArtifactMatcher.match_strings`).
    """
    rules = RuleSet.builtin() if ruleset is None else ruleset
    opts = ScanOptions() if options is None else options
    active = rules.filter(categories=opts.categories, min_severity=opts.min_severity)
    raw: List[Detection] = []
    notes: List[str] = []

    _check(cancelled)
    _report(progress, "matching byte patterns")
    byte_matcher = BytePatternMatcher(active.by_type(DetectionType.INSTRUCTION))
    if byte_matcher.rules:
        for region in snapshot.regions:
            raw.extend(
                byte_matcher.scan(
                    region.data,
                    region.start,
                    snapshot.instruction_filter,
                    notes,
                    cancelled,
                    region.before,
                    region.after,
                )
            )
            _check(cancelled)

    _report(progress, "matching API references")
    raw.extend(ApiNameMatcher(active.by_type(DetectionType.API_CALL)).match(snapshot.api_refs, cancelled))
    _check(cancelled)

    _report(progress, "matching constants")
    raw.extend(
        ConstantMatcher(active.by_type(DetectionType.CONSTANT)).match(
            snapshot.immediates, snapshot.api_refs, cancelled, notes
        )
    )
    _check(cancelled)

    _report(progress, "matching strings")
    raw.extend(
        StringArtifactMatcher(active.by_type(DetectionType.STRING)).match_strings(snapshot.strings, cancelled, notes)
    )
    _check(cancelled)

    result = finalize(raw, opts)
    result.notes = notes
    result.stats = {
        "rules": len(active),
        "regions": len(snapshot.regions),
        "bytes": sum(len(region.data) for region in snapshot.regions),
        "strings": len(snapshot.strings),
        "api_refs": len(snapshot.api_refs),
        "immediates": len(snapshot.immediates),
        "raw_detections": len(raw),
    }
    return result


def scan_buffer(
    data: object,
    base: int = 0,
    ruleset: Optional[RuleSet] = None,
    options: Optional[ScanOptions] = None,
    min_string_length: int = 4,
) -> ScanResult:
    """Scan a raw byte buffer (no disassembly available).

    Byte patterns are matched anywhere in the buffer, strings are extracted
    (ASCII and UTF-16LE) and identifier-like strings are matched as API names.
    CONSTANT rules need instruction operands and therefore never match here.
    ``result.notes`` also names the strings the extraction caps dropped or cut
    (see :func:`extract_strings`).
    """
    if not isinstance(data, (bytes, bytearray, memoryview)):
        raise TypeError("data must be bytes, bytearray or memoryview")
    region = CodeRegion(base, bytes(data))
    string_notes: List[str] = []
    strings = extract_strings(region.data, region.start, min_string_length, notes=string_notes)
    snapshot = BinarySnapshot(
        regions=[region],
        strings=strings,
        api_refs=api_refs_from_strings(strings),
        immediates=[],
    )
    result = scan(snapshot, ruleset, options)
    result.notes = string_notes + result.notes
    return result
