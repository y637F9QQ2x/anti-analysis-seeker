"""Data model shared by the rule engine, the matchers and the reporter."""

from __future__ import annotations

import copy
import math
import re
from dataclasses import dataclass, field
from enum import Enum
from types import MappingProxyType
from typing import Any, Callable, Dict, List, Mapping, Optional

from .errors import RuleError

MASK64 = (1 << 64) - 1

SEVERITY_MIN = 1
SEVERITY_MAX = 5
SEVERITY_LABELS: Mapping[int, str] = MappingProxyType({1: "info", 2: "low", 3: "medium", 4: "high", 5: "critical"})

DEFAULT_CONFIDENCE = 0.7
MAX_RULE_NAME = 128
MAX_RULE_DESCRIPTION = 1024
MAX_PATTERNS_PER_RULE = 64

API_REF_KINDS = ("call", "import", "symbol", "string")
SEGMENT_REGISTERS = ("cs", "ds", "es", "fs", "gs", "ss")

_RULE_ID_RE = re.compile(r"[a-z0-9][a-z0-9_.\-]{0,63}")


def short_repr(value: Any, limit: int = 60) -> str:
    """Return ``repr(value)`` cut to ``limit`` characters (for error messages)."""
    try:
        text = repr(value)
    except Exception:  # pragma: no cover - defensive, repr() of builtins never fails
        text = "<unrepresentable>"
    if len(text) > limit:
        text = text[: max(0, limit - 3)] + "..."
    return text


def _enum_key(value: str) -> str:
    return value.strip().upper().replace("-", "_").replace(" ", "_")


class Category(Enum):
    """Kind of analysis environment a check is aimed at."""

    ANTI_DEBUG = "ANTI_DEBUG"
    ANTI_VM = "ANTI_VM"
    ANTI_SANDBOX = "ANTI_SANDBOX"

    @property
    def label(self) -> str:
        """Human readable name, e.g. ``Anti-Debug``."""
        return _CATEGORY_LABELS[self.value]

    @classmethod
    def parse(cls, value: Any) -> "Category":
        """Accept a member, its value or a lenient spelling such as ``anti-debug``."""
        if isinstance(value, cls):
            return value
        if isinstance(value, str):
            key = _enum_key(value)
            for member in cls:
                if member.value == key:
                    return member
        raise RuleError("unknown category " + short_repr(value))


_CATEGORY_LABELS: Mapping[str, str] = MappingProxyType({
    "ANTI_DEBUG": "Anti-Debug",
    "ANTI_VM": "Anti-VM",
    "ANTI_SANDBOX": "Anti-Sandbox",
})

CATEGORY_ORDER = (Category.ANTI_DEBUG, Category.ANTI_VM, Category.ANTI_SANDBOX)


class DetectionType(Enum):
    """How a rule finds its evidence."""

    API_CALL = "API_CALL"
    INSTRUCTION = "INSTRUCTION"
    CONSTANT = "CONSTANT"
    STRING = "STRING"

    @classmethod
    def parse(cls, value: Any) -> "DetectionType":
        if isinstance(value, cls):
            return value
        if isinstance(value, str):
            key = _enum_key(value)
            for member in cls:
                if member.value == key:
                    return member
        raise RuleError("unknown detection type " + short_repr(value))


def validate_confidence(value: Any, what: str = "confidence") -> float:
    """Validate a confidence given in a rule or pattern: a finite number in (0, 1]."""
    if isinstance(value, bool) or not isinstance(value, (int, float)):
        raise RuleError(what + " must be a number, got " + short_repr(value))
    try:
        number = float(value)
    except OverflowError:  # an integer too large for a float, e.g. 10**400 from a JSON file
        raise RuleError(what + " must be in the range (0, 1], got " + short_repr(value)) from None
    if not math.isfinite(number) or not 0.0 < number <= 1.0:
        raise RuleError(what + " must be in the range (0, 1], got " + short_repr(value))
    return number


def clamp_confidence(value: Any) -> float:
    """Coerce a computed confidence into [0, 1] (NaN and garbage become 0)."""
    try:
        number = float(value)
    except (TypeError, ValueError, OverflowError):
        return 0.0
    if math.isnan(number):
        return 0.0
    return round(min(1.0, max(0.0, number)), 4)


def _check_offset(value: Any, what: str) -> None:
    if isinstance(value, bool) or not isinstance(value, int) or not 0 <= value <= MASK64:
        raise ValueError(what + " must be an integer in [0, 2**64), got " + short_repr(value))


@dataclass
class Rule:
    """A detection rule.

    ``category`` and ``detection_type`` are stored as the string values of
    :class:`Category` and :class:`DetectionType`; enum members and lenient
    spellings are normalised on construction.  ``patterns`` holds the raw
    pattern objects whose format depends on ``detection_type`` (see
    :mod:`.patterns`).  Construction raises :class:`RuleError` for invalid
    field values; pattern contents are validated by :mod:`.rules`.
    """

    id: str
    name: str
    category: str
    description: str
    detection_type: str
    patterns: list
    severity: int
    confidence: float = DEFAULT_CONFIDENCE

    def __post_init__(self) -> None:
        if not isinstance(self.id, str) or _RULE_ID_RE.fullmatch(self.id) is None:
            raise RuleError(
                "invalid rule id " + short_repr(self.id)
                + " (1-64 characters of a-z, 0-9, '_', '.', '-', starting with a letter or digit)"
            )
        if (
            not isinstance(self.name, str)
            or not self.name.strip()
            or len(self.name) > MAX_RULE_NAME
            or not self.name.isprintable()
        ):
            raise RuleError("rule name must be a printable string of 1-128 characters")
        if (
            not isinstance(self.description, str)
            or len(self.description) > MAX_RULE_DESCRIPTION
            or not self.description.isprintable()
        ):
            raise RuleError("rule description must be a printable string of at most 1024 characters")
        self.category = Category.parse(self.category).value
        self.detection_type = DetectionType.parse(self.detection_type).value
        if (
            isinstance(self.severity, bool)
            or not isinstance(self.severity, int)
            or not SEVERITY_MIN <= self.severity <= SEVERITY_MAX
        ):
            raise RuleError("rule severity must be an integer from 1 to 5, got " + short_repr(self.severity))
        self.confidence = validate_confidence(self.confidence, "rule confidence")
        if isinstance(self.patterns, tuple):
            self.patterns = list(self.patterns)
        if not isinstance(self.patterns, list) or not self.patterns:
            raise RuleError("rule patterns must be a non-empty list")
        if len(self.patterns) > MAX_PATTERNS_PER_RULE:
            raise RuleError("a rule may have at most " + str(MAX_PATTERNS_PER_RULE) + " patterns")

    @property
    def category_enum(self) -> Category:
        return Category(self.category)

    @property
    def type_enum(self) -> DetectionType:
        return DetectionType(self.detection_type)

    @property
    def severity_label(self) -> str:
        return SEVERITY_LABELS[self.severity]

    def to_dict(self) -> Dict[str, Any]:
        return {
            "id": self.id,
            "name": self.name,
            "category": self.category,
            "description": self.description,
            "detection_type": self.detection_type,
            "patterns": copy.deepcopy(self.patterns),
            "severity": self.severity,
            "confidence": self.confidence,
        }


@dataclass
class Detection:
    """One piece of evidence: ``rule`` matched at virtual address ``offset``."""

    offset: int
    rule: Rule
    detail: str
    confidence: float
    source: str = ""

    def __post_init__(self) -> None:
        _check_offset(self.offset, "detection offset")
        if not isinstance(self.rule, Rule):
            raise TypeError("detection rule must be a Rule instance")
        self.detail = str(self.detail)
        self.confidence = clamp_confidence(self.confidence)
        self.source = str(self.source)

    @property
    def category(self) -> str:
        return self.rule.category

    @property
    def severity(self) -> int:
        return self.rule.severity

    @property
    def detection_type(self) -> str:
        return self.rule.detection_type

    def to_dict(self) -> Dict[str, Any]:
        return {
            "offset": self.offset,
            "address": "0x%x" % self.offset,
            "rule_id": self.rule.id,
            "rule_name": self.rule.name,
            "category": self.rule.category,
            "detection_type": self.rule.detection_type,
            "severity": self.rule.severity,
            "confidence": self.confidence,
            "source": self.source,
            "detail": self.detail,
        }


@dataclass(frozen=True)
class CodeRegion:
    """A contiguous block of bytes (normally executable code) at ``start``.

    ``before`` and ``after`` optionally hold the bytes directly in front of and
    behind the region.  They are not part of it and are never scanned; they let
    an isolated byte pattern judge a byte at the region's edge by its real
    neighbours.
    """

    start: int
    data: bytes
    before: bytes = field(default=b"", compare=False, repr=False)
    after: bytes = field(default=b"", compare=False, repr=False)

    def __post_init__(self) -> None:
        _check_offset(self.start, "region start")
        for name in ("data", "before", "after"):
            value = getattr(self, name)
            if isinstance(value, (bytearray, memoryview)):
                object.__setattr__(self, name, bytes(value))
            elif not isinstance(value, bytes):
                raise TypeError("region %s must be bytes-like" % name)
        if len(self.before) > self.start:
            raise ValueError("region context starts below address 0")
        if self.start + len(self.data) > MASK64 + 1:
            raise ValueError("region end must not exceed 2**64")

    @property
    def end(self) -> int:
        return self.start + len(self.data)


@dataclass(frozen=True)
class StringRef:
    """A string found in the binary at ``offset``."""

    offset: int
    value: str
    encoding: str = "ascii"

    def __post_init__(self) -> None:
        _check_offset(self.offset, "string offset")
        if not isinstance(self.value, str):
            raise TypeError("string value must be str")
        if not isinstance(self.encoding, str):
            raise TypeError("string encoding must be str")


@dataclass(frozen=True)
class ApiRef:
    """A reference to an API name.

    ``kind`` is one of ``call`` (an instruction referencing the API, normally a
    call site), ``import`` (an import table entry), ``symbol`` (a function
    symbol carrying the name) or ``string`` (a string literal equal to the
    name, e.g. passed to ``GetProcAddress``).
    """

    offset: int
    name: str
    kind: str = "call"

    def __post_init__(self) -> None:
        _check_offset(self.offset, "API reference offset")
        if not isinstance(self.name, str):
            raise TypeError("API name must be str")
        if self.kind not in API_REF_KINDS:
            raise ValueError("API reference kind must be one of " + ", ".join(API_REF_KINDS))


def _build_register_families() -> Dict[str, str]:
    families: Dict[str, str] = {}
    for family, names in (
        ("rax", ("al", "ah", "ax", "eax", "rax")),
        ("rbx", ("bl", "bh", "bx", "ebx", "rbx")),
        ("rcx", ("cl", "ch", "cx", "ecx", "rcx")),
        ("rdx", ("dl", "dh", "dx", "edx", "rdx")),
        ("rsi", ("sil", "si", "esi", "rsi")),
        ("rdi", ("dil", "di", "edi", "rdi")),
        ("rbp", ("bpl", "bp", "ebp", "rbp")),
        ("rsp", ("spl", "sp", "esp", "rsp")),
    ):
        for name in names:
            families[name] = family
    for number in range(8, 16):
        for suffix in ("", "d", "w", "b"):
            families["r%d%s" % (number, suffix)] = "r%d" % number
    return families


_REGISTER_FAMILIES: Mapping[str, str] = MappingProxyType(_build_register_families())


def register_family(name: Optional[str]) -> Optional[str]:
    """Canonical name of an x86 general purpose register (``eax``/``al`` -> ``rax``).

    Other register names are returned lower-cased; ``None``/empty stay ``None``.
    """
    if name is None:
        return None
    if not isinstance(name, str):
        raise TypeError("register name must be str or None")
    text = name.strip().lower()
    if not text:
        return None
    return _REGISTER_FAMILIES.get(text, text)


@dataclass(frozen=True)
class Immediate:
    """An integer operand of the instruction at ``offset``.

    ``memory`` is true for displacements inside a memory operand; ``segment``
    names the segment override of that operand (``fs``/``gs``...), if any.
    ``base`` is the first register inside that memory operand and ``dest`` the
    register written by the instruction (its first operand), both reduced to
    the register family (``eax`` -> ``rax``) and ``None`` when unknown.
    Negative values are stored in 64-bit two's complement.
    """

    offset: int
    value: int
    segment: Optional[str] = None
    memory: bool = False
    mnemonic: str = ""
    base: Optional[str] = None
    dest: Optional[str] = None

    def __post_init__(self) -> None:
        _check_offset(self.offset, "immediate offset")
        if isinstance(self.value, bool) or not isinstance(self.value, int):
            raise TypeError("immediate value must be int")
        object.__setattr__(self, "value", self.value & MASK64)
        if self.segment is not None:
            if not isinstance(self.segment, str):
                raise TypeError("segment must be str or None")
            segment = self.segment.strip().lower()
            if segment not in SEGMENT_REGISTERS:
                raise ValueError("unknown segment register " + short_repr(self.segment))
            object.__setattr__(self, "segment", segment)
        if not isinstance(self.memory, bool):
            raise TypeError("memory flag must be bool")
        if not isinstance(self.mnemonic, str):
            raise TypeError("mnemonic must be str")
        object.__setattr__(self, "mnemonic", self.mnemonic.strip().lower())
        object.__setattr__(self, "base", register_family(self.base))
        object.__setattr__(self, "dest", register_family(self.dest))


@dataclass
class BinarySnapshot:
    """Everything the scanner needs to know about a binary, in neutral form.

    ``instruction_filter`` (optional) is called with the virtual address of
    every byte-pattern match; returning ``False`` drops the match.  The Binary
    Ninja adapter uses it to keep only matches that start at a real
    instruction.
    """

    regions: List[CodeRegion] = field(default_factory=list)
    strings: List[StringRef] = field(default_factory=list)
    api_refs: List[ApiRef] = field(default_factory=list)
    immediates: List[Immediate] = field(default_factory=list)
    instruction_filter: Optional[Callable[[int], bool]] = None
