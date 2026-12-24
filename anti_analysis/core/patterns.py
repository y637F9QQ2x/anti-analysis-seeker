"""Parsing and validation of rule patterns.

The accepted pattern formats per detection type are:

``API_CALL``
    An API name string, e.g. ``"IsDebuggerPresent"``.

``INSTRUCTION``
    A hex pattern string (see :mod:`.hexpattern`) or an object
    ``{"hex": str, "isolated": bool, "confidence": float}``.  ``isolated``
    (literal patterns only) rejects matches that are directly preceded or
    followed by the same bytes, e.g. runs of ``CC`` alignment padding.

``CONSTANT``
    An integer, or an object with ``value`` (required) and the optional
    constraints ``segment`` (``"fs"``/``"gs"``/...), ``memory`` (bool: the
    value must / must not be a memory displacement), ``mnemonics`` (list of
    instruction mnemonics), ``after`` (one anchor object or a list of up to
    four, each with ``value``/``segment``/``memory``/``mnemonics``; the anchors
    must occur in this order before the value, consecutive items at most
    ``window`` bytes apart), ``same_register`` (bool, needs ``after``: each
    item after the first must use the register written by the previous one,
    as memory base for displacements and as destination for plain immediates),
    ``near_api`` (list of API names; a call to one of them must follow the
    value within ``window`` bytes), ``window`` (1-4096, default 64) and
    ``confidence``.

``STRING``
    A string (case-insensitive substring) or an object
    ``{"text": str, "word": bool, "case_sensitive": bool, "exclude": [str],
    "confidence": float}``.  ``word`` requires non-alphanumeric characters (or
    the string boundary) on both sides of the match; ``exclude`` skips strings
    containing any of the listed phrases (case-insensitive).
"""

from __future__ import annotations

import re
from dataclasses import dataclass
from types import MappingProxyType
from typing import Any, Dict, List, Optional, Tuple

from .errors import ParseError, RuleError
from .hexpattern import HexPattern, compile_hex_pattern
from .models import MASK64, SEGMENT_REGISTERS, DetectionType, Immediate, short_repr, validate_confidence

MAX_API_NAME = 128
MAX_STRING_PATTERN = 256
MAX_LIST_ITEMS = 16
MAX_CHAIN = 4
MAX_WINDOW = 4096
DEFAULT_WINDOW = 64
MAX_MNEMONIC = 16

_API_NAME_RE = re.compile(r"[A-Za-z_?$@][A-Za-z0-9_?$@.]{0,127}")
_MNEMONIC_RE = re.compile(r"[a-z0-9][a-z0-9.]{0,15}")

_INSTRUCTION_KEYS = frozenset({"hex", "isolated", "confidence"})
_ANCHOR_KEYS = frozenset({"value", "segment", "memory", "mnemonics"})
_CONSTANT_KEYS = _ANCHOR_KEYS | frozenset({"after", "near_api", "window", "confidence", "same_register"})
_STRING_KEYS = frozenset({"text", "word", "case_sensitive", "exclude", "confidence"})


@dataclass(frozen=True)
class BytePatternSpec:
    pattern: HexPattern
    isolated: bool = False
    confidence: Optional[float] = None


@dataclass(frozen=True)
class AnchorSpec:
    value: int
    segment: Optional[str] = None
    memory: Optional[bool] = None
    mnemonics: Tuple[str, ...] = ()

    def accepts(self, immediate: Immediate) -> bool:
        if immediate.value != self.value:
            return False
        if self.segment is not None and immediate.segment != self.segment:
            return False
        if self.memory is not None and immediate.memory != self.memory:
            return False
        if self.mnemonics and immediate.mnemonic not in self.mnemonics:
            return False
        return True


@dataclass(frozen=True)
class ConstantSpec:
    anchor: AnchorSpec
    after: Tuple[AnchorSpec, ...] = ()
    near_api: Tuple[str, ...] = ()
    window: int = DEFAULT_WINDOW
    confidence: Optional[float] = None
    same_register: bool = False

    @property
    def value(self) -> int:
        return self.anchor.value

    @property
    def has_context(self) -> bool:
        return bool(self.after or self.near_api)


@dataclass(frozen=True)
class StringSpec:
    text: str
    word: bool = False
    case_sensitive: bool = False
    exclude: Tuple[str, ...] = ()
    confidence: Optional[float] = None

    @property
    def needle(self) -> str:
        return self.text if self.case_sensitive else self.text.lower()


def _require_bool(value: Any, what: str) -> bool:
    if not isinstance(value, bool):
        raise RuleError(what + " must be true or false, got " + short_repr(value))
    return value


def _require_int(value: Any, what: str, low: int, high: int) -> int:
    if isinstance(value, bool) or not isinstance(value, int):
        raise RuleError(what + " must be an integer, got " + short_repr(value))
    if not low <= value <= high:
        raise RuleError(what + " must be between %d and %d, got %s" % (low, high, short_repr(value)))
    return value


def _require_dict(value: Any, allowed: frozenset, what: str) -> Dict[str, Any]:
    if not isinstance(value, dict):
        raise RuleError(what + " must be an object")
    unknown = sorted(str(key) for key in value if key not in allowed)
    if unknown:
        raise RuleError(what + " has unknown key(s): " + ", ".join(short_repr(k, 30) for k in unknown))
    return value


def _require_list(value: Any, what: str, max_items: int = MAX_LIST_ITEMS) -> List[Any]:
    if not isinstance(value, list) or not value:
        raise RuleError(what + " must be a non-empty list")
    if len(value) > max_items:
        raise RuleError(what + " may have at most %d items" % max_items)
    return value


def _printable_text(value: Any, what: str, max_length: int) -> str:
    if not isinstance(value, str) or not value or len(value) > max_length or not value.isprintable():
        raise RuleError(what + " must be a printable string of 1-%d characters" % max_length)
    return value


def parse_api_pattern(pattern: Any) -> str:
    """Validate an ``API_CALL`` pattern and return the API name."""
    if not isinstance(pattern, str) or _API_NAME_RE.fullmatch(pattern) is None:
        raise RuleError("API pattern must be an identifier-like name of 1-128 characters, got " + short_repr(pattern))
    return pattern


def parse_instruction_pattern(pattern: Any) -> BytePatternSpec:
    """Validate an ``INSTRUCTION`` pattern and compile its hex pattern."""
    confidence = None
    isolated = False
    if isinstance(pattern, str):
        text = pattern
    else:
        spec = _require_dict(pattern, _INSTRUCTION_KEYS, "instruction pattern")
        if "hex" not in spec:
            raise RuleError("instruction pattern object needs a 'hex' key")
        text = spec["hex"]
        if not isinstance(text, str):
            raise RuleError("instruction pattern 'hex' must be a string")
        isolated = _require_bool(spec.get("isolated", False), "'isolated'")
        if "confidence" in spec:
            confidence = validate_confidence(spec["confidence"], "pattern confidence")
    try:
        compiled = compile_hex_pattern(text, isolated)
    except ParseError as exc:
        raise RuleError("invalid hex pattern " + short_repr(text) + ": " + str(exc)) from None
    return BytePatternSpec(compiled, isolated, confidence)


def _parse_segment(value: Any) -> str:
    if not isinstance(value, str) or value.strip().lower() not in SEGMENT_REGISTERS:
        raise RuleError("'segment' must be one of " + ", ".join(SEGMENT_REGISTERS) + ", got " + short_repr(value))
    return value.strip().lower()


def _parse_mnemonics(value: Any) -> Tuple[str, ...]:
    items = _require_list(value, "'mnemonics'")
    result = []
    for item in items:
        if not isinstance(item, str) or _MNEMONIC_RE.fullmatch(item.strip().lower()) is None:
            raise RuleError("invalid mnemonic " + short_repr(item))
        result.append(item.strip().lower())
    return tuple(result)


def _parse_anchor(value: Any, what: str, allowed: frozenset = _ANCHOR_KEYS) -> AnchorSpec:
    if isinstance(value, int) and not isinstance(value, bool):
        return AnchorSpec(_require_int(value, what + " value", 0, MASK64))
    spec = _require_dict(value, allowed, what)
    if "value" not in spec:
        raise RuleError(what + " needs a 'value' key")
    number = _require_int(spec["value"], what + " 'value'", 0, MASK64)
    segment = _parse_segment(spec["segment"]) if "segment" in spec else None
    memory = _require_bool(spec["memory"], "'memory'") if "memory" in spec else None
    mnemonics = _parse_mnemonics(spec["mnemonics"]) if "mnemonics" in spec else ()
    return AnchorSpec(number, segment, memory, mnemonics)


def parse_constant_pattern(pattern: Any) -> ConstantSpec:
    """Validate a ``CONSTANT`` pattern."""
    if isinstance(pattern, int) and not isinstance(pattern, bool):
        return ConstantSpec(AnchorSpec(_require_int(pattern, "constant", 0, MASK64)))
    spec = _require_dict(pattern, _CONSTANT_KEYS, "constant pattern")
    anchor = _parse_anchor({k: v for k, v in spec.items() if k in _ANCHOR_KEYS}, "constant pattern")
    after: Tuple[AnchorSpec, ...] = ()
    if "after" in spec:
        raw_after = spec["after"]
        items = raw_after if isinstance(raw_after, list) else [raw_after]
        items = _require_list(items, "'after'", MAX_CHAIN)
        after = tuple(_parse_anchor(item, "'after' anchor") for item in items)
    near_api: Tuple[str, ...] = ()
    if "near_api" in spec:
        near_api = tuple(parse_api_pattern(name) for name in _require_list(spec["near_api"], "'near_api'"))
    window = _require_int(spec.get("window", DEFAULT_WINDOW), "'window'", 1, MAX_WINDOW)
    confidence = validate_confidence(spec["confidence"], "pattern confidence") if "confidence" in spec else None
    same_register = _require_bool(spec.get("same_register", False), "'same_register'")
    if same_register and not after:
        raise RuleError("'same_register' needs an 'after' chain")
    return ConstantSpec(anchor, after, near_api, window, confidence, same_register)


def parse_string_pattern(pattern: Any) -> StringSpec:
    """Validate a ``STRING`` pattern."""
    if isinstance(pattern, str):
        return StringSpec(_printable_text(pattern, "string pattern", MAX_STRING_PATTERN))
    spec = _require_dict(pattern, _STRING_KEYS, "string pattern")
    if "text" not in spec:
        raise RuleError("string pattern object needs a 'text' key")
    text = _printable_text(spec["text"], "string pattern 'text'", MAX_STRING_PATTERN)
    word = _require_bool(spec.get("word", False), "'word'")
    case_sensitive = _require_bool(spec.get("case_sensitive", False), "'case_sensitive'")
    exclude: Tuple[str, ...] = ()
    if "exclude" in spec:
        exclude = tuple(
            _printable_text(item, "'exclude' item", MAX_STRING_PATTERN).lower()
            for item in _require_list(spec["exclude"], "'exclude'")
        )
    confidence = validate_confidence(spec["confidence"], "pattern confidence") if "confidence" in spec else None
    return StringSpec(text, word, case_sensitive, exclude, confidence)


_PARSERS = MappingProxyType({
    DetectionType.API_CALL.value: parse_api_pattern,
    DetectionType.INSTRUCTION.value: parse_instruction_pattern,
    DetectionType.CONSTANT.value: parse_constant_pattern,
    DetectionType.STRING.value: parse_string_pattern,
})


def parse_pattern(detection_type: Any, pattern: Any) -> Any:
    """Validate ``pattern`` for ``detection_type`` and return its parsed form."""
    kind = DetectionType.parse(detection_type).value
    return _PARSERS[kind](pattern)
