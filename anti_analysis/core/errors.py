"""Exception types raised by the detection core."""

from __future__ import annotations


class ParseError(ValueError):
    """Raised for malformed parser input (rule files, rule patterns, hex patterns)."""


class PatternError(ParseError):
    """Raised when a hex byte pattern is malformed or exceeds a hard limit."""


class RuleError(ParseError):
    """Raised when a rule or a rule file does not satisfy the rule schema."""


class ScanCancelled(Exception):
    """Raised when a scan is aborted through its cancellation callback."""
