"""Normalisation of API / symbol names."""

from __future__ import annotations

import re

MAX_NAME_LENGTH = 512

# Import-thunk and import-pointer prefixes produced by linkers and disassemblers.
_PREFIXES = ("__imp__", "__imp_", "_imp__", "_imp_", "imp_", "j_")
_IDENTIFIER_RE = re.compile(r"[A-Za-z_][A-Za-z0-9_]{3,127}")


def normalize_api_name(name: object) -> str:
    """Reduce a symbol name to the bare API name.

    Removes module qualifiers (``KERNEL32!``, ``kernel32.dll::``,
    ``KERNEL32:``), import prefixes (``__imp_``, ``j_`` ...), leading
    underscores, the leading ``@`` of fastcall names and decoration suffixes
    (``@0`` stdcall sizes, ``@IAT``, ``@@GLIBC_2.2.5``).  Returns ``""`` for anything that is not a string.
    """
    if not isinstance(name, str):
        return ""
    text = name.strip()[:MAX_NAME_LENGTH]
    for separator in ("!", "::", ":"):
        if separator in text:
            text = text.rsplit(separator, 1)[1]
    changed = True
    while changed:
        changed = False
        for prefix in _PREFIXES:
            if text.startswith(prefix) and len(text) > len(prefix):
                text = text[len(prefix):]
                changed = True
    text = text.lstrip("_")
    if len(text) > 1 and text[0] == "@" and (text[1].isalpha() or text[1] in "_?$"):
        text = text[1:]  # fastcall decoration: @KfAcquireSpinLock@4
    if "@" in text:
        text = text.split("@", 1)[0]
    return text.strip()


def is_identifier(text: object) -> bool:
    """True for strings that look like an exported function name (4-128 chars)."""
    return isinstance(text, str) and _IDENTIFIER_RE.fullmatch(text) is not None
