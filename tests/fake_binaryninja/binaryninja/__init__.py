"""Minimal stand-in for the parts of the Binary Ninja Python API used by the plugin.

For unit tests only.  Names, signatures and enum values follow the real
``binaryninja`` 6.x API; behaviour is simplified and deterministic (for
example ``BackgroundTaskThread.start`` runs the task synchronously).
"""

from __future__ import annotations

import contextlib
import enum
import json
from dataclasses import dataclass
from typing import Any, Callable, Dict, Iterator, List, Optional, Sequence, Tuple

FAKE = True

# --------------------------------------------------------------------------
# logging
# --------------------------------------------------------------------------
LOG: List[Tuple[str, str]] = []


def _log(level: str, text: Any) -> None:
    LOG.append((level, str(text)))


def log_debug(text: Any, logger: str = "") -> None:
    _log("debug", text)


def log_info(text: Any, logger: str = "") -> None:
    _log("info", text)


def log_warn(text: Any, logger: str = "") -> None:
    _log("warn", text)


def log_error(text: Any, logger: str = "") -> None:
    _log("error", text)


def log_alert(text: Any, logger: str = "") -> None:
    _log("alert", text)


# --------------------------------------------------------------------------
# enums (values match binaryninja.enums)
# --------------------------------------------------------------------------
class SymbolType(enum.IntEnum):
    FunctionSymbol = 0
    ImportAddressSymbol = 1
    ImportedFunctionSymbol = 2
    DataSymbol = 3
    ImportedDataSymbol = 4
    ExternalSymbol = 5
    LibraryFunctionSymbol = 6
    SymbolicFunctionSymbol = 7
    LocalLabelSymbol = 8


class InstructionTextTokenType(enum.IntEnum):
    TextToken = 0
    InstructionToken = 1
    OperandSeparatorToken = 2
    RegisterToken = 3
    IntegerToken = 4
    PossibleAddressToken = 5
    BeginMemoryOperandToken = 6
    EndMemoryOperandToken = 7
    FloatingPointToken = 8
    AnnotationToken = 9
    CodeRelativeAddressToken = 10
    CodeSymbolToken = 64
    DataSymbolToken = 65
    ImportToken = 67
    IndirectImportToken = 69
    ExternalSymbolToken = 70


class StringType(enum.IntEnum):
    AsciiString = 0
    Utf16String = 1
    Utf32String = 2
    Utf8String = 3


class SegmentFlag(enum.IntFlag):
    SegmentExecutable = 1
    SegmentWritable = 2
    SegmentReadable = 4
    SegmentContainsData = 8
    SegmentContainsCode = 16
    SegmentDenyWrite = 32
    SegmentDenyExecute = 64


class SettingsScope(enum.IntEnum):
    SettingsInvalidScope = 0
    SettingsAutoScope = 1
    SettingsDefaultScope = 2
    SettingsUserScope = 4
    SettingsProjectScope = 8
    SettingsResourceScope = 16


# --------------------------------------------------------------------------
# PluginCommand (records registrations)
# --------------------------------------------------------------------------
@dataclass
class RegisteredCommand:
    kind: str
    name: str
    description: str
    action: Callable[..., Any]
    is_valid: Optional[Callable[..., Any]]


class PluginCommand:
    registered: List[RegisteredCommand] = []

    @classmethod
    def _add(cls, kind: str, name: str, description: str, action: Any, is_valid: Any) -> None:
        if not isinstance(name, str) or not name:
            raise TypeError("command name must be a non-empty string")
        if not isinstance(description, str):
            raise TypeError("command description must be a string")
        if not callable(action):
            raise TypeError("command action must be callable")
        if is_valid is not None and not callable(is_valid):
            raise TypeError("is_valid must be callable or None")
        cls.registered.append(RegisteredCommand(kind, name, description, action, is_valid))

    @classmethod
    def register(cls, name: str, description: str, action: Any, is_valid: Any = None) -> None:
        cls._add("view", name, description, action, is_valid)

    @classmethod
    def register_for_address(cls, name: str, description: str, action: Any, is_valid: Any = None) -> None:
        cls._add("address", name, description, action, is_valid)

    @classmethod
    def register_for_range(cls, name: str, description: str, action: Any, is_valid: Any = None) -> None:
        cls._add("range", name, description, action, is_valid)

    @classmethod
    def register_for_function(cls, name: str, description: str, action: Any, is_valid: Any = None) -> None:
        cls._add("function", name, description, action, is_valid)

    @classmethod
    def names(cls) -> List[str]:
        return [command.name for command in cls.registered]

    @classmethod
    def get(cls, name: str) -> Optional[RegisteredCommand]:
        for command in cls.registered:
            if command.name == name:
                return command
        return None

    @classmethod
    def reset(cls) -> None:
        cls.registered.clear()


# --------------------------------------------------------------------------
# Settings (dict backed, shared like the real 'default' instance)
# --------------------------------------------------------------------------
_SETTING_TYPES = {"array", "boolean", "number", "string", "object"}


class Settings:
    """Dict-backed settings.

    ``_values`` plays the user's settings file: like the real one it may also hold keys that
    are not registered (for example the keys of an older plugin version).  ``_scopes`` records
    the scope each value was last written with.
    """

    _groups: Dict[str, str] = {}
    _schema: Dict[str, Dict[str, Any]] = {}
    _values: Dict[str, Any] = {}
    _scopes: Dict[str, Any] = {}

    def __init__(self, instance_id: Optional[str] = None, handle: Any = None) -> None:
        self._instance_id = instance_id or "default"

    @property
    def instance_id(self) -> str:
        return self._instance_id

    def register_group(self, group: str, title: str) -> bool:
        self._groups[group] = title
        return True

    def register_setting(self, key: str, properties: str) -> bool:
        props = json.loads(properties)  # the real API also requires valid JSON
        group, _, name = key.partition(".")
        if not name or group not in self._groups:
            return False
        if not all(field in props for field in ("title", "type", "description")):
            return False
        if props["type"] not in _SETTING_TYPES:
            return False
        self._schema[key] = props
        self._move_aliases(key, props.get("aliases", []))
        return True

    def _move_aliases(self, key: str, aliases: List[str]) -> None:
        """Like the real core (checked with 6.0.10905): registering a setting moves a value saved
        under one of its "aliases" (deprecated keys) to the new key, replacing any value there."""
        for alias in aliases:
            if alias in self._values:
                self._values[key] = self._values.pop(alias)
                self._scopes[key] = SettingsScope.SettingsUserScope

    def contains(self, key: str) -> bool:
        return key in self._schema

    def keys(self) -> List[str]:
        return list(self._schema)

    def _value(self, key: str, fallback: Any) -> Any:
        if key in self._values:
            return self._values[key]
        if key in self._schema:
            return self._schema[key].get("default", fallback)
        return fallback

    def get_bool(self, key: str, resource: Any = None) -> bool:
        return bool(self._value(key, False))

    def get_integer(self, key: str, resource: Any = None) -> int:
        return int(self._value(key, 0))

    def get_double(self, key: str, resource: Any = None) -> float:
        return float(self._value(key, 0.0))

    def get_string(self, key: str, resource: Any = None) -> str:
        return str(self._value(key, ""))

    def get_string_list(self, key: str, resource: Any = None) -> List[str]:
        return list(self._value(key, []))

    def _set(self, key: str, value: Any, scope: Any) -> bool:
        if key not in self._schema:
            return False  # like the real API: only registered settings can be written
        self._values[key] = value
        self._scopes[key] = scope
        return True

    def set_bool(self, key: str, value: bool, resource: Any = None, scope: Any = SettingsScope.SettingsAutoScope) -> bool:
        return self._set(key, bool(value), scope)

    def set_integer(self, key: str, value: int, resource: Any = None, scope: Any = SettingsScope.SettingsAutoScope) -> bool:
        return self._set(key, int(value), scope)

    def set_double(self, key: str, value: float, resource: Any = None, scope: Any = SettingsScope.SettingsAutoScope) -> bool:
        return self._set(key, float(value), scope)

    def set_string(self, key: str, value: str, resource: Any = None, scope: Any = SettingsScope.SettingsAutoScope) -> bool:
        return self._set(key, str(value), scope)

    def set_string_list(self, key: str, value: List[str], resource: Any = None, scope: Any = SettingsScope.SettingsAutoScope) -> bool:
        return self._set(key, list(value), scope)

    def serialize_settings(self, resource: Any = None, scope: Any = SettingsScope.SettingsAutoScope) -> str:
        """The stored values as a flat JSON object (only the user scope holds values here)."""
        if scope not in (SettingsScope.SettingsAutoScope, SettingsScope.SettingsUserScope):
            return "{}"
        return json.dumps(self._values)

    @classmethod
    def reset(cls) -> None:
        cls._groups.clear()
        cls._schema.clear()
        cls._values.clear()
        cls._scopes.clear()


# --------------------------------------------------------------------------
# background tasks
# --------------------------------------------------------------------------
class BackgroundTask:
    def __init__(self, initial_progress_text: str = "", can_cancel: bool = False, handle: Any = None) -> None:
        self.progress = initial_progress_text
        self.can_cancel = can_cancel
        self.finished = False
        self.cancelled = False

    def finish(self) -> None:
        self.finished = True

    def cancel(self) -> None:
        self.cancelled = True


class BackgroundTaskThread(BackgroundTask):
    def __init__(self, initial_progress_text: str = "", can_cancel: bool = False) -> None:
        BackgroundTask.__init__(self, initial_progress_text, can_cancel)
        self.started = False

    def run(self) -> None:
        pass

    def start(self) -> None:
        """Run synchronously so tests are deterministic."""
        self.started = True
        try:
            self.run()
        finally:
            self.finish()

    def join(self, timeout: Optional[float] = None) -> None:
        return None


# --------------------------------------------------------------------------
# interaction
# --------------------------------------------------------------------------
REPORTS: List[Tuple[str, str, str]] = []
PROMPTS: List[Tuple[str, str, str]] = []
SAVE_FILENAME: Optional[str] = None


def show_markdown_report(title: str, contents: str, plaintext: str = "") -> None:
    REPORTS.append((title, contents, plaintext))


def show_plain_text_report(title: str, contents: str) -> None:
    REPORTS.append((title, contents, contents))


def get_save_filename_input(prompt: str, ext: str = "", default_name: str = "") -> Optional[str]:
    PROMPTS.append((prompt, ext, default_name))
    return SAVE_FILENAME


def show_message_box(title: str, text: str, buttons: Any = None, icon: Any = None) -> int:
    REPORTS.append((title, text, text))
    return 0


def reset() -> None:
    """Clear every piece of global fake state."""
    LOG.clear()
    REPORTS.clear()
    PROMPTS.clear()
    PluginCommand.reset()
    Settings.reset()
    global SAVE_FILENAME
    SAVE_FILENAME = None


# --------------------------------------------------------------------------
# analysis objects
# --------------------------------------------------------------------------
@dataclass
class InstructionTextToken:
    type: Any
    text: str
    value: int = 0
    size: int = 0
    operand: int = 0xFFFFFFFF
    context: int = 0
    address: int = 0


@dataclass
class Architecture:
    name: str = "x86"
    max_instr_length: int = 15
    address_size: int = 4

    def __post_init__(self) -> None:
        self._decoded: Dict[int, Tuple[bytes, List[InstructionTextToken]]] = {}

    def get_instruction_text(self, data: bytes, addr: int) -> Tuple[List[InstructionTextToken], int]:
        """Tokens of an instruction placed by ``BinaryView.add_function``; ``([], 0)`` otherwise, like the core."""
        known = self._decoded.get(addr)
        if known is None or not bytes(data).startswith(known[0]):
            return [], 0
        return list(known[1]), len(known[0])


@dataclass
class AddressRange:
    start: int
    end: int

    def __contains__(self, address: int) -> bool:
        return self.start <= address < self.end


class CoreSymbol:
    def __init__(self, sym_type: SymbolType, name: str, address: int, full_name: Optional[str] = None) -> None:
        self.type = SymbolType(sym_type)
        self.name = name
        self.raw_name = name
        self.short_name = name
        self.full_name = full_name or name
        self.address = address

    def __repr__(self) -> str:
        return "<%s: %r @ %#x>" % (self.type.name, self.full_name, self.address)


Symbol = CoreSymbol


class ReferenceSource:
    def __init__(self, function: Optional["Function"], arch: Optional[Architecture], address: int) -> None:
        self.function = function
        self.arch = arch
        self.address = address

    def __repr__(self) -> str:
        return "<ref: %#x>" % self.address


class StringReference:
    _decodings = {
        StringType.AsciiString: "ascii",
        StringType.Utf8String: "utf-8",
        StringType.Utf16String: "utf-16-le",
        StringType.Utf32String: "utf-32-le",
    }

    def __init__(self, bv: "BinaryView", string_type: StringType, start: int, length: int) -> None:
        self._view = bv
        self._type = StringType(string_type)
        self._start = start
        self._length = length

    @property
    def value(self) -> str:
        return self._view.read(self._start, self._length).decode(self._decodings[self._type], errors="replace")

    @property
    def raw(self) -> bytes:
        return self._view.read(self._start, self._length)

    @property
    def type(self) -> StringType:
        return self._type

    @property
    def start(self) -> int:
        return self._start

    @property
    def length(self) -> int:
        return self._length

    def __len__(self) -> int:
        return self._length

    def __repr__(self) -> str:
        return "<%s: %#x, len %#x>" % (self._type.name, self._start, self._length)


class Segment:
    def __init__(self, start: int, length: int, flags: int) -> None:
        self._start = start
        self._length = length
        self._flags = int(flags)

    @property
    def start(self) -> int:
        return self._start

    @property
    def end(self) -> int:
        return self._start + self._length

    @property
    def length(self) -> int:
        return self._length

    @property
    def executable(self) -> bool:
        return bool(self._flags & SegmentFlag.SegmentExecutable)

    @property
    def writable(self) -> bool:
        return bool(self._flags & SegmentFlag.SegmentWritable)

    @property
    def readable(self) -> bool:
        return bool(self._flags & SegmentFlag.SegmentReadable)

    def __contains__(self, address: int) -> bool:
        return self.start <= address < self.end


class TagType:
    def __init__(self, name: str, icon: str) -> None:
        self.name = name
        self.icon = icon

    def __repr__(self) -> str:
        return "<tag type %s: %s>" % (self.name, self.icon)


class Tag:
    def __init__(self, tag_type: TagType, data: str) -> None:
        self.type = tag_type
        self.data = data

    def __repr__(self) -> str:
        return "<tag %s: %s>" % (self.type.name, self.data)


class BasicBlock:
    def __init__(self, function: "Function", start: int, instructions: Sequence[Tuple[List[InstructionTextToken], int]]) -> None:
        self._function = function
        self.start = start
        self._instructions = list(instructions)
        self.end = start + sum(length for _tokens, length in self._instructions)

    @property
    def function(self) -> "Function":
        return self._function

    @property
    def view(self) -> "BinaryView":
        return self._function.view

    @property
    def arch(self) -> Architecture:
        return self._function.arch

    @property
    def length(self) -> int:
        return self.end - self.start

    @property
    def instruction_count(self) -> int:
        return len(self._instructions)

    def __iter__(self) -> Iterator[Tuple[List[InstructionTextToken], int]]:
        for tokens, length in self._instructions:
            yield tokens, length

    def __contains__(self, address: int) -> bool:
        return self.start <= address < self.end

    def instruction_starts(self) -> List[int]:
        starts = []
        address = self.start
        for _tokens, length in self._instructions:
            starts.append(address)
            address += length
        return starts

    def get_instruction_containing_address(self, addr: int) -> Tuple[bool, int]:
        address = self.start
        for _tokens, length in self._instructions:
            if address <= addr < address + length:
                return True, address
            address += length
        return False, 0

    def __repr__(self) -> str:
        return "<block: %#x-%#x>" % (self.start, self.end)


class Function:
    def __init__(self, view: "BinaryView", start: int, name: str, arch: Architecture) -> None:
        self.view = view
        self.start = start
        self.name = name
        self.arch = arch
        self.symbol = CoreSymbol(SymbolType.FunctionSymbol, name, start)
        self._blocks: List[BasicBlock] = []
        self._address_tags: Dict[int, List[Tag]] = {}
        self.function_tags: List[Tag] = []

    @property
    def basic_blocks(self) -> List[BasicBlock]:
        return list(self._blocks)

    @property
    def address_ranges(self) -> List[AddressRange]:
        spans = sorted((block.start, block.end) for block in self._blocks)
        merged: List[List[int]] = []
        for start, end in spans:
            if merged and start <= merged[-1][1]:
                merged[-1][1] = max(merged[-1][1], end)
            else:
                merged.append([start, end])
        return [AddressRange(start, end) for start, end in merged]

    @property
    def lowest_address(self) -> int:
        return min(block.start for block in self._blocks)

    @property
    def highest_address(self) -> int:
        return max(block.end for block in self._blocks) - 1

    @property
    def instructions(self) -> Iterator[Tuple[List[InstructionTextToken], int]]:
        for block in self._blocks:
            address = block.start
            for tokens, length in block:
                yield tokens, address
                address += length

    def add_tag(self, tag_type: str, data: str, addr: Optional[int] = None, auto: bool = False, arch: Any = None) -> None:
        resolved = self.view.get_tag_type(tag_type)
        if resolved is None:
            return
        tag = Tag(resolved, data)
        if addr is None:
            self.function_tags.append(tag)
        else:
            self._address_tags.setdefault(addr, []).append(tag)
        self.view._record_undo(("function_tag", addr, data))

    def get_tags_at(self, addr: int, arch: Any = None, auto: Optional[bool] = None) -> List[Tag]:
        return list(self._address_tags.get(addr, []))

    @property
    def tags(self) -> List[Tuple[Architecture, int, Tag]]:
        return [(self.arch, addr, tag) for addr, tags in sorted(self._address_tags.items()) for tag in tags]

    def _drop_tag_type(self, name: str) -> None:
        for addr in list(self._address_tags):
            self._address_tags[addr] = [t for t in self._address_tags[addr] if t.type.name != name]
            if not self._address_tags[addr]:
                del self._address_tags[addr]
        self.function_tags = [t for t in self.function_tags if t.type.name != name]

    def __repr__(self) -> str:
        return "<func: %s @ %#x>" % (self.name, self.start)


class FileMetadata:
    def __init__(self, filename: str) -> None:
        self.filename = filename


class BinaryView:
    """In-memory view backed by a bytearray."""

    def __init__(
        self,
        data: bytes = b"",
        start: int = 0x400000,
        filename: str = "sample.exe",
        arch: Optional[Architecture] = None,
        view_type: str = "PE",
    ) -> None:
        self._data = bytearray(data)
        self._start = start
        self.file = FileMetadata(filename)
        self.arch = arch or Architecture()
        self.platform = None
        self.view_type = view_type
        self._segments: List[Segment] = []
        self._sections: Dict[str, Any] = {}
        self._functions: List[Function] = []
        self._symbols: List[CoreSymbol] = []
        self._code_refs: Dict[int, List[int]] = {}
        self._strings: List[StringReference] = []
        self._tag_types: Dict[str, TagType] = {}
        self._data_tags: Dict[int, List[Tag]] = {}
        self.reports: List[Tuple[str, str, str]] = []
        # Undo history: every committed undo step lists the user actions made in it (fake-only).
        self.undo_groups: List[List[Tuple[Any, ...]]] = []
        self.reverted_undo_groups: List[List[Tuple[Any, ...]]] = []
        self._undo_open: Optional[List[Tuple[Any, ...]]] = None
        self._undo_serial = 0

    # -- raw data ------------------------------------------------------
    @property
    def start(self) -> int:
        return self._start

    @property
    def end(self) -> int:
        return self._start + len(self._data)

    @property
    def length(self) -> int:
        return len(self._data)

    def __len__(self) -> int:
        return len(self._data)

    def read(self, addr: int, length: int) -> bytes:
        offset = addr - self._start
        if length <= 0 or offset < 0 or offset >= len(self._data):
            return b""
        return bytes(self._data[offset : offset + length])

    def write(self, addr: int, data: bytes) -> int:
        offset = addr - self._start
        if offset < 0:
            raise ValueError("write below the view start")
        end = offset + len(data)
        if end > len(self._data):
            self._data.extend(b"\x00" * (end - len(self._data)))
        self._data[offset:end] = data
        return len(data)

    # -- segments / sections --------------------------------------------
    def add_segment(self, start: int, length: int, flags: int) -> Segment:
        segment = Segment(start, length, flags)
        self._segments.append(segment)
        return segment

    @property
    def segments(self) -> List[Segment]:
        return list(self._segments)

    @property
    def sections(self) -> Dict[str, Any]:
        return dict(self._sections)

    def get_segment_at(self, addr: int) -> Optional[Segment]:
        for segment in self._segments:
            if addr in segment:
                return segment
        return None

    # -- functions ------------------------------------------------------
    def add_function(
        self,
        start: int,
        blocks: Sequence[Any],
        name: Optional[str] = None,
    ) -> Function:
        """Create a function from blocks of ``(bytes, tokens)`` instructions.

        Blocks are laid out contiguously from ``start``; a block given as
        ``(address, instructions)`` is placed at ``address`` instead (leaving a
        gap, like padding between a ``ret`` and a branch target).
        """
        function = Function(self, start, name or "sub_%x" % start, self.arch)
        address = start
        for block in blocks:
            if isinstance(block, tuple) and len(block) == 2 and isinstance(block[0], int):
                address, block = block
            instructions = []
            block_start = address
            for code, tokens in block:
                self.write(address, code)
                self.arch._decoded[address] = (bytes(code), tokens)
                instructions.append((tokens, len(code)))
                address += len(code)
            function._blocks.append(BasicBlock(function, block_start, instructions))
        self._functions.append(function)
        return function

    @property
    def functions(self) -> List[Function]:
        return list(self._functions)

    def get_function_at(self, addr: int, plat: Any = None) -> Optional[Function]:
        for function in self._functions:
            if function.start == addr:
                return function
        return None

    def get_functions_containing(self, addr: int, plat: Any = None) -> List[Function]:
        return [f for f in self._functions if any(addr in block for block in f._blocks)]

    def get_basic_blocks_at(self, addr: int) -> List[BasicBlock]:
        return [block for f in self._functions for block in f._blocks if addr in block]

    def get_basic_blocks_starting_at(self, addr: int) -> List[BasicBlock]:
        return [block for f in self._functions for block in f._blocks if block.start == addr]

    def get_instruction_length(self, addr: int, arch: Any = None) -> int:
        for block in self.get_basic_blocks_at(addr):
            address = block.start
            for _tokens, length in block:
                if address == addr:
                    return length
                address += length
        return 0

    def update_analysis_and_wait(self) -> None:
        return None

    # -- symbols / references ---------------------------------------------
    def add_symbol(self, sym_type: SymbolType, name: str, address: int, full_name: Optional[str] = None) -> CoreSymbol:
        symbol = CoreSymbol(sym_type, name, address, full_name)
        self._symbols.append(symbol)
        return symbol

    def get_symbols(self, start: Optional[int] = None, length: Optional[int] = None, namespace: Any = None) -> List[CoreSymbol]:
        if start is None:
            return list(self._symbols)
        end = start + (length or 1)
        return [s for s in self._symbols if start <= s.address < end]

    def get_symbols_of_type(
        self, sym_type: Any, start: Optional[int] = None, length: Optional[int] = None, namespace: Any = None
    ) -> List[CoreSymbol]:
        if isinstance(sym_type, str):
            sym_type = SymbolType[sym_type]
        return [s for s in self.get_symbols(start, length) if s.type == sym_type]

    def get_symbol_at(self, addr: int, namespace: Any = None) -> Optional[CoreSymbol]:
        for symbol in self._symbols:
            if symbol.address == addr:
                return symbol
        return None

    def add_code_ref(self, from_addr: int, to_addr: int) -> None:
        self._code_refs.setdefault(to_addr, []).append(from_addr)

    def get_code_refs(self, addr: int, length: Optional[int] = None, max_items: Optional[int] = None) -> Iterator[ReferenceSource]:
        targets = [addr] if length is None else [t for t in self._code_refs if addr <= t < addr + length]
        produced = 0
        for target in targets:
            for source in self._code_refs.get(target, []):
                if max_items is not None and produced >= max_items:
                    return
                functions = self.get_functions_containing(source)
                function = functions[0] if functions else None
                produced += 1
                yield ReferenceSource(function, self.arch, source)

    # -- strings ----------------------------------------------------------
    def add_string(self, addr: int, value: str, string_type: StringType = StringType.AsciiString) -> StringReference:
        codec = StringReference._decodings[StringType(string_type)]
        encoded = value.encode(codec)
        self.write(addr, encoded)
        reference = StringReference(self, string_type, addr, len(encoded))
        self._strings.append(reference)
        return reference

    @property
    def strings(self) -> List[StringReference]:
        return self.get_strings()

    def get_strings(self, start: Optional[int] = None, length: Optional[int] = None) -> List[StringReference]:
        items = sorted(self._strings, key=lambda s: s.start)
        if start is None:
            return items
        end = start + (length or 0)
        return [s for s in items if start <= s.start < end]

    # -- tags -------------------------------------------------------------
    def create_tag_type(self, name: str, icon: str) -> TagType:
        tag_type = TagType(name, icon)
        self._tag_types[name] = tag_type
        return tag_type

    def get_tag_type(self, name: str) -> Optional[TagType]:
        return self._tag_types.get(name)

    @property
    def tag_types(self) -> Dict[str, TagType]:
        return dict(self._tag_types)

    def remove_tag_type(self, tag_type: str) -> None:
        if tag_type not in self._tag_types:
            return
        del self._tag_types[tag_type]
        for addr in list(self._data_tags):
            self._data_tags[addr] = [t for t in self._data_tags[addr] if t.type.name != tag_type]
            if not self._data_tags[addr]:
                del self._data_tags[addr]
        for function in self._functions:
            function._drop_tag_type(tag_type)

    def add_tag(self, addr: int, tag_type_name: str, data: str, user: bool = True) -> None:
        tag_type = self.get_tag_type(tag_type_name)
        if tag_type is None:
            return
        self._data_tags.setdefault(addr, []).append(Tag(tag_type, data))
        self._record_undo(("data_tag", addr, data))

    def get_tags_at(self, addr: int, auto: Optional[bool] = None) -> List[Tag]:
        return list(self._data_tags.get(addr, []))

    @property
    def tags(self) -> List[Tuple[int, Tag]]:
        return [(addr, tag) for addr, tags in sorted(self._data_tags.items()) for tag in tags]

    def all_tags(self) -> List[Tuple[int, Tag]]:
        """Data tags plus function address tags (fake-only helper)."""
        result = list(self.tags)
        for function in self._functions:
            result.extend((addr, tag) for _arch, addr, tag in function.tags)
        return sorted(result, key=lambda item: (item[0], item[1].data))

    # -- undo -------------------------------------------------------------
    @contextlib.contextmanager
    def undoable_transaction(self) -> Iterator[None]:
        """Like Binary Ninja: the actions inside become one undo step; an exception reverts them."""
        state = self.begin_undo_actions()
        try:
            yield
        except BaseException:
            self.revert_undo_actions(state)
            raise
        self.commit_undo_actions(state)

    def begin_undo_actions(self, anonymous_allowed: bool = True) -> str:
        self._undo_open = []
        self._undo_serial += 1
        return "undo-%d" % self._undo_serial

    def commit_undo_actions(self, id: Optional[str] = None) -> None:
        if self._undo_open is not None:
            self.undo_groups.append(self._undo_open)
        self._undo_open = None

    def revert_undo_actions(self, id: Optional[str] = None) -> None:
        if self._undo_open is not None:
            self.reverted_undo_groups.append(self._undo_open)
        self._undo_open = None

    def _record_undo(self, action: Tuple[Any, ...]) -> None:
        """A user action joins the open undo step; outside one it is an undo step of its own."""
        if self._undo_open is not None:
            self._undo_open.append(action)
        else:
            self.undo_groups.append([action])

    # -- reports ----------------------------------------------------------
    def show_markdown_report(self, title: str, contents: str, plaintext: str = "") -> None:
        self.reports.append((title, contents, plaintext))
        REPORTS.append((title, contents, plaintext))

    def show_plain_text_report(self, title: str, contents: str) -> None:
        self.reports.append((title, contents, contents))
        REPORTS.append((title, contents, contents))

    def __repr__(self) -> str:
        return "<BinaryView: %s, start %#x, len %#x>" % (self.file.filename, self._start, len(self._data))


FakeBinaryView = BinaryView


def core_version() -> str:
    return "0.0.0-fake"
