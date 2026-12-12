"""Optional check of the fake API against a locally installed Binary Ninja.

The real ``binaryninja`` package is only *parsed* with :mod:`ast` (never
imported), so this works without a headless license.  The test is skipped
when no installation is found.  Set ``BN_PYTHON_DIR`` to the ``python``
directory of an installation to point it somewhere specific.
"""

from __future__ import annotations

import ast
import enum
import os
import sys

import pytest

import binaryninja as fake


def _candidates():
    explicit = os.environ.get("BN_PYTHON_DIR")
    if explicit:
        yield explicit
    home = os.path.expanduser("~")
    user_dirs = [
        os.path.join(os.environ.get("APPDATA", ""), "Binary Ninja"),
        os.path.join(home, "Library", "Application Support", "Binary Ninja"),
        os.path.join(home, ".binaryninja"),
    ]
    for user_dir in user_dirs:
        try:
            with open(os.path.join(user_dir, "lastrun"), encoding="utf-8") as handle:
                install = handle.read().strip()
        except OSError:
            continue
        yield os.path.join(install, "python")
        yield os.path.join(install, "Resources", "python")
    yield os.path.join(os.environ.get("LOCALAPPDATA", ""), "Programs", "Vector35", "BinaryNinja", "python")
    yield os.path.join("C:\\", "Program Files", "Vector35", "BinaryNinja", "python")
    yield "/Applications/Binary Ninja.app/Contents/Resources/python"
    yield os.path.join(home, "binaryninja", "python")
    yield "/opt/binaryninja/python"


def _find_api():
    for directory in _candidates():
        package = os.path.join(directory, "binaryninja")
        if os.path.isfile(os.path.join(package, "binaryview.py")):
            return package
    return None


API_DIR = _find_api()
pytestmark = pytest.mark.skipif(API_DIR is None, reason="no Binary Ninja installation found")

_TREES = {}


def tree(module):
    if module not in _TREES:
        with open(os.path.join(API_DIR, module), encoding="utf-8") as handle:
            _TREES[module] = ast.parse(handle.read())
    return _TREES[module]


def members(module, class_name):
    """name -> node for methods, properties and annotated fields of a class (or module functions)."""
    body = tree(module).body
    if class_name is not None:
        matches = [n for n in body if isinstance(n, ast.ClassDef) and n.name == class_name]
        assert matches, "%s has no class %s" % (module, class_name)
        body = matches[0].body
    result = {}
    for node in body:
        if isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef)):
            result.setdefault(node.name, node)
        elif isinstance(node, ast.AnnAssign) and isinstance(node.target, ast.Name):
            result.setdefault(node.target.id, node)
        elif isinstance(node, ast.Assign):
            for target in node.targets:
                if isinstance(target, ast.Name):
                    result.setdefault(target.id, node)
    return result


def parameters(node):
    names = [a.arg for a in node.args.posonlyargs + node.args.args]
    return names[1:] if names and names[0] in ("self", "cls") else names


# (module, class, member, parameter names that the plugin relies on, in order)
USED_API = [
    ("binaryview.py", "BinaryView", "read", ["addr", "length"]),
    ("binaryview.py", "BinaryView", "get_basic_blocks_at", ["addr"]),
    ("binaryview.py", "BinaryView", "get_code_refs", ["addr", "length", "max_items"]),
    ("binaryview.py", "BinaryView", "get_symbols_of_type", ["sym_type"]),
    ("binaryview.py", "BinaryView", "get_functions_containing", ["addr"]),
    ("binaryview.py", "BinaryView", "get_instruction_length", ["addr", "arch"]),
    ("binaryview.py", "BinaryView", "create_tag_type", ["name", "icon"]),
    ("binaryview.py", "BinaryView", "get_tag_type", ["name"]),
    ("binaryview.py", "BinaryView", "remove_tag_type", ["tag_type"]),
    ("binaryview.py", "BinaryView", "add_tag", ["addr", "tag_type_name", "data", "user"]),
    ("binaryview.py", "BinaryView", "get_tags_at", ["addr"]),
    ("binaryview.py", "BinaryView", "show_markdown_report", ["title", "contents", "plaintext"]),
    ("binaryview.py", "BinaryView", "undoable_transaction", []),
    ("binaryview.py", "BinaryView", "begin_undo_actions", ["anonymous_allowed"]),
    ("binaryview.py", "BinaryView", "commit_undo_actions", ["id"]),
    ("binaryview.py", "BinaryView", "revert_undo_actions", ["id"]),
    ("binaryview.py", "BinaryView", "arch", None),
    ("function.py", "Function", "arch", None),
    ("architecture.py", "Architecture", "name", None),
    ("binaryview.py", "BinaryView", "segments", None),
    ("binaryview.py", "BinaryView", "functions", None),
    ("binaryview.py", "BinaryView", "strings", None),
    ("binaryview.py", "BinaryView", "start", None),
    ("binaryview.py", "BinaryView", "end", None),
    ("binaryview.py", "BinaryView", "file", None),
    ("binaryview.py", "StringReference", "value", None),
    ("binaryview.py", "StringReference", "start", None),
    ("binaryview.py", "StringReference", "type", None),
    ("binaryview.py", "StringReference", "length", None),
    ("binaryview.py", "Segment", "start", None),
    ("binaryview.py", "Segment", "end", None),
    ("binaryview.py", "Segment", "executable", None),
    ("binaryview.py", "ReferenceSource", "function", None),
    ("binaryview.py", "ReferenceSource", "address", None),
    ("binaryview.py", "TagType", "name", None),
    ("binaryview.py", "TagType", "icon", None),
    ("binaryview.py", "Tag", "type", None),
    ("binaryview.py", "Tag", "data", None),
    ("basicblock.py", "BasicBlock", "__iter__", []),
    ("basicblock.py", "BasicBlock", "start", None),
    ("basicblock.py", "BasicBlock", "end", None),
    ("basicblock.py", "BasicBlock", "function", None),
    ("basicblock.py", "BasicBlock", "get_instruction_containing_address", ["addr"]),
    ("basicblock.py", "BasicBlock", "arch", None),
    ("architecture.py", "Architecture", "get_instruction_text", ["data", "addr"]),
    ("architecture.py", "Architecture", "max_instr_length", None),
    ("function.py", "Function", "start", None),
    ("function.py", "Function", "name", None),
    ("function.py", "Function", "basic_blocks", None),
    ("function.py", "Function", "address_ranges", None),
    ("function.py", "Function", "symbol", None),
    ("function.py", "Function", "add_tag", ["tag_type", "data", "addr"]),
    ("function.py", "Function", "get_tags_at", ["addr"]),
    ("variable.py", "AddressRange", "start", None),
    ("variable.py", "AddressRange", "end", None),
    ("types.py", "CoreSymbol", "name", None),
    ("types.py", "CoreSymbol", "full_name", None),
    ("types.py", "CoreSymbol", "short_name", None),
    ("types.py", "CoreSymbol", "address", None),
    ("types.py", "CoreSymbol", "type", None),
    ("architecture.py", "InstructionTextToken", "type", None),
    ("architecture.py", "InstructionTextToken", "text", None),
    ("architecture.py", "InstructionTextToken", "value", None),
    ("plugin.py", "PluginCommand", "register", ["name", "description", "action", "is_valid"]),
    ("plugin.py", "PluginCommand", "register_for_function", ["name", "description", "action", "is_valid"]),
    ("plugin.py", "BackgroundTask", "progress", None),
    ("plugin.py", "BackgroundTask", "cancelled", None),
    ("plugin.py", "BackgroundTask", "finish", []),
    ("plugin.py", "BackgroundTaskThread", "__init__", ["initial_progress_text", "can_cancel"]),
    ("plugin.py", "BackgroundTaskThread", "start", []),
    ("plugin.py", "BackgroundTaskThread", "run", []),
    ("settings.py", "Settings", "register_group", ["group", "title"]),
    ("settings.py", "Settings", "register_setting", ["key", "properties"]),
    ("settings.py", "Settings", "contains", ["key"]),
    ("settings.py", "Settings", "get_bool", ["key"]),
    ("settings.py", "Settings", "get_integer", ["key"]),
    ("settings.py", "Settings", "get_string", ["key"]),
    ("settings.py", "Settings", "set_bool", ["key", "value", "resource", "scope"]),
    ("settings.py", "Settings", "set_integer", ["key", "value", "resource", "scope"]),
    ("settings.py", "Settings", "set_string", ["key", "value", "resource", "scope"]),
    ("settings.py", "Settings", "serialize_settings", ["resource", "scope"]),
    ("interaction.py", None, "get_save_filename_input", ["prompt", "ext", "default_name"]),
    ("log.py", None, "log_info", ["text", "logger"]),
    ("log.py", None, "log_warn", ["text", "logger"]),
    ("log.py", None, "log_error", ["text", "logger"]),
]

FAKE_CLASSES = {
    "BinaryView": fake.BinaryView,
    "StringReference": fake.StringReference,
    "Segment": fake.Segment,
    "ReferenceSource": fake.ReferenceSource,
    "TagType": fake.TagType,
    "Tag": fake.Tag,
    "BasicBlock": fake.BasicBlock,
    "Function": fake.Function,
    "AddressRange": fake.AddressRange,
    "CoreSymbol": fake.CoreSymbol,
    "InstructionTextToken": fake.InstructionTextToken,
    "Architecture": fake.Architecture,
    "PluginCommand": fake.PluginCommand,
    "BackgroundTask": fake.BackgroundTask,
    "BackgroundTaskThread": fake.BackgroundTaskThread,
    "Settings": fake.Settings,
}


@pytest.mark.parametrize("module, class_name, member, params", USED_API, ids=lambda v: str(v))
def test_real_api_has_member(module, class_name, member, params):
    found = members(module, class_name)
    assert member in found, "%s.%s missing in %s" % (class_name, member, module)
    if params is not None:
        node = found[member]
        assert isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef))
        assert parameters(node)[: len(params)] == params


@pytest.mark.parametrize("module, class_name, member, params", USED_API, ids=lambda v: str(v))
def test_fake_mirrors_member(module, class_name, member, params):
    if class_name is None:
        target = getattr(fake, member)
    else:
        owner = FAKE_CLASSES[class_name]
        annotations = getattr(owner, "__dataclass_fields__", {})
        if member in annotations:
            return
        sample_attributes = {"start", "end", "name", "function", "address", "type", "data", "icon", "file",
                             "full_name", "short_name", "progress", "cancelled", "symbol", "arch"}
        if not hasattr(owner, member):
            assert member in sample_attributes, "%s.%s missing in the fake" % (class_name, member)
            return
        target = getattr(owner, member)
    if params is not None and callable(target) and not isinstance(target, property):
        code = target.__code__
        names = list(code.co_varnames[: code.co_argcount])
        names = names[1:] if names and names[0] in ("self", "cls") else names
        assert names[: len(params)] == params, (class_name, member, names)


def _real_enum(name):
    for node in tree("enums.py").body:
        if isinstance(node, ast.ClassDef) and node.name == name:
            values = {}
            for item in node.body:
                if isinstance(item, ast.Assign) and isinstance(item.value, ast.Constant):
                    values[item.targets[0].id] = item.value.value
            return values
    raise AssertionError("enum %s not found" % name)


@pytest.mark.parametrize(
    "name", ["SymbolType", "InstructionTextTokenType", "StringType", "SegmentFlag", "SettingsScope"]
)
def test_fake_enums_match_real_values(name):
    real = _real_enum(name)
    fake_enum = getattr(fake, name)
    assert issubclass(fake_enum, enum.Enum)
    for member in fake_enum:
        assert real.get(member.name) == member.value, (name, member.name)


def test_the_settings_properties_used_by_the_plugin_are_documented():
    """Every property in plugin.SETTINGS (including "aliases" for the keys of 1.0.1) is a documented one."""
    from anti_analysis import plugin

    with open(os.path.join(API_DIR, "settings.py"), encoding="utf-8") as handle:
        source = handle.read()
    used = {name for _key, properties in plugin.SETTINGS for name in properties}
    assert "aliases" in used
    for name in sorted(used):
        assert '"%s"' % name in source, name


def test_top_level_exports_used_by_the_plugin():
    with open(os.path.join(API_DIR, "__init__.py"), encoding="utf-8") as handle:
        source = handle.read()
    for module in ("binaryview", "plugin", "settings", "interaction", "enums", "function", "basicblock"):
        assert "from .%s import *" % module in source
    for name in ("log_info", "log_warn", "log_error"):
        assert name in source
    assert sys.modules["binaryninja"] is fake
