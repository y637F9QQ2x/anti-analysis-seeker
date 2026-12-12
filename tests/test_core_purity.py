"""Static checks of the engineering rules (imports, stdlib-only core, Python 3.10 syntax)."""

from __future__ import annotations

import ast
import os
import sys

import pytest

REPO = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
PACKAGE = os.path.join(REPO, "anti_analysis")
CORE = os.path.join(PACKAGE, "core")
PACKAGE_NAME = os.path.basename(PACKAGE)


def python_files(*roots):
    found = []
    for root in roots:
        for directory, _dirs, files in os.walk(root):
            if "__pycache__" in directory:
                continue
            found.extend(os.path.join(directory, name) for name in sorted(files) if name.endswith(".py"))
    return sorted(found)


PLUGIN_FILES = python_files(PACKAGE) + [os.path.join(REPO, "__init__.py")]
CORE_FILES = python_files(CORE)
TEST_FILES = python_files(os.path.join(REPO, "tests"))


def parse(path, feature_version=None):
    with open(path, encoding="utf-8") as handle:
        source = handle.read()
    kwargs = {} if feature_version is None else {"feature_version": feature_version}
    return source, ast.parse(source, filename=path, **kwargs)


def imported_modules(tree):
    for node in ast.walk(tree):
        if isinstance(node, ast.Import):
            for alias in node.names:
                yield 0, alias.name
        elif isinstance(node, ast.ImportFrom):
            yield node.level, node.module or ""


def relative(path):
    return os.path.relpath(path, REPO)


def test_file_lists_are_complete():
    names = {relative(p).replace(os.sep, "/") for p in PLUGIN_FILES}
    for expected in (
        "__init__.py",
        "anti_analysis/__init__.py",
        "anti_analysis/plugin.py",
        "anti_analysis/bn_adapter.py",
        "anti_analysis/core/models.py",
        "anti_analysis/core/rules.py",
        "anti_analysis/core/matchers.py",
        "anti_analysis/core/reporter.py",
    ):
        assert expected in names


@pytest.mark.parametrize("path", CORE_FILES, ids=relative)
def test_core_is_stdlib_only(path):
    _source, tree = parse(path)
    for level, module in imported_modules(tree):
        top = module.split(".")[0]
        assert top != "binaryninja", relative(path)
        if level == 0:
            assert top in sys.stdlib_module_names or top == "__future__", (relative(path), module)


@pytest.mark.parametrize("path", PLUGIN_FILES, ids=relative)
def test_plugin_imports_are_relative(path):
    _source, tree = parse(path)
    for level, module in imported_modules(tree):
        if level == 0:
            assert module.split(".")[0] != PACKAGE_NAME, (relative(path), module)
            assert module.split(".")[0] in sys.stdlib_module_names | {"__future__", "binaryninja"}, module


@pytest.mark.parametrize("path", PLUGIN_FILES, ids=relative)
def test_only_adapter_and_plugin_import_binaryninja(path):
    _source, tree = parse(path)
    uses_bn = any(module.split(".")[0] == "binaryninja" for level, module in imported_modules(tree) if level == 0)
    if uses_bn:
        assert relative(path).replace(os.sep, "/") in ("anti_analysis/bn_adapter.py", "anti_analysis/plugin.py")


FORBIDDEN_MODULES = {"tomllib", "subprocess", "socket", "urllib", "http", "requests", "ctypes", "pickle", "marshal"}
FORBIDDEN_CALLS = {"eval", "exec", "compile", "__import__", "breakpoint"}
FORBIDDEN_TYPING = {"Self", "TypeAlias", "override", "TypeVarTuple", "Unpack", "LiteralString", "Never"}
FORBIDDEN_ATTRIBUTES = {("enum", "StrEnum"), ("itertools", "batched"), ("datetime", "UTC"), ("asyncio", "TaskGroup")}


@pytest.mark.parametrize("path", PLUGIN_FILES + TEST_FILES, ids=relative)
def test_python310_compatible_syntax(path):
    source, tree = parse(path, feature_version=(3, 10))
    for node in ast.walk(tree):
        assert not isinstance(node, getattr(ast, "TryStar", ())), "except* needs Python 3.11"
        assert not isinstance(node, getattr(ast, "TypeAlias", ())), "type statements need Python 3.12"
        if isinstance(node, (ast.FunctionDef, ast.ClassDef, ast.AsyncFunctionDef)):
            assert not getattr(node, "type_params", None), "PEP 695 generics need Python 3.12"
        if isinstance(node, ast.JoinedStr):
            for value in node.values:
                if isinstance(value, ast.FormattedValue):
                    segment = ast.get_source_segment(source, value.value) or ""
                    assert "\\" not in segment, "backslash inside an f-string expression (Python 3.12+)"
                    for inner in ast.walk(value.value):
                        assert not (isinstance(inner, ast.Constant) and isinstance(inner.value, str)), (
                            relative(path), node.lineno, "string literal inside an f-string expression"
                        )


@pytest.mark.parametrize("path", PLUGIN_FILES, ids=relative)
def test_no_forbidden_constructs(path):
    _source, tree = parse(path)
    for level, module in imported_modules(tree):
        if level == 0:
            assert module.split(".")[0] not in FORBIDDEN_MODULES, (relative(path), module)
    for node in ast.walk(tree):
        if isinstance(node, ast.Call) and isinstance(node.func, ast.Name):
            assert node.func.id not in FORBIDDEN_CALLS, (relative(path), node.func.id)
        if isinstance(node, ast.ImportFrom) and node.module in ("typing", "typing_extensions"):
            assert not {a.name for a in node.names} & FORBIDDEN_TYPING, relative(path)
        if isinstance(node, ast.ImportFrom) and node.module:
            for alias in node.names:
                assert (node.module, alias.name) not in FORBIDDEN_ATTRIBUTES, relative(path)
        if isinstance(node, ast.Attribute) and isinstance(node.value, ast.Name):
            assert (node.value.id, node.attr) not in FORBIDDEN_ATTRIBUTES, relative(path)
            assert not (node.value.id == "os" and node.attr in ("system", "popen")), relative(path)


@pytest.mark.parametrize("path", PLUGIN_FILES, ids=relative)
def test_modules_use_postponed_annotations(path):
    source, tree = parse(path)
    if os.path.basename(path) == "__init__.py":
        return
    futures = [n for n in tree.body if isinstance(n, ast.ImportFrom) and n.module == "__future__"]
    assert any(a.name == "annotations" for n in futures for a in n.names), relative(path)


def test_root_init_has_the_required_guard():
    source, tree = parse(os.path.join(REPO, "__init__.py"))
    assert len(tree.body) == 1 and isinstance(tree.body[0], ast.Try)
    handler = tree.body[0].handlers[0]
    assert isinstance(handler.type, ast.Name) and handler.type.id == "ImportError"
    assert "from .anti_analysis.plugin import register as _r" in source
    # Only a missing Binary Ninja (or an import outside a package) is tolerated; every other
    # ImportError inside the plugin package is re-raised so it reaches Binary Ninja's log.
    assert handler.name == "_exc"
    assert len(handler.body) == 1 and isinstance(handler.body[0], ast.If)
    guard = handler.body[0]
    assert len(guard.body) == 1 and isinstance(guard.body[0], ast.Raise) and guard.body[0].exc is None
    assert not guard.orelse
    assert ast.unparse(guard.test) == "__package__ and (_exc.name or '').partition('.')[0] != 'binaryninja'"
