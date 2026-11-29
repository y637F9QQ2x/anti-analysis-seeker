"""Import the repository root the way Binary Ninja does: as a package with an arbitrary name."""

from __future__ import annotations

import importlib.util
import os
import sys
import uuid

import pytest

import binaryninja

REPO = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
MENU = "Anti-Analysis Seeker"
EXPECTED_COMMANDS = {
    MENU + "\\Scan Binary": "view",
    MENU + "\\Scan Current Function": "function",
    MENU + "\\Export Report...": "view",
    MENU + "\\Remove Tags": "view",
}
EXPECTED_SETTINGS = {
    "antiAnalysisSeeker.addTags": ("boolean", True),
    "antiAnalysisSeeker.minSeverity": ("number", 1),
    "antiAnalysisSeeker.minConfidence": ("number", 0),
    "antiAnalysisSeeker.requireInstructionAlignment": ("boolean", True),
    "antiAnalysisSeeker.maxDetections": ("number", 5000),
    "antiAnalysisSeeker.customRulesPath": ("string", ""),
}


def load_root(name):
    spec = importlib.util.spec_from_file_location(
        name, os.path.join(REPO, "__init__.py"), submodule_search_locations=[REPO]
    )
    module = importlib.util.module_from_spec(spec)
    sys.modules[name] = module
    spec.loader.exec_module(module)
    return module


def forget(name):
    for key in list(sys.modules):
        if key == name or key.startswith(name + "."):
            del sys.modules[key]


@pytest.fixture
def package_name():
    name = "aas_%s" % uuid.uuid4().hex[:16]
    yield name
    forget(name)


def plugin_of(name):
    return sys.modules[name + ".anti_analysis.plugin"]


def test_import_registers_commands(package_name):
    assert binaryninja.PluginCommand.registered == []
    load_root(package_name)
    assert {c.name: c.kind for c in binaryninja.PluginCommand.registered} == EXPECTED_COMMANDS
    plugin = plugin_of(package_name)
    assert plugin.__name__ == package_name + ".anti_analysis.plugin"
    assert plugin._REGISTERED is True
    assert all(callable(c.action) and c.description for c in binaryninja.PluginCommand.registered)


def test_second_call_is_a_noop(package_name):
    load_root(package_name)
    plugin = plugin_of(package_name)
    commands = list(binaryninja.PluginCommand.registered)
    schema = dict(binaryninja.Settings._schema)
    assert plugin.register() is False
    assert plugin.register() is False
    assert binaryninja.PluginCommand.registered == commands
    assert binaryninja.Settings._schema == schema


def test_settings_are_registered(package_name):
    load_root(package_name)
    settings = binaryninja.Settings()
    assert binaryninja.Settings._groups == {"antiAnalysisSeeker": MENU}
    for key, (kind, default) in EXPECTED_SETTINGS.items():
        assert settings.contains(key), key
        properties = binaryninja.Settings._schema[key]
        assert properties["type"] == kind and properties["default"] == default
        assert properties["ignore"] == ["SettingsProjectScope", "SettingsResourceScope"]
    assert settings.get_bool("antiAnalysisSeeker.addTags") is True
    assert settings.get_integer("antiAnalysisSeeker.maxDetections") == 5000


def test_independent_installs_register_separately(package_name):
    second = package_name + "_b"
    try:
        load_root(package_name)
        load_root(second)
        assert len(binaryninja.PluginCommand.registered) == 2 * len(EXPECTED_COMMANDS)
        assert plugin_of(package_name) is not plugin_of(second)
    finally:
        forget(second)


def test_missing_binaryninja_is_tolerated(package_name, monkeypatch):
    monkeypatch.setitem(sys.modules, "binaryninja", None)
    module = load_root(package_name)
    assert module.__name__ == package_name
    assert package_name + ".anti_analysis.plugin" not in sys.modules
    assert binaryninja.PluginCommand.registered == []


def test_registered_actions_work(package_name, x86_sample):
    load_root(package_name)
    commands = {c.name: c for c in binaryninja.PluginCommand.registered}
    bv, functions = x86_sample
    scan = commands[MENU + "\\Scan Binary"]
    assert scan.is_valid(bv) is True and scan.is_valid(None) is False
    scan.action(bv)
    assert len(bv.reports) == 1 and "**Total detections:** 19" in bv.reports[0][1]
    commands[MENU + "\\Scan Current Function"].action(bv, functions.vm)
    assert bv.reports[1][0].endswith("/ check_vm")
    commands[MENU + "\\Remove Tags"].action(bv)
    assert bv.all_tags() == []
