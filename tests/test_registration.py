"""Import the repository root the way Binary Ninja does: as a package with an arbitrary name."""

from __future__ import annotations

import importlib.util
import json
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
    "anti_analysis.addTags": ("boolean", True),
    "anti_analysis.minSeverity": ("number", 1),
    "anti_analysis.minConfidence": ("number", 0),
    "anti_analysis.requireInstructionAlignment": ("boolean", True),
    "anti_analysis.maxDetections": ("number", 5000),
    "anti_analysis.customRulesPath": ("string", ""),
}
# Settings added after 1.0.1: they have no old key, so they declare no alias.
ADDED_SETTINGS = {
    "anti_analysis.maxPerRule": ("number", 200),
}
# The keys of releases up to 1.0.1, which the current keys replace.
LEGACY_GROUP = "antiAnalysisSeeker"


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
    assert binaryninja.Settings._groups == {"anti_analysis": MENU}
    assert set(binaryninja.Settings._schema) == set(EXPECTED_SETTINGS) | set(ADDED_SETTINGS)
    for key, (kind, default) in ADDED_SETTINGS.items():
        assert settings.contains(key), key
        properties = binaryninja.Settings._schema[key]
        assert properties["type"] == kind and properties["default"] == default
        assert properties["ignore"] == ["SettingsProjectScope", "SettingsResourceScope"]
        assert "aliases" not in properties
    for key, (kind, default) in EXPECTED_SETTINGS.items():
        assert settings.contains(key), key
        properties = binaryninja.Settings._schema[key]
        assert properties["type"] == kind and properties["default"] == default
        assert properties["ignore"] == ["SettingsProjectScope", "SettingsResourceScope"]
        # Binary Ninja's property for deprecated keys names the key of releases up to 1.0.1.
        assert properties["aliases"] == [LEGACY_GROUP + key[len("anti_analysis"):]]
    assert settings.get_bool("anti_analysis.addTags") is True
    assert settings.get_integer("anti_analysis.maxDetections") == 5000
    assert binaryninja.Settings._values == {}  # nothing to migrate: nothing written


def test_settings_follow_the_package_naming_rule(package_name):
    load_root(package_name)
    plugin = plugin_of(package_name)
    assert plugin.SETTINGS_GROUP == "anti_analysis"
    for key, _properties in plugin.SETTINGS:
        group, _, name = key.partition(".")
        assert group == "anti_analysis" and name and "." not in name, key
        assert plugin.legacy_key(key) == "antiAnalysisSeeker." + name


def test_added_settings_take_nothing_from_an_old_key(package_name, no_alias_support):
    """A key that no older release had is never filled from the old group."""
    binaryninja.Settings._values[LEGACY_GROUP + ".maxPerRule"] = 5
    load_root(package_name)
    plugin = plugin_of(package_name)
    assert binaryninja.Settings().get_integer("anti_analysis.maxPerRule") == 200
    assert plugin.migrate_legacy_settings() == []


OLD_VALUES = {
    LEGACY_GROUP + ".addTags": False,
    LEGACY_GROUP + ".minSeverity": 3,
    LEGACY_GROUP + ".minConfidence": 40,
    LEGACY_GROUP + ".requireInstructionAlignment": False,
    LEGACY_GROUP + ".maxDetections": 250,
    LEGACY_GROUP + ".customRulesPath": "rules/anti.json",
}


@pytest.fixture
def no_alias_support(monkeypatch):
    """A Binary Ninja core that ignores the "aliases" property, so only the plugin's own copy runs."""
    monkeypatch.setattr(binaryninja.Settings, "_move_aliases", lambda self, key, aliases: None)


def _assert_old_values_in_effect(plugin):
    settings = binaryninja.Settings()
    assert settings.get_bool("anti_analysis.addTags") is False
    assert settings.get_integer("anti_analysis.minSeverity") == 3
    assert settings.get_integer("anti_analysis.minConfidence") == 40
    assert settings.get_bool("anti_analysis.requireInstructionAlignment") is False
    assert settings.get_integer("anti_analysis.maxDetections") == 250
    assert settings.get_string("anti_analysis.customRulesPath") == "rules/anti.json"
    user = binaryninja.SettingsScope.SettingsUserScope
    assert {key: binaryninja.Settings._scopes[key] for key in EXPECTED_SETTINGS} == dict.fromkeys(EXPECTED_SETTINGS, user)
    config = plugin.load_config()
    assert (config.add_tags, config.require_alignment, config.custom_rules_path) == (False, False, "rules/anti.json")
    assert (config.options.min_severity, config.options.min_confidence, config.options.max_detections) == (3, 0.4, 250)


def test_values_of_an_older_version_are_kept_on_upgrade(package_name):
    """A user who changed settings in 1.0.1 keeps them after upgrading: Binary Ninja moves them."""
    stored = binaryninja.Settings._values
    stored.update(OLD_VALUES)
    load_root(package_name)
    plugin = plugin_of(package_name)
    _assert_old_values_in_effect(plugin)
    assert not [key for key in stored if key.startswith(LEGACY_GROUP + ".")]
    assert plugin.migrate_legacy_settings() == []  # nothing left for the plugin's own copy


def test_values_of_an_older_version_are_kept_without_alias_support(package_name, no_alias_support):
    """Where the core leaves the old entries alone, the plugin copies them itself."""
    stored = binaryninja.Settings._values
    stored.update(OLD_VALUES)
    load_root(package_name)
    plugin = plugin_of(package_name)
    _assert_old_values_in_effect(plugin)
    # The copy never deletes an old entry itself.
    assert {key: stored[key] for key in OLD_VALUES} == OLD_VALUES
    assert any(level == "info" and "kept 6 setting(s) saved by an older version" in text
               for level, text in binaryninja.LOG)


def test_migration_never_overrides_a_current_value_and_runs_once(package_name, no_alias_support):
    stored = binaryninja.Settings._values
    stored.update({LEGACY_GROUP + ".minSeverity": 2, LEGACY_GROUP + ".addTags": False,
                   "anti_analysis.minSeverity": 4})
    load_root(package_name)
    plugin = plugin_of(package_name)
    settings = binaryninja.Settings()
    assert settings.get_integer("anti_analysis.minSeverity") == 4
    assert settings.get_bool("anti_analysis.addTags") is False
    # Running it again (or a later start) changes nothing.
    snapshot = dict(stored)
    assert plugin.migrate_legacy_settings() == []
    assert plugin.migrate_legacy_settings(settings) == []
    assert stored == snapshot
    # A value the user changes after the upgrade is not replaced by the old one.
    settings.set_bool("anti_analysis.addTags", True)
    assert plugin.migrate_legacy_settings(settings) == []
    assert settings.get_bool("anti_analysis.addTags") is True


@pytest.mark.parametrize("key, old, expected", [
    ("addTags", "false", True),            # wrong type: ignored, default kept
    ("addTags", 0, True),
    ("minSeverity", True, 1),
    ("minSeverity", "3", 1),
    ("minSeverity", None, 1),
    ("minSeverity", float("nan"), 1),
    ("minSeverity", 99, 5),                # clamped as load_config() would
    ("minConfidence", -5, 0),
    ("maxDetections", 10 ** 400, 100000),
    ("maxDetections", 250.0, 250),
    ("customRulesPath", ["a"], ""),
    ("customRulesPath", {"x": 1}, ""),
])
def test_unexpected_old_values_are_ignored_or_clamped(package_name, no_alias_support, key, old, expected):
    binaryninja.Settings._values[LEGACY_GROUP + "." + key] = old
    load_root(package_name)
    settings = binaryninja.Settings()
    getter = {bool: settings.get_bool, int: settings.get_integer, str: settings.get_string}[type(expected)]
    assert getter("anti_analysis." + key) == expected


def test_a_moved_value_of_the_wrong_type_falls_back_to_the_default(package_name):
    binaryninja.Settings._values.update({LEGACY_GROUP + ".minSeverity": "bogus", LEGACY_GROUP + ".addTags": "no"})
    load_root(package_name)
    plugin = plugin_of(package_name)
    assert plugin.migrate_legacy_settings() == []
    config = plugin.load_config()
    assert config.options.min_severity == 1


def test_unreadable_or_odd_settings_documents_are_tolerated(package_name, monkeypatch):
    load_root(package_name)
    plugin = plugin_of(package_name)
    settings = binaryninja.Settings()
    for raw in ("", "not json", "[1, 2]", "null", '"text"'):
        monkeypatch.setattr(binaryninja.Settings, "serialize_settings", lambda self, *a, _raw=raw, **k: _raw)
        assert plugin.migrate_legacy_settings(settings) == []

    def broken(self, *args, **kwargs):
        raise RuntimeError("settings unavailable")

    monkeypatch.setattr(binaryninja.Settings, "serialize_settings", broken)
    assert plugin.migrate_legacy_settings(settings) == []
    # A settings document grouped by key parts (instead of flat keys) is read as well.
    nested = json.dumps({LEGACY_GROUP: {"maxDetections": 77, "addTags": False},
                         "anti_analysis": {"addTags": True}})
    monkeypatch.setattr(binaryninja.Settings, "serialize_settings", lambda self, *a, **k: nested)
    assert plugin.migrate_legacy_settings(settings) == ["anti_analysis.maxDetections"]
    assert settings.get_integer("anti_analysis.maxDetections") == 77
    assert settings.get_bool("anti_analysis.addTags") is True


def test_a_failing_write_does_not_stop_registration(package_name, no_alias_support, monkeypatch):
    def refuse(self, *args, **kwargs):
        raise RuntimeError("read-only settings")

    monkeypatch.setattr(binaryninja.Settings, "set_integer", refuse)
    binaryninja.Settings._values[LEGACY_GROUP + ".maxDetections"] = 9
    binaryninja.Settings._values[LEGACY_GROUP + ".addTags"] = False
    load_root(package_name)
    plugin = plugin_of(package_name)
    assert plugin._REGISTERED is True
    settings = binaryninja.Settings()
    assert settings.get_integer("anti_analysis.maxDetections") == 5000
    assert settings.get_bool("anti_analysis.addTags") is False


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


def test_broken_plugin_import_is_not_hidden(package_name, monkeypatch):
    """An ImportError that is not about binaryninja is a real bug and must reach Binary Ninja's log."""
    monkeypatch.setitem(sys.modules, package_name + ".anti_analysis.plugin", None)
    with pytest.raises(ImportError) as info:
        load_root(package_name)
    assert info.value.name == package_name + ".anti_analysis.plugin"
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
