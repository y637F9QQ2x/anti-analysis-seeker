"""Binary Ninja integration: settings, commands and the background scan task."""

from __future__ import annotations

import json
import math
import os
import stat
import threading
import traceback
from dataclasses import dataclass
from typing import Any, Callable, Dict, List, Optional, Tuple

import binaryninja as bn

from . import bn_adapter
from .core.errors import ParseError, ScanCancelled
from .core.reporter import to_json, to_markdown
from .core.rules import MAX_RULES_JSON_BYTES, RuleSet
from .core.scanner import DEFAULT_MAX_DETECTIONS, DEFAULT_MAX_PER_RULE, ScanOptions, ScanResult

LOGGER_NAME = "AntiAnalysisSeeker"
MENU = "Anti-Analysis Seeker"

SETTINGS_GROUP = "anti_analysis"
KEY_ADD_TAGS = SETTINGS_GROUP + ".addTags"
KEY_MIN_SEVERITY = SETTINGS_GROUP + ".minSeverity"
KEY_MIN_CONFIDENCE = SETTINGS_GROUP + ".minConfidence"
KEY_REQUIRE_ALIGNMENT = SETTINGS_GROUP + ".requireInstructionAlignment"
KEY_MAX_DETECTIONS = SETTINGS_GROUP + ".maxDetections"
KEY_MAX_PER_RULE = SETTINGS_GROUP + ".maxPerRule"
KEY_CUSTOM_RULES = SETTINGS_GROUP + ".customRulesPath"

# Releases up to 1.0.1 registered the same settings in the group "antiAnalysisSeeker".  Each
# current key names its old key under "aliases" (Binary Ninja's property for deprecated keys):
# when the setting is registered, Binary Ninja 6.0 moves a value saved under the old key to the
# new one.  migrate_legacy_settings() is the fallback for a value still left under an old key,
# so nobody loses a setting on upgrade.
LEGACY_SETTINGS_GROUP = "antiAnalysisSeeker"


def legacy_key(key: str) -> str:
    """The key that releases up to 1.0.1 used for the current setting ``key``."""
    return LEGACY_SETTINGS_GROUP + key[len(SETTINGS_GROUP):]


_IGNORE = ["SettingsProjectScope", "SettingsResourceScope"]
SETTINGS = (
    (KEY_ADD_TAGS, {
        "title": "Add tags",
        "type": "boolean",
        "default": True,
        "description": "Tag every detection with the 'Anti-Analysis' tag type after a scan.",
        "ignore": _IGNORE,
        "aliases": [legacy_key(KEY_ADD_TAGS)],
    }),
    (KEY_MIN_SEVERITY, {
        "title": "Minimum severity",
        "type": "number",
        "default": 1,
        "minValue": 1,
        "maxValue": 5,
        "description": "Only run rules with at least this severity (1 = info ... 5 = critical).",
        "ignore": _IGNORE,
        "aliases": [legacy_key(KEY_MIN_SEVERITY)],
    }),
    (KEY_MIN_CONFIDENCE, {
        "title": "Minimum confidence (percent)",
        "type": "number",
        "default": 0,
        "minValue": 0,
        "maxValue": 100,
        "description": "Drop detections whose confidence is below this percentage.",
        "ignore": _IGNORE,
        "aliases": [legacy_key(KEY_MIN_CONFIDENCE)],
    }),
    (KEY_REQUIRE_ALIGNMENT, {
        "title": "Require instruction alignment",
        "type": "boolean",
        "default": True,
        "description": "Only report byte patterns that start at an instruction of an analyzed function.",
        "ignore": _IGNORE,
        "aliases": [legacy_key(KEY_REQUIRE_ALIGNMENT)],
    }),
    (KEY_MAX_DETECTIONS, {
        "title": "Maximum detections",
        "type": "number",
        "default": DEFAULT_MAX_DETECTIONS,
        "minValue": 1,
        "maxValue": 100000,
        "description": "Upper bound on the number of reported detections.",
        "ignore": _IGNORE,
        "aliases": [legacy_key(KEY_MAX_DETECTIONS)],
    }),
    # Added after 1.0.5: no key of an older release to carry over, hence no "aliases".
    (KEY_MAX_PER_RULE, {
        "title": "Maximum detections per rule",
        "type": "number",
        "default": DEFAULT_MAX_PER_RULE,
        "minValue": 1,
        "maxValue": 100000,
        "description": "Upper bound on the number of reported detections of one rule (the lowest addresses "
                       "are kept).",
        "ignore": _IGNORE,
    }),
    (KEY_CUSTOM_RULES, {
        "title": "Custom rules file",
        "type": "string",
        "default": "",
        "uiSelectionAction": "file",
        "description": "Optional JSON rules file merged with the built-in rules (a rule with the same id "
                       "replaces the built-in one).",
        "ignore": _IGNORE,
        "aliases": [legacy_key(KEY_CUSTOM_RULES)],
    }),
)

CMD_SCAN = MENU + "\\Scan Binary"
CMD_SCAN_FUNCTION = MENU + "\\Scan Current Function"
CMD_EXPORT = MENU + "\\Export Report..."
CMD_REMOVE_TAGS = MENU + "\\Remove Tags"
COMMAND_NAMES = (CMD_SCAN, CMD_SCAN_FUNCTION, CMD_EXPORT, CMD_REMOVE_TAGS)

_REGISTERED = False
_LOCK = threading.Lock()


def _log(level: str, message: str) -> None:
    function = getattr(bn, "log_" + level, None)
    if function is None:
        return
    try:
        function(message, LOGGER_NAME)
    except TypeError:
        function(message)


# --------------------------------------------------------------------------
# configuration
# --------------------------------------------------------------------------
@dataclass
class ScanConfig:
    options: ScanOptions
    add_tags: bool = True
    require_alignment: bool = True
    custom_rules_path: str = ""


_DEFAULTS = {key: properties["default"] for key, properties in SETTINGS}


def _read_setting(getter: str, key: str, default: Any = None) -> Any:
    """Read a setting, falling back to its declared default if it is not registered."""
    fallback = _DEFAULTS.get(key) if default is None else default
    try:
        settings = bn.Settings()
        if not settings.contains(key):
            return fallback
        return getattr(settings, getter)(key)
    except Exception:
        return fallback


def _clamp_int(value: Any, low: int, high: int, default: int) -> int:
    if isinstance(value, bool):
        return default
    try:
        number = int(value)
    except (TypeError, ValueError, OverflowError):
        return default
    return max(low, min(high, number))


def load_config() -> ScanConfig:
    """Read the plugin settings, clamping out-of-range values."""
    min_severity = _clamp_int(_read_setting("get_integer", KEY_MIN_SEVERITY, 1), 1, 5, 1)
    min_confidence = _clamp_int(_read_setting("get_integer", KEY_MIN_CONFIDENCE, 0), 0, 100, 0)
    max_detections = _clamp_int(
        _read_setting("get_integer", KEY_MAX_DETECTIONS, DEFAULT_MAX_DETECTIONS), 1, 100000, DEFAULT_MAX_DETECTIONS
    )
    max_per_rule = _clamp_int(
        _read_setting("get_integer", KEY_MAX_PER_RULE, DEFAULT_MAX_PER_RULE), 1, 100000, DEFAULT_MAX_PER_RULE
    )
    custom = _read_setting("get_string", KEY_CUSTOM_RULES, "")
    options = ScanOptions(
        min_severity=min_severity,
        min_confidence=min_confidence / 100.0,
        max_detections=max_detections,
        max_per_rule=max_per_rule,
    )
    return ScanConfig(
        options=options,
        add_tags=bool(_read_setting("get_bool", KEY_ADD_TAGS, True)),
        require_alignment=bool(_read_setting("get_bool", KEY_REQUIRE_ALIGNMENT, True)),
        custom_rules_path=custom if isinstance(custom, str) else "",
    )


def _read_rules_file(path: str) -> bytes:
    """The first ``MAX_RULES_JSON_BYTES + 1`` bytes of the regular file ``path``.

    Opened without blocking, so a named pipe or a device cannot stall the scan;
    anything but a regular file raises ``OSError``.
    """
    flags = os.O_RDONLY | getattr(os, "O_BINARY", 0) | getattr(os, "O_NONBLOCK", 0)
    descriptor = os.open(path, flags)
    try:
        handle = os.fdopen(descriptor, "rb")
    except Exception:
        os.close(descriptor)
        raise
    with handle:
        if not stat.S_ISREG(os.fstat(handle.fileno()).st_mode):
            raise OSError("not a regular file")
        return handle.read(MAX_RULES_JSON_BYTES + 1)


def load_ruleset(path: str) -> Tuple[RuleSet, List[str]]:
    """Built-in rules, merged with the custom rules file if one is configured."""
    builtin = RuleSet.builtin()
    path = (path or "").strip()
    if not path:
        return builtin, []
    try:
        data = _read_rules_file(path)
        custom = RuleSet.from_json(data)
        # The merge can exceed the rule-set limit too (built-in plus custom rules).
        merged = builtin.merged(custom)
    except (OSError, ParseError, ValueError) as exc:  # ValueError: e.g. a path containing a NUL
        message = "Custom rules not loaded from " + path + ": " + str(exc)
        _log("error", message)
        return builtin, [message]
    return merged, ["Loaded %d custom rule(s) from %s" % (len(custom), path)]


# --------------------------------------------------------------------------
# scanning
# --------------------------------------------------------------------------
def _view_name(bv: Any) -> str:
    try:
        name = os.path.basename(bv.file.filename)
    except Exception:
        name = ""
    return name or "binary view"


def report_title(bv: Any, function: Any = None) -> str:
    title = MENU + ": " + _view_name(bv)
    if function is not None:
        title += " / " + str(getattr(function, "name", "function"))
    return title


def _summary_notes(result: ScanResult, options: Optional[ScanOptions] = None) -> List[str]:
    notes = []
    stats = result.stats
    if stats:
        notes.append(
            "Scanned %d byte(s) in %d region(s), %d string(s), %d API reference(s) and %d operand(s) "
            "with %d rule(s)"
            % (
                stats.get("bytes", 0),
                stats.get("regions", 0),
                stats.get("strings", 0),
                stats.get("api_refs", 0),
                stats.get("immediates", 0),
                stats.get("rules", 0),
            )
        )
    if result.truncated:
        parts = ", ".join("%s: %d" % (rule_id, count) for rule_id, count in sorted(result.truncated.items()))
        note = "%d detection(s) omitted by the configured limits (%s)" % (result.dropped, parts)
        if options is not None:
            note += "; limits: %d per rule (%s), %d in total (%s)" % (
                options.max_per_rule, KEY_MAX_PER_RULE, options.max_detections, KEY_MAX_DETECTIONS
            )
        notes.append(note)
    return notes


def run_scan(
    bv: Any,
    function: Any = None,
    export_path: Optional[str] = None,
    show_report: bool = True,
    add_tags: Optional[bool] = None,
    progress: Optional[Callable[[str], None]] = None,
    cancelled: Optional[Callable[[], bool]] = None,
) -> ScanResult:
    """Scan, optionally tag, then show and/or export the report."""
    config = load_config()
    ruleset, notes = load_ruleset(config.custom_rules_path)
    result = bn_adapter.scan_view(
        bv,
        ruleset,
        config.options,
        function=function,
        require_alignment=config.require_alignment,
        progress=progress,
        cancelled=cancelled,
    )
    notes.extend(result.notes)
    summary = _summary_notes(result, config.options)
    notes.extend(summary)
    # Every note of the scan names a cap, a failed read or a fallback that left data unscanned or
    # unreported; it goes to the log at warn level as well as into the report.
    for note in result.notes:
        _log("warn", "%s: %s" % (MENU, note))
    if result.truncated:
        _log("warn", "%s: %s" % (MENU, summary[-1]))
    tag = config.add_tags if add_tags is None else add_tags
    if tag and result.detections:
        added = bn_adapter.apply_tags(bv, result.detections)
        notes.append("%d tag(s) added with tag type '%s'" % (added, bn_adapter.TAG_TYPE_NAME))
    title = report_title(bv, function)
    markdown = to_markdown(result.detections, title=title, notes=notes)
    if export_path:
        content = to_json(result.detections, notes) if export_path.lower().endswith(".json") else markdown
        with open(export_path, "w", encoding="utf-8", newline="\n") as handle:
            handle.write(content)
        _log("info", "%s: report written to %s" % (MENU, export_path))
    if show_report:
        bv.show_markdown_report(title, markdown, markdown)
    _log("info", "%s: %d detection(s)" % (title, len(result.detections)))
    return result


class ScanTask(bn.BackgroundTaskThread):
    """Runs :func:`run_scan` in a cancellable Binary Ninja background task."""

    def __init__(
        self,
        bv: Any,
        function: Any = None,
        export_path: Optional[str] = None,
        show_report: bool = True,
        add_tags: Optional[bool] = None,
    ) -> None:
        bn.BackgroundTaskThread.__init__(self, MENU + ": scanning...", True)
        self.bv = bv
        self.function = function
        self.export_path = export_path
        self.show_report = show_report
        self.add_tags = add_tags
        self.result: Optional[ScanResult] = None
        self.error: Optional[str] = None

    def _set_progress(self, text: str) -> None:
        try:
            self.progress = MENU + ": " + text
        except Exception:
            pass

    def _is_cancelled(self) -> bool:
        try:
            return bool(self.cancelled)
        except Exception:
            return False

    def run(self) -> None:
        try:
            self.result = run_scan(
                self.bv,
                self.function,
                self.export_path,
                self.show_report,
                self.add_tags,
                self._set_progress,
                self._is_cancelled,
            )
        except ScanCancelled:
            _log("warn", MENU + ": scan cancelled")
        except Exception as exc:
            self.error = "%s: %s" % (type(exc).__name__, exc)
            _log("error", MENU + ": scan failed: " + self.error + "\n" + traceback.format_exc())


# --------------------------------------------------------------------------
# commands
# --------------------------------------------------------------------------
def _is_valid_view(bv: Any) -> bool:
    return bv is not None


def _cmd_scan(bv: Any) -> None:
    ScanTask(bv).start()


def _cmd_scan_function(bv: Any, function: Any) -> None:
    ScanTask(bv, function=function).start()


def _cmd_export(bv: Any) -> None:
    default = os.path.splitext(_view_name(bv))[0] + "-anti-analysis.md"
    path = bn.get_save_filename_input("Save anti-analysis report", "Markdown (*.md);;JSON (*.json)", default)
    if not path:
        return
    if isinstance(path, bytes):
        path = path.decode("utf-8", "replace")
    ScanTask(bv, export_path=str(path), show_report=False, add_tags=False).start()


def _cmd_remove_tags(bv: Any) -> None:
    if bn_adapter.remove_tags(bv):
        _log("info", "%s: removed tag type '%s'" % (MENU, bn_adapter.TAG_TYPE_NAME))
    else:
        _log("info", "%s: no '%s' tags to remove" % (MENU, bn_adapter.TAG_TYPE_NAME))


_SETTERS = {"boolean": "set_bool", "number": "set_integer", "string": "set_string"}


def _user_settings(settings: Any) -> Dict[str, Any]:
    """The values saved in the user scope (the user's settings file); empty if unreadable."""
    try:
        raw = settings.serialize_settings(scope=bn.SettingsScope.SettingsUserScope)
        data = json.loads(raw) if raw else {}
    except Exception:
        return {}
    return data if isinstance(data, dict) else {}


def _stored(data: Dict[str, Any], key: str) -> Tuple[bool, Any]:
    """``(found, value)`` of ``key`` in a flat or a group-nested settings document."""
    if key in data:
        return True, data[key]
    node: Any = data
    for part in key.split("."):
        if not isinstance(node, dict) or part not in node:
            return False, None
        node = node[part]
    return True, node


def _migrated_value(properties: Dict[str, Any], value: Any) -> Any:
    """``value`` converted for a setting with ``properties``, or ``None`` if it does not fit."""
    kind = properties["type"]
    if kind == "boolean":
        return value if isinstance(value, bool) else None
    if kind == "string":
        return value if isinstance(value, str) else None
    if isinstance(value, bool) or not isinstance(value, (int, float)):
        return None
    if isinstance(value, float) and not math.isfinite(value):
        return None
    # The same clamping load_config() applies to a value that is out of range.
    return max(properties["minValue"], min(properties["maxValue"], int(value)))


def migrate_legacy_settings(settings: Any = None) -> List[str]:
    """Carry user values saved under the keys of releases up to 1.0.1 over to the current keys.

    Binary Ninja normally does this itself through the "aliases" property; this covers a
    value still left under an old key.  A value stored under ``antiAnalysisSeeker.<name>``
    in the user scope is copied to ``anti_analysis.<name>`` unless that key already has a
    user value, so running this again changes nothing.  Values of the wrong type are
    skipped, numbers are clamped to the setting's range, and no old entry is deleted here.
    Returns the keys that were written.
    """
    if settings is None:
        settings = bn.Settings()
    stored = _user_settings(settings)
    written = []
    for key, properties in SETTINGS:
        if "aliases" not in properties:
            continue  # added after 1.0.1: there is no old key to carry over
        if _stored(stored, key)[0]:
            continue  # the user already chose a value under the current key
        found, value = _stored(stored, legacy_key(key))
        if not found:
            continue
        value = _migrated_value(properties, value)
        if value is None:
            _log("warn", "%s: ignored the old setting %s (unexpected value)" % (MENU, legacy_key(key)))
            continue
        try:
            setter = getattr(settings, _SETTERS[properties["type"]])
            done = setter(key, value, scope=bn.SettingsScope.SettingsUserScope)
        except Exception:
            done = False
        if done:
            written.append(key)
    if written:
        _log("info", "%s: kept %d setting(s) saved by an older version (%s)" % (MENU, len(written), ", ".join(written)))
    return written


def _register_settings() -> None:
    settings = bn.Settings()
    settings.register_group(SETTINGS_GROUP, MENU)
    for key, properties in SETTINGS:
        settings.register_setting(key, json.dumps(properties))
    migrate_legacy_settings(settings)


def register() -> bool:
    """Register settings and commands once.  Returns ``False`` on repeated calls."""
    global _REGISTERED
    with _LOCK:
        if _REGISTERED:
            return False
        _register_settings()
        bn.PluginCommand.register(
            CMD_SCAN,
            "Scan the binary for anti-debug, anti-VM and anti-sandbox checks",
            _cmd_scan,
            _is_valid_view,
        )
        bn.PluginCommand.register_for_function(
            CMD_SCAN_FUNCTION,
            "Scan the current function for anti-debug, anti-VM and anti-sandbox checks",
            _cmd_scan_function,
        )
        bn.PluginCommand.register(
            CMD_EXPORT,
            "Scan the binary and save the report as Markdown or JSON",
            _cmd_export,
            _is_valid_view,
        )
        bn.PluginCommand.register(
            CMD_REMOVE_TAGS,
            "Remove all tags created by Anti-Analysis Seeker",
            _cmd_remove_tags,
            _is_valid_view,
        )
        _REGISTERED = True
        return True
