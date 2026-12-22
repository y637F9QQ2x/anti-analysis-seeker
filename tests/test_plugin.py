"""Behaviour of the Binary Ninja commands (run against the fake API)."""

from __future__ import annotations

import json
import os

import pytest

import binaryninja

from anti_analysis import bn_adapter, plugin


@pytest.fixture
def commands(monkeypatch):
    monkeypatch.setattr(plugin, "_REGISTERED", False)
    assert plugin.register() is True
    return {command.name: command for command in binaryninja.PluginCommand.registered}


def logged(level, fragment):
    return any(entry_level == level and fragment in text for entry_level, text in binaryninja.LOG)


def test_scan_command_reports_and_tags(commands, x86_sample, x86_expected):
    bv, _functions = x86_sample
    commands[plugin.CMD_SCAN].action(bv)
    assert len(bv.reports) == 1
    title, markdown, plaintext = bv.reports[0]
    assert title == "Anti-Analysis Seeker: sample.exe"
    assert markdown == plaintext
    assert markdown.startswith("# Anti-Analysis Seeker: sample.exe\n")
    assert "**Total detections:** 19" in markdown
    for rule_id, address in x86_expected:
        assert "(`%s`)" % rule_id in markdown
        assert "`%#x`" % address in markdown
    assert "19 tag(s) added with tag type 'Anti-Analysis'" in markdown
    assert "Scanned 4096 byte(s) in 1 region(s)" in markdown
    assert len(bv.all_tags()) == 19
    assert logged("info", "19 detection(s)")


def test_rescan_does_not_duplicate_tags(commands, x86_sample):
    bv, _functions = x86_sample
    commands[plugin.CMD_SCAN].action(bv)
    commands[plugin.CMD_SCAN].action(bv)
    assert len(bv.all_tags()) == 19
    assert "0 tag(s) added" in bv.reports[1][1]


def test_settings_change_behaviour(commands, x86_sample):
    settings = binaryninja.Settings()
    settings.set_integer(plugin.KEY_MIN_SEVERITY, 5)
    settings.set_bool(plugin.KEY_ADD_TAGS, False)
    bv, _functions = x86_sample
    commands[plugin.CMD_SCAN].action(bv)
    markdown = bv.reports[0][1]
    assert "**Total detections:** 2" in markdown
    assert "ins_vmware_backdoor" in markdown and "const_thread_hide_from_debugger" in markdown
    assert bv.all_tags() == []


def test_confidence_alignment_and_limit_settings(commands, x86_sample):
    settings = binaryninja.Settings()
    settings.set_integer(plugin.KEY_MIN_CONFIDENCE, 80)
    bv, _functions = x86_sample
    result = plugin.run_scan(bv, show_report=False, add_tags=False)
    assert result.detections and all(d.confidence >= 0.8 for d in result.detections)
    settings.set_integer(plugin.KEY_MIN_CONFIDENCE, 0)
    settings.set_bool(plugin.KEY_REQUIRE_ALIGNMENT, False)
    relaxed = plugin.run_scan(bv, show_report=False, add_tags=False)
    assert ("ins_rdtsc", 0x401058) in {(d.rule.id, d.offset) for d in relaxed.detections}
    settings.set_integer(plugin.KEY_MAX_DETECTIONS, 5)
    commands[plugin.CMD_SCAN].action(bv)
    assert "omitted by the configured limits" in bv.reports[-1][1]
    assert "**Total detections:** 5" in bv.reports[-1][1]


def test_load_config_defaults_and_clamping(commands):
    config = plugin.load_config()
    assert (config.options.min_severity, config.options.min_confidence, config.options.max_detections) == (1, 0.0, 5000)
    assert config.add_tags and config.require_alignment and config.custom_rules_path == ""
    settings = binaryninja.Settings()
    settings.set_integer(plugin.KEY_MIN_SEVERITY, 9)
    settings.set_integer(plugin.KEY_MIN_CONFIDENCE, -5)
    settings.set_integer(plugin.KEY_MAX_DETECTIONS, 0)
    config = plugin.load_config()
    assert (config.options.min_severity, config.options.min_confidence, config.options.max_detections) == (5, 0.0, 1)


def test_load_config_without_registered_settings():
    binaryninja.Settings.reset()
    config = plugin.load_config()
    assert config.add_tags is True and config.options.max_detections == 5000


def test_clamp_helper():
    assert plugin._clamp_int("7", 1, 5, 2) == 5
    assert plugin._clamp_int(None, 1, 5, 2) == 2
    assert plugin._clamp_int(True, 1, 5, 2) == 2


def test_custom_rules_file(commands, x86_sample, tmp_path):
    rules = {
        "version": 1,
        "rules": [{
            "id": "custom_service",
            "name": "VirtualBox service name",
            "category": "ANTI_VM",
            "description": "custom rule",
            "detection_type": "STRING",
            "patterns": ["VBoxService"],
            "severity": 5,
        }],
    }
    path = tmp_path / "rules.json"
    path.write_text(json.dumps(rules), encoding="utf-8")
    binaryninja.Settings().set_string(plugin.KEY_CUSTOM_RULES, str(path))
    bv, _functions = x86_sample
    commands[plugin.CMD_SCAN].action(bv)
    markdown = bv.reports[0][1]
    assert "(`custom_service`)" in markdown
    assert "Loaded 1 custom rule(s) from" in markdown
    assert "**Total detections:** 20" in markdown


@pytest.mark.parametrize("content", ["{not json", '{"rules": [{"id": "x"}]}', None])
def test_invalid_custom_rules_fall_back_to_builtins(commands, x86_sample, tmp_path, content):
    path = tmp_path / "rules.json"
    if content is not None:
        path.write_text(content, encoding="utf-8")
    binaryninja.Settings().set_string(plugin.KEY_CUSTOM_RULES, str(path))
    bv, _functions = x86_sample
    commands[plugin.CMD_SCAN].action(bv)
    markdown = bv.reports[0][1]
    assert "Custom rules not loaded from" in markdown
    assert "**Total detections:** 19" in markdown
    assert logged("error", "Custom rules not loaded")


def _custom_rule(rule_id, **changes):
    rule = {
        "id": rule_id,
        "name": "custom " + rule_id,
        "category": "ANTI_VM",
        "description": "custom rule",
        "detection_type": "STRING",
        "patterns": ["VBoxService"],
        "severity": 3,
    }
    rule.update(changes)
    return rule


def test_huge_integer_confidence_falls_back_to_builtins(tmp_path):
    from anti_analysis.core.rules import RuleSet

    path = tmp_path / "rules.json"
    path.write_text(json.dumps({"version": 1, "rules": [_custom_rule("huge", confidence=10 ** 400)]}),
                    encoding="utf-8")
    ruleset, notes = plugin.load_ruleset(str(path))
    assert ruleset is RuleSet.builtin()
    assert len(notes) == 1 and notes[0].startswith("Custom rules not loaded from") and "confidence" in notes[0]


def test_custom_rules_that_overflow_the_merged_set_fall_back_to_builtins(commands, x86_sample, tmp_path):
    from anti_analysis.core.rules import MAX_RULES, RuleSet

    count = 1000
    assert count <= MAX_RULES < count + len(RuleSet.builtin())
    path = tmp_path / "rules.json"
    path.write_text(json.dumps([_custom_rule("custom_%d" % index) for index in range(count)]), encoding="utf-8")
    assert len(RuleSet.from_json(path.read_bytes())) == count  # the file itself is valid
    ruleset, notes = plugin.load_ruleset(str(path))
    assert ruleset is RuleSet.builtin()
    assert len(notes) == 1 and "Custom rules not loaded" in notes[0] and "at most %d" % MAX_RULES in notes[0]
    binaryninja.Settings().set_string(plugin.KEY_CUSTOM_RULES, str(path))
    bv, _functions = x86_sample
    commands[plugin.CMD_SCAN].action(bv)
    assert len(bv.reports) == 1
    markdown = bv.reports[0][1]
    assert "Custom rules not loaded from" in markdown and "**Total detections:** 19" in markdown
    assert not logged("error", "scan failed")


def test_function_command(commands, x86_sample):
    bv, functions = x86_sample
    commands[plugin.CMD_SCAN_FUNCTION].action(bv, functions.thread)
    title, markdown, _plain = bv.reports[0]
    assert title == "Anti-Analysis Seeker: sample.exe / hide_thread"
    assert "**Total detections:** 2" in markdown


def test_export_json(commands, x86_sample, tmp_path, monkeypatch):
    target = tmp_path / "report.json"
    monkeypatch.setattr(binaryninja, "SAVE_FILENAME", str(target))
    bv, _functions = x86_sample
    commands[plugin.CMD_EXPORT].action(bv)
    payload = json.loads(target.read_text(encoding="utf-8"))
    assert payload["detection_count"] == 19
    assert payload["format"] == "anti-analysis-seeker/1"
    assert any("Scanned" in note for note in payload["notes"])
    assert bv.reports == [] and bv.all_tags() == []
    assert binaryninja.PROMPTS[0][2] == "sample-anti-analysis.md"
    assert logged("info", "report written to")


def test_export_markdown_and_bytes_path(commands, x86_sample, tmp_path, monkeypatch):
    target = tmp_path / "report.md"
    monkeypatch.setattr(binaryninja, "SAVE_FILENAME", str(target).encode("utf-8"))
    bv, _functions = x86_sample
    commands[plugin.CMD_EXPORT].action(bv)
    text = target.read_text(encoding="utf-8")
    assert text.startswith("# Anti-Analysis Seeker: sample.exe\n") and "**Total detections:** 19" in text


def test_export_dialog_cancelled(commands, x86_sample):
    bv, _functions = x86_sample
    commands[plugin.CMD_EXPORT].action(bv)
    assert bv.reports == [] and len(binaryninja.PROMPTS) == 1


def test_export_write_failure_is_logged(commands, x86_sample, tmp_path, monkeypatch):
    monkeypatch.setattr(binaryninja, "SAVE_FILENAME", str(tmp_path / "missing" / "dir" / "r.json"))
    bv, _functions = x86_sample
    commands[plugin.CMD_EXPORT].action(bv)
    assert logged("error", "scan failed")


def test_remove_tags_command(commands, x86_sample):
    bv, _functions = x86_sample
    commands[plugin.CMD_SCAN].action(bv)
    assert bv.all_tags()
    commands[plugin.CMD_REMOVE_TAGS].action(bv)
    assert bv.all_tags() == []
    assert logged("info", "removed tag type 'Anti-Analysis'")
    commands[plugin.CMD_REMOVE_TAGS].action(bv)
    assert logged("info", "no 'Anti-Analysis' tags to remove")


def test_scan_task_cancel_progress_and_errors(x86_sample, monkeypatch):
    bv, _functions = x86_sample
    task = plugin.ScanTask(bv)
    task.start()
    assert task.finished and task.result is not None and task.error is None
    assert task.progress.startswith("Anti-Analysis Seeker: ")
    cancelled = plugin.ScanTask(bv)
    cancelled.cancelled = True
    cancelled.start()
    assert cancelled.result is None and cancelled.error is None
    assert logged("warn", "scan cancelled")

    def explode(*args, **kwargs):
        raise RuntimeError("boom")

    monkeypatch.setattr(bn_adapter, "scan_view", explode)
    failing = plugin.ScanTask(bv)
    failing.start()
    assert failing.error == "RuntimeError: boom"
    assert logged("error", "scan failed: RuntimeError: boom")


def test_report_title_and_view_name():
    unnamed = binaryninja.BinaryView(b"", filename="")
    assert plugin.report_title(unnamed) == "Anti-Analysis Seeker: binary view"

    class Broken:
        file = None

    assert plugin.report_title(Broken(), function=type("F", (), {"name": "f"})()) == (
        "Anti-Analysis Seeker: binary view / f"
    )


def test_setting_definitions_are_consistent():
    keys = [key for key, _props in plugin.SETTINGS]
    assert len(keys) == len(set(keys))
    for key, properties in plugin.SETTINGS:
        assert key.startswith(plugin.SETTINGS_GROUP + ".")
        assert {"title", "type", "default", "description", "ignore"} <= set(properties)
        json.dumps(properties)
        if properties["type"] == "number":
            assert properties["minValue"] <= properties["default"] <= properties["maxValue"]


def test_log_helper_falls_back_without_logger_argument(monkeypatch):
    messages = []
    monkeypatch.setattr(binaryninja, "log_info", lambda text: messages.append(text))
    plugin._log("info", "hello")
    plugin._log("nonexistent-level", "ignored")
    assert messages == ["hello"]


def test_settings_failures_fall_back_to_defaults(monkeypatch):
    class BrokenSettings:
        def __init__(self, *args, **kwargs):
            raise RuntimeError("settings unavailable")

    monkeypatch.setattr(binaryninja, "Settings", BrokenSettings)
    config = plugin.load_config()
    assert config.add_tags is True and config.options.min_severity == 1
    assert config.custom_rules_path == ""


def test_summary_notes_without_stats():
    from anti_analysis.core.scanner import ScanResult

    assert plugin._summary_notes(ScanResult()) == []


def test_scan_task_tolerates_progress_and_cancel_failures(x86_sample):
    class FragileTask(plugin.ScanTask):
        @property
        def progress(self):
            return ""

        @progress.setter
        def progress(self, value):
            if value != plugin.MENU + ": scanning...":
                raise RuntimeError("status bar gone")

        @property
        def cancelled(self):
            raise RuntimeError("task handle gone")

        @cancelled.setter
        def cancelled(self, value):
            pass

    bv, _functions = x86_sample
    task = FragileTask(bv)
    task.start()
    assert task.error is None and task.result is not None
    assert len(task.result.detections) == 19


def test_custom_rules_path_that_is_not_a_regular_file_falls_back_to_builtins(tmp_path):
    from anti_analysis.core.rules import RuleSet

    for path in (str(tmp_path), str(tmp_path / "rules") + chr(0) + ".json"):
        ruleset, notes = plugin.load_ruleset(path)
        assert ruleset is RuleSet.builtin(), path
        assert len(notes) == 1 and notes[0].startswith("Custom rules not loaded from"), path


@pytest.mark.skipif(not hasattr(os, "mkfifo"), reason="named pipes need os.mkfifo")
def test_custom_rules_path_on_a_named_pipe_does_not_block(tmp_path):
    import threading

    from anti_analysis.core.rules import RuleSet

    fifo = tmp_path / "rules.json"
    os.mkfifo(str(fifo))  # no writer ever opens it
    outcome = []
    worker = threading.Thread(target=lambda: outcome.append(plugin.load_ruleset(str(fifo))), daemon=True)
    worker.start()
    worker.join(10)
    assert not worker.is_alive(), "load_ruleset blocked on a named pipe"
    ruleset, notes = outcome[0]
    assert ruleset is RuleSet.builtin()
    assert "not a regular file" in notes[0]


def test_max_per_rule_setting(commands):
    config = plugin.load_config()
    assert config.options.max_per_rule == 200  # the default keeps the output of earlier versions
    settings = binaryninja.Settings()
    assert settings.contains(plugin.KEY_MAX_PER_RULE)
    assert settings.get_integer(plugin.KEY_MAX_PER_RULE) == 200
    rx = binaryninja.SegmentFlag.SegmentReadable | binaryninja.SegmentFlag.SegmentExecutable
    bv = binaryninja.BinaryView(bytes.fromhex("0F 31 90") * 5, start=0x1000)
    bv.add_segment(0x1000, 15, rx)
    full = plugin.run_scan(bv, show_report=False, add_tags=False)
    assert [(d.rule.id, d.offset) for d in full.detections] == [("ins_rdtsc", 0x1000 + 3 * i) for i in range(5)]
    settings.set_integer(plugin.KEY_MAX_PER_RULE, 2)
    assert plugin.load_config().options.max_per_rule == 2
    capped = plugin.run_scan(bv, show_report=False, add_tags=False)
    assert [(d.rule.id, d.offset) for d in capped.detections] == [("ins_rdtsc", 0x1000), ("ins_rdtsc", 0x1003)]
    assert capped.truncated == {"ins_rdtsc": 3}
    commands[plugin.CMD_SCAN].action(bv)
    markdown = bv.reports[-1][1]
    # Markdown escapes the underscores of the notes.
    assert "3 detection(s) omitted by the configured limits (ins\\_rdtsc: 3)" in markdown
    assert ("limits: 2 per rule (anti\\_analysis.maxPerRule), 5000 in total (anti\\_analysis.maxDetections)"
            in markdown)
    assert logged("warn", "omitted by the configured limits")


def test_max_per_rule_setting_is_clamped(commands):
    settings = binaryninja.Settings()
    settings.set_integer(plugin.KEY_MAX_PER_RULE, 0)
    assert plugin.load_config().options.max_per_rule == 1
    settings.set_integer(plugin.KEY_MAX_PER_RULE, 10 ** 9)
    assert plugin.load_config().options.max_per_rule == 100000


def test_max_per_rule_without_registered_settings():
    binaryninja.Settings.reset()
    assert plugin.load_config().options.max_per_rule == 200


def test_scan_notes_are_logged_as_warnings(commands, x86_sample, monkeypatch):
    bv, _functions = x86_sample
    monkeypatch.setattr(bv, "read", lambda addr, length: b"")
    commands[plugin.CMD_SCAN].action(bv)
    assert "Reading code failed for" in bv.reports[-1][1]
    assert logged("warn", "Anti-Analysis Seeker: Reading code failed for")


def test_clean_scan_logs_no_warnings(commands, x86_sample):
    bv, _functions = x86_sample
    commands[plugin.CMD_SCAN].action(bv)
    assert not [text for level, text in binaryninja.LOG if level == "warn"]


def test_summary_notes_name_the_limits_only_with_options():
    from anti_analysis.core.scanner import ScanOptions, ScanResult

    result = ScanResult(truncated={"ins_int3": 3})
    assert plugin._summary_notes(result) == ["3 detection(s) omitted by the configured limits (ins_int3: 3)"]
    assert plugin._summary_notes(result, ScanOptions(max_per_rule=7, max_detections=9)) == [
        "3 detection(s) omitted by the configured limits (ins_int3: 3); "
        "limits: 7 per rule (anti_analysis.maxPerRule), 9 in total (anti_analysis.maxDetections)"
    ]
