from __future__ import annotations

import ast
import json
import os
import re

import pytest

REPO = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
MANIFEST_PATH = os.path.join(REPO, "plugin.json")

REQUIRED_KEYS = {
    "pluginmetadataversion": int,
    "name": str,
    "type": list,
    "api": list,
    "description": str,
    "longdescription": str,
    "license": dict,
    "platforms": list,
    "installinstructions": dict,
    "dependencies": dict,
    "version": str,
    "author": str,
    "minimumbinaryninjaversion": int,
}
ALLOWED_TYPES = {"core", "ui", "architecture", "binaryview", "helper", "sync"}
ALLOWED_PLATFORMS = {"Darwin", "Linux", "Windows"}
FORBIDDEN_NAME_WORDS = ("binary ninja", "binaryninja", "binja", "vector35", "vector 35", "plugin", "extension")
INSTALL_TEXT = "Install via the Extension Manager (Plugins > Manage Extensions)."
VERSION_RE = re.compile(r"(0|[1-9][0-9]*)\.(0|[1-9][0-9]*)\.(0|[1-9][0-9]*)")

MIT_TEXT = """MIT License

Copyright (c) 2026 Kazuma Matsumoto

Permission is hereby granted, free of charge, to any person obtaining a copy
of this software and associated documentation files (the "Software"), to deal
in the Software without restriction, including without limitation the rights
to use, copy, modify, merge, publish, distribute, sublicense, and/or sell
copies of the Software, and to permit persons to whom the Software is
furnished to do so, subject to the following conditions:

The above copyright notice and this permission notice shall be included in all
copies or substantial portions of the Software.

THE SOFTWARE IS PROVIDED "AS IS", WITHOUT WARRANTY OF ANY KIND, EXPRESS OR
IMPLIED, INCLUDING BUT NOT LIMITED TO THE WARRANTIES OF MERCHANTABILITY,
FITNESS FOR A PARTICULAR PURPOSE AND NONINFRINGEMENT. IN NO EVENT SHALL THE
AUTHORS OR COPYRIGHT HOLDERS BE LIABLE FOR ANY CLAIM, DAMAGES OR OTHER
LIABILITY, WHETHER IN AN ACTION OF CONTRACT, TORT OR OTHERWISE, ARISING FROM,
OUT OF OR IN CONNECTION WITH THE SOFTWARE OR THE USE OR OTHER DEALINGS IN THE
SOFTWARE.
"""


def _no_duplicates(pairs):
    keys = [key for key, _value in pairs]
    assert len(keys) == len(set(keys)), "duplicate keys in plugin.json"
    return dict(pairs)


@pytest.fixture(scope="module")
def manifest():
    with open(MANIFEST_PATH, "rb") as handle:
        raw = handle.read()
    assert not raw.startswith(b"\xef\xbb\xbf"), "plugin.json must not start with a BOM"
    return json.loads(raw.decode("utf-8"), object_pairs_hook=_no_duplicates)


def test_required_keys_and_types(manifest):
    for key, expected_type in REQUIRED_KEYS.items():
        assert key in manifest, key
        value = manifest[key]
        assert isinstance(value, expected_type) and not isinstance(value, bool), (key, value)


def test_metadata_values(manifest):
    assert manifest["pluginmetadataversion"] == 2
    assert manifest["api"] == ["python3"]
    assert manifest["platforms"] == ["Darwin", "Linux", "Windows"]
    assert set(manifest["platforms"]) <= ALLOWED_PLATFORMS
    assert manifest["minimumbinaryninjaversion"] == 10601
    assert manifest["author"] == "Kazuma Matsumoto"
    assert manifest["description"] == "Detect anti-debug, anti-VM and anti-sandbox checks"
    assert manifest["name"] == "Anti-Analysis Seeker"


def test_longdescription_is_shown_instead_of_the_readme(manifest):
    """100+ characters of Markdown make the Extension Manager show this text instead of the README,
    whose relative [LICENSE](LICENSE) link would not work there."""
    from anti_analysis import plugin
    from anti_analysis.core.rules import RuleSet

    long = manifest["longdescription"]
    assert 100 <= len(long) < 4000
    assert "## Features" in long and "## Usage" in long
    assert long.index("## Features") < long.index("## Usage")
    assert "`Plugins > Anti-Analysis Seeker`" in long and "`Settings > Anti-Analysis Seeker`" in long
    for command in plugin.COMMAND_NAMES:
        assert command.split("\\")[-1] in long, command
    assert "%d built-in rules" % len(RuleSet.builtin()) in long
    assert "](" not in long, "no links: relative ones break in the Extension Manager"
    lowered = long.lower()
    for phrase in ("the first", "the only", "best", "better", "faster"):
        assert phrase not in lowered, phrase


def test_type_list(manifest):
    types = manifest["type"]
    assert types and all(isinstance(t, str) for t in types)
    assert set(types) <= ALLOWED_TYPES
    assert types == ["helper"]


def test_version(manifest):
    assert VERSION_RE.fullmatch(manifest["version"])
    assert manifest["version"] == "1.1.0"
    with open(os.path.join(REPO, "anti_analysis", "__init__.py"), encoding="utf-8") as handle:
        tree = ast.parse(handle.read())
    versions = [
        node.value.value
        for node in tree.body
        if isinstance(node, ast.Assign) and any(getattr(t, "id", None) == "__version__" for t in node.targets)
    ]
    assert versions == [manifest["version"]]


def test_name_has_no_forbidden_words(manifest):
    name = manifest["name"].lower()
    for word in FORBIDDEN_NAME_WORDS:
        assert word not in name, word
    assert manifest["name"].strip() == manifest["name"] and len(manifest["name"]) <= 64


def test_install_instructions_and_dependencies(manifest):
    assert set(manifest["installinstructions"]) == set(manifest["platforms"])
    assert all(isinstance(v, str) for v in manifest["installinstructions"].values())
    assert all(v == INSTALL_TEXT for v in manifest["installinstructions"].values())
    assert manifest["dependencies"] == {}


def test_manifest_file_format(manifest):
    """UTF-8 without BOM, LF only, 2-space indent, non-ASCII kept, exactly one trailing newline."""
    with open(MANIFEST_PATH, "rb") as handle:
        raw = handle.read()
    assert not raw.startswith(b"\xef\xbb\xbf")
    assert b"\r" not in raw
    assert raw.endswith(b"}\n") and not raw.endswith(b"\n\n")
    assert raw.decode("utf-8") == json.dumps(manifest, indent=2, ensure_ascii=False) + "\n"


def test_license(manifest):
    assert manifest["license"]["name"] == "MIT"
    with open(os.path.join(REPO, "LICENSE"), encoding="utf-8") as handle:
        license_file = handle.read()
    assert license_file == MIT_TEXT
    assert manifest["license"]["text"] == MIT_TEXT


def test_repository_files_exist():
    for name in ("__init__.py", "plugin.json", "LICENSE", "README.md", "pyproject.toml", ".gitignore"):
        assert os.path.isfile(os.path.join(REPO, name)), name
    with open(os.path.join(REPO, ".gitignore"), encoding="utf-8") as handle:
        ignored = set(handle.read().split())
    assert {"__pycache__/", "*.pyc", ".pytest_cache/", "*.bndb", "dist/", "*.egg-info/"} <= ignored
    assert {".coverage", "htmlcov/"} <= ignored
    with open(os.path.join(REPO, "pyproject.toml"), encoding="utf-8") as handle:
        pyproject = handle.read()
    assert '[tool.pytest.ini_options]\ntestpaths = ["tests"]\naddopts = "--import-mode=importlib -q"' in pyproject


def test_pyproject_configures_only_the_development_tools():
    with open(os.path.join(REPO, "pyproject.toml"), encoding="utf-8") as handle:
        pyproject = handle.read()
    assert pyproject.splitlines()[0] == (
        "# Anti-Analysis Seeker is a Binary Ninja plugin, not an installable Python distribution."
    )
    assert "[project]" not in pyproject
    assert 'source = ["anti_analysis/core"]' in pyproject and "branch = true" in pyproject
    assert 'include = ["anti_analysis/core/*"]' in pyproject
    assert "fail_under = 90" in pyproject and "show_missing = true" in pyproject


def test_gitattributes_forces_lf():
    with open(os.path.join(REPO, ".gitattributes"), "rb") as handle:
        assert handle.read() == b"* text=auto eol=lf\n"


def test_ci_and_release_workflows():
    workflows = os.path.join(REPO, ".github", "workflows")
    with open(os.path.join(workflows, "ci.yml"), encoding="utf-8") as handle:
        ci = handle.read()
    assert "os: [ubuntu-latest, windows-latest]" in ci
    assert "macos" not in ci.lower()
    assert 'python-version: ["3.10", "3.11", "3.12", "3.13"]' in ci
    assert "fail-fast: false" in ci
    assert 'python -m pip install pytest "coverage[toml]"' in ci
    assert "python -m coverage run -m pytest tests/ -v" in ci and "python -m coverage report" in ci
    with open(os.path.join(workflows, "release.yml"), encoding="utf-8") as handle:
        assert "uses: Vector35/plugin_actions@v1" in handle.read()


def _readme():
    with open(os.path.join(REPO, "README.md"), encoding="utf-8") as handle:
        return handle.read()


def test_readme_documents_every_builtin_rule_accurately():
    from anti_analysis.core.rules import RuleSet

    rules = RuleSet.builtin()
    readme = _readme()
    assert "## Built-in rules (%d)" % len(rules) in readme
    rows = {}
    for line in readme.splitlines():
        if line.startswith("| `"):
            cells = [cell.strip() for cell in line.strip().strip("|").split("|")]
            rows[cells[0].strip("`")] = cells
    for rule in rules:
        assert rule.id in rows, rule.id
        cells = rows[rule.id]
        severities = [int(cell) for cell in cells[1:] if cell.isdigit()]
        assert severities and severities[-1] == rule.severity, (rule.id, cells)
        if rule.detection_type == "API_CALL":
            assert cells[-1] == "%.2f" % rule.confidence, (rule.id, cells)
            for name in rule.patterns:
                assert name in cells[1], (rule.id, name)


def test_readme_documents_every_setting():
    from anti_analysis import plugin

    readme = _readme()
    for key, properties in plugin.SETTINGS:
        assert "`%s`" % key in readme, key
        default = properties["default"]
        shown = "empty" if default == "" else json.dumps(default)
        row = [line for line in readme.splitlines() if line.startswith("| `%s`" % key)][0]
        assert shown in row, (key, row)
        assert "| %s |" % properties["title"] in row, (key, row)


def test_readme_lists_every_exclusion_of_the_sandbox_rule():
    from anti_analysis.core.patterns import parse_string_pattern
    from anti_analysis.core.rules import RuleSet

    row = [line for line in _readme().splitlines() if line.startswith("| `str_sandbox` |")][0]
    phrases = [phrase for pattern in RuleSet.builtin().get("str_sandbox").patterns
               for phrase in parse_string_pattern(pattern).exclude]
    assert phrases
    for phrase in phrases:
        assert '"%s"' % phrase in row, (phrase, row)


def _section(readme, heading):
    start = readme.index(heading + "\n")
    end = readme.find("\n## ", start + len(heading))
    return readme[start:] if end < 0 else readme[start:end]


def test_readme_installation_and_prior_art():
    readme = _readme()
    assert "Extension Manager" in readme and "Plugins > Manage Extensions" in readme
    assert "## Prior art" in readme
    assert readme.index("## Prior art") < readme.index("## Development") < readme.index("## License")
    prior = _section(readme, "## Prior art")
    for name in ("AntiDebugSeeker", "LAC Co., Ltd.", "github.com/LAC-Japan/IDA_Plugin_AntiDebugSeeker",
                 "github.com/LAC-Japan/Ghidra_AntiDebugSeeker", "capa", "Mandiant", "github.com/mandiant/capa",
                 "al-khaser", "pafish", "Alberto Ortega", "YARA", "VirusTotal", "github.com/VirusTotal/yara",
                 "Capstone", "Nguyen Anh Quynh", "github.com/capstone-engine/capstone"):
        assert name in prior, name
    # Each credited project is named with its license.
    for license_name in ("BSD-3-Clause", "Apache-2.0", "GPL-2.0", "GPL-3.0"):
        assert license_name in prior, license_name
    assert "No code from these projects is used; this implementation follows the public documentation" in prior
    assert "No rule files from these projects are used" in prior
    assert "not affiliated with or endorsed by" in prior
    assert "grateful" in prior


def test_readme_prior_art_makes_no_claim_of_superiority():
    prior = _section(_readme(), "## Prior art").lower()
    for phrase in ("the first", "the only", "best", "better", "faster", "superior", "unlike", "outperform"):
        assert phrase not in prior, phrase


def test_readme_names_the_one_bundled_third_party_file():
    license_section = _section(_readme(), "## License")
    assert ".github/workflows/release.yml" in license_section
    assert "github.com/Vector35/sample_plugin" in license_section and "MIT" in license_section
    with open(os.path.join(REPO, ".github", "workflows", "release.yml"), encoding="utf-8") as handle:
        assert "Copy this file into your own plugin repository" in handle.read()


def test_readme_documents_the_settings_migration():
    from anti_analysis import plugin

    readme = _readme()
    assert "Versions up to 1.0.1 stored these settings under `antiAnalysisSeeker.<name>`" in readme
    assert plugin.legacy_key(plugin.KEY_ADD_TAGS) == "antiAnalysisSeeker.addTags"
    assert "`antiAnalysisSeeker.addTags`" in readme


def test_readme_hygiene():
    readme = _readme()
    assert "Matsumoto" not in readme, "no author byline in the README"
    assert readme.rstrip("\n").endswith("MIT, see [LICENSE](LICENSE).")
    lowered = readme.lower()
    for phrase in ("co-authored" + "-by", "generated " + "with", "anthro" + "pic", "cl" + "aude", "chat" + "gpt", "open" + "ai",
                   "llm"):
        assert phrase not in lowered, phrase
    for path in ("c:/users", "c:\\users", "c:/" + "tools", "c:\\" + "tools", "/home/", "/users/"):
        assert path not in lowered, path
