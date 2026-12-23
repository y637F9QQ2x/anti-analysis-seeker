# Anti-Analysis Seeker

A Binary Ninja plugin that statically finds anti-debug, anti-VM and anti-sandbox
checks and reports them grouped by category. Optionally, it also tags each hit.

Nothing is executed or emulated. The plugin reads the bytes, symbols, strings and
disassembly that Binary Ninja has already produced, and it makes no network
connections.

## Commands

All commands are in the **Plugins > Anti-Analysis Seeker** menu:

| Command | What it does |
|---|---|
| Scan Binary | Scans the whole view in a cancellable background task and opens a Markdown report |
| Scan Current Function | Same, limited to the current function's instructions, the calls it makes and the strings it references |
| Export Report... | Scans and saves the report as Markdown (`.md`) or JSON (`.json`) without showing it or adding tags |
| Remove Tags | Deletes the `Anti-Analysis` tag type and every tag that uses it |

By default each detection is tagged with the `Anti-Analysis` tag type: an address tag
inside functions, a data tag elsewhere. Scanning again does not duplicate existing tags.

## Settings

Find these under **Settings > Anti-Analysis Seeker**:

| Key | Title | Default | Meaning |
|---|---|---|---|
| `anti_analysis.addTags` | Add tags | `true` | Tag detections after a scan |
| `anti_analysis.minSeverity` | Minimum severity | `1` | Only run rules with at least this severity (1 info, 2 low, 3 medium, 4 high, 5 critical) |
| `anti_analysis.minConfidence` | Minimum confidence (percent) | `0` | Drop detections below this confidence (percent) |
| `anti_analysis.requireInstructionAlignment` | Require instruction alignment | `true` | Only report byte patterns that start at an instruction of an analyzed function |
| `anti_analysis.maxDetections` | Maximum detections | `5000` | Upper bound on reported detections (most severe kept) |
| `anti_analysis.maxPerRule` | Maximum detections per rule | `200` | Upper bound on reported detections of one rule (lowest addresses kept) |
| `anti_analysis.customRulesPath` | Custom rules file | empty | Optional JSON rules file merged with the built-in rules |

Versions up to 1.0.1 stored these settings under `antiAnalysisSeeker.<name>` (for example
`antiAnalysisSeeker.addTags`). Each setting declares its old key as an alias, so when the
plugin loads, Binary Ninja moves a value you saved under an old key to the new key, and
upgrading keeps your settings. If a value is still left under an old key, the plugin copies
it to the new key itself, unless the new key already has a value of yours. A value of the
wrong type is ignored, and a number outside the allowed range is clamped. After the move
the values exist only under the new keys, so an older version of the plugin would start
from its defaults again. `anti_analysis.maxPerRule` was added later and has no old key.

## Built-in rules (33)

### API references (`API_CALL`)

| Rule id | Names | Severity | Base confidence |
|---|---|---|---|
| `api_is_debugger_present` | IsDebuggerPresent | 4 | 0.90 |
| `api_check_remote_debugger_present` | CheckRemoteDebuggerPresent | 4 | 0.90 |
| `api_nt_query_information_process` | NtQueryInformationProcess, ZwQueryInformationProcess | 3 | 0.60 |
| `api_nt_set_information_thread` | NtSetInformationThread, ZwSetInformationThread | 4 | 0.70 |
| `api_output_debug_string` | OutputDebugStringA, OutputDebugStringW | 2 | 0.40 |
| `api_get_tick_count` | GetTickCount, GetTickCount64 | 1 | 0.25 |
| `api_query_performance_counter` | QueryPerformanceCounter | 1 | 0.25 |

Evidence comes from import symbols, the code references to them (call sites), function
symbols carrying the name (thunks such as `j_IsDebuggerPresent`), and string literals equal
to the name, as used with `GetProcAddress`.

Before matching, names are normalized: module qualifiers (`KERNEL32!`), import prefixes
(`__imp_`, `j_`) and decorations (`@0`, `@IAT`) are removed. A name can match exactly,
case-insensitively, or by containing a pattern of six or more characters.

Some evidence is dropped as redundant. Import entries are left out once call sites of the
same API are found. String literals are left out when the API is also imported.

### Instruction byte patterns (`INSTRUCTION`)

| Rule id | Pattern(s) | Severity |
|---|---|---|
| `ins_rdtsc` | `0F 31` (rdtsc), `0F 01 F9` (rdtscp) | 2 |
| `ins_cpuid` | `0F A2` | 1 |
| `ins_cpuid_hypervisor_leaf` | `mov eax, 0x4000000x` followed within 16 bytes by cpuid | 4 |
| `ins_cpuid_hypervisor_bit` | cpuid followed within 24 bytes by a test of ECX bit 31 (`bt`, `test`, `and`, `shr`) | 4 |
| `ins_int2d` | `CD 2D` | 4 |
| `ins_int3` | single `CC` (runs of `CC` padding are ignored) | 1 |
| `ins_int3_long` | `CD 03` | 3 |
| `ins_ud2` | `0F 0B` | 1 |
| `ins_vmware_backdoor` | `mov dx, 5658h` / `mov edx, 5658h` followed within 16 bytes by `in al/eax, dx` | 5 |
| `ins_vmware_magic` | `mov r32, 564D5868h` ('VMXh') | 4 |
| `ins_peb_access` | `FS:[30h]` / `GS:[60h]` PEB loads, directly or through the TEB (`FS:[18h]`, `GS:[30h]`, then `[reg+30h]` / `[reg+60h]` through the register just loaded) | 2 |

### Constants (`CONSTANT`)

These rules need Binary Ninja's disassembly. They never match in a plain byte buffer.

| Rule id | Evidence | Severity |
|---|---|---|
| `const_peb_being_debugged` | a read of `[reg+2]` within 24 bytes after `reg` was loaded with the PEB (`fs:[0x30]`, `gs:[0x60]` or through the TEB) | 4 |
| `const_nt_global_flag` | `and`/`test`/`cmp` with `0x70` on the value read from PEB+0x68 (x86) or PEB+0xBC (x64) | 4 |
| `const_process_debug_port` | `7` set up by `mov`/`push` (or `lea reg, [zero+7]`) within 48 bytes before a call to Nt/ZwQueryInformationProcess | 4 |
| `const_process_debug_object_handle` | the same for `0x1E` | 4 |
| `const_process_debug_flags` | the same for `0x1F` | 4 |
| `const_thread_hide_from_debugger` | the same for `0x11` before Nt/ZwSetInformationThread | 5 |

The PEB rules follow the register. The instruction that reads `+2`, `+0x68` or `+0xBC`
must use the register that the previous step loaded. Without this, unrelated arithmetic
such as `lea r8, [r14*2+2]` right after a PEB load would count as a BeingDebugged check.

The argument rules ignore comparisons such as `cmp edx, 7`. They accept the `lea` form
because compilers sometimes materialize a small constant that way, for example
`lea edx, [rbx+7]` when `rbx` is known to be zero.

To stay fast, the adapter doesn't disassemble the whole binary. It only disassembles
instructions in two places:

- before the calls named by these rules
- after instructions that read an absolute FS/GS address

In both cases it takes every basic block of the same function within the byte window.
That includes branch targets, not only fall-through code.

### Strings (`STRING`, case-insensitive)

| Rule id | Text | Severity |
|---|---|---|
| `str_virtualbox` | VBox, VirtualBox | 3 |
| `str_vmware` | VMware, vmtoolsd, vmhgfs, vmmouse | 3 |
| `str_qemu` | QEMU, KVMKVMKVM | 3 |
| `str_virtual` | the word "Virtual" (excludes phrases such as "pure virtual", "virtual memory") | 1 |
| `str_sandbox` | Sandbox (excludes "no-sandbox", "disable-sandbox") | 2 |
| `str_sandboxie` | Sbiedll, SbieSvc, SbieDrv | 4 |
| `str_wine` | wine_get_version, wine_get_unix_file_name, wine_get_host_version, the word "Wine" | 3 |
| `str_xen` | the word "Xen", XenVMM, xenservice, xenevtchn | 3 |
| `str_hyperv` | Hyper-V, Microsoft Hv | 2 |

Strings come from Binary Ninja's string list. If a string has no code references, its
confidence is multiplied by 0.75.

## Confidence and limitations

A detection's confidence is the rule's base confidence multiplied by a factor for the kind
of evidence. For example, a call site counts more than a string with the same name. Treat
confidence as a ranking aid, not a probability.

If a detection lies inside a function that Binary Ninja recognized as library code
(`LibraryFunctionSymbol`, for example MSVC CRT functions matched by signatures), its
confidence is halved and the detail names the function.

Known limitations:

- **It is static.** Values that are computed at run time, APIs that are called through
  registers after `GetProcAddress`, and encrypted strings are not seen.
- **Some rules also fire on benign code.** Compilers and runtimes emit `int3`, `ud2`,
  `cpuid`, `rdtsc` and timing APIs. These rules therefore have low severity and confidence.
  Generic words like "Virtual" and "Sandbox" are weak indicators.
- **Byte patterns are x86/x86-64 encodings.** On a view (or function) of another
  architecture, the byte-pattern rules and the search for FS/GS reads are skipped, and the
  report notes the skipped byte-pattern rules. The API and string rules work for any
  architecture.
- **Results depend on Binary Ninja's analysis.** With instruction alignment enabled, bytes
  outside analyzed functions are not reported. A binary without any analyzed functions is
  scanned without the alignment check, and the report says so.
- **Reported detections are capped.** Each rule reports at most `anti_analysis.maxPerRule`
  detections (default 200, lowest addresses kept) and the report at most
  `anti_analysis.maxDetections` (default 5000, most severe kept). The report notes how many
  detections of each rule the limits omitted, and the total.
- **Strings are capped.** At most 500,000 strings of Binary Ninja's string list are scanned,
  and only the first 4,096 characters of each. The report notes how many strings either cap
  dropped or shortened.
- **The work per scan is capped.** Code is read in chunks of 64 MiB. In each chunk, a byte
  pattern examines at most 100,000 raw matches and a rule reports at most 10,000 matches;
  the FS/GS read search examines at most 100,000 candidates per chunk and follows at most
  20,000 aligned reads in total. When a cap is hit, the report notes it, because checks
  after that point may be missed. A chunk that Binary Ninja cannot read is not scanned
  either, and the report notes it.
- **Every note is also logged.** Each cap, failed read or fallback named in the report is
  written to the Binary Ninja log at warning level as well.

## Custom rules

A rules file is JSON, either `{"version": 1, "rules": [...]}` or a bare list. A rule with
the same `id` as a built-in rule replaces it.

```json
{
  "version": 1,
  "rules": [
    {
      "id": "custom_vbox_tray",
      "name": "VirtualBox tray process",
      "category": "ANTI_VM",
      "description": "Looks for the guest additions tray process name.",
      "detection_type": "STRING",
      "patterns": ["VBoxTray", {"text": "VBoxControl", "word": true}],
      "severity": 3,
      "confidence": 0.7
    }
  ]
}
```

Every rule needs these fields:

- `id`: lowercase, 1-64 characters
- `name`
- `category`: `ANTI_DEBUG`, `ANTI_VM` or `ANTI_SANDBOX`
- `description`
- `detection_type`
- `patterns`: a non-empty list
- `severity`: 1-5

`confidence` is optional. It must be in (0, 1] and defaults to 0.7.

Unknown keys, duplicate ids, duplicate JSON keys and NaN/Infinity are rejected. Files over
1 MiB are rejected too, and so is a file that would make the built-in and custom rules
together exceed 1024 rules. When a custom file is invalid, the report says why and the scan
continues with the built-in rules.

Pattern formats:

- **`API_CALL`**: an API name string.
- **`INSTRUCTION`**: a hex pattern string, or `{"hex": "...", "isolated": true, "confidence": 0.5}`.
  The syntax is a small subset of [YARA](https://github.com/VirusTotal/yara)'s hex strings,
  implemented from YARA's public documentation:
  - `0F` is a byte.
  - `??` and `4?` / `?4` are wildcards (a whole byte or one nibble).
  - `[n]` and `[n-m]` are jumps of at most 64 bytes, up to four per pattern.
  - `(EC|ED)` is a list of alternatives.

  A jump uses the nearest position where the following bytes match. A group uses the first
  alternative that matches. Neither choice is retried, which keeps matching linear in the
  input size. `isolated` (literal patterns only) ignores matches that are directly next to
  the same bytes.
- **`CONSTANT`**: an integer, or an object with `value` and optional constraints:
  - `segment` (`"fs"`, `"gs"`, ...)
  - `memory` (true for displacements)
  - `mnemonics`
  - `after`: up to four anchors that must occur, in order, before the value. The last
    anchor may be in the same instruction as the value.
  - `same_register`: needs `after`. Each item must use the register written by the
    previous one.
  - `near_api`: a call to one of these names must follow the value
  - `window`: bytes, 1-4096, default 64. Inside Binary Ninja, only 512 bytes around each
    call site or FS/GS read are disassembled, and the report notes when the windows of the
    CONSTANT rules need more than that.
  - `confidence`
- **`STRING`**: a string (case-insensitive substring), or
  `{"text": "...", "word": true, "case_sensitive": false, "exclude": ["..."], "confidence": 0.5}`.

## JSON report format

`Export Report...` with a `.json` file name writes these fields:

- `format`: `"anti-analysis-seeker/1"`
- `tool_version`
- `detection_count`
- `summary`: detections per category
- `notes`
- `detections`: a list sorted by address. Each entry has:
  - `offset`, `address`
  - `rule_id`, `rule_name`
  - `category`, `detection_type`
  - `severity`, `confidence`
  - `source`: `bytes`, `call`, `import`, `symbol`, `string` or `immediate`
  - `detail`

## Installation

Install via the Extension Manager (**Plugins > Manage Extensions**) once the plugin is
listed there, or clone this repository into the Binary Ninja user plugin folder. The folder
name does not matter. There are no dependencies beyond the Python standard library.

## Prior art

This plugin is a modest, independent helper that covers only part of what the projects
below do. Their authors did the work that made these techniques widely understood, and we
are sincerely grateful to them for sharing it openly.

- [AntiDebugSeeker](https://github.com/LAC-Japan/IDA_Plugin_AntiDebugSeeker) by LAC Co., Ltd.
  (BSD-3-Clause), with its [Ghidra version](https://github.com/LAC-Japan/Ghidra_AntiDebugSeeker),
  finds potential anti-debugging techniques in IDA Pro and Ghidra from a rule file and
  describes each technique it finds. It inspired this plugin, whose name echoes it.
- [capa](https://github.com/mandiant/capa) by Mandiant (Apache-2.0) identifies the
  capabilities of a program, anti-analysis techniques among many others, and can use
  Binary Ninja as its analysis backend. Its scope is far wider than this plugin's.
- [al-khaser](https://github.com/ayoubfaouzi/al-khaser) by its contributors (GPL-2.0) and
  [pafish](https://github.com/a0rtega/pafish) by Alberto Ortega and contributors (GPL-3.0)
  are test programs that perform many of these checks; they are valuable catalogs of the
  techniques.
- [YARA](https://github.com/VirusTotal/yara) by VirusTotal (BSD-3-Clause) defines the hex
  string syntax from which the `INSTRUCTION` patterns borrow a small part.

No code from these projects is used; this implementation follows the public documentation
of the techniques, the Intel 64 and IA-32 Architectures Software Developer's Manual for the
x86 encodings, and the public YARA documentation for the hex pattern syntax.
No rule files from these projects are used either: the 33 built-in rules were written for
this plugin. This plugin is not affiliated with or endorsed by LAC Co., Ltd., Mandiant,
VirusTotal or the authors of al-khaser and pafish.

When it is installed, [Capstone](https://github.com/capstone-engine/capstone) by
Nguyen Anh Quynh (BSD-3-Clause) serves one optional test as a reference disassembler for
the FS/GS decoder. It is not bundled, and the plugin does not use it.

## Development

```
anti_analysis/core/   pure-Python detection engine (standard library only, no binaryninja import)
anti_analysis/bn_adapter.py   converts a BinaryView into core models
anti_analysis/plugin.py       commands, settings, background task
tests/                pytest suite; tests/fake_binaryninja provides a stand-in API
```

`tests/fake_binaryninja` was written for these tests. It mirrors only the names, parameters
and enum values of the parts of the Binary Ninja Python API (MIT, Vector 35 Inc.) that the
plugin uses.

Run the tests the way CI does (Python 3.10 to 3.13):

```
python -m pip install pytest "coverage[toml]"
python -m coverage run -m pytest tests/ -v
python -m coverage report
```

`python -m coverage report` fails if the line and branch coverage of `anti_analysis/core`
drops below 90% (`fail_under` in `pyproject.toml`).

Optional, machine-dependent checks:

| Variable or package | Effect |
|---|---|
| `BN_PYTHON_DIR` | The `python` directory of a Binary Ninja installation, for `tests/test_bn_api_conformance.py`. Without it the usual install locations are searched, and the test is skipped when none is found. |
| `capstone` (Python package) | When installed, `tests/test_core_x86.py` cross-checks the FS/GS decoder against it. |

What has been verified:

- **Fake API:** the suite runs the adapter and the commands against a fake `binaryninja`
  module. It contains:
  - known-answer and near-miss tests for every rule
  - a golden Markdown and JSON report
  - JSON rule-schema tests
  - seeded fuzz tests (2000+ iterations per parser and matcher)
  - a reference-model comparison for the hex pattern matcher
  - a cross-check of the FS/GS decoder against capstone, when capstone is installed
- **Real API:** `tests/test_bn_api_conformance.py` parses an installed Binary Ninja's
  Python API without importing it. It checks that every API member the plugin uses exists
  with the expected parameters and that the fake's enum values match. It is skipped when
  Binary Ninja is not installed.
- **Real code:** during development the core rules were also run on real Windows DLLs. A
  pefile/capstone stand-in for Binary Ninja was used; that harness is not part of this
  repository. This is what led to the register checks, the `lea` argument form and the
  branch-target handling described above. Nothing from those DLLs is included: every test
  fixture is synthetic, written for these tests.
- **Python versions:** the suite passes on Python 3.10, 3.11, 3.12, 3.13 (the version
  bundled with Binary Ninja 6.0) and 3.14. Python 3.10 syntax compatibility is also
  checked statically.
- **Real Binary Ninja load:** a headless import check with the Binary Ninja 6.0 Python API
  loads the plugin and reaches the registration of its settings and commands.
- **Settings upgrade:** with the Binary Ninja 6.0 core and a separate, temporary user
  folder, registering the settings moved values saved under the old keys to the new keys,
  and the plugin's own copy worked when the aliases were left out.
- **Interactive UI:** the fake-API tests cover the four commands and the settings,
  including the save dialog and cancelling a scan, and the headless Binary Ninja 6.0 load
  reaches their registration. A manual check of these flows in the Binary Ninja UI has not
  been done yet.

## License

No third-party code or data is bundled, with one exception:
`.github/workflows/release.yml` is the release workflow template of Vector35's
[sample_plugin](https://github.com/Vector35/sample_plugin) (MIT License), copied unmodified
as its header invites plugin authors to do.

MIT, see [LICENSE](LICENSE).
