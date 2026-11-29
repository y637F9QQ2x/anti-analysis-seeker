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

| Key | Default | Meaning |
|---|---|---|
| `antiAnalysisSeeker.addTags` | `true` | Tag detections after a scan |
| `antiAnalysisSeeker.minSeverity` | `1` | Only run rules with at least this severity (1 info, 2 low, 3 medium, 4 high, 5 critical) |
| `antiAnalysisSeeker.minConfidence` | `0` | Drop detections below this confidence (percent) |
| `antiAnalysisSeeker.requireInstructionAlignment` | `true` | Only report byte patterns that start at an instruction of an analyzed function |
| `antiAnalysisSeeker.maxDetections` | `5000` | Upper bound on reported detections (most severe kept) |
| `antiAnalysisSeeker.customRulesPath` | empty | Optional JSON rules file merged with the built-in rules |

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
| `ins_peb_access` | `FS:[30h]` / `GS:[60h]` PEB loads, directly or through the TEB (`FS:[18h]`, `GS:[30h]`) | 2 |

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
because compilers materialize small constants that way. Windows' own
CheckRemoteDebuggerPresent passes `lea edx, [rbx+7]`.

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
| `str_sandbox` | Sandbox (excludes "no-sandbox") | 2 |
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
- **Byte patterns are x86/x86-64 encodings.** The API and string rules work for any
  architecture.
- **Results depend on Binary Ninja's analysis.** With instruction alignment enabled, bytes
  outside analyzed functions are not reported. A binary without any analyzed functions is
  scanned without the alignment check, and the report says so.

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
1 MiB are rejected too. When a custom file is invalid, the report says why and the scan
continues with the built-in rules.

Pattern formats:

- **`API_CALL`**: an API name string.
- **`INSTRUCTION`**: a hex pattern string, or `{"hex": "...", "isolated": true, "confidence": 0.5}`.
  The syntax is a subset of YARA hex strings:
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
  - `window`: bytes, 1-4096, default 64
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

Copy or clone this directory into your Binary Ninja user plugin folder. The folder name
does not matter. There are no dependencies beyond the Python standard library.

## Development

```
anti_analysis/core/   pure-Python detection engine (standard library only, no binaryninja import)
anti_analysis/bn_adapter.py   converts a BinaryView into core models
anti_analysis/plugin.py       commands, settings, background task
tests/                pytest suite; tests/fake_binaryninja provides a stand-in API
```

To run the tests, use `python -m pytest tests/ -v`. For coverage, use
`python -m pytest --cov` (needs `pytest-cov`). The `[tool.coverage]` settings in
`pyproject.toml` fail the run if core coverage drops below 90%.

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
  branch-target handling described above.
- **Python versions:** the suite passes on Python 3.10, 3.11, 3.12, 3.13 (the version
  bundled with Binary Ninja 6.0) and 3.14. Python 3.10 syntax compatibility is also
  checked statically.
- **Not yet verified:** the plugin has not been run in the Binary Ninja UI. Only the
  settings schema was checked against the Binary Ninja 6.0 core.

## License

MIT, see [LICENSE](LICENSE).
