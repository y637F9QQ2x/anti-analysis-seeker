"""Rule engine: built-in rules, JSON rule loading and validation, rule sets."""

from __future__ import annotations

import functools
import json
from typing import Any, Dict, Iterable, Iterator, List, Optional, Sequence, Set, Tuple, Union

from .errors import ParseError, RuleError
from .models import (
    DEFAULT_CONFIDENCE,
    Category,
    DetectionType,
    Rule,
    short_repr,
)
from .names import normalize_api_name
from .patterns import ConstantSpec, parse_pattern

RULES_FORMAT_VERSION = 1
MAX_RULES_JSON_BYTES = 1 << 20
MAX_RULES = 1024

_REQUIRED_RULE_KEYS = ("id", "name", "category", "description", "detection_type", "patterns", "severity")
_OPTIONAL_RULE_KEYS = ("confidence",)
_TOP_LEVEL_KEYS = frozenset({"version", "rules"})

_AD = Category.ANTI_DEBUG.value
_AV = Category.ANTI_VM.value
_AS = Category.ANTI_SANDBOX.value
_API = DetectionType.API_CALL.value
_INS = DetectionType.INSTRUCTION.value
_CON = DetectionType.CONSTANT.value
_STR = DetectionType.STRING.value

_NTQIP = ("NtQueryInformationProcess", "ZwQueryInformationProcess")
_NTSIT = ("NtSetInformationThread", "ZwSetInformationThread")
# ModRM bytes selecting "register <- [disp32]" for the eight 32-bit registers,
# and "register <- [SIB: disp32]" for the 64-bit forms.
_MODRM_DISP32 = "(05|0D|15|1D|25|2D|35|3D)"
_MODRM_SIB = "(04|0C|14|1C|24|2C|34|3C)"
_MODRM_EAX_DISP8 = "(40|48|50|58|70|78)"
# Destination registers of the second step of a TEB route (all but ESP/EBP, as above).
_TEB_ROUTE_DESTINATIONS = (0, 1, 2, 3, 6, 7)
# Base registers a "register <- [base+disp8]" step can use without a SIB byte (all but ESP/R12).
_TEB_ROUTE_BASES = (0, 1, 2, 3, 5, 6, 7)


def _disp8_modrm(base: int) -> str:
    """ModRM alternatives for "destination <- [base+disp8]" (mod=01, rm=``base``)."""
    return "(" + "|".join("%02X" % (0x40 | (reg << 3) | base) for reg in _TEB_ROUTE_DESTINATIONS) + ")"


def _teb_route_patterns() -> List[str]:
    """TEB-route PEB loads whose second step reads through the register the first step loaded.

    One pattern per base register, so the register written by ``mov reg, fs:[18h]`` /
    ``mov reg, gs:[30h]`` is the base of the following ``mov dst, [reg+30h]`` /
    ``mov dst, [reg+60h]``.  The EAX/RAX forms of 1.0.5 stay as they were (listed first).
    """
    patterns = []
    for base in _TEB_ROUTE_BASES:
        # x86: mov reg, fs:[18h] (8B /r disp32 form) ... mov dst, [reg+30h].  The gap stays below
        # 6 bytes so it cannot hold a whole direct fs:[30h] load (6 or 7 bytes), which must keep
        # its own detection at its own address.
        patterns.append("64 8B %02X 18 00 00 00 [0-5] 8B %s 30" % (0x05 | (base << 3), _disp8_modrm(base)))
    for base in _TEB_ROUTE_BASES:
        if base == 0:
            continue  # RAX: the 1.0.5 pattern already covers it
        # x64: mov reg, gs:[30h] ... mov dst, [reg+60h] (RAX..RDI base)
        patterns.append("65 48 8B %02X 25 30 00 00 00 [0-8] (48|4C) 8B %s 60" % (0x04 | (base << 3), _disp8_modrm(base)))
    for base in _TEB_ROUTE_BASES:
        # x64: mov r8..r15, gs:[30h] ... mov dst, [r8..r15+60h] (REX.B set on the second step)
        patterns.append("65 4C 8B %02X 25 30 00 00 00 [0-8] (49|4D) 8B %s 60" % (0x04 | (base << 3), _disp8_modrm(base)))
    return patterns

# Instructions that read the BeingDebugged byte (``lea`` only computes an address).
_READS = ("mov", "movzx", "movsx", "cmp", "test", "and", "or", "xor", "add", "sub", "push", "bt")
_FLAG_TESTS = ("and", "test", "cmp")


def _argument(value: int, apis: Sequence[str]) -> List[dict]:
    """Patterns for an argument constant set up shortly before a call.

    Compilers emit ``push 7`` / ``mov edx, 7``, or sometimes ``lea edx, [rbx+7]``
    when a register is known to be zero.
    """
    return [
        {"value": value, "memory": False, "mnemonics": ["mov", "push"], "near_api": list(apis), "window": 48},
        {"value": value, "memory": True, "mnemonics": ["lea"], "near_api": list(apis), "window": 48},
    ]


def _rule(
    rule_id: str,
    name: str,
    category: str,
    detection_type: str,
    patterns: list,
    severity: int,
    confidence: float,
    description: str,
) -> Rule:
    return Rule(
        id=rule_id,
        name=name,
        category=category,
        description=description,
        detection_type=detection_type,
        patterns=patterns,
        severity=severity,
        confidence=confidence,
    )


BUILTIN_RULES: Tuple[Rule, ...] = (
    # ----------------------------------------------------------------- API_CALL
    _rule("api_is_debugger_present", "IsDebuggerPresent", _AD, _API,
          ["IsDebuggerPresent"], 4, 0.9,
          "Calls IsDebuggerPresent, which reports PEB.BeingDebugged."),
    _rule("api_check_remote_debugger_present", "CheckRemoteDebuggerPresent", _AD, _API,
          ["CheckRemoteDebuggerPresent"], 4, 0.9,
          "Calls CheckRemoteDebuggerPresent, which queries the process debug port."),
    _rule("api_nt_query_information_process", "NtQueryInformationProcess", _AD, _API,
          list(_NTQIP), 3, 0.6,
          "Native process query; anti-debug code passes ProcessDebugPort (7), "
          "ProcessDebugObjectHandle (0x1E) or ProcessDebugFlags (0x1F)."),
    _rule("api_nt_set_information_thread", "NtSetInformationThread", _AD, _API,
          list(_NTSIT), 4, 0.7,
          "Native thread setter; ThreadHideFromDebugger (0x11) detaches a thread from the debugger."),
    _rule("api_output_debug_string", "OutputDebugString", _AD, _API,
          ["OutputDebugStringA", "OutputDebugStringW"], 2, 0.4,
          "OutputDebugString behaves differently when a debugger is attached; also used for logging."),
    _rule("api_get_tick_count", "GetTickCount timing", _AD, _API,
          ["GetTickCount", "GetTickCount64"], 1, 0.25,
          "Tick counter used for timing checks; very common in benign code."),
    _rule("api_query_performance_counter", "QueryPerformanceCounter timing", _AD, _API,
          ["QueryPerformanceCounter"], 1, 0.25,
          "High resolution timer used for timing checks; very common in benign code."),
    # -------------------------------------------------------------- INSTRUCTION
    _rule("ins_rdtsc", "RDTSC/RDTSCP timing", _AD, _INS,
          ["0F 31", "0F 01 F9"], 2, 0.4,
          "Reads the time-stamp counter, the basis of timing-based debugger and VM checks."),
    _rule("ins_cpuid", "CPUID", _AV, _INS,
          ["0F A2"], 1, 0.2,
          "CPUID can reveal a hypervisor; also used by compiler runtimes for feature detection."),
    _rule("ins_cpuid_hypervisor_leaf", "CPUID hypervisor leaf", _AV, _INS,
          ["B8 0? 00 00 40 [0-16] 0F A2"], 4, 0.85,
          "Executes CPUID with EAX=0x4000000x, the hypervisor vendor/information leaves."),
    _rule("ins_cpuid_hypervisor_bit", "CPUID hypervisor-present bit test", _AV, _INS,
          ["0F A2 [0-24] 0F BA E1 1F",
           "0F A2 [0-24] F7 C1 00 00 00 80",
           "0F A2 [0-24] 81 E1 00 00 00 80",
           "0F A2 [0-24] C1 E9 1F"], 4, 0.75,
          "Tests ECX bit 31 (hypervisor present) shortly after CPUID."),
    _rule("ins_int2d", "INT 2Dh", _AD, _INS,
          ["CD 2D"], 4, 0.85,
          "INT 2Dh raises a debug service exception whose handling differs under a debugger."),
    _rule("ins_int3", "INT3 breakpoint", _AD, _INS,
          [{"hex": "CC", "isolated": True}], 1, 0.2,
          "Single INT3 inside code (runs of CC padding are ignored); also emitted by compilers."),
    _rule("ins_int3_long", "INT 3 (long form)", _AD, _INS,
          ["CD 03"], 3, 0.7,
          "Two-byte INT 3 form, used to confuse debuggers about the faulting address."),
    _rule("ins_ud2", "UD2", _AD, _INS,
          ["0F 0B"], 1, 0.2,
          "Undefined instruction used to raise exceptions; also emitted by compilers as a trap."),
    _rule("ins_vmware_backdoor", "VMware backdoor I/O port", _AV, _INS,
          ["66 BA 58 56 [0-16] (EC|ED)", "BA 58 56 00 00 [0-16] (EC|ED)"], 5, 0.95,
          "IN from port 0x5658 ('VX'), the VMware backdoor interface."),
    _rule("ins_vmware_magic", "VMware backdoor magic", _AV, _INS,
          ["(B8|B9|BA|BB|BE|BF) 68 58 4D 56"], 4, 0.85,
          "Loads the VMware backdoor magic 0x564D5868 ('VMXh')."),
    _rule("ins_peb_access", "Direct PEB access", _AD, _INS,
          ["64 A1 30 00 00 00",
           "64 8B " + _MODRM_DISP32 + " 30 00 00 00",
           "64 A1 18 00 00 00 [0-8] 8B " + _MODRM_EAX_DISP8 + " 30",
           "65 48 8B " + _MODRM_SIB + " 25 60 00 00 00",
           "65 4C 8B " + _MODRM_SIB + " 25 60 00 00 00",
           "65 48 A1 60 00 00 00 00 00 00 00",
           "65 48 8B " + _MODRM_SIB + " 25 30 00 00 00 [0-8] 48 8B " + _MODRM_EAX_DISP8 + " 60"]
          + _teb_route_patterns(),
          2, 0.5,
          "Reads the PEB through FS:[30h]/GS:[60h] (directly or via the TEB), the first step of "
          "BeingDebugged/NtGlobalFlag/heap-flag checks."),
    # ----------------------------------------------------------------- CONSTANT
    _rule("const_peb_being_debugged", "PEB.BeingDebugged check", _AD, _CON,
          [{"value": 2, "memory": True, "mnemonics": list(_READS), "same_register": True,
            "after": [{"value": 0x30, "segment": "fs", "memory": True}], "window": 24},
           {"value": 2, "memory": True, "mnemonics": list(_READS), "same_register": True,
            "after": [{"value": 0x60, "segment": "gs", "memory": True}], "window": 24},
           {"value": 2, "memory": True, "mnemonics": list(_READS), "same_register": True,
            "after": [{"value": 0x18, "segment": "fs", "memory": True}, {"value": 0x30, "memory": True}],
            "window": 24},
           {"value": 2, "memory": True, "mnemonics": list(_READS), "same_register": True,
            "after": [{"value": 0x30, "segment": "gs", "memory": True}, {"value": 0x60, "memory": True}],
            "window": 24}],
          4, 0.85,
          "Reads offset +2 (BeingDebugged) through the register holding the PEB from FS:[30h]/GS:[60h]."),
    _rule("const_nt_global_flag", "PEB.NtGlobalFlag check", _AD, _CON,
          [{"value": 0x70, "memory": False, "mnemonics": list(_FLAG_TESTS), "same_register": True,
            "after": [{"value": 0x30, "segment": "fs", "memory": True}, {"value": 0x68, "memory": True}],
            "window": 32},
           {"value": 0x70, "memory": False, "mnemonics": list(_FLAG_TESTS), "same_register": True,
            "after": [{"value": 0x60, "segment": "gs", "memory": True}, {"value": 0xBC, "memory": True}],
            "window": 32},
           {"value": 0x70, "memory": False, "mnemonics": list(_FLAG_TESTS), "same_register": True,
            "after": [{"value": 0x68, "memory": True}], "window": 16, "confidence": 0.5},
           {"value": 0x70, "memory": False, "mnemonics": list(_FLAG_TESTS), "same_register": True,
            "after": [{"value": 0xBC, "memory": True}], "window": 16, "confidence": 0.5}],
          4, 0.85,
          "Tests PEB.NtGlobalFlag (PEB+0x68 / PEB+0xBC) against 0x70, the heap debug flags "
          "set when a process is started under a debugger."),
    _rule("const_process_debug_port", "ProcessDebugPort query", _AD, _CON,
          _argument(7, _NTQIP), 4, 0.8,
          "Passes ProcessDebugPort (7) shortly before calling NtQueryInformationProcess."),
    _rule("const_process_debug_object_handle", "ProcessDebugObjectHandle query", _AD, _CON,
          _argument(0x1E, _NTQIP), 4, 0.85,
          "Passes ProcessDebugObjectHandle (0x1E) shortly before calling NtQueryInformationProcess."),
    _rule("const_process_debug_flags", "ProcessDebugFlags query", _AD, _CON,
          _argument(0x1F, _NTQIP), 4, 0.85,
          "Passes ProcessDebugFlags (0x1F) shortly before calling NtQueryInformationProcess."),
    _rule("const_thread_hide_from_debugger", "ThreadHideFromDebugger", _AD, _CON,
          _argument(0x11, _NTSIT), 5, 0.9,
          "Passes ThreadHideFromDebugger (0x11) shortly before calling NtSetInformationThread."),
    # ------------------------------------------------------------------- STRING
    _rule("str_virtualbox", "VirtualBox artifact string", _AV, _STR,
          ["VBox", "VirtualBox"], 3, 0.7,
          "Mentions VirtualBox drivers, services, devices or registry keys."),
    _rule("str_vmware", "VMware artifact string", _AV, _STR,
          ["VMware", "vmtoolsd", "vmhgfs", "vmmouse"], 3, 0.7,
          "Mentions VMware tools, drivers, devices or the CPUID vendor string."),
    _rule("str_qemu", "QEMU/KVM artifact string", _AV, _STR,
          ["QEMU", "KVMKVMKVM"], 3, 0.7,
          "Mentions QEMU devices/firmware or the KVM CPUID vendor string."),
    _rule("str_virtual", "Generic 'Virtual' hardware string", _AV, _STR,
          [{"text": "Virtual", "word": True,
            "exclude": ["pure virtual", "virtual function", "virtual memory", "virtual address",
                        "virtual method", "virtual base", "virtual table", "virtual key",
                        "virtual desktop"]}],
          1, 0.3,
          "Contains the word 'Virtual' (e.g. 'Virtual HD', 'Virtual Platform'); weak indicator."),
    _rule("str_sandbox", "Generic sandbox string", _AS, _STR,
          [{"text": "Sandbox", "exclude": ["no-sandbox", "disable-sandbox"]}], 2, 0.4,
          "Contains 'sandbox'; weak indicator."),
    _rule("str_sandboxie", "Sandboxie artifact string", _AS, _STR,
          ["Sbiedll", "SbieSvc", "SbieDrv"], 4, 0.9,
          "Mentions Sandboxie components such as SbieDll.dll."),
    _rule("str_wine", "Wine artifact string", _AV, _STR,
          ["wine_get_version", "wine_get_unix_file_name", "wine_get_host_version",
           {"text": "Wine", "word": True}], 3, 0.7,
          "Mentions Wine exports or the Wine registry key."),
    _rule("str_xen", "Xen artifact string", _AV, _STR,
          [{"text": "Xen", "word": True}, "XenVMM", "xenservice", "xenevtchn"], 3, 0.6,
          "Mentions Xen services, drivers or the Xen CPUID vendor string."),
    _rule("str_hyperv", "Hyper-V artifact string", _AV, _STR,
          ["Hyper-V", "Microsoft Hv"], 2, 0.5,
          "Mentions Hyper-V or its CPUID vendor string."),
)


def validate_rule(rule: Rule) -> Rule:
    """Validate every pattern of ``rule``; raise :class:`RuleError` with context."""
    if not isinstance(rule, Rule):
        raise RuleError("expected a Rule, got " + short_repr(rule))
    for index, pattern in enumerate(rule.patterns):
        try:
            parse_pattern(rule.detection_type, pattern)
        except ParseError as exc:
            raise RuleError("rule %r pattern #%d: %s" % (rule.id, index, exc)) from None
    return rule


def rule_from_dict(data: Any, index: int = 0) -> Rule:
    """Build and validate a :class:`Rule` from a JSON object."""
    where = "rule #%d" % index
    if not isinstance(data, dict):
        raise RuleError(where + ": expected an object, got " + type(data).__name__)
    missing = [key for key in _REQUIRED_RULE_KEYS if key not in data]
    if missing:
        raise RuleError(where + ": missing field(s): " + ", ".join(missing))
    unknown = sorted(str(key) for key in data if key not in _REQUIRED_RULE_KEYS and key not in _OPTIONAL_RULE_KEYS)
    if unknown:
        raise RuleError(where + ": unknown field(s): " + ", ".join(short_repr(k, 30) for k in unknown))
    for key in ("id", "name", "category", "description", "detection_type"):
        if not isinstance(data[key], str):
            raise RuleError(where + ": field %r must be a string" % key)
    if not isinstance(data["patterns"], list):
        raise RuleError(where + ": field 'patterns' must be a list")
    rule_id = data["id"]
    try:
        rule = Rule(
            id=rule_id,
            name=data["name"],
            category=data["category"],
            description=data["description"],
            detection_type=data["detection_type"],
            patterns=list(data["patterns"]),
            severity=data["severity"],
            confidence=data.get("confidence", DEFAULT_CONFIDENCE),
        )
    except RuleError as exc:
        raise RuleError(where + " (" + short_repr(rule_id, 40) + "): " + str(exc)) from None
    return validate_rule(rule)


def _reject_constant(name: str) -> Any:
    raise RuleError("invalid JSON constant " + name)


def _unique_object(pairs: List[Any]) -> Dict[str, Any]:
    result: Dict[str, Any] = {}
    for key, value in pairs:
        if key in result:
            raise RuleError("duplicate JSON key " + short_repr(key, 40))
        result[key] = value
    return result


def loads_rules_json(text: Union[str, bytes, bytearray]) -> Any:
    """Decode a rules document strictly (size cap, no NaN/Infinity, no duplicate keys)."""
    if isinstance(text, (bytes, bytearray)):
        if len(text) > MAX_RULES_JSON_BYTES:
            raise RuleError("rules file larger than %d bytes" % MAX_RULES_JSON_BYTES)
        try:
            text = bytes(text).decode("utf-8-sig")
        except UnicodeDecodeError as exc:
            raise RuleError("rules file is not valid UTF-8: " + str(exc)) from None
    if not isinstance(text, str):
        raise RuleError("rules document must be str or bytes")
    if len(text) > MAX_RULES_JSON_BYTES:
        raise RuleError("rules file larger than %d bytes" % MAX_RULES_JSON_BYTES)
    try:
        return json.loads(text, parse_constant=_reject_constant, object_pairs_hook=_unique_object)
    except RuleError:
        raise
    except (ValueError, RecursionError, TypeError, OverflowError) as exc:
        raise RuleError("invalid JSON: " + str(exc)[:200]) from None


class RuleSet:
    """An ordered, immutable collection of validated rules with unique ids."""

    def __init__(self, rules: Iterable[Rule] = (), validate: bool = True) -> None:
        self._rules: List[Rule] = []
        self._by_id: Dict[str, Rule] = {}
        for rule in rules:
            if validate:
                validate_rule(rule)
            elif not isinstance(rule, Rule):
                raise RuleError("expected a Rule, got " + short_repr(rule))
            if rule.id in self._by_id:
                raise RuleError("duplicate rule id " + short_repr(rule.id))
            if len(self._rules) >= MAX_RULES:
                raise RuleError("a rule set may contain at most %d rules" % MAX_RULES)
            self._rules.append(rule)
            self._by_id[rule.id] = rule

    # -- construction -----------------------------------------------------
    @classmethod
    def builtin(cls) -> "RuleSet":
        """The built-in rules (validated once and cached)."""
        return _builtin_ruleset()

    @classmethod
    def from_dict(cls, data: Any) -> "RuleSet":
        """Load ``{"version": 1, "rules": [...]}`` or a bare list of rule objects."""
        if isinstance(data, list):
            items = data
        elif isinstance(data, dict):
            unknown = sorted(str(key) for key in data if key not in _TOP_LEVEL_KEYS)
            if unknown:
                raise RuleError("unknown top-level key(s): " + ", ".join(short_repr(k, 30) for k in unknown))
            version = data.get("version", RULES_FORMAT_VERSION)
            if isinstance(version, bool) or not isinstance(version, int) or version != RULES_FORMAT_VERSION:
                raise RuleError("unsupported rules format version " + short_repr(version))
            if "rules" not in data:
                raise RuleError("missing top-level key 'rules'")
            items = data["rules"]
            if not isinstance(items, list):
                raise RuleError("'rules' must be a list")
        else:
            raise RuleError("rules document must be a JSON object or list")
        if len(items) > MAX_RULES:
            raise RuleError("a rules file may contain at most %d rules" % MAX_RULES)
        return cls((rule_from_dict(item, index) for index, item in enumerate(items)), validate=False)

    @classmethod
    def from_json(cls, text: Union[str, bytes, bytearray]) -> "RuleSet":
        """Parse and validate a JSON rules document.  Raises :class:`RuleError` only."""
        return cls.from_dict(loads_rules_json(text))

    # -- serialisation ----------------------------------------------------
    def to_dict(self) -> Dict[str, Any]:
        return {"version": RULES_FORMAT_VERSION, "rules": [rule.to_dict() for rule in self._rules]}

    def to_json(self) -> str:
        return json.dumps(self.to_dict(), indent=2)

    # -- access -----------------------------------------------------------
    def __iter__(self) -> Iterator[Rule]:
        return iter(list(self._rules))

    def __len__(self) -> int:
        return len(self._rules)

    def __contains__(self, rule_id: object) -> bool:
        return rule_id in self._by_id

    def __repr__(self) -> str:
        return "RuleSet(%d rules)" % len(self._rules)

    @property
    def rules(self) -> List[Rule]:
        return list(self._rules)

    def get(self, rule_id: str) -> Optional[Rule]:
        return self._by_id.get(rule_id)

    def ids(self) -> List[str]:
        return [rule.id for rule in self._rules]

    def by_category(self, category: Any) -> List[Rule]:
        wanted = Category.parse(category).value
        return [rule for rule in self._rules if rule.category == wanted]

    def by_type(self, detection_type: Any) -> List[Rule]:
        wanted = DetectionType.parse(detection_type).value
        return [rule for rule in self._rules if rule.detection_type == wanted]

    def iter_category(self, category: Any) -> Iterator[Rule]:
        return iter(self.by_category(category))

    def iter_type(self, detection_type: Any) -> Iterator[Rule]:
        return iter(self.by_type(detection_type))

    def filter(
        self,
        categories: Optional[Iterable[Any]] = None,
        min_severity: int = 1,
        detection_types: Optional[Iterable[Any]] = None,
    ) -> "RuleSet":
        cats: Optional[Set[str]] = None
        if categories is not None:
            cats = {Category.parse(c).value for c in categories}
        types: Optional[Set[str]] = None
        if detection_types is not None:
            types = {DetectionType.parse(t).value for t in detection_types}
        selected = [
            rule
            for rule in self._rules
            if rule.severity >= min_severity
            and (cats is None or rule.category in cats)
            and (types is None or rule.detection_type in types)
        ]
        return RuleSet(selected, validate=False)

    def merged(self, other: "RuleSet") -> "RuleSet":
        """Return this set with ``other`` applied on top (same id replaces, new ids append)."""
        replacements = {rule.id: rule for rule in other}
        result = [replacements.pop(rule.id, rule) for rule in self._rules]
        result.extend(rule for rule in other if rule.id in replacements)
        return RuleSet(result, validate=False)

    # -- helpers for the adapter -----------------------------------------
    def api_names(self) -> Set[str]:
        """Lower-case API names used by API_CALL patterns and CONSTANT ``near_api`` lists."""
        names: Set[str] = set()
        for rule in self._rules:
            if rule.detection_type == _API:
                names.update(normalize_api_name(p).lower() for p in rule.patterns)
        names.update(self.near_api_names())
        names.discard("")
        return names

    def near_api_names(self) -> Set[str]:
        """Lower-case API names referenced by CONSTANT ``near_api`` constraints."""
        names: Set[str] = set()
        for rule in self.by_type(_CON):
            for spec in self.constant_specs(rule):
                names.update(normalize_api_name(n).lower() for n in spec.near_api)
        names.discard("")
        return names

    def segment_anchor_values(self) -> Set[int]:
        """Displacements used with a segment override by CONSTANT patterns (e.g. 0x30 of fs:[0x30])."""
        values: Set[int] = set()
        for rule in self.by_type(_CON):
            for spec in self.constant_specs(rule):
                for anchor in (spec.anchor,) + tuple(spec.after):
                    if anchor.segment is not None:
                        values.add(anchor.value)
        return values

    def max_constant_window(self) -> int:
        """Largest ``window`` of any CONSTANT pattern (0 if there are none)."""
        windows = [spec.window for rule in self.by_type(_CON) for spec in self.constant_specs(rule)]
        return max(windows) if windows else 0

    @staticmethod
    def constant_specs(rule: Rule) -> Sequence[ConstantSpec]:
        return [parse_pattern(_CON, p) for p in rule.patterns]


@functools.lru_cache(maxsize=1)
def _builtin_ruleset() -> RuleSet:
    return RuleSet(BUILTIN_RULES)
