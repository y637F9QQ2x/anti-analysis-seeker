"""Seeded fuzz tests: parsers and matchers must never crash on arbitrary input.

Parsers may only fail with their own ``ParseError`` subclasses; matchers must
return well-formed detections (possibly none).
"""

from __future__ import annotations

import copy
import json
import random
import string

from anti_analysis.core.disasm import TOKEN_KINDS, parse_instruction_tokens
from anti_analysis.core.errors import ParseError, PatternError, RuleError
from anti_analysis.core.hexpattern import compile_hex_pattern
from anti_analysis.core.matchers import (
    ApiNameMatcher,
    BytePatternMatcher,
    ConstantMatcher,
    StringArtifactMatcher,
    extract_strings,
)
from anti_analysis.core.models import MASK64, ApiRef, Immediate, StringRef
from anti_analysis.core.names import normalize_api_name
from anti_analysis.core.patterns import parse_instruction_pattern
from anti_analysis.core.rules import RuleSet
from anti_analysis.core.scanner import scan_buffer
from anti_analysis.core.x86 import decode_segment_access, find_segment_access_candidates

ITERATIONS = 2000
BUILTIN = RuleSet.builtin()
BUILTIN_IDS = set(BUILTIN.ids())
INSTRUCTION_RULES = BUILTIN.by_type("INSTRUCTION")

FRAGMENTS = [
    bytes.fromhex(text)
    for text in (
        "0F 31", "0F 01 F9", "0F A2", "CD 2D", "CD 03", "CC", "0F 0B", "66 BA 58 56", "BA 58 56 00 00", "EC",
        "ED", "B8 68 58 4D 56", "64 A1 30 00 00 00", "64 A1 18 00 00 00", "8B 40 30",
        "65 48 8B 04 25 60 00 00 00", "B8 00 00 00 40", "0F BA E1 1F", "F7 C1 00 00 00 80",
    )
] + [b"VBox", b"VMware", b"QEMU", b"Sandbox", "SbieDll.dll".encode("utf-16-le"), b"IsDebuggerPresent", b"\x00" * 3]


def random_buffer(rng, max_length=512):
    data = bytearray(rng.randbytes(rng.randint(0, max_length)))
    for _ in range(rng.randint(0, 6)):
        position = rng.randint(0, len(data))
        data[position:position] = rng.choice(FRAGMENTS)
    return bytes(data)


def random_text(rng, max_length=48):
    pools = [
        string.printable,
        "VBoxVMwareQEMUSandboxSbiedllWineXenHyper-VVirtual _-.:!@",
        "\x00\x01\x7f\u200béİ☃\U00010400\ud800￿",
    ]
    return "".join(rng.choice(rng.choice(pools)) for _ in range(rng.randint(0, max_length)))


# --------------------------------------------------------------------------
# byte matchers
# --------------------------------------------------------------------------
def test_fuzz_byte_matcher_random_buffers():
    rng = random.Random(0xA11CE)
    matcher = BytePatternMatcher(INSTRUCTION_RULES)
    specs = {rule.id: [parse_instruction_pattern(p) for p in rule.patterns] for rule in INSTRUCTION_RULES}
    total = 0
    for _ in range(2500):
        data = random_buffer(rng)
        base = rng.choice([0, 0x400000, 0x140000000])
        for detection in matcher.scan(data, base):
            offset = detection.offset - base
            assert 0 <= offset < len(data)
            assert 0.0 <= detection.confidence <= 1.0
            assert any(spec.pattern.match_at(data, offset) is not None for spec in specs[detection.rule.id])
            total += 1
    assert total > 1000  # the injected fragments must actually be found


def test_fuzz_scan_buffer():
    rng = random.Random(0xB0B)
    for _ in range(ITERATIONS):
        data = random_buffer(rng, 256)
        result = scan_buffer(data, base=0x1000)
        for detection in result.detections:
            assert detection.rule.id in BUILTIN_IDS
            assert 0x1000 <= detection.offset < 0x1000 + max(1, len(data))
            assert detection.rule.detection_type != "CONSTANT"
        assert result.stats["bytes"] == len(data)


def test_fuzz_extract_strings():
    rng = random.Random(0x5717)
    for _ in range(ITERATIONS):
        data = random_buffer(rng, 300)
        min_length = rng.randint(1, 8)
        for ref in extract_strings(data, 0x10, min_length=min_length, max_strings=50, max_length=64):
            start = ref.offset - 0x10
            assert 0 <= start < len(data)
            assert len(ref.value) >= min(min_length, 64)
            if ref.encoding == "ascii":
                assert data[start : start + len(ref.value)] == ref.value.encode("ascii")
            else:
                assert data[start : start + 2 * len(ref.value)] == ref.value.encode("utf-16-le")


def test_fuzz_string_matcher():
    rng = random.Random(0x57A)
    matcher = StringArtifactMatcher(BUILTIN.by_type("STRING"))
    for index in range(ITERATIONS):
        refs = [StringRef(index * 16 + k, random_text(rng)) for k in range(4)]
        for detection in matcher.match_strings(refs):
            assert detection.offset in {ref.offset for ref in refs}
            assert detection.rule.detection_type == "STRING"


# --------------------------------------------------------------------------
# hex pattern compiler
# --------------------------------------------------------------------------
def test_fuzz_hex_pattern_compiler():
    rng = random.Random(0x4E7)
    alphabet = "0123456789abcdefABCDEF??[[]]()|-  \t" + "xyzG\x00١#"
    tokens = ["0F", "31", "cc", "??", "4?", "?A", "[2]", "[1-3]", "[0-64]", "[65]", "(EC|ED)", "(41 42|43)",
              "(", ")", "|", "[", "]", "-", "G", "\x00", "0", " ", ""]
    compiled_count = 0
    for _ in range(3000):
        if rng.random() < 0.5:
            text = "".join(rng.choice(alphabet) for _ in range(rng.randint(0, 40)))
        else:
            text = " ".join(rng.choice(tokens) for _ in range(rng.randint(0, 12)))
        try:
            pattern = compile_hex_pattern(text, rng.random() < 0.1)
        except PatternError:
            continue
        compiled_count += 1
        data = random_buffer(rng, 128)
        offsets = pattern.offsets(data)
        assert offsets == sorted(set(offsets))
        for offset in offsets:
            assert 0 <= offset < len(data)
            assert pattern.match_at(data, offset) is not None
    assert compiled_count > 50


def _random_byte(rng):
    high = None if rng.random() < 0.15 else rng.randrange(16)
    low = None if rng.random() < 0.15 else rng.randrange(16)
    if high is None and low is None:
        high = rng.randrange(16)
    return ("byte", high, low)


def _random_elements(rng):
    elements = []
    jumps = 0
    for index in range(rng.randint(1, 6)):
        roll = rng.random()
        last_is_jump = bool(elements) and elements[-1][0] == "jump"
        if roll < 0.2 and elements and not last_is_jump and jumps < 4:
            low = rng.randint(0, 3)
            elements.append(("jump", low, rng.randint(max(low, 1), low + 4)))
            jumps += 1
        elif roll < 0.4:
            alternatives = [[_random_byte(rng) for _ in range(rng.randint(1, 3))] for _ in range(rng.randint(2, 3))]
            elements.append(("group", alternatives))
        else:
            elements.append(_random_byte(rng))
    if elements[-1][0] == "jump":
        elements.append(_random_byte(rng))
    return elements


def _render(elements):
    def byte_text(item):
        _kind, high, low = item
        return ("?" if high is None else "%X" % high) + ("?" if low is None else "%X" % low)

    parts = []
    for element in elements:
        if element[0] == "byte":
            parts.append(byte_text(element))
        elif element[0] == "jump":
            parts.append("[%d-%d]" % (element[1], element[2]))
        else:
            parts.append("(" + "|".join(" ".join(byte_text(b) for b in alt) for alt in element[1]) + ")")
    return " ".join(parts)


def _byte_ok(item, value):
    _kind, high, low = item
    return (high is None or value >> 4 == high) and (low is None or value & 15 == low)


def _segment_end(items, data, position):
    for item in items:
        if item[0] == "byte":
            if position >= len(data) or not _byte_ok(item, data[position]):
                return None
            position += 1
        else:
            for alternative in item[1]:
                end = position + len(alternative)
                if end <= len(data) and all(_byte_ok(b, data[position + i]) for i, b in enumerate(alternative)):
                    position = end
                    break
            else:
                return None
    return position


def _reference_end(elements, data, start):
    """Straightforward model of the documented semantics (nearest jump, first alternative)."""
    index = 0
    position = start
    while index < len(elements):
        element = elements[index]
        if element[0] == "jump":
            stop = index + 1
            while stop < len(elements) and elements[stop][0] != "jump":
                stop += 1
            for gap in range(element[1], element[2] + 1):
                end = _segment_end(elements[index + 1 : stop], data, position + gap)
                if end is not None:
                    position = end
                    break
            else:
                return None
            index = stop
        else:
            end = _segment_end([element], data, position)
            if end is None:
                return None
            position = end
            index += 1
    return position


def _sample_bytes(rng, elements, length):
    values = []
    for element in elements:
        items = [element] if element[0] == "byte" else [b for alt in element[1] for b in alt] if element[0] == "group" else []
        for _kind, high, low in items:
            values.append(((rng.randrange(16) if high is None else high) << 4) | (rng.randrange(16) if low is None else low))
    values = values or [0]
    return bytes(rng.choice(values) if rng.random() < 0.8 else rng.randrange(256) for _ in range(length))


def test_fuzz_hex_pattern_matches_reference_model():
    rng = random.Random(0x12EF)
    compared = 0
    for _ in range(ITERATIONS):
        elements = _random_elements(rng)
        text = _render(elements)
        try:
            pattern = compile_hex_pattern(text)
        except PatternError:
            continue  # e.g. only wildcards inside groups
        data = _sample_bytes(rng, elements, rng.randint(0, 48))
        expected = []
        for start in range(len(data)):
            end = _reference_end(elements, data, start)
            if end is not None:
                expected.append((start, end))
        assert list(pattern.finditer(data)) == expected, (text, data.hex())
        compared += 1
    assert compared > ITERATIONS // 2


# --------------------------------------------------------------------------
# rule loader
# --------------------------------------------------------------------------
SEED_DOCUMENT = {
    "version": 1,
    "rules": [
        {
            "id": "fuzz_api",
            "name": "API",
            "category": "ANTI_DEBUG",
            "description": "seed",
            "detection_type": "API_CALL",
            "patterns": ["IsDebuggerPresent"],
            "severity": 3,
        },
        {
            "id": "fuzz_constant",
            "name": "Constant",
            "category": "ANTI_DEBUG",
            "description": "seed",
            "detection_type": "CONSTANT",
            "patterns": [{"value": 7, "near_api": ["NtQueryInformationProcess"], "window": 48}],
            "severity": 4,
            "confidence": 0.5,
        },
        {
            "id": "fuzz_bytes",
            "name": "Bytes",
            "category": "ANTI_VM",
            "description": "seed",
            "detection_type": "INSTRUCTION",
            "patterns": ["66 BA 58 56 [0-16] (EC|ED)", {"hex": "CC", "isolated": True}],
            "severity": 5,
        },
        {
            "id": "fuzz_string",
            "name": "String",
            "category": "ANTI_SANDBOX",
            "description": "seed",
            "detection_type": "STRING",
            "patterns": [{"text": "Sandbox", "word": True, "exclude": ["no-sandbox"]}],
            "severity": 2,
        },
    ],
}
SEED_TEXT = json.dumps(SEED_DOCUMENT)


def _load_or_rule_error(payload):
    try:
        ruleset = RuleSet.from_json(payload) if isinstance(payload, (str, bytes)) else RuleSet.from_dict(payload)
    except RuleError:
        return None
    assert isinstance(ruleset, RuleSet)
    return ruleset


def test_seed_document_is_valid():
    assert len(RuleSet.from_json(SEED_TEXT)) == 4


def test_fuzz_rule_json_text_mutations():
    rng = random.Random(0x7E57)
    specials = '{}[]":,0123456789-.eE truefalsnul\\u00\x00\xff'
    loaded = 0
    for _ in range(ITERATIONS):
        text = list(SEED_TEXT)
        for _ in range(rng.randint(1, 4)):
            action = rng.random()
            position = rng.randrange(len(text) + 1)
            if action < 0.4 and text:
                del text[min(position, len(text) - 1)]
            elif action < 0.8:
                text.insert(position, rng.choice(specials))
            else:
                text = text[:position]
        mutated = "".join(text)
        payload = mutated.encode("utf-8", "surrogatepass") if rng.random() < 0.3 else mutated
        if _load_or_rule_error(payload) is not None:
            loaded += 1
    assert loaded > 0


def _random_json_value(rng, depth=0):
    roll = rng.random()
    if depth > 3 or roll < 0.25:
        return rng.choice([None, True, False, 0, -1, 7, 2 ** 70, 1.5, float("1e308"), 10 ** 400, -(10 ** 400), "", "x",
                           "VBox", "0F 31", "fs"])
    if roll < 0.5:
        return [_random_json_value(rng, depth + 1) for _ in range(rng.randint(0, 3))]
    if roll < 0.75:
        keys = ["value", "text", "hex", "segment", "after", "near_api", "window", "word", "id", "patterns", "zzz"]
        return {rng.choice(keys): _random_json_value(rng, depth + 1) for _ in range(rng.randint(0, 3))}
    return random_text(rng, 12)


def _paths(value, prefix=()):
    yield prefix
    if isinstance(value, dict):
        for key, item in value.items():
            yield from _paths(item, prefix + (key,))
    elif isinstance(value, list):
        for index, item in enumerate(value):
            yield from _paths(item, prefix + (index,))


def test_fuzz_rule_structure_mutations():
    rng = random.Random(0x57C7)
    all_paths = list(_paths(SEED_DOCUMENT))[1:]
    for _ in range(ITERATIONS):
        document = copy.deepcopy(SEED_DOCUMENT)
        for _ in range(rng.randint(1, 3)):
            path = rng.choice(all_paths)
            target = document
            try:
                for key in path[:-1]:
                    target = target[key]
                if rng.random() < 0.2 and isinstance(target, dict):
                    target.pop(path[-1], None)
                else:
                    target[path[-1]] = _random_json_value(rng)
            except (KeyError, IndexError, TypeError):
                continue
        _load_or_rule_error(document)
        try:
            text = json.dumps(document)
        except (TypeError, ValueError):
            continue
        _load_or_rule_error(text)


def test_fuzz_rule_loader_never_raises_foreign_errors():
    rng = random.Random(0xF00D)
    for _ in range(ITERATIONS):
        blob = rng.randbytes(rng.randint(0, 64))
        try:
            RuleSet.from_json(blob)
        except ParseError:
            pass


# --------------------------------------------------------------------------
# constants, names, tokens, x86
# --------------------------------------------------------------------------
INTERESTING_VALUES = [0, 2, 7, 0x11, 0x18, 0x1E, 0x1F, 0x30, 0x60, 0x68, 0x70, 0xBC, MASK64]
API_NAMES = ["NtQueryInformationProcess", "ZwSetInformationThread", "__imp_NtSetInformationThread", "Sleep", ""]


def test_fuzz_constant_matcher():
    rng = random.Random(0xC0DE)
    matcher = ConstantMatcher(BUILTIN.by_type("CONSTANT"))
    for _ in range(ITERATIONS):
        immediates = [
            Immediate(
                rng.randrange(0, 200),
                rng.choice(INTERESTING_VALUES) if rng.random() < 0.8 else rng.getrandbits(64),
                rng.choice([None, None, "fs", "gs", "ds"]),
                rng.random() < 0.5,
                rng.choice(["", "mov", "and", "test", "cmp", "push", "movzx"]),
            )
            for _ in range(rng.randint(0, 25))
        ]
        refs = [
            ApiRef(rng.randrange(0, 260), rng.choice(API_NAMES), rng.choice(["call", "call", "import", "string"]))
            for _ in range(rng.randint(0, 4))
        ]
        offsets = {immediate.offset for immediate in immediates}
        for detection in matcher.match(immediates, refs):
            assert detection.offset in offsets
            assert detection.rule.detection_type == "CONSTANT"
            assert detection.source == "immediate"


def test_fuzz_api_matcher_and_names():
    rng = random.Random(0xA91)
    matcher = ApiNameMatcher(BUILTIN.by_type("API_CALL"))
    pieces = ["IsDebuggerPresent", "GetTickCount", "__imp_", "j_", "_", "@4", "!", "::", ":", "KERNEL32", "x"]
    for index in range(ITERATIONS):
        name = "".join(rng.choice(pieces) for _ in range(rng.randint(0, 4))) + random_text(rng, 6)
        normalized = normalize_api_name(name)
        assert isinstance(normalized, str) and len(normalized) <= 512
        for rule, pattern, how in matcher.classify(name):
            assert rule.detection_type == "API_CALL" and pattern in rule.patterns
            assert how in ("exact", "case-insensitive", "substring")
        refs = [ApiRef(index, name, rng.choice(["call", "import", "symbol", "string"]))]
        for detection in matcher.match(refs):
            assert detection.offset == index


def test_fuzz_token_parser():
    rng = random.Random(0x70C)
    kinds = sorted(TOKEN_KINDS) + ["bogus", 3, None]
    texts = ["", " ", "fs", "gs:", "[", "]", "+", "-", ", ", "dword ", "eax", "FS:", "es :", random_text(rng, 5)]
    values = [0, 1, 2, -1, -4, 0x30, MASK64, 2 ** 80, True, None, "7", 1.5]
    for index in range(ITERATIONS):
        tokens = []
        for _ in range(rng.randint(0, 20)):
            roll = rng.random()
            if roll < 0.05:
                tokens.append(rng.choice([None, (), ("integer",), "token", 5]))
            else:
                tokens.append((rng.choice(kinds), rng.choice(texts), rng.choice(values)))
        for immediate in parse_instruction_tokens(index, tokens):
            assert isinstance(immediate, Immediate)
            assert 0 <= immediate.value <= MASK64
            assert immediate.offset == index


def test_fuzz_x86_decoder():
    rng = random.Random(0x86)
    biased = [0x64, 0x65, 0x66, 0x67, 0xF2, 0xF3, 0x40, 0x48, 0x4C, 0x4A, 0x8B, 0x8A, 0xA1, 0xA0, 0x0F, 0xB6,
              0x05, 0x04, 0x0D, 0x25, 0x24, 0x30, 0x60, 0x18, 0x00, 0x89, 0xFF]
    for _ in range(ITERATIONS):
        length = rng.randint(0, 40)
        data = bytes(rng.choice(biased) if rng.random() < 0.7 else rng.randrange(256) for _ in range(length))
        for position in range(-1, length + 1):
            decoded = decode_segment_access(data, position)
            if decoded is not None:
                segment, displacement = decoded
                assert segment in ("fs", "gs") and 0 <= displacement < 2 ** 32
        for offset in find_segment_access_candidates(data):
            assert decode_segment_access(data, offset) is not None
