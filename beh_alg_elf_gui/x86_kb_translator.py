from __future__ import annotations

import re
from dataclasses import dataclass
from functools import lru_cache
from pathlib import Path
from typing import Optional

from .memory_map import GPRS, PROGRAM_BASE, REGISTERS


@dataclass(frozen=True)
class KBFiles:
    knowledge_base: Optional[str] = None


@dataclass(frozen=True)
class Operand:
    kind: str                 # "reg", "imm", "mem", "unknown"
    text: str
    reg_index: Optional[int] = None
    bytes: Optional[int] = None
    imm: Optional[str] = None
    mem_expr: Optional[str] = None
    mem_bytes: Optional[int] = None
    segment: str | None = None


PTR_SIZES: dict[str, int] = {
    "byte": 1,
    "word": 2,
    "dword": 4,
    "qword": 8,
    "tbyte": 10,
    "oword": 16,
    "xmm": 16,
    "xmmword": 16,
    "ymm": 32,
    "ymmword": 32,
    "zmm": 64,
    "zmmword": 64,
}

MEMORY_SIZE_RE = re.compile(
    r"^(?P<size>byte|word|dword|qword|tbyte|oword|xmm|xmmword|ymm|ymmword|zmm|zmmword)\s+(?:ptr\s+)?(?P<operand>.+)$",
    re.IGNORECASE,
)
IGNORED_SEGMENT_REGISTERS = frozenset({"cs", "ds", "es", "ss"})
IGNORED_SEGMENT_RE = re.compile(r"\b(?:cs|ds|es|ss)\s*:\s*", re.IGNORECASE)


@dataclass(frozen=True)
class KnowledgeBaseSymbols:
    behaviours: frozenset[str]
    actions: frozenset[str]


def default_knowledge_base_path() -> str:
    package_root = Path(__file__).resolve().parent.parent
    project_kb = package_root / "KnowledgeBase" / "x86_mov_add.knb"
    if project_kb.exists():
        return str(project_kb)
    return str(Path(__file__).with_name("x86_mov_add.knb"))


def _extract_section(text: str, section: str) -> str:
    pattern = re.compile(
        rf"^\s*\[{re.escape(section)}\]\s*$([\s\S]*?)(?=^\s*\[[A-Za-z_]+\]\s*$|\Z)",
        re.MULTILINE | re.IGNORECASE,
    )
    match = pattern.search(text)
    return match.group(1) if match else ""


def _strip_kb_comments(text: str) -> str:
    return "\n".join(line.split("//", 1)[0] for line in text.splitlines())


def _extract_behaviour_names(section_text: str) -> frozenset[str]:
    text = _strip_kb_comments(section_text)
    names = {
        match.group(1)
        for match in re.finditer(r"^\s*([A-Za-z_][A-Za-z0-9_]*)\s*\([^=\n]*\)\s*=", text, re.MULTILINE)
    }
    return frozenset(names)


def _extract_action_names(section_text: str) -> frozenset[str]:
    text = _strip_kb_comments(section_text)
    names = {
        match.group(1)
        for match in re.finditer(r"^\s*([A-Za-z_][A-Za-z0-9_]*)\s*\([^:\n]*\)\s*:", text, re.MULTILINE)
    }
    return frozenset(names)


@lru_cache(maxsize=8)
def knowledge_base_symbols(path: str) -> KnowledgeBaseSymbols:
    kb_path = Path(path).resolve()
    text = kb_path.read_text(encoding="utf-8", errors="replace")
    return KnowledgeBaseSymbols(
        behaviours=_extract_behaviour_names(_extract_section(text, "BEHAVIOURS")),
        actions=_extract_action_names(_extract_section(text, "ACTIONS")),
    )


def _split_top_level(text: str, separator: str) -> list[str]:
    parts: list[str] = []
    start = 0
    depth = 0
    in_string: str | None = None
    for idx, ch in enumerate(text):
        if in_string:
            if ch == in_string:
                in_string = None
            continue
        if ch in {"'", '"'}:
            in_string = ch
            continue
        if ch in "([{":
            depth += 1
        elif ch in ")]}" and depth > 0:
            depth -= 1
        elif ch == separator and depth == 0:
            part = text[start:idx].strip()
            if part:
                parts.append(part)
            start = idx + 1
    part = text[start:].strip()
    if part:
        parts.append(part)
    return parts


def _root_name(component: str) -> str | None:
    text = component.strip()
    while text.startswith("(") and text.endswith(")"):
        text = text[1:-1].strip()
    match = re.match(r"!?([A-Za-z_][A-Za-z0-9_]*)\s*\(", text)
    return match.group(1) if match else None


def _component_tail_name(component: str) -> str | None:
    return _root_name(_split_top_level(component, ".")[-1])


def _is_action(name: str | None, symbols: KnowledgeBaseSymbols) -> bool:
    return bool(name and name in symbols.actions)


def is_knowledge_base_behaviour(name: str, knowledge_base_path: str | None = None) -> bool:
    symbols = knowledge_base_symbols(knowledge_base_path or default_knowledge_base_path())
    return name in symbols.behaviours


def _format_component(component: str) -> str:
    text = component.strip()
    return text if text.startswith("(") and text.endswith(")") else f"({text})"


def format_specialized_instruction_sequence(
    kb_sequence: str,
    next_rip: str | None,
    next_behaviour: str | None,
    knowledge_base_path: str | None = None,
) -> str:
    symbols = knowledge_base_symbols(knowledge_base_path or default_knowledge_base_path())
    components = _split_top_level(kb_sequence, ";")
    components.append(f"rip({next_rip}).{next_behaviour}" if next_rip and next_behaviour else "Delta")
    if not components:
        return f"rip({next_rip}).{next_behaviour}"

    result = components[0].strip()
    previous = components[0]
    for component in components[1:]:
        separator = "." if _is_action(_component_tail_name(previous), symbols) else ";"
        formatted = component.strip() if separator == "." or component == "Delta" else _format_component(component)
        result += separator + formatted
        previous = component
    return result


def split_operands(operands: str) -> list[str]:
    parts: list[str] = []
    current: list[str] = []
    depth = 0
    for ch in operands:
        if ch in "([":
            depth += 1
        elif ch in ")]" and depth > 0:
            depth -= 1
        if ch == "," and depth == 0:
            part = "".join(current).strip()
            if part:
                parts.append(part)
            current = []
        else:
            current.append(ch)
    part = "".join(current).strip()
    if part:
        parts.append(part)
    return parts


def _clean_operand(op: str) -> str:
    op = op.strip()
    op = op.split("#", 1)[0].strip()
    op = op.split("<", 1)[0].strip()
    op = strip_ignored_segment_references(op)
    return re.sub(r"\s+", " ", op)


def strip_ignored_segment_references(text: str) -> str:
    return IGNORED_SEGMENT_RE.sub("", text)


def memory_operand_parameters(op: str) -> Optional[tuple[str, int]]:
    """Return (memory_expression, byte_count) for sized memory operands."""
    original = _clean_operand(op)
    match = MEMORY_SIZE_RE.match(original)
    if not match:
        return None
    operand = match.group("operand").strip()
    if not operand:
        return None
    left = operand.find("[")
    right = operand.rfind("]")
    if left >= 0 and right > left:
        operand = operand[left:right + 1].strip()
    size = match.group("size").lower()
    return _bracket_memory_parameter(operand) or operand, PTR_SIZES[size]


def _bracket_memory_parameter(op: str) -> Optional[str]:
    text = _clean_operand(op)
    left = text.find("[")
    right = text.rfind("]")
    if left < 0 or right <= left:
        return None
    return f"M({text[left + 1:right].strip()})"


def format_memory_operands_as_parameters(operands: str) -> str:
    """Expand each sized memory operand into address-expression, bytes."""
    formatted: list[str] = []
    for operand in split_operands(operands):
        memory_params = memory_operand_parameters(operand)
        if memory_params:
            expr, byte_count = memory_params
            formatted.extend([expr, str(byte_count)])
        else:
            formatted.append(_bracket_memory_parameter(operand) or operand.strip())
    return ",".join(formatted)


def parse_int_literal(text: str) -> Optional[int]:
    t = text.strip().lower().replace("_", "")
    if t.startswith("+"):
        t = t[1:]
    try:
        if t.startswith("-0x"):
            return -int(t[3:], 16)
        if t.startswith("0x"):
            return int(t, 16)
        if re.fullmatch(r"-?\d+", t):
            return int(t, 10)
    except ValueError:
        return None
    return None


def normalize_number(text: str) -> str:
    v = parse_int_literal(text)
    if v is None:
        return text.strip()
    if v < 0:
        return "-0x" + format(-v, "x")
    return "0x" + format(v, "x") if v >= 10 else str(v)


def parse_operand(op: str) -> Operand:
    original = _clean_operand(op)
    text = original.lower().replace("%", "")
    mem_bytes = None
    size_match = MEMORY_SIZE_RE.match(text)
    if size_match:
        mem_bytes = PTR_SIZES[size_match.group(1)]
        text = size_match.group(2).strip()

    segment = None
    if text.startswith(("fs:", "gs:")):
        segment, text = text.split(":", 1)
        text = text.strip()
    if text in REGISTERS and not segment and not mem_bytes:
        idx, b = REGISTERS[text]
        return Operand("reg", original, reg_index=idx, bytes=b)

    if re.fullmatch(r"\[[^\[\]]+\]", text):
        expr = text[text.find("[") + 1:text.rfind("]")]
        return Operand("mem", original, mem_expr=expr.strip(), mem_bytes=mem_bytes, segment=segment)

    # Minimal AT&T style memory: disp(%reg) or (%reg)
    att_mem = re.fullmatch(r"(?:(-?(?:0x[0-9a-f]+|\d+))?)\((%?[a-z0-9]+)\)", text)
    if att_mem:
        disp, reg = att_mem.groups()
        reg = reg.replace("%", "")
        expr = reg if not disp else f"{reg}+{disp}"
        return Operand("mem", original, mem_expr=expr, mem_bytes=mem_bytes, segment=segment)

    if (segment or mem_bytes is not None) and parse_int_literal(text) is not None:
        return Operand("mem", original, mem_expr=normalize_number(text), mem_bytes=mem_bytes, segment=segment)

    if text.startswith("$"):
        text = text[1:]

    if parse_int_literal(text) is not None:
        return Operand("imm", original, imm=normalize_number(text))

    return Operand("unknown", original)


def memory_index(mem: Operand, next_addr: str | None = None) -> tuple[str, str]:
    """Return an optional address action (with dot) and the data index."""
    expr = re.sub(r"\s+", "", mem.mem_expr or "")
    if not re.fullmatch(r"[+-]?[^+-]+(?:[+-][^+-]+)*", expr):
        raise ValueError("invalid address")
    bits = None
    terms = []
    displacement = 0
    scaled = False
    relative = False
    for token in re.findall(r"[+-]?[^+-]+", expr):
        value = parse_int_literal(token)
        if value is not None:
            displacement += value
            continue
        token = token.removeprefix("+")
        if token in ("rip", "eip"):
            if relative or terms:
                raise ValueError("invalid relative address")
            relative = True
            bits = 64 if token == "rip" else 32
            if next_addr:
                displacement += int(next_addr, 16)
            else:
                terms.append("next")
            continue
        reg, star, factor = token.partition("*")
        if star and reg not in GPRS:
            reg, factor = factor, reg
        scale = parse_int_literal(factor) if star else 1
        index, size = GPRS.get(reg, (0, 0))
        if (relative or size not in (4, 8) or bits not in (None, size * 8)
                or len(terms) >= 2 or scale not in (1, 2, 4, 8)
                or (star and (scaled or reg in ("rsp", "esp")))):
            raise ValueError("invalid base or index")
        bits = size * 8
        scaled |= bool(star)
        read = f"Q({index})"
        terms.append(read if scale == 1 else f"shl({read},{scale.bit_length() - 1})")
    modulus = 1 << (bits or 64)
    if not terms and not relative and not -(modulus // 2) <= displacement < modulus:
        raise ValueError("address out of range")
    if not terms and not mem.segment:
        return "", hex(PROGRAM_BASE + displacement % modulus)
    if displacement or not terms:
        terms.append(f"0x{displacement % modulus:016x}")
    address = terms[0]
    for term in terms[1:]:
        address = f"add({address},{term})"
    if bits == 32:
        address = f"zext(extract({address},31,0),64)"
    if mem.segment:
        base = REGISTERS[mem.segment + ".base"][0]
        address = f"add(Q({base}),{address})"
    return f"addr({address}).", "P"


def transfer_operands(
    operands: str, next_addr: str | None = None, *, imm32: bool = False,
) -> tuple[str, int, str, str, int]:
    """Prepare the common scalar operands of MOV and conditional transfers."""
    raw = split_operands(operands)
    if len(raw) != 2 or operands.count(",") != 1:
        raise ValueError("two operands required")
    dst, src = map(parse_operand, raw)
    if (dst.kind not in ("reg", "mem") or src.kind == "unknown"
            or dst.kind == src.kind == "mem"):
        raise ValueError("invalid transfer operands")
    if any(x.kind == "reg" and x.text.lower().lstrip("%") not in GPRS for x in (dst, src)):
        raise ValueError("expected a general-purpose register")
    n = dst.bytes or dst.mem_bytes or src.bytes
    if n not in (1, 2, 4, 8) or (src.bytes or src.mem_bytes or n) != n:
        raise ValueError("incompatible widths")
    prefix = ""
    d, s = str(dst.reg_index), str(src.reg_index)
    if dst.kind == "mem":
        prefix, d = memory_index(dst, next_addr)
    if src.kind == "mem":
        prefix, s = memory_index(src, next_addr)
    if (dst.kind == "mem" or src.kind == "mem") and not prefix:
        start = int(d if dst.kind == "mem" else s, 16) - PROGRAM_BASE
        if start + n > 1 << 64:
            raise ValueError("memory access exceeds address space")
    if src.kind == "imm":
        value = parse_int_literal(src.imm)
        if value is None or not -(1 << (8*n - 1)) <= value < 1 << (8*n):
            raise ValueError("constant out of range")
        if n == 8 and (imm32 or dst.kind == "mem"):
            if 0x80000000 <= value <= 0xffffffff:
                value -= 1 << 32
            if not (-(1 << 31) <= value < 1 << 31 or value >= (1 << 64) - (1 << 31)):
                raise ValueError("expected sign-extended imm32")
        prefix += f"constant(0x{value % (1 << (8*n)):0{2*n}x})."
        s = "X86_IMMEDIATE_BASE"
    return prefix, n, d, s, int(dst.bytes == 4)


def translate_mov(mnemonic: str, operands: str, next_addr: str | None = None) -> str:
    if mnemonic == "movabs" and "[" not in operands:
        raw = split_operands(operands)
        if len(raw) != 2 or parse_operand(raw[0]).bytes != 8 or parse_operand(raw[1]).kind != "imm":
            if not any(parse_operand(item).kind == "mem" for item in raw):
                raise ValueError("expected a 64-bit immediate or absolute address")
    prefix, n, d, s, z = transfer_operands(operands, next_addr, imm32=mnemonic == "mov")
    return f"{prefix}mov({n},{d},{s},{z})"


def action_operands(operands: str, next_addr: str | None) -> tuple[str, str]:
    """Use a shared width for equal-sized operands, explicit pairs otherwise."""
    values = []
    prefix = ""
    mask = ""
    for item in split_operands(operands):
        masked = re.fullmatch(r"(.+?)\s*\{(k[0-7])\}(\{z\})?", item, re.I)
        if masked:
            item = masked[1]
            mode = "Zero" if masked[3] else "Merge"
            mask = f"Mask({masked[2].lower()},{mode})"
        operand = parse_operand(item)
        if operand.kind == "reg":
            values.append((operand.bytes, str(operand.reg_index)))
        elif operand.kind == "mem":
            prepare, index = memory_index(operand, next_addr)
            if prefix and prepare:
                raise ValueError("two computed memory addresses")
            prefix += prepare
            values.append((operand.mem_bytes, index))
        elif operand.kind == "imm":
            values.append((None, f"Imm({operand.imm})"))
        elif match := re.fullmatch(r"st(?:\(([0-7])\))?", item, re.I):
            values.append((10, f"ST({match[1] or 0})"))
        else:
            values.append((None, item))
    widths = {width for width, _ in values if width}
    args = [str(next(iter(widths)))] if len(widths) == 1 else []
    for width, value in values:
        if len(widths) > 1 and width:
            args.append(str(width))
        args.append(value)
    if mask:
        args.append(mask)
    return prefix, ",".join(args)
