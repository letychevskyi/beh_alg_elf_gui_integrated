from __future__ import annotations

import re
from dataclasses import dataclass
from pathlib import Path
from typing import Optional


# This module translates a single Intel-syntax x86 instruction into calls
# described by x86_mov_add.knb. It currently specializes mov/add and falls
# back to generic actions for the rest.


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


REGISTERS: dict[str, tuple[int, int]] = {
    "al": (1, 1), "ax": (1, 2), "eax": (1, 4), "rax": (1, 8),
    "bl": (9, 1), "bx": (9, 2), "ebx": (9, 4), "rbx": (9, 8),
    "cl": (17, 1), "cx": (17, 2), "ecx": (17, 4), "rcx": (17, 8),
    "dl": (25, 1), "dx": (25, 2), "edx": (25, 4), "rdx": (25, 8),
}

PTR_SIZES: dict[str, int] = {
    "byte": 1,
    "word": 2,
    "dword": 4,
    "qword": 8,
}


def default_knowledge_base_path() -> str:
    return str(Path(__file__).with_name("x86_mov_add.knb"))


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
    return re.sub(r"\s+", " ", op)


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
    text = text.replace("ptr", "ptr")

    mem_bytes: Optional[int] = None
    size_match = re.match(r"^(byte|word|dword|qword)\s+ptr\s+(.+)$", text)
    if not size_match:
        size_match = re.match(r"^(byte|word|dword|qword)\s+(.+)$", text)
    if size_match:
        mem_bytes = PTR_SIZES[size_match.group(1)]
        text = size_match.group(2).strip()

    if text in REGISTERS:
        idx, b = REGISTERS[text]
        return Operand("reg", original, reg_index=idx, bytes=b)

    if "[" in text and "]" in text:
        expr = text[text.find("[") + 1:text.rfind("]")]
        return Operand("mem", original, mem_expr=expr.strip(), mem_bytes=mem_bytes)

    # Minimal AT&T style memory: disp(%reg) or (%reg)
    att_mem = re.fullmatch(r"(?:(-?(?:0x[0-9a-f]+|\d+))?)\((%?[a-z0-9]+)\)", text)
    if att_mem:
        disp, reg = att_mem.groups()
        reg = reg.replace("%", "")
        expr = reg if not disp else f"{reg}+{disp}"
        return Operand("mem", original, mem_expr=expr, mem_bytes=mem_bytes)

    if text.startswith("$"):
        text = text[1:]

    if parse_int_literal(text) is not None:
        return Operand("imm", original, imm=normalize_number(text))

    return Operand("unknown", original)


def _strip_segment(expr: str) -> str:
    expr = expr.strip().lower()
    # fs:0x28 / gs:0x...
    if ":" in expr:
        expr = expr.split(":", 1)[1].strip()
    return expr


def _split_addr_terms(expr: str) -> list[str]:
    expr = _strip_segment(expr)
    expr = expr.replace("-", "+-")
    return [t.strip() for t in expr.split("+") if t.strip()]


def build_address_prefix(mem: Operand, address_bytes: int = 8) -> str:
    """Return behaviour prefix that places the effective address in R(0)."""
    expr = mem.mem_expr or ""
    terms = _split_addr_terms(expr)

    base: Optional[tuple[int, int]] = None
    index: Optional[tuple[int, int, str]] = None
    disp = 0

    # Constant-only address
    if len(terms) == 1 and parse_int_literal(terms[0]) is not None:
        return f"ADDR({normalize_number(terms[0])},0)."

    for term in terms:
        if "*" in term:
            left, right = [p.strip() for p in term.split("*", 1)]
            if left in REGISTERS and parse_int_literal(right) is not None:
                idx, b = REGISTERS[left]
                index = (idx, b, normalize_number(right))
            elif right in REGISTERS and parse_int_literal(left) is not None:
                idx, b = REGISTERS[right]
                index = (idx, b, normalize_number(left))
            continue
        if term in REGISTERS:
            idx, b = REGISTERS[term]
            if base is None:
                base = (idx, b)
            else:
                # Second register without scale is treated as index*1.
                index = (idx, b, "1")
            continue
        val = parse_int_literal(term)
        if val is not None:
            disp += val

    if base and index:
        base_idx, base_b = base
        idx, idx_b, scale = index
        parts = [f"MULT({idx},{idx_b},{scale},0,100)", f"ADD(100,-1,{base_idx},{base_b},100)"]
        if disp:
            parts.append(f"ADD(100,-1,{normalize_number(str(disp))},0,100)")
        parts.append("ADDR(100,-1)")
        return ".".join(parts) + "."

    if base and disp:
        base_idx, base_b = base
        return f"ADD({base_idx},{base_b},{normalize_number(str(disp))},0,100).ADDR(100,-1)."

    if base:
        base_idx, base_b = base
        return f"ADDR({base_idx},{base_b})."

    if index:
        idx, idx_b, scale = index
        parts = [f"MULT({idx},{idx_b},{scale},0,100)"]
        if disp:
            parts.append(f"ADD(100,-1,{normalize_number(str(disp))},0,100)")
        parts.append("ADDR(100,-1)")
        return ".".join(parts) + "."

    if disp:
        return f"ADDR({normalize_number(str(disp))},0)."

    return f"ADDR({expr},0)."


def _bytes_for_memory(mem: Operand, other: Optional[Operand] = None) -> int:
    if mem.mem_bytes:
        return mem.mem_bytes
    if other and other.bytes:
        return other.bytes
    return 4


def translate_mov_add_instruction(mnemonic: str, operands: str) -> Optional[str]:
    mn = mnemonic.strip().lower()
    if mn not in {"mov", "add"}:
        return None

    ops_raw = split_operands(operands)
    if len(ops_raw) != 2:
        return None

    # Intel syntax: destination, source.
    dst = parse_operand(ops_raw[0])
    src = parse_operand(ops_raw[1])

    if mn == "mov":
        if dst.kind == "reg" and src.kind == "imm":
            return f"mov({dst.reg_index},{src.imm},{dst.bytes},0)"
        if dst.kind == "reg" and src.kind == "reg":
            b = dst.bytes or src.bytes or 4
            return f"mov({dst.reg_index},{src.reg_index},{b},1)"
        if dst.kind == "mem" and src.kind == "reg":
            b = _bytes_for_memory(dst, src)
            return build_address_prefix(dst) + f"mov({src.reg_index},0,{b},2)"
        if dst.kind == "reg" and src.kind == "mem":
            b = dst.bytes or _bytes_for_memory(src, dst)
            return build_address_prefix(src) + f"mov({dst.reg_index},0,{b},3)"
        if dst.kind == "mem" and src.kind == "imm":
            b = _bytes_for_memory(dst, None)
            return build_address_prefix(dst) + f"mov(0,{src.imm},{b},4)"
        return None

    if mn == "add":
        if dst.kind == "reg" and src.kind == "imm":
            return f"add({dst.reg_index},{src.imm},{dst.bytes},0)"
        if dst.kind == "reg" and src.kind == "reg":
            b = dst.bytes or src.bytes or 4
            return f"add({dst.reg_index},{src.reg_index},{b},1)"
        if dst.kind == "mem" and src.kind == "reg":
            b = _bytes_for_memory(dst, src)
            return build_address_prefix(dst) + f"add({src.reg_index},0,{b},2)"
        if dst.kind == "reg" and src.kind == "mem":
            b = dst.bytes or _bytes_for_memory(src, dst)
            return build_address_prefix(src) + f"add({dst.reg_index},0,{b},3)"
        if dst.kind == "mem" and src.kind == "imm":
            b = _bytes_for_memory(dst, None)
            return build_address_prefix(dst) + f"add(0,{src.imm},{b},4)"
        return None

    return None
