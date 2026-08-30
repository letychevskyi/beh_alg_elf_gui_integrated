from __future__ import annotations

import json
import re
from dataclasses import dataclass, asdict
from pathlib import Path
from typing import Iterable, Sequence, Any

from .x86_kb_translator import translate_mov_add_instruction


@dataclass(frozen=True)
class TraceEntry:
    address: str
    instruction: str
    action_id: str
    semantic_action: str
    action_chain: str


def _instruction_text(inst: Any) -> str:
    prefixes = getattr(inst, "prefixes", ())
    prefix = " ".join(str(item).strip() for item in prefixes if str(item).strip())
    mnemonic = str(getattr(inst, "mnemonic", "")).strip()
    operands = str(getattr(inst, "operands", "")).strip()
    instruction = " ".join(part for part in (prefix, mnemonic) if part)
    return f"{instruction} {operands}".strip()


def _split_operands(operands: str) -> list[str]:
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


def _is_memory_operand(op: str) -> bool:
    op = op.strip().lower()
    return "[" in op or "]" in op or "(" in op or ")" in op or op.startswith("*")


def _is_immediate_operand(op: str) -> bool:
    op = op.strip().lower()
    if op.startswith("$"):
        return True
    return bool(re.fullmatch(r"[-+]?((0x[0-9a-f]+)|([0-9]+))", op))


def _is_register_operand(op: str) -> bool:
    op = op.strip().lower().lstrip("%")
    return bool(re.fullmatch(r"[re]?[abcd]x|[abcd][lh]|[re]?(si|di|bp|sp)|r(?:[8-9]|1[0-5])[dwb]?|rip|eip|ip|[csdefg]s", op))


def _semantic_for_mov(operands: str) -> tuple[str, str]:
    ops = _split_operands(operands)
    if len(ops) < 2:
        return "mov", "mov"
    dst, src = ops[0], ops[1]
    # Intel syntax is assumed for GUI text examples. For AT&T, objdump normally prints src,dst.
    if _is_register_operand(dst) and _is_immediate_operand(src):
        return "movRegConst", "mov"
    if _is_register_operand(dst) and _is_register_operand(src):
        return "movRegReg", "mov"
    if _is_memory_operand(dst) and _is_register_operand(src):
        return "ADDR.movRegMem", "ADDR.mov"
    if _is_register_operand(dst) and _is_memory_operand(src):
        return "ADDR.movMemReg", "ADDR.mov"
    if _is_memory_operand(dst) and _is_immediate_operand(src):
        return "ADDR.movMemConst", "ADDR.mov"
    return "mov", "mov"


def _semantic_for_add(operands: str) -> tuple[str, str]:
    ops = _split_operands(operands)
    if len(ops) < 2:
        return "add", "add"
    dst, src = ops[0], ops[1]
    if _is_register_operand(dst) and _is_immediate_operand(src):
        return "addRegConst", "ADD.WriteReg"
    if _is_register_operand(dst) and _is_register_operand(src):
        return "addRegReg", "ADD.WriteReg"
    if _is_memory_operand(dst) and _is_register_operand(src):
        return "ADDR.addMemReg", "ADDR.ReadMem.ADD.WriteMem"
    if _is_register_operand(dst) and _is_memory_operand(src):
        return "ADDR.addRegMem", "ADDR.ReadMem.ADD.WriteReg"
    if _is_memory_operand(dst) and _is_immediate_operand(src):
        return "ADDR.addMemConst", "ADDR.ReadMem.ADD.WriteMem"
    return "add", "add"


def infer_semantic_action(mnemonic: str, operands: str) -> tuple[str, str]:
    mn = mnemonic.strip().lower()
    kb_call = translate_mov_add_instruction(mn, operands)
    if kb_call:
        return kb_call, kb_call
    if mn == "mov" or mn.startswith("mov"):
        return _semantic_for_mov(operands)
    if mn == "add":
        return _semantic_for_add(operands)
    if mn == "jmp":
        return "rip", "rip"
    if mn.startswith("j") and mn != "jmp":
        return "jmpCond.rip", "jmpCond.rip"
    if mn == "call":
        return "stackPushRip.rip", "stackPushRip.rip"
    if mn in {"ret", "retn", "retf"}:
        return "stackPopRip.rip", "stackPopRip.rip"
    if not mn:
        return "Undefined", "Undefined"
    return mn, mn


def build_trace_entries(instructions: Sequence[Any]) -> list[TraceEntry]:
    entries: list[TraceEntry] = []
    for index, inst in enumerate(instructions, start=1):
        action_id = f"a{index}"
        address = str(getattr(inst, "address", "")).strip()
        instruction = _instruction_text(inst)
        semantic_action, action_chain = infer_semantic_action(str(getattr(inst, "mnemonic", "")), str(getattr(inst, "operands", "")))
        entries.append(TraceEntry(address, instruction, action_id, semantic_action, action_chain))
    return entries


def write_instruction_trace(
    instructions: Sequence[Any],
    output_base_path: str | Path,
    write_tsv: bool = True,
    write_json: bool = True,
) -> tuple[str | None, str | None]:
    base = Path(output_base_path)
    tsv_path = base.with_suffix(".trace.tsv")
    json_path = base.with_suffix(".trace.json")
    entries = build_trace_entries(instructions)

    if write_tsv:
        with open(tsv_path, "w", encoding="utf-8", newline="") as fh:
            fh.write("address\tinstruction\taction_id\tsemantic_action\taction_chain\n")
            for entry in entries:
                fh.write(
                    f"{entry.address}\t{entry.instruction}\t{entry.action_id}\t{entry.semantic_action}\t{entry.action_chain}\n"
                )

    if write_json:
        dictionary = {
            f"{entry.address} {entry.instruction}".strip(): {
                "action_id": entry.action_id,
                "semantic_action": entry.semantic_action,
                "action_chain": entry.action_chain,
            }
            for entry in entries
        }
        with open(json_path, "w", encoding="utf-8") as fh:
            json.dump(dictionary, fh, ensure_ascii=False, indent=2)
            fh.write("\n")

    return (str(tsv_path) if write_tsv else None, str(json_path) if write_json else None)
