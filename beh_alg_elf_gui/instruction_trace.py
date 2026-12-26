from __future__ import annotations

import json
import re
from dataclasses import dataclass, asdict
from pathlib import Path
from typing import Iterable, Sequence, Any

from .translator import Instruction, translate_instruction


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


def _trace_actions(inst: Instruction, following: Instruction | None) -> tuple[str, str]:
    equation = translate_instruction(inst, following, use_knowledge_base=False)
    rhs = equation.partition(" = ")[2].split(", //")[0].rstrip(",")
    chain = re.sub(r"\.(?:rip\(0x[\da-f]+\)\.B[\da-f]+|Delta)$", "", rhs) if " + " not in rhs else rhs
    return chain, chain


def infer_semantic_action(mnemonic: str, operands: str) -> tuple[str, str]:
    return _trace_actions(Instruction("0x0", mnemonic, operands, ""), None)


def build_trace_entries(instructions: Sequence[Any]) -> list[TraceEntry]:
    entries: list[TraceEntry] = []
    for index, inst in enumerate(instructions, start=1):
        action_id = f"a{index}"
        address = str(getattr(inst, "address", "")).strip()
        instruction = _instruction_text(inst)
        semantic_action, action_chain = _trace_actions(inst, instructions[index] if index < len(instructions) else None)
        entries.append(TraceEntry(address, instruction, action_id, semantic_action, action_chain))
    return entries


def write_instruction_trace(
    instructions: Sequence[Any],
    output_base_path: str | Path,
    write_tsv: bool = True,
    write_json: bool = True,
) -> tuple[str | None, str | None]:
    if not write_tsv and not write_json:
        return None, None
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
