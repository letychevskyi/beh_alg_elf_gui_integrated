from __future__ import annotations

import re
from dataclasses import dataclass
from pathlib import Path
from typing import Dict, List, Optional, Tuple


SYNTHETIC_ARM_BASE = 0x800000
SYNTHETIC_ARM_STEP = 4


@dataclass(frozen=True)
class ArmInstruction:
    address: str
    mnemonic: str
    operands: str
    raw: str
    source_line: int


def _norm_addr(addr: str | int) -> str:
    if isinstance(addr, int):
        value = addr
    else:
        text = str(addr).strip().lower()
        if text.startswith("0x"):
            text = text[2:]
        value = int(text or "0", 16)
    return format(value, "x")


def _hex(value: int) -> str:
    return "0x" + format(value, "x")


def _addr_int(addr: str) -> int:
    text = addr.strip().lower()
    if text.startswith("0x"):
        text = text[2:]
    return int(text or "0", 16)


def _beh(addr: str | int) -> str:
    return "B" + _norm_addr(addr)


def _strip_comment(line: str) -> str:
    # Keep # as a possible immediate prefix in some assemblers only when it is not
    # at the beginning of a comment-like token after whitespace. ARM comments in
    # GNU syntax are commonly @, //, or /* ... */; semicolon is also common.
    for marker in ("//", "@", ";"):
        pos = line.find(marker)
        if pos >= 0:
            line = line[:pos]
    return line.rstrip()


def _clean_operand(operand: str) -> str:
    operand = operand.strip()
    operand = operand.split("<", 1)[0].strip()
    operand = operand.split("#", 1)[0].strip() if operand.startswith("0x") else operand.strip()
    return operand


def _sanitize_label(label: str) -> str:
    return label.strip().lstrip(".").replace("$", "_")


def _is_label_definition(text: str) -> Optional[str]:
    stripped = text.strip()
    if not stripped or stripped.startswith(".") and not re.match(r"^\.?L[\w.$]+:$", stripped):
        return None
    m = re.match(r"^([A-Za-z_.$][\w.$]*):(?:\s*)$", stripped)
    if m:
        return m.group(1)
    return None


def _parse_addressed_line(line: str) -> Optional[Tuple[str, str]]:
    # Accept objdump-like ARM assembly too:
    #   800000: e3a00001    mov r0, #1
    #   0x800000: mov r0, #1
    m = re.match(r"^\s*(?:0x)?([0-9a-fA-F]+):\s*(.*)$", line)
    if not m:
        return None
    addr, rest = m.groups()
    parts = rest.strip().split()
    # Drop machine-code byte/word dumps before the mnemonic.
    while parts and re.fullmatch(r"[0-9a-fA-F]{2,8}", parts[0]):
        parts.pop(0)
    if not parts:
        return None
    return "0x" + _norm_addr(addr), " ".join(parts)


def _split_mnemonic_operands(text: str) -> Optional[Tuple[str, str]]:
    text = text.strip()
    if not text:
        return None
    if text.startswith((".", "#")):
        return None
    # Ignore common assembler directives and declarations.
    first = text.split(None, 1)[0]
    if first.endswith(":"):
        return None
    if first in {"module", "endmodule", "entity", "architecture"}:
        return None
    parts = text.split(None, 1)
    mnemonic = parts[0].strip().lower()
    operands = parts[1].strip() if len(parts) > 1 else ""
    if not mnemonic or not re.match(r"^[A-Za-z][A-Za-z0-9_.]*$", mnemonic):
        return None
    return mnemonic, operands


def parse_arm_assembly_file(path: str) -> Tuple[List[ArmInstruction], Dict[str, str]]:
    """Parse textual ARM/AArch64 assembly.

    The loader accepts both plain assembly and objdump-like lines.  If a line has
    no explicit address, synthetic addresses are generated from 0x800000 with a
    4-byte step, matching the fixed-width common ARM/AArch64 instruction model.
    Labels are mapped to the address of the next parsed instruction.
    """
    source = Path(path).resolve()
    lines = source.read_text(encoding="utf-8", errors="replace").splitlines()
    instructions: List[ArmInstruction] = []
    labels: Dict[str, str] = {}
    pending_labels: List[str] = []
    next_synth_addr = SYNTHETIC_ARM_BASE

    for line_no, raw_line in enumerate(lines, start=1):
        stripped = _strip_comment(raw_line).strip()
        if not stripped:
            continue

        label = _is_label_definition(stripped)
        if label:
            pending_labels.append(label)
            continue

        addressed = _parse_addressed_line(stripped)
        if addressed:
            address, instr_text = addressed
        else:
            address = _hex(next_synth_addr)
            instr_text = stripped
            next_synth_addr += SYNTHETIC_ARM_STEP

        parsed = _split_mnemonic_operands(instr_text)
        if not parsed:
            continue
        mnemonic, operands = parsed

        for pending in pending_labels:
            labels[pending] = address
            labels[_sanitize_label(pending)] = address
        pending_labels.clear()

        instructions.append(ArmInstruction(address=address, mnemonic=mnemonic, operands=operands, raw=raw_line.rstrip("\n"), source_line=line_no))

    return instructions, labels


def _target_from_operand(operand: str, labels: Dict[str, str]) -> Optional[str]:
    op = operand.strip()
    if not op:
        return None
    op = op.split(",", 1)[0].strip()
    op = op.split("<", 1)[0].strip()
    op = op.lstrip("#")
    if re.fullmatch(r"0x[0-9a-fA-F]+", op):
        return op.lower()
    if re.fullmatch(r"[0-9a-fA-F]+", op) and any(ch.isdigit() for ch in op):
        return "0x" + op.lower()
    if op in labels:
        return labels[op]
    clean = _sanitize_label(op)
    if clean in labels:
        return labels[clean]
    return None


def _is_indirect_operand(operand: str) -> bool:
    op = operand.strip().lower()
    if not op:
        return False
    return bool(
        op.startswith(("x", "w", "r", "lr", "pc"))
        or op.startswith("[")
        or op in {"lr", "x30"}
    )


def _is_unconditional_branch(mnemonic: str) -> bool:
    return mnemonic in {"b", "bal"}


def _is_indirect_branch(mnemonic: str) -> bool:
    return mnemonic in {"br", "bx"}


def _is_call(mnemonic: str) -> bool:
    return mnemonic in {"bl", "blx", "blr"}


def _is_return(mnemonic: str) -> bool:
    return mnemonic in {"ret", "eret"} or mnemonic == "bx"  # bx lr is treated below as return if operand is lr


def _is_conditional_branch(mnemonic: str) -> bool:
    # AArch64: b.eq, b.ne, b.cs, b.hs, ...; ARM32: beq, bne, bge, ...
    conds = {
        "eq", "ne", "cs", "hs", "cc", "lo", "mi", "pl", "vs", "vc", "hi", "ls",
        "ge", "lt", "gt", "le", "al", "nv",
    }
    if mnemonic in {"cbz", "cbnz", "tbz", "tbnz"}:
        return True
    if mnemonic.startswith("b.") and mnemonic[2:] in conds and mnemonic != "b.al":
        return True
    if re.fullmatch(r"b(eq|ne|cs|hs|cc|lo|mi|pl|vs|vc|hi|ls|ge|lt|gt|le)", mnemonic):
        return True
    return False


def _branch_condition_name(mnemonic: str, operands: str) -> str:
    if mnemonic in {"cbz", "cbnz", "tbz", "tbnz"}:
        first = operands.split(",", 1)[0].strip()
        return f"{mnemonic}:{first}" if first else mnemonic
    return mnemonic


def _format_action(mnemonic: str, operands: str) -> str:
    operands = operands.strip()
    if operands:
        return f"{mnemonic}({operands})"
    return f"{mnemonic}()"


def translate_arm_instruction(inst: ArmInstruction, next_inst: Optional[ArmInstruction], labels: Dict[str, str]) -> str:
    current = _beh(inst.address)
    next_addr = next_inst.address if next_inst else None
    next_beh = _beh(next_addr) if next_addr else "END"
    next_rip = f"rip({next_addr}).{next_beh}" if next_addr else "rip(END).END"
    mn = inst.mnemonic.lower()
    operands = inst.operands.strip()

    # bx lr is the usual ARM return.
    if mn == "bx" and operands.strip().lower() in {"lr", "x30"}:
        return f"{current} = stackPopRip().rip(stack).ReturnToLastCall(),"

    if mn in {"ret", "eret"}:
        ret_param = operands or "stack"
        # ret xN is still a return-like branch to a register.  We keep the stack
        # action because this project models return RIP with stackPopRip().
        return f"{current} = stackPopRip().rip({ret_param}).ReturnToLastCall(),"

    if _is_unconditional_branch(mn):
        target = _target_from_operand(operands, labels)
        if target:
            return f"{current} = rip({target}).{_beh(target)},"
        return f"{current} = rip({operands}).UndetBeh({operands}),"

    if _is_indirect_branch(mn):
        return f"{current} = rip({operands}).UndetBeh({operands}),"

    if _is_conditional_branch(mn):
        # For cbz/cbnz/tbz/tbnz the branch target is usually the last operand.
        if mn in {"cbz", "cbnz"}:
            target_operand = operands.split(",")[-1].strip()
        elif mn in {"tbz", "tbnz"}:
            target_operand = operands.split(",")[-1].strip()
        else:
            target_operand = operands
        target = _target_from_operand(target_operand, labels)
        cond = _branch_condition_name(mn, operands)
        if target:
            return f"{current} = jmpCond(\"{cond}\").rip({target}).{_beh(target)} + !jmpCond(\"{cond}\").{next_rip},"
        return f"{current} = jmpCond(\"{cond}\").rip({target_operand}).UndetBeh({target_operand}) + !jmpCond(\"{cond}\").{next_rip},"

    if _is_call(mn):
        return_addr = next_addr or "END"
        target = _target_from_operand(operands, labels)
        if target:
            return f"{current} = stackPushRip({return_addr}).rip({target}).{_beh(target)},"
        return f"{current} = stackPushRip({return_addr}).rip({operands}).UndetBeh({operands}),"

    return f"{current} = {_format_action(mn, operands)}.{next_rip},"


def TranslateArmAssemblyBehaviour(file: str) -> str:
    """Translate textual ARM/AArch64 assembly into Behaviour Algebra.

    Input is an assembly file, not an ELF/binary.  Output is written next to the
    source file with the .beh extension.
    """
    source = Path(file).resolve()
    if not source.exists():
        raise FileNotFoundError(str(source))
    instructions, labels = parse_arm_assembly_file(str(source))
    output_path = source.with_suffix(".beh")

    with output_path.open("w", encoding="utf-8") as out:
        out.write("// ARM Assembly Behaviour Algebra translation\n")
        out.write(f"// Source: {source}\n")
        out.write(f"// Instructions translated: {len(instructions)}\n")
        out.write("// Input type: textual ARM/AArch64 assembly, not binary ELF\n\n")
        if instructions:
            entry = instructions[0].address
            out.write(f"B0 = stackInit(0x7ffffffff000).rip({entry}).{_beh(entry)},\n\n")
        else:
            out.write("B0 = Undefined,\n\n")
        for idx, inst in enumerate(instructions):
            next_inst = instructions[idx + 1] if idx + 1 < len(instructions) else None
            out.write(translate_arm_instruction(inst, next_inst, labels) + "\n")

    return str(output_path)
