from __future__ import annotations

import re
from dataclasses import dataclass
from pathlib import Path
from typing import List, Optional, Sequence, Set, Dict

from .instruction_trace import write_instruction_trace
from .x86_kb_translator import translate_mov_add_instruction, default_knowledge_base_path


CONDITIONAL_JUMPS = {
    "ja", "jae", "jb", "jbe", "jg", "jge", "jl", "jle", "je", "jne",
    "jo", "jno", "js", "jns", "jp", "jnp", "jcxz", "jecxz", "jrcxz",
    # common aliases produced by objdump
    "jz", "jnz", "jc", "jnc", "jnae", "jnb", "jna", "jnbe", "jnge", "jnl",
    "jng", "jnle", "jpe", "jpo",
}

OTHER_CONTROL_FLOW = {
    "iret", "iretd", "iretq", "int", "int3", "into", "sysret",
    "sysenter", "sysexit", "loop", "loope", "loopz", "loopne", "loopnz",
    "syscall", "ud2", "hlt",
}


@dataclass(frozen=True)
class Instruction:
    address: str
    mnemonic: str
    operands: str
    raw: str


@dataclass(frozen=True)
class CallSite:
    call_address: str
    target_address: str
    return_address: str


@dataclass(frozen=True)
class TranslationContext:
    call_sites: Sequence[CallSite]
    call_targets: Set[int]
    returns_by_target: Dict[int, List[str]]


def _norm_addr(addr: str) -> str:
    addr = addr.strip().lower()
    if addr.startswith("0x"):
        addr = addr[2:]
    return addr.lstrip("0") or "0"


def _addr_int(addr: str) -> Optional[int]:
    try:
        return int(_norm_addr(addr), 16)
    except ValueError:
        return None


def _fmt_hex(value: int) -> str:
    return "0x" + format(value, "x")


def _beh(addr: str | int) -> str:
    if isinstance(addr, int):
        return "B" + format(addr, "x")
    return "B" + _norm_addr(addr)


def _format_entry_point(entry_point: int | str | None) -> Optional[str]:
    if entry_point is None:
        return None
    if isinstance(entry_point, int):
        if entry_point <= 0:
            return None
        return _fmt_hex(entry_point)
    text = str(entry_point).strip().lower()
    if not text or text in {"-", "none", "0x0", "0"}:
        return None
    if re.fullmatch(r"0x[0-9a-f]+", text):
        return text
    if re.fullmatch(r"[0-9a-f]+", text):
        return "0x" + text
    return None


def parse_process_entry_point_from_disassembly_file(path: str) -> Optional[str]:
    patterns = (
        re.compile(r"^\s*;\s*Process start entry_point\s*=\s*(0x[0-9a-fA-F]+)\s*$"),
        re.compile(r"^\s*;\s*Synthetic entry_point\s*=\s*(0x[0-9a-fA-F]+)\s*$"),
        re.compile(r"^\s*;\s*synthetic_entry_point\s*=\s*(0x[0-9a-fA-F]+)\s*$"),
        re.compile(r"^\s*;\s*entry_point\s*=\s*(0x[0-9a-fA-F]+)\s*$"),
    )
    try:
        with open(path, "r", encoding="utf-8", errors="replace") as fh:
            for _ in range(400):
                line = fh.readline()
                if not line:
                    break
                for pattern in patterns:
                    match = pattern.match(line)
                    if match:
                        return _format_entry_point(match.group(1))
    except OSError:
        return None
    return None


def parse_stack_top_from_disassembly_file(path: str) -> Optional[str]:
    pattern = re.compile(r"^\s*;\s*Synthetic stack_top\s*=\s*(0x[0-9a-fA-F]+)\s*$")
    try:
        with open(path, "r", encoding="utf-8", errors="replace") as fh:
            for _ in range(400):
                line = fh.readline()
                if not line:
                    break
                match = pattern.match(line)
                if match:
                    return _format_entry_point(match.group(1))
    except OSError:
        return None
    return None


def _is_direct_address(operand: str) -> Optional[str]:
    op = operand.strip()
    op = op.split("<", 1)[0].strip()
    op = op.split("#", 1)[0].strip()
    if op.startswith("*") or "[" in op or "]" in op or "(" in op or ")" in op:
        return None
    op = op.split()[0] if op.split() else op
    if re.fullmatch(r"0x[0-9a-fA-F]+", op):
        return op.lower()
    if re.fullmatch(r"[0-9a-fA-F]+", op):
        return "0x" + op.lower()
    return None


def _format_operands(operands: str) -> str:
    return operands.strip()


def parse_disassembly_line(line: str) -> Optional[Instruction]:
    line = line.rstrip("\n")
    m = re.match(r"^\s*([0-9a-fA-F]+):\s*(.*)$", line)
    if not m:
        return None
    address, rest = m.groups()
    parts = rest.strip().split()
    while parts and re.fullmatch(r"[0-9a-fA-F]{2}", parts[0]):
        parts.pop(0)
    if not parts:
        return None
    mnemonic = parts[0].lower()
    operands = " ".join(parts[1:]).strip()
    operands = operands.split("#", 1)[0].strip()
    return Instruction(address="0x" + _norm_addr(address), mnemonic=mnemonic, operands=operands, raw=line)


def parse_disassembly_file(path: str) -> List[Instruction]:
    instructions: List[Instruction] = []
    with open(path, "r", encoding="utf-8", errors="replace") as fh:
        for line in fh:
            inst = parse_disassembly_line(line)
            if inst:
                instructions.append(inst)
    return instructions


def build_translation_context(instructions: Sequence[Instruction]) -> TranslationContext:
    call_sites: List[CallSite] = []
    call_targets: Set[int] = set()
    returns_by_target: Dict[int, List[str]] = {}
    for idx, inst in enumerate(instructions):
        if inst.mnemonic.lower() != "call":
            continue
        target = _is_direct_address(inst.operands)
        next_inst = instructions[idx + 1] if idx + 1 < len(instructions) else None
        if not target or not next_inst:
            continue
        target_i = _addr_int(target)
        if target_i is None:
            continue
        call_sites.append(CallSite(inst.address, target, next_inst.address))
        call_targets.add(target_i)
        returns_by_target.setdefault(target_i, []).append(_beh(next_inst.address))
    return TranslationContext(call_sites, call_targets, returns_by_target)


def _undefined_instruction_comment(inst: Instruction) -> str:
    operands = _format_operands(inst.operands)
    instruction_text = f"{inst.address}: {inst.mnemonic}"
    if operands:
        instruction_text += f" {operands}"
    return instruction_text.replace("//", "/ /").strip()


def _instruction_action(mnemonic: str, operands: str) -> str:
    return f"{mnemonic}({operands})" if operands else f"{mnemonic}()"


def translate_instruction(inst: Instruction, next_inst: Optional[Instruction], context: Optional[TranslationContext] = None) -> str:
    current = _beh(inst.address)
    next_addr = next_inst.address if next_inst else None
    next_beh = _beh(next_addr) if next_addr else "END"
    next_rip = next_addr if next_addr else "END"
    mn = inst.mnemonic.lower()
    operands = _format_operands(inst.operands)

    if mn == "jmp":
        target = _is_direct_address(operands)
        if target:
            return f"{current} = rip({target}).{_beh(target)},"
        # jmp is not a separate action: rip(parameter) performs the transfer.
        return f"{current} = rip({operands}).UndetBeh({operands}),"

    if mn in CONDITIONAL_JUMPS:
        target = _is_direct_address(operands)
        if target:
            return f"{current} = jmpCond(\"{mn}\").rip({target}).{_beh(target)} + !jmpCond(\"{mn}\").rip({next_rip}).{next_beh},"
        return f"{current} = jmpCond(\"{mn}\").rip({operands}).UndetBeh({operands}) + !jmpCond(\"{mn}\").rip({next_rip}).{next_beh},"

    if mn == "call":
        target = _is_direct_address(operands)
        if target:
            return f"{current} = stackPushRip({next_rip}).rip({target}).{_beh(target)},"
        return f"{current} = stackPushRip({next_rip}).rip({operands}).UndetBeh({operands}),"

    if mn in {"ret", "retn", "retf"}:
        return f"{current} = stackPopRip().rip(stack).ReturnToLastCall(),"

    if mn in OTHER_CONTROL_FLOW:
        return f"{current} = Undefined, // {_undefined_instruction_comment(inst)}"

    kb_call = translate_mov_add_instruction(mn, operands)
    if kb_call:
        return f"{current} = {kb_call}.rip({next_rip}).{next_beh},"

    action = _instruction_action(mn, operands)
    return f"{current} = {action}.rip({next_rip}).{next_beh},"


@dataclass(frozen=True)
class BehaviourAlgebraStats:
    behaviour_count: int
    undefined_count: int
    undetbeh_count: int


def analyse_behaviour_algebra_file(path: str) -> BehaviourAlgebraStats:
    behaviour_count = 0
    undefined_count = 0
    undetbeh_count = 0
    equation_pattern = re.compile(r"^\s*B(?:0x)?[0-9a-fA-F]+\s*=")
    with open(path, "r", encoding="utf-8", errors="replace") as fh:
        for line in fh:
            if equation_pattern.match(line):
                behaviour_count += 1
            undefined_count += len(re.findall(r"\bUndefined\b", line))
            undetbeh_count += len(re.findall(r"\bUndetBeh\s*\(", line))
    return BehaviourAlgebraStats(behaviour_count, undefined_count, undetbeh_count)


def TranslateAlgebraBehaviour(
    source: str,
    destination: str | None = None,
    type: str = "x86",
    files: dict | None = None,
    entry_point: int | str | None = None,
    stack_top: int | str | None = None,
) -> str:
    """
    Translate a disassembled binary code file to Behaviour Algebra equations.

    Full-process explicit-RIP semantics:
      B0 = stackInit(STACK_TOP).rip(PROCESS_ENTRY).BPROCESS_ENTRY,
      normal instruction: action(...).rip(NEXT).BNEXT,
      jmp: rip(TARGET).BTARGET,
      call: stackPushRip(NEXT).rip(TARGET).BTARGET,
      ret: stackPopRip().rip(stack).ReturnToLastCall().
    """
    input_path = Path(source).resolve()
    if not input_path.exists():
        raise FileNotFoundError(str(input_path))
    instructions = parse_disassembly_file(str(input_path))
    context = build_translation_context(instructions)
    output_path = Path(destination).resolve() if destination else input_path.with_suffix(".beh")
    kb_path = None
    if files:
        kb_path = files.get("knowledge_base") or files.get("knb")
    kb_path = kb_path or default_knowledge_base_path()

    resolved_entry = _format_entry_point(entry_point) or parse_process_entry_point_from_disassembly_file(str(input_path))
    resolved_stack = _format_entry_point(stack_top) or parse_stack_top_from_disassembly_file(str(input_path)) or "0x7ffffffff000"
    instruction_addresses = {_norm_addr(inst.address) for inst in instructions}
    entry_available = bool(resolved_entry and _norm_addr(resolved_entry) in instruction_addresses)

    trace_tsv_path, trace_json_path = write_instruction_trace(instructions, output_path)

    with open(output_path, "w", encoding="utf-8") as out:
        out.write("// Behaviour Algebra translation\n")
        out.write("// Explicit RIP semantics: rip(X) sets current RIP to X.\n")
        out.write("// Stack model: only return RIP values are pushed/popped.\n")
        out.write(f"// Source: {input_path}\n")
        out.write(f"// Knowledge base: {kb_path}\n")
        out.write(f"// Translation type: {type}\n")
        if resolved_entry:
            out.write(f"// Process entry point: {resolved_entry}\n")
            out.write(f"// Synthetic stack top: {resolved_stack}\n")
            if entry_available:
                out.write(f"B0 = stackInit({resolved_stack}).rip({resolved_entry}).{_beh(resolved_entry)},\n")
            else:
                out.write(f"// WARNING: process entry point {resolved_entry} was not found in the disassembled instructions.\n")
        else:
            out.write("// Process entry point: not specified; no B0 entry behaviour was emitted.\n")
        out.write(f"// Instructions translated: {len(instructions)}\n")
        out.write(f"// Instruction trace TSV: {trace_tsv_path}\n")
        out.write(f"// Instruction trace JSON: {trace_json_path}\n")
        out.write(f"// Direct call sites analysed: {len(context.call_sites)}\n\n")
        for idx, inst in enumerate(instructions):
            next_inst = instructions[idx + 1] if idx + 1 < len(instructions) else None
            out.write(translate_instruction(inst, next_inst, context) + "\n")
    return str(output_path)
