from __future__ import annotations

import re
from dataclasses import dataclass
from pathlib import Path
from typing import List, Optional, Sequence, Set, Dict

from .instruction_trace import write_instruction_trace
from .x86_kb_translator import (
    default_knowledge_base_path,
    format_memory_operands_as_parameters,
    format_specialized_instruction_sequence,
    IGNORED_SEGMENT_REGISTERS,
    is_knowledge_base_behaviour,
    strip_ignored_segment_references,
    translate_mov_add_instruction,
    memory_operand_parameters,
)


CONDITIONAL_JUMPS = {
    "ja", "jae", "jb", "jbe", "jg", "jge", "jl", "jle", "je", "jne",
    "jo", "jno", "js", "jns", "jp", "jnp", "jcxz", "jecxz", "jrcxz",
    # common aliases produced by objdump
    "jz", "jnz", "jc", "jnc", "jnae", "jnb", "jna", "jnbe", "jnge", "jnl",
    "jng", "jnle", "jpe", "jpo",
}

OTHER_CONTROL_FLOW = {
    "sysenter", "sysexit",
}

LOOP_INSTRUCTIONS = {"loop", "loope", "loopz", "loopne", "loopnz"}
REP_PREFIXES = {"rep", "repe", "repz", "repne", "repnz"}

INSTRUCTION_PREFIX_TOKENS = {
    "addr16", "addr32", "bnd", "data16", "data32", "lock", "notrack",
    "rep", "repe", "repne", "repnz", "repz", "rex", "rex.b", "rex.r",
    "rex.rb", "rex.rx", "rex.rxb", "rex.w", "rex.wb", "rex.wr",
    "rex.wrb", "rex.wrx", "rex.wrxb", "rex.wx", "rex.wxb", "rex.x",
    "rex.xb", "wait", "xacquire", "xrelease",
}


@dataclass(frozen=True)
class Instruction:
    address: str
    mnemonic: str
    operands: str
    raw: str
    prefixes: tuple[str, ...] = ()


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
    return strip_ignored_segment_references(operands).strip()


def _split_instruction_prefixes(parts: list[str]) -> tuple[tuple[str, ...], list[str]]:
    prefixes: list[str] = []
    while parts:
        token = parts[0].lower()
        if token in IGNORED_SEGMENT_REGISTERS:
            parts.pop(0)
            continue
        if token in INSTRUCTION_PREFIX_TOKENS:
            prefixes.append(token)
            parts.pop(0)
            continue
        break
    return tuple(prefixes), parts


def _instruction_prefix_parameter(prefixes: Sequence[str]) -> str:
    return "_".join(re.sub(r"[^A-Za-z0-9_]", "_", prefix.lower()) for prefix in prefixes if prefix).strip("_")


def parse_disassembly_line(line: str) -> Optional[Instruction]:
    line = line.rstrip("\n")
    m = re.match(r"^\s*([0-9a-fA-F]+):\s*(.*)$", line)
    if not m:
        return None
    address, rest = m.groups()
    parts = rest.strip().split()
    while parts and re.fullmatch(r"[0-9a-fA-F]{2}", parts[0]):
        parts.pop(0)
    prefixes, parts = _split_instruction_prefixes(parts)
    if not parts:
        return None
    mnemonic = parts[0].lower()
    operands = " ".join(parts[1:]).strip()
    operands = operands.split("#", 1)[0].strip()
    return Instruction(address="0x" + _norm_addr(address), mnemonic=mnemonic, operands=operands, raw=line, prefixes=prefixes)


def parse_disassembly_file(path: str) -> List[Instruction]:
    instructions: List[Instruction] = []
    with open(path, "r", encoding="utf-8", errors="replace") as fh:
        for line in fh:
            inst = parse_disassembly_line(line)
            if inst:
                instructions.append(inst)
    return instructions


def parse_disassembly_text(text: str) -> List[Instruction]:
    """Parse instructions from disassembly text without performing I/O."""
    return [inst for line in text.splitlines() if (inst := parse_disassembly_line(line))]


def _parse_disassembly_header(text: str, patterns: Sequence[re.Pattern[str]]) -> Optional[str]:
    for line in text.splitlines()[:400]:
        for pattern in patterns:
            match = pattern.match(line)
            if match:
                return _format_entry_point(match.group(1))
    return None


ENTRY_POINT_PATTERNS = (
    re.compile(r"^\s*;\s*Process start entry_point\s*=\s*(0x[0-9a-fA-F]+)\s*$"),
    re.compile(r"^\s*;\s*Synthetic entry_point\s*=\s*(0x[0-9a-fA-F]+)\s*$"),
    re.compile(r"^\s*;\s*synthetic_entry_point\s*=\s*(0x[0-9a-fA-F]+)\s*$"),
    re.compile(r"^\s*;\s*entry_point\s*=\s*(0x[0-9a-fA-F]+)\s*$"),
)
STACK_TOP_PATTERNS = (
    re.compile(r"^\s*;\s*Synthetic stack_top\s*=\s*(0x[0-9a-fA-F]+)\s*$"),
)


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
    prefix = " ".join(inst.prefixes)
    instruction_text = f"{inst.address}: {' '.join(part for part in (prefix, inst.mnemonic) if part)}"
    if operands:
        instruction_text += f" {operands}"
    return instruction_text.replace("//", "/ /").strip()


def _instruction_parameters(operands: str, prefixes: Sequence[str] = ()) -> str:
    operands = format_memory_operands_as_parameters(operands)
    prefix_parameter = _instruction_prefix_parameter(prefixes)
    if not prefix_parameter:
        return operands
    return f"{operands},{prefix_parameter}" if operands else prefix_parameter


def _instruction_action(mnemonic: str, operands: str, prefixes: Sequence[str] = ()) -> str:
    parameters = _instruction_parameters(operands, prefixes)
    return f"{mnemonic}({parameters})" if parameters else f"{mnemonic}()"


def _format_memory_expression_for_m(expr: str) -> str:
    text = expr.strip()
    if text.startswith("[") and text.endswith("]"):
        text = text[1:-1].strip()
    text = re.sub(r"\s+", "", text)
    text = text.replace("+", " + ")
    text = re.sub(r"(?<!^)-", " - ", text)
    return re.sub(r"\s+", " ", text).strip()


def _format_memory_expression_compact(expr: str) -> str:
    text = expr.strip()
    if text.startswith("[") and text.endswith("]"):
        text = text[1:-1].strip()
    return re.sub(r"\s+", "", text)


def _undet_operand(operand: str) -> str:
    memory_params = memory_operand_parameters(operand)
    if not memory_params:
        return operand
    expr, byte_count = memory_params
    return f"M({_format_memory_expression_for_m(expr)}), {byte_count}"


def _rip_operand(operand: str) -> str:
    memory_params = memory_operand_parameters(operand)
    if not memory_params:
        return operand
    expr, byte_count = memory_params
    return f"getMem({_format_memory_expression_compact(expr)},{byte_count})"


def _format_builtin_behaviour_sequence(sequence: str, continuation: str) -> str:
    """Compose built-in behaviour calls without reading an external knowledge base."""
    components = [component.strip() for component in sequence.split(";") if component.strip()]
    if not components:
        return continuation
    result = components[0]
    for component in components[1:]:
        result += f";({component})"
    return result + (f";{continuation}" if continuation == "Delta" else f";({continuation})")


def _kernel_round_trip(entry: str, next_behaviour: str | None) -> str:
    return f"{entry};({next_behaviour})" if next_behaviour else f"{entry};Delta"


def _loop_behaviour_name(inst: Instruction) -> str:
    return f"{_beh(inst.address)}_{inst.mnemonic.upper()}"


def _loop_body_name(inst: Instruction) -> str:
    return f"BODY_{inst.mnemonic.upper()}_{_beh(inst.address)}"


def _rep_prefix(inst: Instruction) -> str | None:
    return next((prefix for prefix in inst.prefixes if prefix in REP_PREFIXES), None)


def _rep_behaviour_name(inst: Instruction, prefix: str) -> str:
    return f"{_beh(inst.address)}_{prefix.upper()}"


def _rep_body_name(inst: Instruction, prefix: str) -> str:
    return f"BODY_{prefix.upper()}_{_beh(inst.address)}"


def _equation_rhs(equation: str) -> str:
    rhs = equation.partition("=")[2].split("//", 1)[0].strip()
    return rhs[:-1].rstrip() if rhs.endswith(",") else rhs


def _translate_loop_equations(
    inst: Instruction,
    next_inst: Instruction | None,
    instructions: Sequence[Instruction],
    context: TranslationContext,
    *,
    use_knowledge_base: bool,
    knowledge_base_path: str | None,
) -> list[str]:
    loop_name = _loop_behaviour_name(inst)
    body_name = _loop_body_name(inst)
    guard = f"{inst.mnemonic}_{_beh(inst.address)}_start"
    fallthrough = f"rip({next_inst.address}).{_beh(next_inst.address)}" if next_inst else "Delta"
    target = _is_direct_address(inst.operands)
    if not target:
        return [f"{loop_name} = {guard}.UndetBeh({_undet_operand(inst.operands)}) + !{guard}.{fallthrough},"]

    by_address = {_norm_addr(candidate.address): (idx, candidate) for idx, candidate in enumerate(instructions)}
    target_entry = by_address.get(_norm_addr(target))
    if target_entry is None:
        body_rhs = f"rip({target}).{_beh(target)}"
    else:
        target_index, target_inst = target_entry
        if target_inst.mnemonic in LOOP_INSTRUCTIONS:
            body_rhs = f"rip({target}).{_loop_behaviour_name(target_inst)}"
        else:
            target_next = instructions[target_index + 1] if target_index + 1 < len(instructions) else None
            body_rhs = _equation_rhs(translate_instruction(
                target_inst,
                target_next,
                context,
                use_knowledge_base=use_knowledge_base,
                knowledge_base_path=knowledge_base_path,
            ))
    return [
        f"{loop_name} = {guard}.{body_name} + !{guard}.{fallthrough},",
        f"{body_name} = {body_rhs},",
    ]


def _translate_rep_equations(
    inst: Instruction,
    prefix: str,
    next_inst: Instruction | None,
    context: TranslationContext,
    *,
    use_knowledge_base: bool,
    knowledge_base_path: str | None,
) -> list[str]:
    rep_name = _rep_behaviour_name(inst, prefix)
    body_name = _rep_body_name(inst, prefix)
    guard = f"{prefix}_{_beh(inst.address)}_start"
    fallthrough = f"rip({next_inst.address}).{_beh(next_inst.address)}" if next_inst else "Delta"
    unprefixed = Instruction(
        address=inst.address,
        mnemonic=inst.mnemonic,
        operands=inst.operands,
        raw=inst.raw,
        prefixes=tuple(item for item in inst.prefixes if item != prefix),
    )
    body_rhs = _equation_rhs(translate_instruction(
        unprefixed,
        unprefixed,
        context,
        use_knowledge_base=use_knowledge_base,
        knowledge_base_path=knowledge_base_path,
    ))
    return [
        f"{rep_name} = {guard}.{body_name} + !{guard}.{fallthrough},",
        f"{body_name} = {body_rhs},",
    ]


def translate_instruction(
    inst: Instruction,
    next_inst: Optional[Instruction],
    context: Optional[TranslationContext] = None,
    use_knowledge_base: bool = True,
    knowledge_base_path: str | None = None,
) -> str:
    current = _beh(inst.address)
    next_addr = next_inst.address if next_inst else None
    next_beh = _beh(next_addr) if next_addr else None
    next_rip = next_addr
    mn = inst.mnemonic.lower()
    operands = _format_operands(inst.operands)

    if mn == "jmp":
        target = _is_direct_address(operands)
        if target:
            return f"{current} = rip({target}).{_beh(target)},"
        # jmp is not a separate action: rip(parameter) performs the transfer.
        return f"{current} = rip({_rip_operand(operands)}).UndetBeh({_undet_operand(operands)}),"

    if mn in CONDITIONAL_JUMPS:
        fallthrough = f"rip({next_rip}).{next_beh}" if next_rip and next_beh else "Delta"
        target = _is_direct_address(operands)
        if target:
            return f"{current} = jmpCond(\"{mn}\").rip({target}).{_beh(target)} + !jmpCond(\"{mn}\").{fallthrough},"
        return f"{current} = jmpCond(\"{mn}\").rip({_rip_operand(operands)}).UndetBeh({_undet_operand(operands)}) + !jmpCond(\"{mn}\").{fallthrough},"

    if mn == "call":
        return_address = next_rip or "Delta"
        target = _is_direct_address(operands)
        if target:
            return f"{current} = stackPushRip({return_address}).rip({target}).{_beh(target)},"
        return f"{current} = stackPushRip({return_address}).rip({_rip_operand(operands)}).UndetBeh({_undet_operand(operands)}),"

    if mn in {"ret", "retn", "retf"}:
        return f"{current} = stackPopRip().rip(stack).ReturnToLastCall(),"

    if mn == "syscall":
        return_rip = next_rip or "Delta"
        return f"{current} = {_kernel_round_trip(f'SYSCALL(1,8,{return_rip})', next_beh)},"

    if mn in {"int", "int3"}:
        vector = "3" if mn == "int3" else (_is_direct_address(operands) or operands or "unknown")
        return_rip = next_rip or "Delta"
        return f"{current} = {_kernel_round_trip(f'INT({vector},{return_rip})', next_beh)},"

    if mn == "into":
        return_rip = next_rip or "Delta"
        taken = f"overflowSet().{_kernel_round_trip(f'INT(4,{return_rip})', next_beh)}"
        fallthrough = f"rip({next_rip}).{next_beh}" if next_rip and next_beh else "Delta"
        return f"{current} = {taken} + !overflowSet().{fallthrough},"

    if mn == "sysret":
        return f"{current} = SYSRET(),"

    if mn in {"iret", "iretd", "iretq"}:
        return f"{current} = IRET(),"

    if mn in {"hlt", "ud2"}:
        return f"{current} = {mn}.Delta,"

    if mn in OTHER_CONTROL_FLOW:
        return f"{current} = Undefined, // {_undefined_instruction_comment(inst)}"

    if use_knowledge_base and not inst.prefixes:
        kb_call = translate_mov_add_instruction(mn, operands)
        if kb_call:
            expression = format_specialized_instruction_sequence(kb_call, next_rip, next_beh, knowledge_base_path)
            return f"{current} = {expression},"
        kb_name = mn.upper()
        if is_knowledge_base_behaviour(kb_name, knowledge_base_path):
            expression = format_specialized_instruction_sequence(_instruction_action(kb_name, operands), next_rip, next_beh, knowledge_base_path)
            return f"{current} = {expression},"

    if not use_knowledge_base and not inst.prefixes and mn in {"mov", "add"}:
        builtin_call = translate_mov_add_instruction(mn, operands) or _instruction_action(mn.upper(), operands)
        continuation = f"rip({next_rip}).{next_beh}" if next_rip and next_beh else "Delta"
        return f"{current} = {_format_builtin_behaviour_sequence(builtin_call, continuation)},"

    action = _instruction_action(mn, operands, inst.prefixes)
    continuation = f"rip({next_rip}).{next_beh}" if next_rip and next_beh else "Delta"
    return f"{current} = {action}.{continuation},"


@dataclass(frozen=True)
class BehaviourAlgebraStats:
    behaviour_count: int
    undefined_count: int
    undetbeh_count: int


def _render_behaviour_equations(
    disassembly_text: str,
    *,
    entry_point: int | str | None = None,
    stack_top: int | str | None = None,
    use_knowledge_base: bool = False,
    knowledge_base_path: str | None = None,
) -> str:
    """Pure translation core. All required data is supplied by value."""
    instructions = parse_disassembly_text(disassembly_text)
    context = build_translation_context(instructions)
    resolved_entry = (
        _format_entry_point(entry_point)
        or _parse_disassembly_header(disassembly_text, ENTRY_POINT_PATTERNS)
    )
    resolved_stack = (
        _format_entry_point(stack_top)
        or _parse_disassembly_header(disassembly_text, STACK_TOP_PATTERNS)
        or "0x7ffffffff000"
    )
    instruction_addresses = {_norm_addr(inst.address) for inst in instructions}

    lines: list[str] = []
    if resolved_entry and _norm_addr(resolved_entry) in instruction_addresses:
        lines.append(f"B0 = stackInit({resolved_stack}).rip({resolved_entry}).{_beh(resolved_entry)},")
    control_targets: dict[str, str] = {}
    for inst in instructions:
        prefix = _rep_prefix(inst)
        if prefix:
            control_targets[_beh(inst.address)] = _rep_behaviour_name(inst, prefix)
        elif inst.mnemonic in LOOP_INSTRUCTIONS:
            control_targets[_beh(inst.address)] = _loop_behaviour_name(inst)
    for idx, inst in enumerate(instructions):
        next_inst = instructions[idx + 1] if idx + 1 < len(instructions) else None
        prefix = _rep_prefix(inst)
        if prefix:
            lines.extend(_translate_rep_equations(
                inst,
                prefix,
                next_inst,
                context,
                use_knowledge_base=use_knowledge_base,
                knowledge_base_path=knowledge_base_path,
            ))
        elif inst.mnemonic in LOOP_INSTRUCTIONS:
            lines.extend(_translate_loop_equations(
                inst,
                next_inst,
                instructions,
                context,
                use_knowledge_base=use_knowledge_base,
                knowledge_base_path=knowledge_base_path,
            ))
        else:
            lines.append(translate_instruction(
                inst,
                next_inst,
                context,
                use_knowledge_base=use_knowledge_base,
                knowledge_base_path=knowledge_base_path,
            ))
    for source_name, controller_name in sorted(control_targets.items(), key=lambda item: len(item[0]), reverse=True):
        reference = re.compile(rf"(?<![A-Za-z0-9_]){re.escape(source_name)}(?![A-Za-z0-9_])")
        lines = [reference.sub(controller_name, line) for line in lines]
    return "\n".join(lines) + ("\n" if lines else "")


def translate_disassembly_text(disassembly_text: str) -> str:
    """Translate disassembly text into Behaviour Algebra equations.

    This is the domain API: it has no GUI, filesystem, trace, or knowledge-base
    dependency. Metadata such as the entry point and stack top is read only from
    the supplied text.
    """
    return _render_behaviour_equations(disassembly_text)


def analyse_behaviour_algebra_file(path: str) -> BehaviourAlgebraStats:
    behaviour_count = 0
    undefined_count = 0
    undetbeh_count = 0
    equation_pattern = re.compile(
        r"^\s*(?:B(?:0x)?[0-9a-fA-F]+(?:_(?:LOOP|LOOPE|LOOPZ|LOOPNE|LOOPNZ|REP|REPE|REPZ|REPNE|REPNZ))?"
        r"|BODY_(?:LOOP|LOOPE|LOOPZ|LOOPNE|LOOPNZ|REP|REPE|REPZ|REPNE|REPNZ)_B(?:0x)?[0-9a-fA-F]+)\s*="
    )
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
      knowledge-base behaviour: behaviour(...);rip(NEXT).BNEXT,
      jmp: rip(TARGET).BTARGET,
      call: stackPushRip(NEXT).rip(TARGET).BTARGET,
      ret: stackPopRip().rip(stack).ReturnToLastCall().
    """
    input_path = Path(source).resolve()
    if not input_path.exists():
        raise FileNotFoundError(str(input_path))
    disassembly_text = input_path.read_text(encoding="utf-8", errors="replace")
    instructions = parse_disassembly_text(disassembly_text)
    context = build_translation_context(instructions)
    output_path = Path(destination).resolve() if destination else input_path.with_suffix(".beh")
    kb_path = None
    kb_active = True
    generate_trace_tsv = False
    generate_trace_json = False
    if files:
        kb_active = files.get("knowledge_base_active", True) is not False
        kb_path = files.get("knowledge_base") or files.get("knb")
        generate_trace_tsv = files.get("generate_trace_tsv", False) is True
        generate_trace_json = files.get("generate_trace_json", False) is True
    if kb_active:
        kb_path = kb_path or default_knowledge_base_path()

    resolved_entry = _format_entry_point(entry_point) or _parse_disassembly_header(disassembly_text, ENTRY_POINT_PATTERNS)
    resolved_stack = _format_entry_point(stack_top) or _parse_disassembly_header(disassembly_text, STACK_TOP_PATTERNS) or "0x7ffffffff000"
    instruction_addresses = {_norm_addr(inst.address) for inst in instructions}
    entry_available = bool(resolved_entry and _norm_addr(resolved_entry) in instruction_addresses)

    trace_tsv_path, trace_json_path = write_instruction_trace(
        instructions,
        output_path,
        write_tsv=generate_trace_tsv,
        write_json=generate_trace_json,
    )

    with open(output_path, "w", encoding="utf-8") as out:
        out.write("// Behaviour Algebra translation\n")
        out.write("// Explicit RIP semantics: rip(X) sets current RIP to X.\n")
        out.write("// Stack model: only return RIP values are pushed/popped.\n")
        out.write(f"// Source: {input_path}\n")
        out.write(f"// Knowledge base: {kb_path if kb_active and kb_path else 'disabled'}\n")
        out.write(f"// Translation type: {type}\n")
        if resolved_entry:
            out.write(f"// Process entry point: {resolved_entry}\n")
            out.write(f"// Synthetic stack top: {resolved_stack}\n")
            if not entry_available:
                out.write(f"// WARNING: process entry point {resolved_entry} was not found in the disassembled instructions.\n")
        else:
            out.write("// Process entry point: not specified; no B0 entry behaviour was emitted.\n")
        out.write(f"// Instructions translated: {len(instructions)}\n")
        if trace_tsv_path:
            out.write(f"// Instruction trace TSV: {trace_tsv_path}\n")
        if trace_json_path:
            out.write(f"// Instruction trace JSON: {trace_json_path}\n")
        out.write(f"// Direct call sites analysed: {len(context.call_sites)}\n\n")
        out.write(
            _render_behaviour_equations(
                disassembly_text,
                entry_point=entry_point,
                stack_top=stack_top,
                use_knowledge_base=kb_active,
                knowledge_base_path=kb_path,
            )
        )
    return str(output_path)
