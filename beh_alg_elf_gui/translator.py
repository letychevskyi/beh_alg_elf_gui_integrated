from __future__ import annotations

import re
from dataclasses import dataclass, replace
from pathlib import Path
from typing import List, Optional, Sequence, Set, Dict

from .memory_map import DEFAULT_STACK_TOP
from .mov_family import translate_mov_family, string_size
from .x86_kb_translator import (
    default_knowledge_base_path,
    format_memory_operands_as_parameters,
    format_specialized_instruction_sequence,
    IGNORED_SEGMENT_REGISTERS,
    is_knowledge_base_behaviour,
    strip_ignored_segment_references,
    action_operands,
    translate_mov,
    transfer_operands,
    memory_index,
    parse_operand,
    parse_int_literal,
    split_operands,
)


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
    encoding: bytes = b""

    @property
    def encoding_prefixes(self) -> bytes:
        for i, byte in enumerate(self.encoding):
            if byte not in (0xf0, 0xf2, 0xf3, 0x66, 0x67, 0x26, 0x2e, 0x36, 0x3e, 0x64, 0x65) and not 0x40 <= byte <= 0x4f:
                return self.encoding[:i]
        return self.encoding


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
    op = operand.strip().lower()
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
        if token in INSTRUCTION_PREFIX_TOKENS or token in ("fs", "gs"):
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
    encoding = bytearray()
    while parts and re.fullmatch(r"[0-9a-fA-F]{2}", parts[0]):
        encoding.append(int(parts.pop(0), 16))
    prefixes, parts = _split_instruction_prefixes(parts)
    if not parts:
        return None
    mnemonic = parts[0].lower()
    operands = " ".join(parts[1:]).strip()
    operands = re.split(r"[#;]", operands, maxsplit=1)[0].strip()
    return Instruction(address="0x" + _norm_addr(address), mnemonic=mnemonic, operands=operands, raw=line, prefixes=prefixes, encoding=bytes(encoding))


def parse_disassembly_file(path: str) -> List[Instruction]:
    return parse_disassembly_text(Path(path).read_text(encoding="utf-8", errors="replace"))


def parse_disassembly_text(text: str) -> List[Instruction]:
    instructions = []
    for line in text.splitlines():
        inst = parse_disassembly_line(line)
        if inst:
            instructions.append(inst)
        elif instructions and ":" in line:
            # Older objdump files wrap long instructions onto byte-only lines.
            extra = re.fullmatch(r"\s*([0-9a-fA-F]+):((?:\s+[0-9a-fA-F]{2})+)\s*", line)
            last = instructions[-1]
            if extra and last.encoding and int(extra[1], 16) == int(last.address, 16) + len(last.encoding):
                instructions[-1] = replace(last, encoding=last.encoding + bytes.fromhex(extra[2]))
    return instructions


def _next_address(inst: Instruction, following: Instruction | None) -> str | None:
    if inst.encoding:
        return hex((int(inst.address, 16) + len(inst.encoding)) % (1 << 64))
    return following.address if following else None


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
        return_addr = _next_address(inst, next_inst)
        if not target or not return_addr:
            continue
        target_i = _addr_int(target)
        if target_i is None:
            continue
        call_sites.append(CallSite(inst.address, target, return_addr))
        call_targets.add(target_i)
        returns_by_target.setdefault(target_i, []).append(_beh(return_addr))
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


_CONDITIONS = {
    alias: "c" + group.split()[0]
    for group in ("o", "no", "b c nae", "ae nb nc", "e z", "ne nz", "be na",
                  "a nbe", "s", "ns", "p pe", "np po", "l nge", "ge nl", "le ng", "g nle")
    for alias in group.split()
}
_COUNTER = {"jcxz": "zero16", "jecxz": "zero32", "jrcxz": "zero64"}
CONDITIONAL_JUMPS = {"j" + suffix for suffix in _CONDITIONS} | _COUNTER.keys()
_REPEAT = {"loop": "nz", "rep": "nz", "loope": "again_e", "loopz": "again_e",
           "repe": "again_e", "repz": "again_e", "loopne": "again_ne",
           "loopnz": "again_ne", "repne": "again_ne", "repnz": "again_ne"}
_SYSTEM = {
    "sysenter": "sysenter_enter", "hlt": "halt.wait_event", "rsm": "restore_smm",
    "uiret": "restore_user_interrupt", "vmcall": "hypercall", "vmmcall": "hypercall",
    "enclu": "enclave_leaf(eax)", "encls": "enclave_leaf(eax)", "getsec": "secure_leaf(eax)",
}


def _go(address: str | None) -> str:
    return f"rip({address}).{_beh(address)}" if address else "Delta"


def _choice(condition: str, yes: str, no: str, prefix: str = "") -> str:
    branches = f"{condition}.{yes} + !{condition}.{no}"
    return f"{prefix}({branches})" if prefix else branches


def _conditional_data(mn: str, operands: str, addr: str | None, tail: str) -> str | None:
    if mn.startswith("fcmov"):
        suffix = mn[5:]
        condition = {"u": "cp", "nu": "cnp"}.get(suffix, _CONDITIONS.get(suffix))
        match = re.fullmatch(r"(?:st(?:\(0\))?,\s*)?st\(([0-7])\)", operands.lower())
        if not match or suffix not in ("b", "nb", "e", "ne", "be", "nbe", "u", "nu"):
            raise ValueError("invalid FCMOV")
        return _choice(condition, f"fcopy({match[1]}).{tail}", tail)
    for family in ("set", "cmov", "cfcmov", "ccmp", "ctest"):
        if mn.startswith(family) and mn[len(family):] in _CONDITIONS:
            condition = _CONDITIONS[mn[len(family):]]
            break
    else:
        return None
    if family in ("ccmp", "ctest"):
        prefix, args = action_operands(operands, addr)
        return _choice(condition, f"{prefix}calc_flags({family},{args}).{tail}", f"default_flags({args}).{tail}")
    if family == "set":
        dst = parse_operand(operands)
        if dst.kind == "mem" and dst.mem_bytes in (None, 1):
            prefix, d = memory_index(dst, addr)
        elif dst.bytes == 1:
            prefix, d = "", str(dst.reg_index)
        else:
            raise ValueError("expected byte destination")
        return _choice(condition, f"put8({d},1).{tail}", f"put8({d},0).{tail}", prefix)

    parts = split_operands(operands)
    if len(parts) == 3:
        dst, alternate, source = parts
        prefix, n, d, s, _ = transfer_operands(f"{dst},{source}", addr)
        other, _, _, u, _ = transfer_operands(f"{dst},{alternate}", addr)
        if n not in (2, 4, 8) or other or parse_operand(dst).kind != "reg":
            raise ValueError("Invalid three-operand conditional move")
        before = ""
        if family == "cmov" and parse_operand(source).kind == "mem":
            before = prefix + f"readtmp({n},{s})."
            prefix, s = "", "X86_TEMP_VALUE_BASE"
        return _choice(condition, f"{prefix}vcopy({n},8,{d},{s}).{tail}",
                       f"vcopy({n},8,{d},{u}).{tail}", before)
    prefix, n, d, s, z = transfer_operands(operands, addr)
    dst, src = map(parse_operand, split_operands(operands))
    if n == 1 or src.kind == "imm" or (family == "cmov" and dst.kind != "reg"):
        raise ValueError("invalid conditional move")
    if family == "cfcmov":
        if dst.kind == "reg":
            return _choice(condition, f"{prefix}vcopy({n},8,{d},{s}).{tail}",
                           f"vcopy(0,8,{d},{d}).{tail}")
        return _choice(condition, f"{prefix}mov({n},{d},{s},0).{tail}", tail)
    if src.kind == "mem":
        prefix += f"readtmp({n},{s})."
        s = "X86_TEMP_VALUE_BASE"
    no = f"mov(4,{d},{d},1).{tail}" if z else tail
    return _choice(condition, f"mov({n},{d},{s},{z}).{tail}", no, prefix)


def _repeat_step(mn: str, operands: str, prefix: str, width: int, current: str, tail: str) -> str | None:
    match = re.fullmatch(r"(movs|stos|lods|ins|outs|cmps|scas)([bwdq]?)", mn)
    if not match:
        return None
    base, suffix = match.groups()
    if not suffix:
        sizes = [parse_operand(op).mem_bytes for op in split_operands(operands)]
        suffix = next(({1: "b", 2: "w", 4: "d", 8: "q"}[n] for n in sizes if n in (1, 2, 4, 8)), "")
    if not suffix or (base in ("ins", "outs") and suffix == "q"):
        raise ValueError("invalid string width")
    condition = ("again_ne" if prefix in ("repne", "repnz") else "again_e") if base in ("cmps", "scas") else "nz"
    step = f"{base}{suffix}_step" + (f"({width})" if width != 64 else "")
    repeat = _choice(condition, _go(current), tail)
    return _choice("k0", tail, f"{step}.({repeat})")


def _rhs(inst: Instruction, addr: str | None, use_kb: bool, kb_path: str | None) -> str:
    mn = inst.mnemonic.lower()
    op = _format_operands(inst.operands)
    for segment in ("fs", "gs"):
        if segment in inst.prefixes and "[" in op and ":" not in op:
            op = op.replace("[", segment + ":[", 1)
    if mn in ("(bad)", ".byte", ".word"):
        raise ValueError("undecoded instruction")
    tail = _go(addr)
    nxt = addr or "next"
    width = 64
    if "addr16" in inst.prefixes:
        width = 16
    elif "addr32" in inst.prefixes or 0x67 in inst.encoding_prefixes:
        width = 32
    rep = next((p for p in inst.prefixes if p in REP_PREFIXES), None)
    size = string_size(mn, op)
    segment = re.search(r"\b(fs|gs):", op, re.I)
    if size and (not rep or width == 32 or segment):
        if width not in (32, 64):
            raise ValueError("Invalid MOVS address width")
        w = width // 8
        dst, src = ("EDI", "ESI") if w == 4 else ("RDI", "RSI")
        if segment:
            base = 1128 if segment[1].lower() == "fs" else 1144
            src = f"add(Q({base}),zext({src},64))" if w == 4 else f"add(Q({base}),{src})"
        seq = f"mov({size},progidx({dst}),progidx({src}),0)"
        seq += f".movstep({size},{w})"
        if rep:
            return _choice(f"zero{width}", tail, f"{seq}.countdown({w}).{_go(inst.address)}")
        return f"{seq}.{tail}"
    if rep:
        result = _repeat_step(mn, op, rep, width, inst.address, tail)
        if result:
            return result
    sequence = translate_mov_family(mn, op, addr)
    if sequence:
        return f"{sequence}.{tail}"
    if mn in ("mov", "movabs"):
        if any(p in inst.prefixes for p in ("lock", "xacquire")):
            raise ValueError("invalid MOV prefix")
        if (any(0x40 <= b <= 0x4f for b in inst.encoding_prefixes)
                and re.search(r"\b[abcd]h\b", op, re.I)):
            raise ValueError("invalid MOV prefix")
        return f"{translate_mov(mn, op, addr)}.{tail}"
    conditional = _conditional_data(mn, op, addr, tail)
    if conditional:
        return conditional
    if mn in CONDITIONAL_JUMPS or mn in LOOP_INSTRUCTIONS:
        target = _is_direct_address(op)
        if not target:
            raise ValueError("expected branch address")
        if mn in LOOP_INSTRUCTIONS:
            return _choice(_REPEAT[mn], _go(target), tail, f"countdown({width}).")
        return _choice(_COUNTER.get(mn) or _CONDITIONS[mn[1:]], _go(target), tail)

    if mn in ("ljmp", "lcall", "jmp", "jmpabs", "call", "callq", "jmpq"):
        call = "call" in mn
        if mn.startswith("l") or re.match(r"(far\b|fword\b|tbyte\b)", op, re.I):
            pointer = re.sub(r"^(?:far\s+)?(?:fword\s+(?:ptr\s+)?)?", "", op, flags=re.I)
            mem = parse_operand(pointer)
            if mem.kind != "mem":
                raise ValueError("expected far memory pointer")
            prefix, pointer = memory_index(mem, addr)
            action = f"farcall({pointer},{nxt})" if call else f"farjump({pointer})"
            return f"{prefix}{action}.UNDET(u)"
        push = f"pushrip({nxt})." if call else ""
        target = _is_direct_address(op)
        if target:
            return push + _go(target)
        operand = parse_operand(op)
        if operand.kind == "mem":
            prefix, index = memory_index(operand, addr)
            read = f"{prefix}readtarget({index})"
        elif operand.bytes == 8:
            read = f"target(Q({operand.reg_index}))"
        else:
            raise ValueError("invalid indirect target")
        return f"{read}.{push}UNDET(u)"
    if mn in ("ret", "retn", "retq", "retf", "retfq", "lret", "lretq"):
        amount = parse_int_literal(op) if op else 0
        if amount is None or not 0 <= amount <= 65535:
            raise ValueError("expected imm16")
        if mn.startswith(("retf", "lret")):
            return f"farret({op or '0'}).UNDET(u)"
        return "poprip." + (f"drop({op})." if op else "") + "UNDET(u)"

    if mn in _SYSTEM:
        return f"{_SYSTEM[mn]}.UNDET(u)"
    if mn in ("int", "int3", "into"):
        vector = {"int3": "3", "into": "4"}.get(mn, op)
        taken = f"interrupt({vector},{nxt}).UNDET(u)"
        return _choice("of", taken, tail) if mn == "into" else taken
    if mn in ("int1", "icebp", "syscall"):
        action = "syscall_enter" if mn == "syscall" else "debugtrap"
        return f"{action}({nxt}).UNDET(u)"
    if mn in ("iret", "iretd", "iretq", "sysret", "sysretq", "sysexit", "sysexitq"):
        action = "iretframe" if mn.startswith("iret") else "syscall_return" if mn.startswith("sysret") else "sysexit_return"
        w = 16 if mn == "iret" else 32
        if mn.endswith("q") or any(0x48 <= b <= 0x4f for b in inst.encoding_prefixes):
            w = 64
        return f"{action}({w}).UNDET(u)"
    if mn in ("ud0", "ud1", "ud2"):
        return f"fault(6,{inst.address}).UNDET(u)"
    if mn == "xbegin":
        target = _is_direct_address(op)
        if not target:
            raise ValueError("expected fallback address")
        return f"begin({target}).{tail} + abort_tx.Bfallback"
    if mn == "xend":
        return f"commit.{tail} + abort_tx.Bfallback"
    if mn == "xabort":
        return f"abort_code({op}).Bfallback"
    if mn == "xtest":
        return f"test_tx.{tail}"
    if mn in ("endbr32", "endbr64"):
        return f"check_entry.{tail}"
    if mn in ("vmlaunch", "vmresume"):
        return f"vm_enter.Bguest + vm_fail.{tail}"
    if mn == "vmrun":
        return "enter_guest.Bguest"

    if use_kb and not inst.prefixes and mn != "add" and is_knowledge_base_behaviour(mn.upper(), kb_path):
        action = _instruction_action(mn.upper(), op)
        return format_specialized_instruction_sequence(action, addr, _beh(addr) if addr else None, kb_path)
    prefix, args = action_operands(op, addr)
    if "lock" in inst.prefixes:
        args += ",lock"
    return f"{prefix}{mn}({args}).{tail}"


def translate_instruction(
    inst: Instruction,
    next_inst: Optional[Instruction],
    context: Optional[TranslationContext] = None,
    use_knowledge_base: bool = False,
    knowledge_base_path: str | None = None,
) -> str:
    current = _beh(inst.address)
    try:
        rhs = _rhs(inst, _next_address(inst, next_inst), use_knowledge_base, knowledge_base_path)
    except ValueError as error:
        return f"{current} = Undefined, // {_undefined_instruction_comment(inst)} ({error})"
    return f"{current} = {rhs},"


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
    resolved_entry = (
        _format_entry_point(entry_point)
        or _parse_disassembly_header(disassembly_text, ENTRY_POINT_PATTERNS)
    )
    resolved_stack = (
        _format_entry_point(stack_top)
        or _parse_disassembly_header(disassembly_text, STACK_TOP_PATTERNS)
        or hex(DEFAULT_STACK_TOP)
    )
    instruction_addresses = {_norm_addr(inst.address) for inst in instructions}

    lines: list[str] = []
    if resolved_entry and _norm_addr(resolved_entry) in instruction_addresses:
        lines.append(f"B0 = stackInit({resolved_stack}).rip({resolved_entry}).{_beh(resolved_entry)},")
    for idx, inst in enumerate(instructions):
        following = instructions[idx + 1] if idx + 1 < len(instructions) else None
        lines.append(translate_instruction(inst, following, use_knowledge_base=use_knowledge_base, knowledge_base_path=knowledge_base_path))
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
            undetbeh_count += len(re.findall(r"\b(?:UndetBeh|UNDET)\s*\(", line))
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

    Known continuations use explicit RIP. Dynamic destinations use UNDET(u).
    """
    from .instruction_trace import write_instruction_trace

    input_path = Path(source).resolve()
    if not input_path.exists():
        raise FileNotFoundError(str(input_path))
    disassembly_text = input_path.read_text(encoding="utf-8", errors="replace")
    instructions = parse_disassembly_text(disassembly_text)
    context = build_translation_context(instructions)
    output_path = Path(destination).resolve() if destination else input_path.with_suffix(".beh")
    kb_path = None
    kb_active = False
    generate_trace_tsv = False
    generate_trace_json = False
    if files:
        kb_path = files.get("knowledge_base") or files.get("knb")
        kb_active = files.get("knowledge_base_active", bool(kb_path)) is not False
        generate_trace_tsv = files.get("generate_trace_tsv", False) is True
        generate_trace_json = files.get("generate_trace_json", False) is True
    if kb_active:
        kb_path = kb_path or default_knowledge_base_path()

    resolved_entry = _format_entry_point(entry_point) or _parse_disassembly_header(disassembly_text, ENTRY_POINT_PATTERNS)
    resolved_stack = _format_entry_point(stack_top) or _parse_disassembly_header(disassembly_text, STACK_TOP_PATTERNS) or hex(DEFAULT_STACK_TOP)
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
        if kb_active:
            out.write(f"// Knowledge base: {kb_path}\n")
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
