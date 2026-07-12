from __future__ import annotations

import json
import re
from dataclasses import dataclass, field
from pathlib import Path
from typing import TYPE_CHECKING, Dict, Iterable, List, Optional, Sequence, Set, Tuple

try:
    from elftools.elf.elffile import ELFFile
except ImportError:  # pyelftools is required only for ELF relocation extraction.
    ELFFile = None

from .translator import Instruction, parse_disassembly_file, _addr_int, _beh, _is_direct_address, CONDITIONAL_JUMPS
if TYPE_CHECKING:
    from .elf_utils import ElfScanResult

CALLS = {"call"}
UNCONDITIONAL_JUMPS = {"jmp"}
REGISTER_ALIASES: Dict[str, str] = {
    "rax": "rax", "eax": "rax", "ax": "rax", "al": "rax", "ah": "rax",
    "rbx": "rbx", "ebx": "rbx", "bx": "rbx", "bl": "rbx", "bh": "rbx",
    "rcx": "rcx", "ecx": "rcx", "cx": "rcx", "cl": "rcx", "ch": "rcx",
    "rdx": "rdx", "edx": "rdx", "dx": "rdx", "dl": "rdx", "dh": "rdx",
    "rsi": "rsi", "esi": "rsi", "si": "rsi", "sil": "rsi",
    "rdi": "rdi", "edi": "rdi", "di": "rdi", "dil": "rdi",
    "rbp": "rbp", "ebp": "rbp", "bp": "rbp", "bpl": "rbp",
    "rsp": "rsp", "esp": "rsp", "sp": "rsp", "spl": "rsp",
    "rip": "rip", "eip": "rip", "ip": "rip",
}
for _i in range(8, 16):
    REGISTER_ALIASES[f"r{_i}"] = f"r{_i}"
    REGISTER_ALIASES[f"r{_i}d"] = f"r{_i}"
    REGISTER_ALIASES[f"r{_i}w"] = f"r{_i}"
    REGISTER_ALIASES[f"r{_i}b"] = f"r{_i}"

REGISTERS = {v for v in REGISTER_ALIASES.values()}
SIZE_WORDS_RE = re.compile(r"\b(?:byte|word|dword|qword|tbyte|oword|xmmword|ymmword|zmmword|ptr|PTR|QWORD|DWORD|WORD|BYTE)\b")
UNDET_EQ_RE = re.compile(r"^(?P<prefix>\s*)(?P<lhs>B(?:0x)?[0-9a-fA-F]+)\s*=\s*UndetBeh\((?P<operand>.*)\)\s*,?\s*$")
RIP_UNDET_EQ_RE = re.compile(
    r"^(?P<prefix>\s*(?P<lhs>B(?:0x)?[0-9a-fA-F]+)\s*=\s*.*?rip\()"
    r"(?P<rip_operand>[^)]*)\)\.UndetBeh\((?P<operand>.*)\)\s*,?\s*$"
)


def _norm_addr(addr: str) -> str:
    addr = addr.strip().lower()
    if addr.startswith("0x"):
        addr = addr[2:]
    return addr.lstrip("0") or "0"


def _parse_int(text: str) -> Optional[int]:
    text = text.strip().lower().replace("_", "")
    if not text:
        return None
    sign = 1
    if text.startswith("+"):
        text = text[1:]
    elif text.startswith("-"):
        sign = -1
        text = text[1:]
    try:
        if text.startswith("0x"):
            return sign * int(text, 16)
        if text.endswith("h"):
            return sign * int(text[:-1], 16)
        if re.search(r"[a-f]", text):
            return sign * int(text, 16)
        return sign * int(text, 10)
    except ValueError:
        return None


def _fmt_hex(value: int) -> str:
    if value < 0:
        return "-0x" + format(-value, "x")
    return "0x" + format(value, "x")


def _canonical_reg(text: str) -> Optional[str]:
    return REGISTER_ALIASES.get(text.strip().lower().lstrip("%"))


def _strip_size(text: str) -> str:
    return re.sub(r"\s+", " ", SIZE_WORDS_RE.sub("", text)).strip()


def _split_operands(text: str) -> List[str]:
    parts: List[str] = []
    buf: List[str] = []
    bracket_depth = 0
    paren_depth = 0
    for ch in text:
        if ch == "[":
            bracket_depth += 1
        elif ch == "]" and bracket_depth:
            bracket_depth -= 1
        elif ch == "(":
            paren_depth += 1
        elif ch == ")" and paren_depth:
            paren_depth -= 1
        if ch == "," and bracket_depth == 0 and paren_depth == 0:
            parts.append("".join(buf).strip())
            buf = []
        else:
            buf.append(ch)
    tail = "".join(buf).strip()
    if tail:
        parts.append(tail)
    return parts


def _beh_from_int(value: int) -> str:
    return "B" + _norm_addr(_fmt_hex(value))


def _addr_from_beh(name: str) -> Optional[int]:
    raw = name.strip()[1:]
    if raw.startswith("0x"):
        return _parse_int(raw)
    try:
        return int(raw, 16)
    except ValueError:
        return None


def _stable_symbol_offset(symbol: str) -> int:
    h = 0x12345
    for b in symbol.encode("utf-8", errors="replace"):
        h = ((h * 131) + b) & 0xFFFFFF
    return 0x1000 + (h & 0xFFFFF0)


@dataclass(frozen=True)
class RelocationTarget:
    symbol: str
    module: Optional[str] = None
    symbol_offset: Optional[int] = None


@dataclass
class ConcretizerElfInfo:
    relocations: Dict[int, RelocationTarget] = field(default_factory=dict)
    module_bases: Dict[str, int] = field(default_factory=dict)
    symbol_offsets: Dict[Tuple[str, str], int] = field(default_factory=dict)
    reserved_ranges: List[Tuple[int, int]] = field(default_factory=list)
    hypothetical_bases: Dict[str, int] = field(default_factory=dict)
    hypothetical_base_start: int = 0x700000000000
    hypothetical_module_stride: int = 0x10000000

    def module_base(self, module: str) -> int:
        if module in self.module_bases:
            return self.module_bases[module]
        if module in self.hypothetical_bases:
            return self.hypothetical_bases[module]
        base = self.hypothetical_base_start
        used = set(self.module_bases.values()) | set(self.hypothetical_bases.values())
        while base in used or any(base < end and base + self.hypothetical_module_stride > start for start, end in self.reserved_ranges):
            base += self.hypothetical_module_stride
        self.hypothetical_bases[module] = base
        return base

    def resolve_cell(self, cell: int) -> Optional[int]:
        reloc = self.relocations.get(cell)
        if reloc is None:
            return None
        module = reloc.module or f"unknown_module_for_{reloc.symbol}"
        offset = reloc.symbol_offset
        if offset is None:
            offset = self.symbol_offsets.get((module, reloc.symbol))
        if offset is None:
            offset = _stable_symbol_offset(reloc.symbol)
        return self.module_base(module) + offset

    def to_json_dict(self) -> dict:
        return {
            "module_bases": {k: _fmt_hex(v) for k, v in sorted(self.module_bases.items())},
            "hypothetical_bases": {k: _fmt_hex(v) for k, v in sorted(self.hypothetical_bases.items())},
            "relocations": {
                _fmt_hex(k): {
                    "symbol": v.symbol,
                    "module": v.module,
                    "symbol_offset": _fmt_hex(v.symbol_offset) if v.symbol_offset is not None else None,
                }
                for k, v in sorted(self.relocations.items())
            },
        }


def _read_dyn_symbol_offsets(path: str, module_name: str) -> Dict[Tuple[str, str], int]:
    result: Dict[Tuple[str, str], int] = {}
    if ELFFile is None:
        return result
    try:
        with open(path, "rb") as fh:
            elf = ELFFile(fh)
            for section_name in (".dynsym", ".symtab"):
                section = elf.get_section_by_name(section_name)
                if not section:
                    continue
                for sym in section.iter_symbols():
                    name = sym.name
                    value = int(sym.entry.st_value)
                    if name and value:
                        result.setdefault((module_name, name.split("@", 1)[0]), value)
    except Exception:
        pass
    return result


def _find_symbol_module(symbol: str, libraries: Sequence[Tuple[str, str]]) -> Tuple[Optional[str], Optional[int]]:
    for module_name, path in libraries:
        offsets = _read_dyn_symbol_offsets(path, module_name)
        key = (module_name, symbol)
        if key in offsets:
            return module_name, offsets[key]
    return None, None


def _iter_relocations(path: str) -> Iterable[Tuple[int, str]]:
    if ELFFile is None:
        return
    try:
        with open(path, "rb") as fh:
            elf = ELFFile(fh)
            for section in elf.iter_sections():
                if section.header.sh_type not in {"SHT_RELA", "SHT_REL"}:
                    continue
                symtab = elf.get_section(section.header.sh_link) if section.header.sh_link else None
                for reloc in section.iter_relocations():
                    sym_name = ""
                    sym_idx = reloc.entry.r_info_sym
                    if symtab is not None and sym_idx:
                        sym = symtab.get_symbol(sym_idx)
                        sym_name = (sym.name or "").split("@", 1)[0]
                    if sym_name:
                        yield int(reloc.entry.r_offset), sym_name
    except Exception:
        return


def build_concretizer_elf_info(
    scan_result: Optional["ElfScanResult"],
    synthetic_main_base: int = 0x400000,
    synthetic_gap: int = 0x10000000,
) -> ConcretizerElfInfo:
    """Build best-effort relocation/symbol information from scanned ELF files.

    The disassembler uses objdump --adjust-vma for the main ELF and each library.
    Therefore relocation cell addresses are shifted by the same synthetic base.
    """
    info = ConcretizerElfInfo()
    if scan_result is None:
        return info

    modules: List[Tuple[str, str, int]] = []
    base = synthetic_main_base
    if getattr(scan_result, "loader", None) and scan_result.loader.found and scan_result.loader.path:
        modules.append((scan_result.loader.name or "loader", scan_result.loader.path, base))
        base += synthetic_gap
    modules.append(("program", scan_result.elf_path, base))
    base += synthetic_gap
    for lib in scan_result.libraries:
        if lib.found and lib.path:
            modules.append((lib.name, lib.path, base))
            base += synthetic_gap

    libraries = [(name, path) for name, path, _ in modules if name != "program"]
    for module_name, path, module_base in modules:
        info.module_bases[module_name] = module_base
        try:
            size = Path(path).stat().st_size
            info.reserved_ranges.append((module_base, module_base + max(size, synthetic_gap // 4)))
        except OSError:
            info.reserved_ranges.append((module_base, module_base + synthetic_gap // 4))
        info.symbol_offsets.update(_read_dyn_symbol_offsets(path, module_name))

    for module_name, path, module_base in modules:
        for offset, symbol in _iter_relocations(path):
            # objdump output is adjusted by module_base, so mirror that for cells.
            adjusted_cell = module_base + offset
            target_module, target_offset = _find_symbol_module(symbol, libraries)
            if target_module is None:
                # It can be a relocation to a symbol in the same module or an unresolved import.
                if (module_name, symbol) in info.symbol_offsets:
                    target_module = module_name
                    target_offset = info.symbol_offsets[(module_name, symbol)]
            info.relocations[adjusted_cell] = RelocationTarget(
                symbol=symbol,
                module=target_module,
                symbol_offset=target_offset,
            )
    return info


@dataclass(frozen=True)
class UnknownValue:
    reason: str = "unknown"


@dataclass(frozen=True)
class AddressValue:
    targets: frozenset[int]


@dataclass(frozen=True)
class MemoryCellValue:
    cells: frozenset[int]


Value = UnknownValue | AddressValue | MemoryCellValue
UNKNOWN = UnknownValue()


@dataclass
class ConcretizationResult:
    text: str
    resolved_count: int
    unresolved_count: int
    output_path: Optional[str] = None
    report_path: Optional[str] = None
    resolved_targets: Dict[int, List[int]] = field(default_factory=dict)
    unresolved_operands: Dict[int, str] = field(default_factory=dict)
    hypothetical_bases: Dict[str, int] = field(default_factory=dict)


class _DataFlowResolver:
    def __init__(self, instructions: Sequence[Instruction], elf_info: Optional[ConcretizerElfInfo] = None) -> None:
        self.instructions = list(instructions)
        self.elf_info = elf_info or ConcretizerElfInfo()
        self.regs: Dict[str, Value] = {reg: UNKNOWN for reg in REGISTERS}
        self.resolved: Dict[int, List[int]] = {}
        self.unresolved: Dict[int, str] = {}

    def run(self) -> None:
        for index, inst in enumerate(self.instructions):
            if inst.mnemonic in UNCONDITIONAL_JUMPS or inst.mnemonic in CALLS or inst.mnemonic in CONDITIONAL_JUMPS:
                self._try_resolve_control(inst)
            self._update_state(inst)

    def _try_resolve_control(self, inst: Instruction) -> None:
        operand = _clean_operand(inst.operands)
        if not operand or _is_direct_address(operand):
            return
        addr = _addr_int(inst.address)
        if addr is None:
            return
        targets = self._resolve_value(self._value_from_operand(operand, inst))
        if targets:
            self.resolved[addr] = sorted(targets)
        else:
            self.unresolved[addr] = operand

    def _update_state(self, inst: Instruction) -> None:
        mnemonic = inst.mnemonic.lower()
        operands = _split_operands(inst.operands)

        if mnemonic in CALLS:
            for reg in ("rax", "rcx", "rdx", "rsi", "rdi", "r8", "r9", "r10", "r11"):
                self.regs[reg] = UNKNOWN
            return

        if len(operands) < 2:
            if mnemonic == "pop" and operands:
                dst = _canonical_reg(operands[0])
                if dst:
                    self.regs[dst] = UNKNOWN
            return

        dst = _canonical_reg(operands[0])
        if dst is None:
            return

        src = operands[1]
        if mnemonic in {"mov", "movabs"}:
            self.regs[dst] = self._value_from_operand(src, inst)
            return
        if mnemonic == "lea":
            mem = self._compute_memory_address(src, inst)
            self.regs[dst] = AddressValue(frozenset({mem})) if mem is not None else UNKNOWN
            return
        if mnemonic in {"add", "sub"}:
            old = self.regs.get(dst, UNKNOWN)
            imm = _parse_int(src)
            if imm is not None and isinstance(old, AddressValue):
                if mnemonic == "sub":
                    imm = -imm
                self.regs[dst] = AddressValue(frozenset(t + imm for t in old.targets))
            else:
                self.regs[dst] = UNKNOWN
            return
        if mnemonic == "xor" and _canonical_reg(src) == dst:
            self.regs[dst] = UNKNOWN
            return
        self.regs[dst] = UNKNOWN

    def _value_from_operand(self, operand: str, inst: Instruction) -> Value:
        op = _clean_operand(operand)
        reg = _canonical_reg(op)
        if reg:
            return self.regs.get(reg, UNKNOWN)
        imm = _parse_int(op)
        if imm is not None:
            return AddressValue(frozenset({imm}))
        mem = self._compute_memory_address(op, inst)
        if mem is not None:
            return MemoryCellValue(frozenset({mem}))
        return UNKNOWN

    def _resolve_value(self, value: Value) -> Set[int]:
        if isinstance(value, AddressValue):
            return set(value.targets)
        if isinstance(value, MemoryCellValue):
            targets: Set[int] = set()
            for cell in value.cells:
                resolved = self.elf_info.resolve_cell(cell)
                if resolved is not None:
                    targets.add(resolved)
            return targets
        return set()

    def _compute_memory_address(self, operand: str, inst: Instruction) -> Optional[int]:
        text = _clean_operand(operand).lstrip("*").strip()
        # Intel syntax: [rip+0x123]
        if "[" in text and "]" in text:
            inside = text[text.find("[") + 1:text.rfind("]")]
            return self._eval_address_expression(inside, inst)
        # AT&T syntax: 0x123(%rip) or (%rax)
        m = re.match(r"^(?P<disp>[+-]?(?:0x[0-9a-fA-F]+|\d+|[0-9a-fA-F]+h))?\((?P<base>%?[A-Za-z0-9]+)\)$", text)
        if m:
            disp = m.group("disp") or "0"
            base = m.group("base")
            return self._eval_address_expression(f"{base}+{disp}", inst)
        return None

    def _eval_address_expression(self, expr: str, inst: Instruction) -> Optional[int]:
        expr = expr.replace("%", "").replace(" ", "").replace("-", "+-")
        parts = [p for p in expr.split("+") if p]
        total = 0
        inst_addr = _addr_int(inst.address)
        if inst_addr is None:
            return None
        next_rip = inst_addr + _instruction_size(inst)
        for part in parts:
            if "*" in part:
                return None
            reg = _canonical_reg(part)
            if reg == "rip":
                total += next_rip
                continue
            if reg is not None:
                value = self.regs.get(reg, UNKNOWN)
                if isinstance(value, AddressValue) and len(value.targets) == 1:
                    total += next(iter(value.targets))
                    continue
                return None
            imm = _parse_int(part)
            if imm is None:
                return None
            total += imm
        return total


def _clean_operand(operand: str) -> str:
    operand = operand.split("#", 1)[0].split("<", 1)[0].strip()
    operand = _strip_size(operand)
    operand = operand.replace("%", "")
    operand = re.sub(r"\s+", "", operand) if "[" in operand else re.sub(r"\s+", " ", operand)
    return operand.strip()


def _instruction_size(inst: Instruction) -> int:
    # Count leading objdump byte tokens after the address.
    if ":" in inst.raw:
        tail = inst.raw.split(":", 1)[1].strip()
        count = 0
        for token in tail.split():
            if re.fullmatch(r"[0-9a-fA-F]{2}", token):
                count += 1
            else:
                break
        if count:
            return count
    mn = inst.mnemonic.lower()
    ops = inst.operands.lower()
    if mn == "call" and _is_direct_address(ops):
        return 5
    if mn == "jmp" and _is_direct_address(ops):
        return 5
    if "rip" in ops:
        return 7
    if mn in CONDITIONAL_JUMPS:
        return 6
    return 5


def _make_concrete_rhs(targets: Sequence[int], prefix: str | None = None) -> str:
    if prefix is None:
        return " + ".join(f"rip({_fmt_hex(t)}).{_beh_from_int(t)}" for t in targets) + ","
    return " + ".join(f"{prefix}{_fmt_hex(t)}).{_beh_from_int(t)}" for t in targets) + ","


def concretize_undetermined_control_flow_from_text(
    behaviour_text: str,
    disassembly_file: str,
    elf_info: Optional[ConcretizerElfInfo] = None,
) -> ConcretizationResult:
    instructions = parse_disassembly_file(disassembly_file)
    resolver = _DataFlowResolver(instructions, elf_info)
    resolver.run()

    out_lines: List[str] = []
    resolved_count = 0
    unresolved_after = 0
    for line in behaviour_text.splitlines():
        rip_match = RIP_UNDET_EQ_RE.match(line)
        m = rip_match or UNDET_EQ_RE.match(line)
        if not m:
            out_lines.append(line)
            continue
        lhs = m.group("lhs")
        instr_addr = _addr_from_beh(lhs)
        if instr_addr is not None and instr_addr in resolver.resolved:
            if rip_match:
                out_lines.append(_make_concrete_rhs(resolver.resolved[instr_addr], prefix=rip_match.group("prefix")))
            else:
                out_lines.append(f"{m.group('prefix')}{lhs} = {_make_concrete_rhs(resolver.resolved[instr_addr])}")
            resolved_count += 1
        else:
            out_lines.append(line)
            unresolved_after += 1
    text = "\n".join(out_lines)
    if behaviour_text.endswith("\n"):
        text += "\n"
    return ConcretizationResult(
        text=text,
        resolved_count=resolved_count,
        unresolved_count=unresolved_after,
        resolved_targets=resolver.resolved,
        unresolved_operands=resolver.unresolved,
        hypothetical_bases=dict((elf_info or ConcretizerElfInfo()).hypothetical_bases),
    )


def concretize_undetermined_control_flow_from_file(
    behaviour_file: str,
    disassembly_file: str,
    output_path: Optional[str] = None,
    elf_info: Optional[ConcretizerElfInfo] = None,
) -> Tuple[str, ConcretizationResult]:
    source = Path(behaviour_file).resolve()
    if output_path is None:
        output = source.with_suffix(".concretized.beh")
    else:
        output = Path(output_path).resolve()
    text = source.read_text(encoding="utf-8", errors="replace")
    result = concretize_undetermined_control_flow_from_text(text, disassembly_file, elf_info)
    output.write_text(result.text, encoding="utf-8")
    report_path = output.with_suffix(output.suffix + ".report.txt")
    report_path.write_text(make_concretization_report(result), encoding="utf-8")
    result.output_path = str(output)
    result.report_path = str(report_path)
    return str(output), result


def make_concretization_report(result: ConcretizationResult) -> str:
    lines = [
        "Concretize Undetermined Control Flow report",
        "=" * 48,
        f"Resolved UndetBeh equations: {result.resolved_count}",
        f"Remaining UndetBeh equations: {result.unresolved_count}",
        "",
        "Resolved control-flow instructions:",
    ]
    if result.resolved_targets:
        for addr, targets in sorted(result.resolved_targets.items()):
            lines.append(f"  {_fmt_hex(addr)} -> {', '.join(_fmt_hex(t) for t in targets)}")
    else:
        lines.append("  -")
    lines.append("")
    lines.append("Unresolved control-flow operands observed during analysis:")
    if result.unresolved_operands:
        for addr, operand in sorted(result.unresolved_operands.items()):
            lines.append(f"  {_fmt_hex(addr)} -> {operand}")
    else:
        lines.append("  -")
    if result.hypothetical_bases:
        lines.append("")
        lines.append("Hypothetical module bases assigned:")
        for module, base in sorted(result.hypothetical_bases.items()):
            lines.append(f"  {module}: {_fmt_hex(base)}")
    return "\n".join(lines) + "\n"


def save_elf_info_json(info: ConcretizerElfInfo, path: str) -> str:
    output = Path(path).resolve()
    output.write_text(json.dumps(info.to_json_dict(), indent=2), encoding="utf-8")
    return str(output)
