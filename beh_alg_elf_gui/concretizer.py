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
ARG_REGS = ("rdi", "rsi", "rdx", "rcx", "r8", "r9")
SIZE_WORDS_RE = re.compile(r"\b(?:byte|word|dword|qword|tbyte|oword|xmmword|ymmword|zmmword|ptr|PTR|QWORD|DWORD|WORD|BYTE)\b")
UNDET_EQ_RE = re.compile(r"^(?P<prefix>\s*)(?P<lhs>B(?:0x)?[0-9a-fA-F]+)\s*=\s*UndetBeh\((?P<operand>.*)\)\s*,?\s*$")
RIP_UNDET_EQ_RE = re.compile(
    r"^(?P<prefix>\s*(?P<lhs>B(?:0x)?[0-9a-fA-F]+)\s*=\s*.*?rip\()"
    r"(?P<rip_operand>.*)\)\.UndetBeh\((?P<operand>.*)\)\s*,?\s*$"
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


@dataclass(frozen=True)
class ModuleImage:
    name: str
    path: str
    base: int
    size: int
    segments: Tuple[Tuple[int, int, int, int], ...] = ()


@dataclass
class ConcretizerElfInfo:
    relocations: Dict[int, RelocationTarget] = field(default_factory=dict)
    module_bases: Dict[str, int] = field(default_factory=dict)
    symbol_offsets: Dict[Tuple[str, str], int] = field(default_factory=dict)
    function_offsets: Dict[Tuple[str, str], int] = field(default_factory=dict)
    module_images: Dict[str, ModuleImage] = field(default_factory=dict)
    module_dynamic: Dict[str, Dict[str, int]] = field(default_factory=dict)
    relative_relocations: Dict[Tuple[str, int], int] = field(default_factory=dict)
    link_map_bases: Dict[str, int] = field(default_factory=dict)
    string_literals: Dict[int, str] = field(default_factory=dict)
    reserved_ranges: List[Tuple[int, int]] = field(default_factory=list)
    hypothetical_bases: Dict[str, int] = field(default_factory=dict)
    hypothetical_base_start: int = 0x700000000000
    hypothetical_module_stride: int = 0x10000000
    synthetic_link_map_start: int = 0x720000000000
    synthetic_link_map_stride: int = 0x1000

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

    def link_map_base(self, module: str) -> int:
        if module in self.link_map_bases:
            return self.link_map_bases[module]
        base = self.synthetic_link_map_start + len(self.link_map_bases) * self.synthetic_link_map_stride
        self.link_map_bases[module] = base
        return base

    def find_symbol(self, symbol: str) -> List[Tuple[str, int]]:
        clean = symbol.split("@", 1)[0]
        return [
            (module, offset)
            for (module, name), offset in sorted(self.symbol_offsets.items())
            if name == clean
        ]

    def module_for_address(self, address: int) -> Optional[ModuleImage]:
        for image in self.module_images.values():
            if image.base <= address < image.base + max(image.size, self.hypothetical_module_stride):
                return image
        return None

    def read_cstring(self, address: int, max_len: int = 512) -> Optional[str]:
        if address in self.string_literals:
            return self.string_literals[address]
        image = self.module_for_address(address)
        if image is None:
            return None
        virtual_address = address - image.base
        file_offset = None
        limit = max_len
        for seg_vaddr, seg_memsz, seg_offset, seg_filesz in image.segments:
            if seg_vaddr <= virtual_address < seg_vaddr + seg_memsz:
                delta = virtual_address - seg_vaddr
                if delta >= seg_filesz:
                    return None
                file_offset = seg_offset + delta
                limit = min(max_len, seg_filesz - delta)
                break
        if file_offset is None:
            return None
        try:
            with open(image.path, "rb") as fh:
                fh.seek(file_offset)
                data = fh.read(limit)
        except OSError:
            return None
        data = data.split(b"\x00", 1)[0]
        if not data:
            return None
        try:
            return data.decode("utf-8")
        except UnicodeDecodeError:
            return data.decode("latin-1", errors="replace")

    def read_u64_at_vaddr(self, module: str, vaddr: int) -> Optional[int]:
        image = self.module_images.get(module)
        if image is None:
            return None
        file_offset = None
        for seg_vaddr, _seg_memsz, seg_offset, seg_filesz in image.segments:
            if not (seg_vaddr <= vaddr and vaddr + 8 <= seg_vaddr + _seg_memsz):
                continue
            delta = vaddr - seg_vaddr
            if delta + 8 <= seg_filesz:
                file_offset = seg_offset + delta
                break
            if delta >= seg_filesz:
                return 0
            return None
        if file_offset is None:
            return None
        try:
            with open(image.path, "rb") as fh:
                fh.seek(file_offset)
                data = fh.read(8)
        except OSError:
            return None
        if len(data) != 8:
            return None
        return int.from_bytes(data, byteorder="little", signed=False)

    def read_u64_at_address(self, address: int) -> Optional[Tuple[str, int]]:
        image = self.module_for_address(address)
        if image is None:
            return None
        vaddr = address - image.base
        value = self.read_u64_at_vaddr(image.name, vaddr)
        if value is None:
            return None
        return image.name, value

    def fini_targets_for_module(self, module: str) -> List[int]:
        dynamic = self.module_dynamic.get(module, {})
        base = self.module_base(module)
        targets: Set[int] = set()

        fini = dynamic.get("FINI")
        if fini:
            targets.add(base + fini)
        targets.update(self.fini_array_targets_for_module(module))
        return sorted(targets)

    def fini_array_targets_for_module(self, module: str) -> List[int]:
        dynamic = self.module_dynamic.get(module, {})
        base = self.module_base(module)
        targets: Set[int] = set()
        fini_array = dynamic.get("FINI_ARRAY")
        fini_array_size = dynamic.get("FINI_ARRAYSZ", 0)
        if fini_array and fini_array_size:
            for index in range(max(0, fini_array_size // 8)):
                cell_vaddr = fini_array + index * 8
                value = self.relative_relocations.get((module, cell_vaddr))
                if value is None:
                    value = self.read_u64_at_vaddr(module, cell_vaddr)
                if value:
                    targets.add(base + value)
        return sorted(targets)

    def fini_targets_all_modules(self) -> List[int]:
        targets: Set[int] = set()
        for module in self.module_images:
            targets.update(self.fini_targets_for_module(module))
        return sorted(targets)

    def to_json_dict(self) -> dict:
        return {
            "module_bases": {k: _fmt_hex(v) for k, v in sorted(self.module_bases.items())},
            "hypothetical_bases": {k: _fmt_hex(v) for k, v in sorted(self.hypothetical_bases.items())},
            "module_images": {
                k: {
                    "path": v.path,
                    "base": _fmt_hex(v.base),
                    "size": _fmt_hex(v.size),
                }
                for k, v in sorted(self.module_images.items())
            },
            "link_map_bases": {k: _fmt_hex(v) for k, v in sorted(self.link_map_bases.items())},
            "module_dynamic": {
                module: {name: _fmt_hex(value) for name, value in sorted(dynamic.items())}
                for module, dynamic in sorted(self.module_dynamic.items())
            },
            "function_symbols": {
                f"{module}:{name}": _fmt_hex(value)
                for (module, name), value in sorted(self.function_offsets.items())
            },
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


def _read_function_symbol_offsets(path: str, module_name: str) -> Dict[Tuple[str, str], int]:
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
                    name = (sym.name or "").split("@", 1)[0]
                    value = int(sym.entry.st_value)
                    if name and value and sym.entry.st_info.type == "STT_FUNC":
                        result.setdefault((module_name, name), value)
    except Exception:
        pass
    return result


def _read_module_image(path: str, module_name: str, module_base: int) -> ModuleImage:
    try:
        size = Path(path).stat().st_size
    except OSError:
        size = 0
    segments: List[Tuple[int, int, int, int]] = []
    if ELFFile is not None:
        try:
            with open(path, "rb") as fh:
                elf = ELFFile(fh)
                for segment in elf.iter_segments():
                    if segment.header.p_type != "PT_LOAD":
                        continue
                    segments.append(
                        (
                            int(segment.header.p_vaddr),
                            int(segment.header.p_memsz),
                            int(segment.header.p_offset),
                            int(segment.header.p_filesz),
                        )
                    )
        except Exception:
            pass
    return ModuleImage(
        name=module_name,
        path=path,
        base=module_base,
        size=size,
        segments=tuple(segments),
    )


def _read_dynamic_tags(path: str) -> Dict[str, int]:
    result: Dict[str, int] = {}
    if ELFFile is None:
        return result
    tag_names = {
        "DT_FINI": "FINI",
        "DT_FINI_ARRAY": "FINI_ARRAY",
        "DT_FINI_ARRAYSZ": "FINI_ARRAYSZ",
        "DT_INIT": "INIT",
        "DT_INIT_ARRAY": "INIT_ARRAY",
        "DT_INIT_ARRAYSZ": "INIT_ARRAYSZ",
    }
    try:
        with open(path, "rb") as fh:
            elf = ELFFile(fh)
            for section in elf.iter_sections():
                if section.header.sh_type != "SHT_DYNAMIC":
                    continue
                for tag in section.iter_tags():
                    name = tag_names.get(tag.entry.d_tag)
                    if name:
                        result[name] = int(tag.entry.d_val)
    except Exception:
        pass
    return result


def _read_relative_relocations(path: str) -> Dict[int, int]:
    result: Dict[int, int] = {}
    if ELFFile is None:
        return result
    try:
        with open(path, "rb") as fh:
            elf = ELFFile(fh)
            for section in elf.iter_sections():
                if section.header.sh_type not in {"SHT_RELA", "SHT_REL"}:
                    continue
                for reloc in section.iter_relocations():
                    if int(reloc.entry.r_info_type) != 8:  # R_X86_64_RELATIVE
                        continue
                    addend = int(reloc.entry.r_addend) if "r_addend" in reloc.entry else 0
                    result[int(reloc.entry.r_offset)] = addend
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
        info.module_images[module_name] = _read_module_image(path, module_name, module_base)
        info.module_dynamic[module_name] = _read_dynamic_tags(path)
        for offset, addend in _read_relative_relocations(path).items():
            info.relative_relocations[(module_name, offset)] = addend
        info.link_map_base(module_name)
        try:
            size = Path(path).stat().st_size
            info.reserved_ranges.append((module_base, module_base + max(size, synthetic_gap // 4)))
        except OSError:
            info.reserved_ranges.append((module_base, module_base + synthetic_gap // 4))
        info.symbol_offsets.update(_read_dyn_symbol_offsets(path, module_name))
        info.function_offsets.update(_read_function_symbol_offsets(path, module_name))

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


@dataclass(frozen=True)
class IntegerValue:
    value: int


@dataclass(frozen=True)
class LinkMapValue:
    module: str


@dataclass(frozen=True)
class SymbolValue:
    module: str
    symbol: str
    offset: int


Value = UnknownValue | AddressValue | MemoryCellValue | IntegerValue | LinkMapValue | SymbolValue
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
    fallback_targets: List[int] = field(default_factory=list)
    fallback_resolved: Dict[int, str] = field(default_factory=dict)
    guarded_resolved: Dict[int, Tuple[str, List[int]]] = field(default_factory=dict)
    guard_actions: List[Tuple[str, str]] = field(default_factory=list)
    module_bases: Dict[str, int] = field(default_factory=dict)
    link_map_bases: Dict[str, int] = field(default_factory=dict)
    hypothetical_bases: Dict[str, int] = field(default_factory=dict)


class _GuardActionRegistry:
    def __init__(self) -> None:
        self._names_by_condition: Dict[str, str] = {}
        self.actions: List[Tuple[str, str]] = []

    def name_for(self, guard_reg: str, target: int) -> str:
        condition = f"{guard_reg} == {_fmt_hex(target)}"
        existing = self._names_by_condition.get(condition)
        if existing:
            return existing
        name = f"guard{len(self.actions) + 1}"
        self._names_by_condition[condition] = name
        self.actions.append((name, condition))
        return name

    def name_for_condition(self, condition: str) -> str:
        normalized = re.sub(r"\s+", " ", condition.strip())
        existing = self._names_by_condition.get(normalized)
        if existing:
            return existing
        name = f"guard{len(self.actions) + 1}"
        self._names_by_condition[normalized] = name
        self.actions.append((name, normalized))
        return name


INLINE_GUARD_ACTION_RE = re.compile(r"\((?P<condition>[^()\n]+?)\s*->\s*1\)\.")


def _replace_inline_guard_actions(line: str, guards: _GuardActionRegistry) -> str:
    def repl(match: re.Match[str]) -> str:
        return guards.name_for_condition(match.group("condition")) + "."

    return INLINE_GUARD_ACTION_RE.sub(repl, line)


def replace_inline_guard_actions_in_text(behaviour_text: str) -> Tuple[str, List[Tuple[str, str]]]:
    guards = _GuardActionRegistry()
    lines = [_replace_inline_guard_actions(line, guards) for line in behaviour_text.splitlines()]
    text = "\n".join(lines)
    if behaviour_text.endswith("\n"):
        text += "\n"
    return text, guards.actions


class _DataFlowResolver:
    def __init__(
        self,
        instructions: Sequence[Instruction],
        elf_info: Optional[ConcretizerElfInfo] = None,
        target_control_addrs: Optional[Set[int]] = None,
    ) -> None:
        self.instructions = list(instructions)
        self.elf_info = elf_info or ConcretizerElfInfo()
        self.target_control_addrs = target_control_addrs
        self.regs: Dict[str, Value] = {reg: UNKNOWN for reg in REGISTERS}
        self.resolved: Dict[int, List[int]] = {}
        self.guarded_resolved: Dict[int, Tuple[str, List[int]]] = {}
        self.unresolved: Dict[int, str] = {}
        self.zero_flag: Optional[bool] = None
        self.instruction_by_addr: Dict[int, Instruction] = {}
        self.call_indices_by_target: Dict[int, List[int]] = {}
        self.memory_write_indices_by_cell: Dict[int, List[int]] = {}
        self._global_cell_value_cache: Dict[Tuple[int, Optional[int]], Optional[Value]] = {}
        self._infer_register_cache: Dict[Tuple[int, str], Optional[Value]] = {}
        self.block_start_by_index: Dict[int, int] = {}
        self.predecessors_by_block_start: Dict[int, List[int]] = {}
        for index, inst in enumerate(self.instructions):
            addr = _addr_int(inst.address)
            if addr is not None:
                self.instruction_by_addr[addr] = inst
            if inst.mnemonic.lower() != "call":
                operands = _split_operands(inst.operands)
                if inst.mnemonic.lower() in {"mov", "movabs"} and len(operands) >= 2:
                    cell = self._compute_memory_address(operands[0], inst)
                    if cell is not None:
                        self.memory_write_indices_by_cell.setdefault(cell, []).append(index)
            else:
                target_text = _is_direct_address(_clean_operand(inst.operands))
                target = _parse_int(target_text) if target_text else None
                if target is not None:
                    self.call_indices_by_target.setdefault(target, []).append(index)
        self._build_basic_block_graph()

    def _build_basic_block_graph(self) -> None:
        addr_to_index = {
            addr: index
            for index, inst in enumerate(self.instructions)
            if (addr := _addr_int(inst.address)) is not None
        }
        starts: Set[int] = {0} if self.instructions else set()
        direct_targets: Dict[int, int] = {}
        for index, inst in enumerate(self.instructions):
            mnemonic = inst.mnemonic.lower()
            target_text = _is_direct_address(_clean_operand(inst.operands))
            target = _parse_int(target_text) if target_text else None
            if target is not None and target in addr_to_index and (mnemonic in UNCONDITIONAL_JUMPS or mnemonic in CONDITIONAL_JUMPS):
                target_index = addr_to_index[target]
                direct_targets[index] = target_index
                starts.add(target_index)
            if mnemonic in UNCONDITIONAL_JUMPS or mnemonic in CONDITIONAL_JUMPS or mnemonic in CALLS or mnemonic == "ret":
                if index + 1 < len(self.instructions):
                    starts.add(index + 1)

        ordered_starts = sorted(starts)
        for pos, start in enumerate(ordered_starts):
            end = (ordered_starts[pos + 1] if pos + 1 < len(ordered_starts) else len(self.instructions)) - 1
            for index in range(start, end + 1):
                self.block_start_by_index[index] = start
            if end < start:
                continue
            end_mnemonic = self.instructions[end].mnemonic.lower()
            if end in direct_targets:
                self.predecessors_by_block_start.setdefault(direct_targets[end], []).append(end)
            if end_mnemonic not in UNCONDITIONAL_JUMPS and end_mnemonic != "ret" and end + 1 < len(self.instructions):
                fallthrough_start = self.block_start_by_index.get(end + 1, end + 1)
                self.predecessors_by_block_start.setdefault(fallthrough_start, []).append(end)

    def run(self) -> None:
        skip_until: Optional[int] = None
        for index, inst in enumerate(self.instructions):
            addr = _addr_int(inst.address)
            if skip_until is not None:
                if addr == skip_until:
                    skip_until = None
                else:
                    continue
            if inst.mnemonic in UNCONDITIONAL_JUMPS or inst.mnemonic in CALLS or inst.mnemonic in CONDITIONAL_JUMPS:
                if self.target_control_addrs is None or (addr is not None and addr in self.target_control_addrs):
                    self._try_resolve_control(inst)
                if inst.mnemonic in CONDITIONAL_JUMPS:
                    target = self._definitely_taken_direct_target(inst)
                    if target is not None and addr is not None and target > addr:
                        skip_until = target
            self._update_state(inst)

    def _try_resolve_control(self, inst: Instruction) -> None:
        operand = _clean_operand(inst.operands)
        if not operand or _is_direct_address(operand):
            return
        addr = _addr_int(inst.address)
        if addr is None:
            return
        loader_targets = self._resolve_loader_finalizer_pattern(inst)
        if loader_targets:
            self.resolved[addr] = sorted(loader_targets)
            return
        pattern_targets = self._resolve_tail_symbol_lookup(inst)
        if pattern_targets:
            self.resolved[addr] = sorted(pattern_targets)
            return
        reg = _canonical_reg(operand)
        if reg:
            inferred = self._infer_register_before_index(self.instructions.index(inst), reg)
            inferred_targets = self._resolve_value(inferred) if inferred is not None else set()
            if inferred_targets:
                self.resolved[addr] = sorted(inferred_targets)
                return
        targets = self._resolve_value(self._value_from_operand(operand, inst))
        if targets:
            self.resolved[addr] = sorted(targets)
            return
        guard_targets = self._resolve_guarded_argument_targets(inst, operand)
        if guard_targets:
            self.guarded_resolved[addr] = (_canonical_reg(operand) or operand, sorted(guard_targets))
            return
        memory_guard = self._resolve_guarded_memory_cell_targets(inst, operand)
        if memory_guard:
            cell, memory_targets = memory_guard
            self.guarded_resolved[addr] = (f"QWORD PTR [{_fmt_hex(cell)}]", sorted(memory_targets))
        else:
            self.unresolved[addr] = operand

    def _update_state(self, inst: Instruction) -> None:
        mnemonic = inst.mnemonic.lower()
        operands = _split_operands(inst.operands)

        if mnemonic in CALLS:
            summary = self._summarize_call(inst)
            if summary is not None:
                self.regs["rax"] = summary
                for reg in ("rcx", "rdx", "rsi", "rdi", "r8", "r9", "r10", "r11"):
                    self.regs[reg] = UNKNOWN
                return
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
        if mnemonic in {"cmp", "test"}:
            self._update_flags(mnemonic, operands, inst)
            return
        if dst is None:
            self.zero_flag = None
            return

        src = operands[1]
        if mnemonic in {"mov", "movabs"}:
            self.regs[dst] = self._value_from_operand(src, inst, prefer_dynamic_memory=False)
            self.zero_flag = None
            return
        if mnemonic == "lea":
            mem = self._compute_memory_address(src, inst)
            self.regs[dst] = AddressValue(frozenset({mem})) if mem is not None else UNKNOWN
            self.zero_flag = None
            return
        if mnemonic in {"add", "sub"}:
            old = self.regs.get(dst, UNKNOWN)
            imm = _parse_int(src)
            if imm is not None and isinstance(old, AddressValue):
                if mnemonic == "sub":
                    imm = -imm
                self.regs[dst] = AddressValue(frozenset(t + imm for t in old.targets))
            elif mnemonic == "add" and isinstance(old, AddressValue):
                added = self._value_from_operand(src, inst)
                added_targets = self._resolve_value(added)
                if added_targets:
                    self.regs[dst] = AddressValue(frozenset(a + b for a in old.targets for b in added_targets))
                else:
                    self.regs[dst] = UNKNOWN
            else:
                self.regs[dst] = UNKNOWN
            self.zero_flag = None
            return
        if mnemonic == "xor" and _canonical_reg(src) == dst:
            self.regs[dst] = IntegerValue(0)
            self.zero_flag = None
            return
        self.regs[dst] = UNKNOWN
        self.zero_flag = None

    def _value_from_operand(self, operand: str, inst: Instruction, prefer_dynamic_memory: bool = True) -> Value:
        op = _clean_operand(operand)
        reg = _canonical_reg(op)
        if reg:
            return self.regs.get(reg, UNKNOWN)
        imm = _parse_int(op)
        if imm is not None:
            return AddressValue(frozenset({imm}))
        mem = self._compute_memory_address(op, inst)
        if mem is not None:
            return self._memory_value_from_cell(mem, prefer_dynamic=prefer_dynamic_memory)
        special = self._special_memory_value(op, inst)
        if special is not None:
            return special
        return UNKNOWN

    def _resolve_value(self, value: Value) -> Set[int]:
        if isinstance(value, AddressValue):
            return set(value.targets)
        if isinstance(value, IntegerValue):
            if self.elf_info.module_for_address(value.value) is not None:
                return {value.value}
            return set()
        if isinstance(value, LinkMapValue):
            return {self.elf_info.module_base(value.module)}
        if isinstance(value, SymbolValue):
            return {value.offset}
        if isinstance(value, MemoryCellValue):
            targets: Set[int] = set()
            for cell in value.cells:
                resolved = self.elf_info.resolve_cell(cell)
                if resolved is not None:
                    targets.add(resolved)
                    continue
                direct = self.elf_info.read_u64_at_address(cell)
                if direct is None:
                    continue
                module, raw_target = direct
                if not raw_target:
                    continue
                if self.elf_info.module_for_address(raw_target) is not None:
                    targets.add(raw_target)
                    continue
                candidate = self.elf_info.module_base(module) + raw_target
                if self.elf_info.module_for_address(candidate) is not None:
                    targets.add(candidate)
            return targets
        return set()

    def _memory_value_from_cell(self, cell: int, prefer_dynamic: bool = True, before_index: Optional[int] = None) -> Value:
        if prefer_dynamic:
            dynamic = self._value_from_global_cell_writes(cell, before_index=before_index)
            if dynamic is not None:
                return dynamic
        resolved_cell = self.elf_info.resolve_cell(cell)
        if resolved_cell is not None:
            return AddressValue(frozenset({resolved_cell}))
        direct = self._value_from_direct_memory_cell(cell)
        if direct is not None:
            return direct
        return MemoryCellValue(frozenset({cell}))

    def _value_from_global_cell_writes(self, cell: int, before_index: Optional[int] = None) -> Optional[Value]:
        cache_key = (cell, before_index)
        if cache_key in self._global_cell_value_cache:
            return self._global_cell_value_cache[cache_key]
        self._global_cell_value_cache[cache_key] = None
        values: List[Value] = []
        for write_index in self.memory_write_indices_by_cell.get(cell, []):
            if before_index is not None and write_index >= before_index:
                continue
            operands = _split_operands(self.instructions[write_index].operands)
            if len(operands) < 2:
                continue
            value = self._infer_source_value_before_index(write_index, operands[1])
            if value is not None and not isinstance(value, UnknownValue):
                values.append(value)
        merged = self._merge_values(values)
        self._global_cell_value_cache[cache_key] = merged
        return merged

    def _merge_values(self, values: Sequence[Value]) -> Optional[Value]:
        addresses: Set[int] = set()
        cells: Set[int] = set()
        integers: Set[int] = set()
        for value in values:
            if isinstance(value, AddressValue):
                addresses.update(value.targets)
            elif isinstance(value, MemoryCellValue):
                cells.update(value.cells)
            elif isinstance(value, IntegerValue):
                integers.add(value.value)
            elif isinstance(value, LinkMapValue):
                addresses.add(self.elf_info.module_base(value.module))
            elif isinstance(value, SymbolValue):
                addresses.add(value.offset)
        if addresses:
            return AddressValue(frozenset(addresses))
        if cells:
            return MemoryCellValue(frozenset(cells))
        if len(integers) == 1:
            return IntegerValue(next(iter(integers)))
        return None

    def _value_from_direct_memory_cell(self, cell: int) -> Optional[Value]:
        direct = self.elf_info.read_u64_at_address(cell)
        if direct is None:
            return None
        module, raw_value = direct
        if not raw_value:
            return IntegerValue(0)
        if self.elf_info.module_for_address(raw_value) is not None:
            return AddressValue(frozenset({raw_value}))
        candidate = self.elf_info.module_base(module) + raw_value
        if self.elf_info.module_for_address(candidate) is not None:
            return AddressValue(frozenset({candidate}))
        return IntegerValue(raw_value)

    def _integer_from_value(self, value: Value) -> Optional[int]:
        if isinstance(value, IntegerValue):
            return value.value
        if isinstance(value, AddressValue) and len(value.targets) == 1:
            return next(iter(value.targets))
        if isinstance(value, MemoryCellValue) and len(value.cells) == 1:
            direct = self._value_from_direct_memory_cell(next(iter(value.cells)))
            if isinstance(direct, IntegerValue):
                return direct.value
            if isinstance(direct, AddressValue) and len(direct.targets) == 1:
                return next(iter(direct.targets))
        return None

    def _update_flags(self, mnemonic: str, operands: Sequence[str], inst: Instruction) -> None:
        self.zero_flag = None
        if mnemonic != "test" or len(operands) < 2:
            return
        left_reg = _canonical_reg(operands[0])
        right_reg = _canonical_reg(operands[1])
        if left_reg and right_reg and left_reg == right_reg:
            value = self._integer_from_value(self.regs.get(left_reg, UNKNOWN))
            if value is not None:
                self.zero_flag = (value == 0)

    def _definitely_taken_direct_target(self, inst: Instruction) -> Optional[int]:
        if self.zero_flag is None:
            return None
        mnemonic = inst.mnemonic.lower()
        if mnemonic in {"je", "jz"}:
            taken = self.zero_flag
        elif mnemonic in {"jne", "jnz"}:
            taken = not self.zero_flag
        else:
            return None
        if not taken:
            return None
        target = _is_direct_address(_clean_operand(inst.operands))
        return _parse_int(target) if target else None

    def _resolve_guarded_argument_targets(self, inst: Instruction, operand: str) -> Set[int]:
        reg = _canonical_reg(operand)
        if reg not in ARG_REGS:
            return set()
        entry = self._containing_direct_call_entry(inst)
        if entry is None:
            return set()
        targets: Set[int] = set()
        for call_index in self.call_indices_by_target.get(entry, []):
            value = self._infer_register_before_index_linear(call_index, reg)
            if isinstance(value, AddressValue):
                targets.update(value.targets)
            elif isinstance(value, IntegerValue) and self.elf_info.module_for_address(value.value) is not None:
                targets.add(value.value)
        return {target for target in targets if self.elf_info.module_for_address(target) is not None}

    def _resolve_guarded_memory_cell_targets(self, inst: Instruction, operand: str) -> Optional[Tuple[int, Set[int]]]:
        cell = self._compute_memory_address(operand, inst)
        if cell is None:
            return None
        targets = self._global_cell_write_targets(cell)
        if not targets:
            return None
        return cell, targets

    def _global_cell_write_targets(self, cell: int) -> Set[int]:
        targets: Set[int] = set()
        for write_index in self.memory_write_indices_by_cell.get(cell, []):
            inst = self.instructions[write_index]
            operands = _split_operands(inst.operands)
            if len(operands) < 2:
                continue
            value = self._infer_source_value_before_index(write_index, operands[1])
            if value is None:
                continue
            targets.update(self._resolve_value(value))
        return {target for target in targets if self.elf_info.module_for_address(target) is not None}

    def _infer_source_value_before_index(self, index: int, source: str) -> Optional[Value]:
        reg = _canonical_reg(source)
        if reg:
            return self._infer_register_before_index(index, reg)
        inst = self.instructions[index]
        value = self._value_from_operand_with_regs(source, inst, {r: UNKNOWN for r in REGISTERS}, before_index=index)
        if isinstance(value, UnknownValue):
            return None
        return value

    def _containing_direct_call_entry(self, inst: Instruction) -> Optional[int]:
        addr = _addr_int(inst.address)
        if addr is None:
            return None
        candidates = [target for target in self.call_indices_by_target if target <= addr and target in self.instruction_by_addr]
        return max(candidates) if candidates else None

    def _infer_register_before_index(
        self,
        index: int,
        reg: str,
        window: int = 512,
        seen: Optional[Set[Tuple[int, str]]] = None,
    ) -> Optional[Value]:
        reg = _canonical_reg(reg) or reg
        cache_key = (index, reg)
        if seen is None and cache_key in self._infer_register_cache:
            return self._infer_register_cache[cache_key]
        value = self._infer_register_before_index_uncached(index, reg, window, seen)
        if seen is None:
            self._infer_register_cache[cache_key] = value
        return value

    def _infer_register_before_index_uncached(
        self,
        index: int,
        reg: str,
        window: int = 512,
        seen: Optional[Set[Tuple[int, str]]] = None,
    ) -> Optional[Value]:
        if seen is None:
            seen = set()
        if len(seen) > 64:
            return self._infer_register_before_index_linear(index, reg, window)
        key = (index, reg)
        if key in seen:
            return None
        seen.add(key)
        tracked = reg
        block_start = self.block_start_by_index.get(index, max(0, index - window))
        start = max(block_start, index - window)
        for candidate_index in range(index - 1, start - 1, -1):
            candidate = self.instructions[candidate_index]
            mnemonic = candidate.mnemonic.lower()
            operands = _split_operands(candidate.operands)
            if mnemonic in {"cmp", "test"}:
                continue
            if mnemonic in CALLS and tracked in {"rax", "rcx", "rdx", "rsi", "rdi", "r8", "r9", "r10", "r11"}:
                return None
            if not operands:
                continue
            dst = _canonical_reg(operands[0])
            if dst != tracked:
                continue
            if mnemonic in {"mov", "movabs"} and len(operands) >= 2:
                src_reg = _canonical_reg(operands[1])
                if src_reg:
                    tracked = src_reg
                    continue
                regs = self._infer_operand_base_regs_before_index(candidate_index, operands[1], seen)
                return self._value_from_operand_with_regs(operands[1], candidate, regs, before_index=candidate_index)
            if mnemonic == "lea" and len(operands) >= 2:
                regs = self._infer_operand_base_regs_before_index(candidate_index, operands[1], seen)
                mem = self._compute_memory_address_with_regs(operands[1], candidate, regs)
                return AddressValue(frozenset({mem})) if mem is not None else None
            if mnemonic in {"add", "sub"} and len(operands) >= 2:
                old = self._infer_register_before_index(candidate_index, tracked, window, seen)
                imm = _parse_int(operands[1])
                if imm is not None and isinstance(old, AddressValue):
                    if mnemonic == "sub":
                        imm = -imm
                    return AddressValue(frozenset(target + imm for target in old.targets))
                return None
            if mnemonic == "xor" and len(operands) >= 2 and _canonical_reg(operands[1]) == tracked:
                return IntegerValue(0)
            return None
        predecessor_value = self._infer_register_from_near_predecessors(block_start, tracked, window)
        if predecessor_value is not None:
            return predecessor_value
        return self._infer_register_before_index_linear(index, tracked, window)

    def _infer_register_from_near_predecessors(self, block_start: int, reg: str, window: int = 512) -> Optional[Value]:
        values: List[Value] = []
        queue: List[Tuple[int, int]] = [(block_start, 0)]
        visited: Set[int] = set()
        while queue:
            current_start, depth = queue.pop(0)
            if current_start in visited or depth > 3:
                continue
            visited.add(current_start)
            for predecessor_index in self.predecessors_by_block_start.get(current_start, []):
                value = self._infer_register_before_index_linear(predecessor_index, reg, window)
                if value is not None and not isinstance(value, UnknownValue):
                    values.append(value)
                predecessor_start = self.block_start_by_index.get(predecessor_index)
                if predecessor_start is not None and predecessor_start != current_start:
                    queue.append((predecessor_start, depth + 1))
        return self._merge_values(values)

    def _infer_register_before_index_linear(self, index: int, reg: str, window: int = 512) -> Optional[Value]:
        tracked = reg
        start = max(0, index - window)
        for candidate_index in range(index - 1, start - 1, -1):
            candidate = self.instructions[candidate_index]
            mnemonic = candidate.mnemonic.lower()
            operands = _split_operands(candidate.operands)
            if mnemonic in {"cmp", "test"}:
                continue
            if mnemonic in CALLS and tracked in {"rax", "rcx", "rdx", "rsi", "rdi", "r8", "r9", "r10", "r11"}:
                return None
            if not operands:
                continue
            dst = _canonical_reg(operands[0])
            if dst != tracked:
                continue
            if mnemonic in {"mov", "movabs"} and len(operands) >= 2:
                src_reg = _canonical_reg(operands[1])
                if src_reg:
                    tracked = src_reg
                    continue
                regs = {r: UNKNOWN for r in REGISTERS}
                return self._value_from_operand_with_regs(operands[1], candidate, regs, before_index=candidate_index)
            if mnemonic == "lea" and len(operands) >= 2:
                regs = {r: UNKNOWN for r in REGISTERS}
                mem = self._compute_memory_address_with_regs(operands[1], candidate, regs)
                return AddressValue(frozenset({mem})) if mem is not None else None
            if mnemonic == "xor" and len(operands) >= 2 and _canonical_reg(operands[1]) == tracked:
                return IntegerValue(0)
            return None
        return None

    def _infer_operand_base_regs_before_index(
        self,
        index: int,
        operand: str,
        seen: Set[Tuple[int, str]],
    ) -> Dict[str, Value]:
        regs: Dict[str, Value] = {r: UNKNOWN for r in REGISTERS}
        for reg in self._registers_in_memory_operand(operand):
            if reg == "rip":
                continue
            value = self._infer_register_before_index(index, reg, seen=seen)
            if value is not None:
                regs[reg] = value
        return regs

    def _registers_in_memory_operand(self, operand: str) -> Set[str]:
        text = _clean_operand(operand).lstrip("*").strip()
        if "[" in text and "]" in text:
            inside = text[text.find("[") + 1:text.rfind("]")]
        else:
            m = re.match(r"^(?P<disp>[+-]?(?:0x[0-9a-fA-F]+|\d+|[0-9a-fA-F]+h))?\((?P<base>%?[A-Za-z0-9]+)\)$", text)
            if not m:
                return set()
            inside = m.group("base")
        regs: Set[str] = set()
        for token in re.findall(r"%?[A-Za-z][A-Za-z0-9]*", inside):
            reg = _canonical_reg(token)
            if reg:
                regs.add(reg)
        return regs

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
            if imm >= 1 << 63:
                imm -= 1 << 64
            total += imm
        return total

    def _special_memory_value(self, operand: str, inst: Instruction) -> Optional[Value]:
        parsed = self._parse_memory_base_disp(operand)
        if parsed is None:
            return None
        base_reg, disp = parsed
        base_value = self.regs.get(base_reg, UNKNOWN)
        if isinstance(base_value, LinkMapValue) and disp == 0:
            return AddressValue(frozenset({self.elf_info.module_base(base_value.module)}))
        if isinstance(base_value, SymbolValue) and disp == 8:
            return AddressValue(frozenset({base_value.offset}))
        return None

    def _parse_memory_base_disp(self, operand: str) -> Optional[Tuple[str, int]]:
        text = _clean_operand(operand).lstrip("*").strip()
        if "[" in text and "]" in text:
            inside = text[text.find("[") + 1:text.rfind("]")]
        else:
            m = re.match(r"^(?P<disp>[+-]?(?:0x[0-9a-fA-F]+|\d+|[0-9a-fA-F]+h))?\((?P<base>%?[A-Za-z0-9]+)\)$", text)
            if not m:
                return None
            inside = f"{m.group('base')}+{m.group('disp') or '0'}"
        expr = inside.replace("%", "").replace(" ", "").replace("-", "+-")
        parts = [p for p in expr.split("+") if p]
        base_reg: Optional[str] = None
        disp = 0
        for part in parts:
            if "*" in part:
                return None
            reg = _canonical_reg(part)
            if reg:
                if base_reg is not None:
                    return None
                base_reg = reg
                continue
            imm = _parse_int(part)
            if imm is None:
                return None
            disp += imm
        if base_reg is None:
            return None
        return base_reg, disp

    def _summarize_call(self, inst: Instruction) -> Optional[Value]:
        target = _is_direct_address(_clean_operand(inst.operands))
        if not target:
            return None
        symbol_value = self.regs.get("rsi", UNKNOWN)
        map_value = self.regs.get("rdi", UNKNOWN)
        if not isinstance(symbol_value, AddressValue) or len(symbol_value.targets) != 1:
            return None
        symbol_addr = next(iter(symbol_value.targets))
        symbol = self.elf_info.read_cstring(symbol_addr)
        if not symbol:
            return None
        module = map_value.module if isinstance(map_value, LinkMapValue) else None
        candidates = self.elf_info.find_symbol(symbol)
        if module:
            candidates = [(m, off) for m, off in candidates if m == module] or candidates
        if not candidates:
            return None
        selected_module, offset = candidates[0]
        return SymbolValue(selected_module, symbol, offset)

    def _resolve_tail_symbol_lookup(self, inst: Instruction) -> Set[int]:
        if inst.mnemonic.lower() != "jmp":
            return set()
        jump_reg = _canonical_reg(_clean_operand(inst.operands))
        if not jump_reg:
            return set()
        try:
            idx = self.instructions.index(inst)
        except ValueError:
            return set()
        call_index = self._find_previous_direct_call_index(idx)
        if call_index is None:
            return set()
        if not self._has_symbol_value_add(call_index, idx, jump_reg):
            return set()
        symbol = self._find_lookup_symbol_before(call_index)
        if not symbol:
            return set()
        candidates = self.elf_info.find_symbol(symbol)
        return {self.elf_info.module_base(module) + offset for module, offset in candidates}

    def _resolve_loader_finalizer_pattern(self, inst: Instruction) -> Set[int]:
        mnemonic = inst.mnemonic.lower()
        operand = _clean_operand(inst.operands)
        if mnemonic == "call" and self._parse_memory_base_disp(operand) == ("rbx", 0):
            return self._resolve_fini_array_loop(inst)
        if mnemonic == "jmp" and _canonical_reg(operand) == "rax":
            return self._resolve_fini_tail_jump(inst)
        return set()

    def _resolve_fini_array_loop(self, inst: Instruction) -> Set[int]:
        try:
            idx = self.instructions.index(inst)
        except ValueError:
            return set()
        window = self.instructions[max(0, idx - 48):idx]
        saw_fini_array = False
        saw_fini_array_size = False
        saw_base_add = False
        saw_rbx_cursor = False
        for candidate in window:
            operands = _split_operands(candidate.operands)
            if len(operands) < 2:
                continue
            src = operands[1]
            parsed_src = self._parse_memory_base_disp(src)
            if parsed_src == ("r12", 0x110):
                saw_fini_array = True
            elif parsed_src == ("r12", 0x120):
                saw_fini_array_size = True
            if candidate.mnemonic.lower() == "add" and _canonical_reg(operands[0]) == "r13" and parsed_src == ("r12", 0):
                saw_base_add = True
            if candidate.mnemonic.lower() == "lea" and _canonical_reg(operands[0]) == "rbx" and "r13" in _clean_operand(src) and "rdx" in _clean_operand(src):
                saw_rbx_cursor = True
        if not (saw_fini_array and saw_fini_array_size and saw_base_add and saw_rbx_cursor):
            return set()
        targets: Set[int] = set()
        for module in self.elf_info.module_images:
            dynamic = self.elf_info.module_dynamic.get(module, {})
            if dynamic.get("FINI_ARRAY") and dynamic.get("FINI_ARRAYSZ"):
                targets.update(self.elf_info.fini_array_targets_for_module(module))
        return targets

    def _resolve_fini_tail_jump(self, inst: Instruction) -> Set[int]:
        try:
            idx = self.instructions.index(inst)
        except ValueError:
            return set()
        window = self.instructions[max(0, idx - 24):idx]
        saw_fini_info = False
        saw_base_load = False
        saw_fini_add = False
        for candidate in window:
            operands = _split_operands(candidate.operands)
            if len(operands) < 2:
                continue
            dst = _canonical_reg(operands[0])
            src = operands[1]
            parsed_src = self._parse_memory_base_disp(src)
            if candidate.mnemonic.lower() == "mov" and dst == "rdx" and parsed_src == ("r12", 0xA8):
                saw_fini_info = True
            elif candidate.mnemonic.lower() == "mov" and dst == "rax" and parsed_src == ("r12", 0):
                saw_base_load = True
            elif candidate.mnemonic.lower() == "add" and dst == "rax" and parsed_src == ("rdx", 8):
                saw_fini_add = True
        if not (saw_fini_info and saw_base_load and saw_fini_add):
            return set()
        return {
            self.elf_info.module_base(module) + dynamic["FINI"]
            for module, dynamic in self.elf_info.module_dynamic.items()
            if dynamic.get("FINI")
        }

    def _find_previous_direct_call_index(self, idx: int, window: int = 96) -> Optional[int]:
        start = max(0, idx - window)
        for i in range(idx - 1, start - 1, -1):
            if self.instructions[i].mnemonic.lower() == "call" and _is_direct_address(_clean_operand(self.instructions[i].operands)):
                return i
        return None

    def _has_symbol_value_add(self, call_index: int, jump_index: int, jump_reg: str) -> bool:
        for inst in self.instructions[call_index + 1:jump_index]:
            if inst.mnemonic.lower() != "add":
                continue
            operands = _split_operands(inst.operands)
            if len(operands) < 2 or _canonical_reg(operands[0]) != jump_reg:
                continue
            if self._parse_memory_base_disp(operands[1]) == ("rax", 8):
                return True
        return False

    def _find_lookup_symbol_before(self, call_index: int, window: int = 96) -> Optional[str]:
        start = max(0, call_index - window)
        regs: Dict[str, Value] = {reg: UNKNOWN for reg in REGISTERS}
        for inst in self.instructions[start:call_index]:
            mnemonic = inst.mnemonic.lower()
            operands = _split_operands(inst.operands)
            if len(operands) < 2:
                continue
            dst = _canonical_reg(operands[0])
            if dst is None:
                continue
            if mnemonic in {"mov", "movabs"}:
                regs[dst] = self._value_from_operand_with_regs(operands[1], inst, regs)
            elif mnemonic == "lea":
                mem = self._compute_memory_address_with_regs(operands[1], inst, regs)
                regs[dst] = AddressValue(frozenset({mem})) if mem is not None else UNKNOWN
        value = regs.get("rsi", UNKNOWN)
        if not isinstance(value, AddressValue) or len(value.targets) != 1:
            return None
        return self.elf_info.read_cstring(next(iter(value.targets)))

    def _value_from_operand_with_regs(
        self,
        operand: str,
        inst: Instruction,
        regs: Dict[str, Value],
        before_index: Optional[int] = None,
    ) -> Value:
        op = _clean_operand(operand)
        reg = _canonical_reg(op)
        if reg:
            return regs.get(reg, UNKNOWN)
        imm = _parse_int(op)
        if imm is not None:
            return AddressValue(frozenset({imm}))
        mem = self._compute_memory_address_with_regs(op, inst, regs)
        if mem is not None:
            return self._memory_value_from_cell(mem, before_index=before_index)
        return UNKNOWN

    def _compute_memory_address_with_regs(self, operand: str, inst: Instruction, regs: Dict[str, Value]) -> Optional[int]:
        saved = self.regs
        self.regs = regs
        try:
            return self._compute_memory_address(operand, inst)
        finally:
            self.regs = saved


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


def _make_concrete_rip_equation(lhs: str, prefix: str, targets: Sequence[int]) -> str:
    before_lhs = prefix.split(lhs, 1)[0] if lhs in prefix else ""
    rhs_prefix = prefix.split("=", 1)[1].lstrip() if "=" in prefix else "rip("
    terms = [f"{rhs_prefix}{_fmt_hex(target)}).{_beh_from_int(target)}" for target in targets]
    return f"{before_lhs}{lhs} = {' + '.join(terms)},"


def _make_guarded_rip_equation(
    lhs: str,
    prefix: str,
    guard_reg: str,
    targets: Sequence[int],
    guards: _GuardActionRegistry,
) -> str:
    before_lhs = prefix.split(lhs, 1)[0] if lhs in prefix else ""
    rhs_prefix = prefix.split("=", 1)[1].lstrip() if "=" in prefix else "rip("
    terms = [
        f"{guards.name_for(guard_reg, target)}.{rhs_prefix}{_fmt_hex(target)}).{_beh_from_int(target)}"
        for target in targets
    ]
    return f"{before_lhs}{lhs} = {' + '.join(terms)},"


def _make_guarded_equation(
    lhs: str,
    prefix: str,
    guard_reg: str,
    targets: Sequence[int],
    guards: _GuardActionRegistry,
) -> str:
    terms = [
        f"{guards.name_for(guard_reg, target)}.rip({_fmt_hex(target)}).{_beh_from_int(target)}"
        for target in targets
    ]
    return f"{prefix}{lhs} = {' + '.join(terms)},"


def _fallback_behaviour_name(instructions: Sequence[Instruction]) -> str:
    used = {_addr_int(inst.address) for inst in instructions}
    candidate = 0xFFFF00000000
    while candidate in used:
        candidate += 1
    return _beh_from_int(candidate)


def _make_fallback_reference_equation(lhs: str, prefix: str | None, fallback_behaviour: str) -> str:
    if prefix is None:
        return f"{lhs} = {fallback_behaviour},"
    before_rip = prefix.rsplit("rip(", 1)[0]
    return f"{before_rip}{fallback_behaviour},"


def _collect_fallback_targets(instructions: Sequence[Instruction], disassembly_file: str, elf_info: ConcretizerElfInfo) -> List[int]:
    targets: Set[int] = set()

    label_pattern = re.compile(r"^\s*([0-9a-fA-F]+)\s+<([^>]+)>:\s*$")
    try:
        with open(disassembly_file, "r", encoding="utf-8", errors="replace") as fh:
            for line in fh:
                match = label_pattern.match(line)
                if match:
                    targets.add(int(match.group(1), 16))
    except OSError:
        pass

    for (module, _name), offset in elf_info.function_offsets.items():
        targets.add(elf_info.module_base(module) + offset)

    for module in elf_info.module_images:
        targets.update(elf_info.fini_targets_for_module(module))
        dynamic = elf_info.module_dynamic.get(module, {})
        base = elf_info.module_base(module)
        init = dynamic.get("INIT")
        if init:
            targets.add(base + init)
        init_array = dynamic.get("INIT_ARRAY")
        init_array_size = dynamic.get("INIT_ARRAYSZ", 0)
        if init_array and init_array_size:
            for index in range(max(0, init_array_size // 8)):
                cell_vaddr = init_array + index * 8
                value = elf_info.relative_relocations.get((module, cell_vaddr))
                if value is None:
                    value = elf_info.read_u64_at_vaddr(module, cell_vaddr)
                if value:
                    targets.add(base + value)

    for cell in elf_info.relocations:
        resolved = elf_info.resolve_cell(cell)
        if resolved is not None:
            targets.add(resolved)

    return sorted(targets)


def concretize_undetermined_control_flow_from_text(
    behaviour_text: str,
    disassembly_file: str,
    elf_info: Optional[ConcretizerElfInfo] = None,
) -> ConcretizationResult:
    instructions = parse_disassembly_file(disassembly_file)
    info = elf_info or ConcretizerElfInfo()
    target_control_addrs: Set[int] = set()
    for line in behaviour_text.splitlines():
        m = RIP_UNDET_EQ_RE.match(line) or UNDET_EQ_RE.match(line)
        if not m:
            continue
        instr_addr = _addr_from_beh(m.group("lhs"))
        if instr_addr is not None:
            target_control_addrs.add(instr_addr)
    resolver = _DataFlowResolver(instructions, info, target_control_addrs=target_control_addrs)
    resolver.run()
    fallback_targets = _collect_fallback_targets(instructions, disassembly_file, info)
    fallback_behaviour = _fallback_behaviour_name(instructions) if fallback_targets else ""
    guard_actions = _GuardActionRegistry()

    out_lines: List[str] = []
    resolved_count = 0
    unresolved_after = 0
    fallback_resolved: Dict[int, str] = {}
    for line in behaviour_text.splitlines():
        rip_match = RIP_UNDET_EQ_RE.match(line)
        m = rip_match or UNDET_EQ_RE.match(line)
        if not m:
            out_lines.append(_replace_inline_guard_actions(line, guard_actions))
            continue
        lhs = m.group("lhs")
        instr_addr = _addr_from_beh(lhs)
        memory_guard = None
        if instr_addr is not None and instr_addr in resolver.instruction_by_addr:
            inst = resolver.instruction_by_addr[instr_addr]
            memory_guard = resolver._resolve_guarded_memory_cell_targets(inst, _clean_operand(inst.operands))
        if instr_addr is not None and instr_addr in resolver.resolved:
            if rip_match:
                out_lines.append(_replace_inline_guard_actions(_make_concrete_rip_equation(lhs, rip_match.group("prefix"), resolver.resolved[instr_addr]), guard_actions))
            else:
                out_lines.append(_replace_inline_guard_actions(f"{m.group('prefix')}{lhs} = {_make_concrete_rhs(resolver.resolved[instr_addr])}", guard_actions))
            resolved_count += 1
        elif instr_addr is not None and instr_addr in resolver.guarded_resolved:
            guard_reg, targets = resolver.guarded_resolved[instr_addr]
            if rip_match:
                out_lines.append(_replace_inline_guard_actions(_make_guarded_rip_equation(lhs, rip_match.group("prefix"), guard_reg, targets, guard_actions), guard_actions))
            else:
                out_lines.append(_replace_inline_guard_actions(_make_guarded_equation(lhs, m.group("prefix"), guard_reg, targets, guard_actions), guard_actions))
            resolved_count += 1
        elif instr_addr is not None and memory_guard:
            cell, targets = memory_guard
            guard_reg = f"QWORD PTR [{_fmt_hex(cell)}]"
            resolver.guarded_resolved[instr_addr] = (guard_reg, sorted(targets))
            if rip_match:
                out_lines.append(_replace_inline_guard_actions(_make_guarded_rip_equation(lhs, rip_match.group("prefix"), guard_reg, sorted(targets), guard_actions), guard_actions))
            else:
                out_lines.append(_replace_inline_guard_actions(_make_guarded_equation(lhs, m.group("prefix"), guard_reg, sorted(targets), guard_actions), guard_actions))
            resolved_count += 1
        elif instr_addr is not None and instr_addr in resolver.unresolved and fallback_targets:
            if rip_match:
                out_lines.append(_replace_inline_guard_actions(_make_fallback_reference_equation(lhs, rip_match.group("prefix"), fallback_behaviour), guard_actions))
            else:
                out_lines.append(_replace_inline_guard_actions(f"{m.group('prefix')}{_make_fallback_reference_equation(lhs, None, fallback_behaviour)}", guard_actions))
            fallback_resolved[instr_addr] = m.group("operand")
            resolved_count += 1
        else:
            out_lines.append(_replace_inline_guard_actions(line, guard_actions))
            unresolved_after += 1
    if fallback_resolved and fallback_targets:
        out_lines.append("")
        out_lines.append("// Shared fallback over-approximation for unresolved indirect control-flow targets.")
        out_lines.append(f"{fallback_behaviour} = {_make_concrete_rhs(fallback_targets)}")
    text = "\n".join(out_lines)
    if behaviour_text.endswith("\n"):
        text += "\n"
    return ConcretizationResult(
        text=text,
        resolved_count=resolved_count,
        unresolved_count=unresolved_after,
        resolved_targets=resolver.resolved,
        unresolved_operands=resolver.unresolved,
        fallback_targets=fallback_targets,
        fallback_resolved=fallback_resolved,
        guarded_resolved=resolver.guarded_resolved,
        guard_actions=guard_actions.actions,
        module_bases=dict(info.module_bases),
        link_map_bases=dict(info.link_map_bases),
        hypothetical_bases=dict(info.hypothetical_bases),
    )


def concretize_undetermined_control_flow_from_file(
    behaviour_file: str,
    disassembly_file: str,
    output_path: Optional[str] = None,
    elf_info: Optional[ConcretizerElfInfo] = None,
    generate_report: bool = False,
) -> Tuple[str, ConcretizationResult]:
    source = Path(behaviour_file).resolve()
    if output_path is None:
        output = source
    else:
        output = Path(output_path).resolve()
    text = source.read_text(encoding="utf-8", errors="replace")
    result = concretize_undetermined_control_flow_from_text(text, disassembly_file, elf_info)
    output.write_text(result.text, encoding="utf-8")
    result.output_path = str(output)
    if generate_report:
        report_path = output.with_suffix(output.suffix + ".report.txt")
        report_path.write_text(make_concretization_report(result), encoding="utf-8")
        result.report_path = str(report_path)
    return str(output), result


def make_concretization_report(result: ConcretizationResult) -> str:
    lines = [
        "Concretize Undetermined Control Flow report",
        "=" * 48,
        f"Resolved UndetBeh equations: {result.resolved_count}",
        f"Remaining UndetBeh equations: {result.unresolved_count}",
        f"Fallback-overapprox resolved equations: {len(result.fallback_resolved)}",
        f"Fallback target set size: {len(result.fallback_targets)}",
        "",
        "Resolved control-flow instructions:",
    ]
    if result.resolved_targets:
        for addr, targets in sorted(result.resolved_targets.items()):
            lines.append(f"  {_fmt_hex(addr)} -> {', '.join(_fmt_hex(t) for t in targets)}")
    else:
        lines.append("  -")
    lines.append("")
    lines.append("Context-guarded control-flow instructions:")
    if result.guarded_resolved:
        for addr, (guard_reg, targets) in sorted(result.guarded_resolved.items()):
            guards = ", ".join(f"{guard_reg} == {_fmt_hex(target)} -> {_fmt_hex(target)}" for target in targets)
            lines.append(f"  {_fmt_hex(addr)} -> {guards}")
    else:
        lines.append("  -")
    lines.append("")
    lines.append("Generated guard actions:")
    if result.guard_actions:
        for name, condition in result.guard_actions:
            lines.append(f"  {name}: {condition} -> 1")
    else:
        lines.append("  -")
    lines.append("")
    lines.append("Fallback-overapprox control-flow instructions:")
    if result.fallback_resolved:
        for addr, operand in sorted(result.fallback_resolved.items()):
            lines.append(f"  {_fmt_hex(addr)} -> {operand} -> {len(result.fallback_targets)} possible targets")
    else:
        lines.append("  -")
    if result.fallback_targets:
        lines.append("")
        lines.append("Fallback target set:")
        for target in result.fallback_targets:
            lines.append(f"  {_fmt_hex(target)}")
    lines.append("")
    lines.append("Unresolved control-flow operands observed during analysis:")
    if result.unresolved_operands:
        for addr, operand in sorted(result.unresolved_operands.items()):
            lines.append(f"  {_fmt_hex(addr)} -> {operand}")
    else:
        lines.append("  -")
    if result.module_bases:
        lines.append("")
        lines.append("Synthetic module memory map:")
        for module, base in sorted(result.module_bases.items()):
            lines.append(f"  {module}: {_fmt_hex(base)}")
    if result.link_map_bases:
        lines.append("")
        lines.append("Synthetic link_map memory map:")
        for module, base in sorted(result.link_map_bases.items()):
            lines.append(f"  link_map[{module}]: {_fmt_hex(base)}")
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
