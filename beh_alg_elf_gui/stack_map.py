from __future__ import annotations

import re
from dataclasses import dataclass, field
from pathlib import Path
from typing import Optional

from .elf_utils import human_size
from .translator import Instruction, _addr_int, _beh, _is_direct_address, parse_disassembly_line


PTR_SIZES = {
    "byte": 1,
    "word": 2,
    "dword": 4,
    "qword": 8,
    "tbyte": 10,
    "oword": 16,
    "xmmword": 16,
    "ymmword": 32,
    "zmmword": 64,
}


@dataclass(frozen=True)
class StackVariable:
    name: str
    base: str
    offset: int
    size_bytes: int
    references: tuple[str, ...]


@dataclass(frozen=True)
class StackCall:
    call_behaviour: str
    target: str
    operands: str
    return_behaviour: str


@dataclass
class StackFunctionMap:
    behaviour: str
    display_name: str
    start_address: str
    stack_size_bytes: int = 0
    calls: list[StackCall] = field(default_factory=list)
    variables: list[StackVariable] = field(default_factory=list)


@dataclass(frozen=True)
class StackMapResult:
    output_path: str
    functions: tuple[StackFunctionMap, ...]
    text: str


def _parse_int_literal(text: str) -> Optional[int]:
    value = text.strip().lower().replace("_", "")
    if not value:
        return None
    sign = 1
    if value.startswith("+"):
        value = value[1:]
    elif value.startswith("-"):
        sign = -1
        value = value[1:]
    try:
        if value.startswith("0x"):
            return sign * int(value, 16)
        if value.endswith("h"):
            return sign * int(value[:-1], 16)
        if re.search(r"[a-f]", value):
            return sign * int(value, 16)
        return sign * int(value, 10)
    except ValueError:
        return None


def _format_offset(offset: int) -> str:
    prefix = "-" if offset < 0 else ""
    return f"{prefix}0x{abs(offset):x}"


def _sanitize_symbol(value: str) -> str:
    value = re.sub(r"[^0-9A-Za-z_]+", "_", value.strip())
    value = re.sub(r"_+", "_", value).strip("_")
    return value or "unknown"


def _size_from_operand(operand: str) -> int:
    match = re.search(r"\b(byte|word|dword|qword|tbyte|oword|xmmword|ymmword|zmmword)\s+ptr\b", operand, flags=re.IGNORECASE)
    if match:
        return PTR_SIZES.get(match.group(1).lower(), 8)
    match = re.search(r"\b(byte|word|dword|qword|tbyte|oword|xmmword|ymmword|zmmword)\b", operand, flags=re.IGNORECASE)
    if match:
        return PTR_SIZES.get(match.group(1).lower(), 8)
    return 8


def _stack_refs(operands: str) -> list[tuple[str, int, int, str]]:
    refs: list[tuple[str, int, int, str]] = []
    for bracket_match in re.finditer(r"\[([^\]]+)\]", operands):
        expr = bracket_match.group(1).lower().replace(" ", "")
        base = None
        if re.search(r"\brbp\b", expr):
            base = "rbp"
        elif re.search(r"\brsp\b", expr):
            base = "rsp"
        if base is None:
            continue

        offset = 0
        tail = expr.split(base, 1)[1]
        for sign, number in re.findall(r"([+-])((?:0x)?[0-9a-f]+)", tail):
            parsed = _parse_int_literal(number)
            if parsed is None:
                continue
            offset += parsed if sign == "+" else -parsed
        size = _size_from_operand(operands)
        refs.append((base, offset, size, bracket_match.group(0)))
    return refs


def _stack_adjustment(inst: Instruction) -> int:
    mn = inst.mnemonic.lower()
    operands = inst.operands.lower().replace(" ", "")
    if mn == "push":
        return 8
    if mn == "enter":
        first = inst.operands.split(",", 1)[0]
        return _parse_int_literal(first) or 0
    if mn == "sub":
        parts = operands.split(",", 1)
        if len(parts) == 2 and parts[0] in {"rsp", "esp", "%rsp", "%esp"}:
            return _parse_int_literal(parts[1]) or 0
    return 0


def _function_name_for_address(function_names: dict[int, str], addr: str) -> str:
    addr_i = _addr_int(addr)
    if addr_i is None:
        return _beh(addr)
    name = function_names.get(addr_i)
    return f"{_beh(addr)}<{name}>" if name else _beh(addr)


def _parse_functions(disassembly_path: str) -> list[tuple[str, str, list[Instruction]]]:
    functions: list[tuple[str, str, list[Instruction]]] = []
    current_name = ""
    current_addr = ""
    current_instructions: list[Instruction] = []

    def flush() -> None:
        nonlocal current_name, current_addr, current_instructions
        if current_instructions:
            start = current_addr or current_instructions[0].address
            name = current_name or _beh(start)
            functions.append((start, name, current_instructions))
        current_name = ""
        current_addr = ""
        current_instructions = []

    label_pattern = re.compile(r"^\s*([0-9a-fA-F]+)\s+<([^>]+)>:\s*$")
    with open(disassembly_path, "r", encoding="utf-8", errors="replace") as fh:
        for line in fh:
            label_match = label_pattern.match(line)
            if label_match:
                flush()
                current_addr = "0x" + label_match.group(1).lower().lstrip("0")
                if current_addr == "0x":
                    current_addr = "0x0"
                current_name = label_match.group(2)
                continue
            inst = parse_disassembly_line(line)
            if inst is None:
                continue
            if not current_instructions:
                current_addr = current_addr or inst.address
                current_name = current_name or _beh(inst.address)
            current_instructions.append(inst)
    flush()
    return functions


def build_stack_map(disassembly_path: str, output_path: str | None = None) -> StackMapResult:
    source = Path(disassembly_path).resolve()
    if not source.exists():
        raise FileNotFoundError(str(source))

    parsed_functions = _parse_functions(str(source))
    function_names: dict[int, str] = {}
    for start_addr, name, _instructions in parsed_functions:
        addr_i = _addr_int(start_addr)
        if addr_i is not None:
            function_names[addr_i] = name

    maps: list[StackFunctionMap] = []
    for start_addr, function_name, instructions in parsed_functions:
        behaviour = _beh(start_addr)
        display_name = f"{behaviour}<{function_name}>"
        stack_size = 0
        max_local_span = 0
        refs_by_slot: dict[tuple[str, int], tuple[int, set[str]]] = {}
        calls: list[StackCall] = []

        for idx, inst in enumerate(instructions):
            stack_size = max(stack_size, _stack_adjustment(inst))
            for base, offset, size, ref_text in _stack_refs(inst.operands):
                key = (base, offset)
                old_size, old_refs = refs_by_slot.get(key, (0, set()))
                old_refs.add(f"{_beh(inst.address)}:{ref_text}")
                refs_by_slot[key] = (max(old_size, size), old_refs)
                if base == "rbp" and offset < 0:
                    max_local_span = max(max_local_span, abs(offset) + size)
                elif base == "rsp" and offset >= 0:
                    max_local_span = max(max_local_span, offset + size)

            if inst.mnemonic.lower() == "call":
                target_addr = _is_direct_address(inst.operands)
                target = _function_name_for_address(function_names, target_addr) if target_addr else f"UndetBeh({inst.operands})"
                next_inst = instructions[idx + 1] if idx + 1 < len(instructions) else None
                calls.append(
                    StackCall(
                        call_behaviour=_beh(inst.address),
                        target=target,
                        operands=inst.operands,
                        return_behaviour=_beh(next_inst.address) if next_inst else "END",
                    )
                )

        stack_size = max(stack_size, max_local_span)
        variables: list[StackVariable] = []
        for index, ((base, offset), (size, refs)) in enumerate(sorted(refs_by_slot.items(), key=lambda item: (item[0][0], item[0][1])), start=1):
            variables.append(
                StackVariable(
                    name=f"{behaviour}_x{index}",
                    base=base,
                    offset=offset,
                    size_bytes=size,
                    references=tuple(sorted(refs)),
                )
            )

        maps.append(
            StackFunctionMap(
                behaviour=behaviour,
                display_name=display_name,
                start_address=start_addr,
                stack_size_bytes=stack_size,
                calls=calls,
                variables=variables,
            )
        )

    if output_path is None:
        output = source.with_suffix(".smap")
    else:
        output = Path(output_path).resolve()
    text = format_stack_map(maps, source)
    output.write_text(text, encoding="utf-8")
    return StackMapResult(output_path=str(output), functions=tuple(maps), text=text)


def format_stack_map(functions: list[StackFunctionMap], source: Path) -> str:
    lines: list[str] = [
        "# Stack map",
        f"SOURCE == {source}",
        f"FUNCTIONS == {len(functions)}",
        "",
    ]
    for function in functions:
        lines.append(f"FUNCTION {function.display_name}")
        lines.append(f"START_{function.behaviour} == {function.start_address}")
        lines.append(f"CALLS_{function.behaviour} == {len(function.calls)}")
        if function.calls:
            for call in function.calls:
                lines.append(
                    f"{function.behaviour}_CALL_{call.call_behaviour} == target:{call.target}; "
                    f"params:{call.operands or '-'}; return:{call.return_behaviour}"
                )
        else:
            lines.append(f"{function.behaviour}_CALLS == -")
        lines.append(f"STACK_{function.behaviour} == 0x{function.stack_size_bytes:x} ({human_size(function.stack_size_bytes)})")
        if function.variables:
            for variable in function.variables:
                refs = ", ".join(variable.references)
                lines.append(
                    f"{variable.name} == base:{variable.base}; offset:{_format_offset(variable.offset)}; "
                    f"size:0x{variable.size_bytes:x} ({human_size(variable.size_bytes)}); refs:{refs}"
                )
        else:
            lines.append(f"{function.behaviour}_VARIABLES == -")
        lines.append("")
    return "\n".join(lines)
