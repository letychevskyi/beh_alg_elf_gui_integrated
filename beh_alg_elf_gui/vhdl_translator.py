from __future__ import annotations

import re
from dataclasses import dataclass
from pathlib import Path
from typing import List, Sequence, Tuple, Union


@dataclass(frozen=True)
class VhdlStatement:
    text: str


@dataclass(frozen=True)
class VhdlIf:
    condition: str
    then_body: Sequence["VhdlNode"]
    else_body: Sequence["VhdlNode"]
    if_number: int


VhdlNode = Union[VhdlStatement, VhdlIf]


@dataclass
class _ProcessBlock:
    number: int
    signal: str
    body_lines: List[str]


class _IdAllocator:
    def __init__(self, start: int = 0x2000) -> None:
        self._next = start

    def new(self) -> str:
        value = self._next
        self._next += 1
        return f"B{value:x}"


class _VhdlParser:
    def __init__(self) -> None:
        self.if_counter = 0

    def parse_nodes(self, lines: Sequence[str], start: int = 0, stop_on_else_or_end: bool = False) -> Tuple[List[VhdlNode], int]:
        nodes: List[VhdlNode] = []
        i = start
        while i < len(lines):
            line = lines[i].strip()
            low = line.lower()
            if not line:
                i += 1
                continue
            if stop_on_else_or_end and (low.startswith("else") or low.startswith("elsif") or low.startswith("end if")):
                break
            if low.startswith("if "):
                node, i = self._parse_if(lines, i)
                nodes.append(node)
                continue
            if low.startswith("case "):
                stmt, i = self._collect_until(lines, i, end_prefix="end case")
                nodes.append(VhdlStatement(stmt))
                continue
            if low.startswith("end if") or low == "end" or low.startswith("end process"):
                if stop_on_else_or_end:
                    break
                i += 1
                continue
            nodes.append(VhdlStatement(_clean_statement(line)))
            i += 1
        return nodes, i

    def _parse_if(self, lines: Sequence[str], i: int) -> Tuple[VhdlIf, int]:
        line = lines[i].strip()
        condition = _extract_condition(line)
        self.if_counter += 1
        if_number = self.if_counter
        i += 1

        then_body, i = self.parse_nodes(lines, i, stop_on_else_or_end=True)
        else_body: List[VhdlNode] = []

        if i < len(lines):
            low = lines[i].strip().lower()
            if low.startswith("elsif"):
                # Treat elsif as else branch containing a nested if.
                rewritten = re.sub(r"^elsif\b", "if", lines[i].strip(), flags=re.IGNORECASE)
                nested_lines = [rewritten] + list(lines[i + 1 :])
                nested_if, consumed = self._parse_if(nested_lines, 0)
                else_body = [nested_if]
                i = i + consumed
            elif low.startswith("else"):
                i += 1
                else_body, i = self.parse_nodes(lines, i, stop_on_else_or_end=True)

        if i < len(lines) and lines[i].strip().lower().startswith("end if"):
            i += 1
        return VhdlIf(condition=condition, then_body=then_body, else_body=else_body, if_number=if_number), i

    def _collect_until(self, lines: Sequence[str], i: int, end_prefix: str) -> Tuple[str, int]:
        collected: List[str] = []
        while i < len(lines):
            line = lines[i].strip()
            collected.append(_clean_statement(line))
            i += 1
            if line.lower().startswith(end_prefix):
                break
        return " ".join(part for part in collected if part), i


def _strip_comments(text: str) -> str:
    lines = []
    for line in text.splitlines():
        lines.append(line.split("--", 1)[0])
    return "\n".join(lines)


def _normalise_lines(text: str) -> List[str]:
    text = _strip_comments(text)
    # Put VHDL structural separators on separate lines for a simple parser.
    text = re.sub(r"\belse\b", "\nelse\n", text, flags=re.IGNORECASE)
    text = re.sub(r"\belsif\b", "\nelsif", text, flags=re.IGNORECASE)
    text = re.sub(r"\bend\s+if\s*;", "\nend if;\n", text, flags=re.IGNORECASE)
    text = re.sub(r"\bend\s+case\s*;", "\nend case;\n", text, flags=re.IGNORECASE)
    text = re.sub(r"\bend\s+process\s*;", "\nend process;\n", text, flags=re.IGNORECASE)
    text = text.replace(";", ";\n")
    return [line.strip() for line in text.splitlines() if line.strip()]


def _clean_statement(line: str) -> str:
    return " ".join(line.strip().rstrip(";").split())


def _extract_condition(line: str) -> str:
    match = re.search(r"if\s+(.*?)\s+then", line, flags=re.IGNORECASE)
    if not match:
        return ""
    return " ".join(match.group(1).split())


def _extract_process_blocks(source_text: str) -> List[_ProcessBlock]:
    lines = _normalise_lines(source_text)
    blocks: List[_ProcessBlock] = []
    i = 0
    number = 1
    while i < len(lines):
        line = lines[i]
        low = line.lower()
        if "process" not in low:
            i += 1
            continue
        # Accept both named and unnamed processes:
        #   process(clk, reset)
        #   p1: process(clk)
        if not re.search(r"(?:^|[:\s])process\s*(?:\((.*?)\))?", line, flags=re.IGNORECASE):
            i += 1
            continue
        signal_match = re.search(r"process\s*\((.*?)\)", line, flags=re.IGNORECASE)
        signal = " ".join(signal_match.group(1).split()) if signal_match else "implicit"
        body: List[str] = []
        i += 1
        if i < len(lines) and lines[i].lower() == "begin":
            i += 1
        while i < len(lines):
            current = lines[i]
            if current.lower().startswith("end process"):
                i += 1
                break
            body.append(current)
            i += 1
        blocks.append(_ProcessBlock(number=number, signal=signal, body_lines=body))
        number += 1
    return blocks


def _quote(value: str) -> str:
    return value.replace("\\", "\\\\").replace('"', '\\"')


def _action_for_statement(stmt: VhdlStatement, process_no: int, stmt_no: int, context: str) -> str:
    safe = _quote(stmt.text)
    if context == "process":
        return f'vhdlOperator_process_{process_no}_{stmt_no}("{safe}")'
    return f'vhdlOperator_{context}_{stmt_no}("{safe}")'


def _next_statement_number(equations: Sequence[str], process_no: int, context: str) -> int:
    prefix = f"vhdlOperator_{context}_"
    if context == "process":
        prefix = f"vhdlOperator_process_{process_no}_"
    return sum(1 for eq in equations if prefix in eq) + 1


def _translate_nodes(
    nodes: Sequence[VhdlNode],
    entry: str,
    continuation: str,
    process_no: int,
    allocator: _IdAllocator,
    equations: List[str],
    context: str = "process",
) -> None:
    if not nodes:
        if entry != continuation:
            equations.append(f"{entry} = {continuation},")
        return

    first = nodes[0]
    rest = list(nodes[1:])

    if isinstance(first, VhdlStatement):
        next_beh = allocator.new() if rest else continuation
        stmt_no = _next_statement_number(equations, process_no, context)
        action = _action_for_statement(first, process_no, stmt_no, context)
        equations.append(f"{entry} = {action}.{next_beh},")
        if rest:
            _translate_nodes(rest, next_beh, continuation, process_no, allocator, equations, context=context)
        return

    if isinstance(first, VhdlIf):
        join_beh = allocator.new() if rest else continuation
        then_entry = allocator.new() if first.then_body else join_beh
        else_entry = allocator.new() if first.else_body else join_beh
        if_action = f"if_{first.if_number}_{process_no}"
        equations.append(f"{entry} = {if_action}.{then_entry} + !{if_action}.{else_entry},")
        if first.then_body:
            _translate_nodes(first.then_body, then_entry, join_beh, process_no, allocator, equations, context=f"if_{first.if_number}_{process_no}")
        if first.else_body:
            _translate_nodes(first.else_body, else_entry, join_beh, process_no, allocator, equations, context=f"else_{first.if_number}_{process_no}")
        if rest:
            _translate_nodes(rest, join_beh, continuation, process_no, allocator, equations, context=context)
        return


def TranslateVhdlBehaviour(file: str) -> str:
    """Translate a VHDL file to Behaviour Algebra using the HDL parallel-process model.

    * each process becomes one parallel behaviour;
    * each process starts with signal(...);
    * if/else becomes if_N_M.Bthen + !if_N_M.Belse;
    * statements in process/if/else bodies become numbered vhdlOperator_* actions.
    """
    source = Path(file).resolve()
    if not source.exists():
        raise FileNotFoundError(str(source))
    text = source.read_text(encoding="utf-8", errors="replace")
    blocks = _extract_process_blocks(text)
    output = source.with_suffix(".beh")
    allocator = _IdAllocator(0x2000)
    equations: List[str] = []

    with open(output, "w", encoding="utf-8") as out:
        out.write("// VHDL Behaviour Algebra translation\n")
        out.write(f"// Source: {source}\n")
        out.write(f"// Parallel processes: {len(blocks)}\n")
        out.write("// Parallel composition uses ||.\n")
        out.write("// Each process starts with signal(...).\n\n")

        if not blocks:
            out.write("B0 = END,\n")
            return str(output)

        starts: List[str] = []
        process_entry_equations: List[str] = []
        for block in blocks:
            start = allocator.new()
            starts.append(start)
            parser = _VhdlParser()
            nodes, _ = parser.parse_nodes(block.body_lines)
            after_signal = allocator.new() if nodes else "END"
            process_entry_equations.append(f'{start} = signal("{_quote(block.signal)}").{after_signal},')
            _translate_nodes(nodes, after_signal, "END", block.number, allocator, equations, context="process")

        out.write(f"B0 = {' || '.join(starts)},\n")
        for equation in process_entry_equations:
            out.write(equation + "\n")
        out.write("\n")
        for equation in equations:
            out.write(equation + "\n")

    return str(output)
