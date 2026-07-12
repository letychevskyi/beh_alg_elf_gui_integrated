from __future__ import annotations

import re
from dataclasses import dataclass
from pathlib import Path
from typing import List, Sequence, Tuple, Union


@dataclass(frozen=True)
class SvStatement:
    text: str


@dataclass(frozen=True)
class SvIf:
    condition: str
    then_body: Sequence["SvNode"]
    else_body: Sequence["SvNode"]
    if_number: int


SvNode = Union[SvStatement, SvIf]


@dataclass
class _AlwaysBlock:
    number: int
    signal: str
    body_lines: List[str]


class _IdAllocator:
    def __init__(self, start: int = 0x1000) -> None:
        self._next = start

    def new(self) -> str:
        value = self._next
        self._next += 1
        return f"B{value:x}"


class _SvParser:
    def __init__(self) -> None:
        self.if_counter = 0

    def parse_nodes(self, lines: Sequence[str], start: int = 0, stop_on_else_or_end: bool = False) -> Tuple[List[SvNode], int]:
        nodes: List[SvNode] = []
        i = start
        while i < len(lines):
            line = lines[i].strip()
            if not line:
                i += 1
                continue
            if stop_on_else_or_end and (line == "end" or line.startswith("else")):
                break
            if line == "begin":
                i += 1
                continue
            if line == "end":
                i += 1
                continue
            if line.startswith("if"):
                node, i = self._parse_if(lines, i)
                nodes.append(node)
                continue
            if line.startswith("case"):
                stmt, i = self._collect_balanced_statement(lines, i, end_token="endcase")
                nodes.append(SvStatement(stmt))
                continue
            nodes.append(SvStatement(_clean_statement(line)))
            i += 1
        return nodes, i

    def _parse_if(self, lines: Sequence[str], i: int) -> Tuple[SvIf, int]:
        line = lines[i].strip()
        condition = _extract_condition(line)
        self.if_counter += 1
        if_number = self.if_counter

        i += 1
        if _line_has_begin(line) or (i < len(lines) and lines[i].strip() == "begin"):
            if i < len(lines) and lines[i].strip() == "begin":
                i += 1
            then_body, i = self.parse_nodes(lines, i, stop_on_else_or_end=True)
            if i < len(lines) and lines[i].strip() == "end":
                i += 1
        else:
            # Single statement IF body.
            if i < len(lines):
                then_body = [SvStatement(_clean_statement(lines[i].strip()))]
                i += 1
            else:
                then_body = []

        else_body: List[SvNode] = []
        if i < len(lines) and lines[i].strip().startswith("else"):
            else_line = lines[i].strip()
            if else_line.startswith("else if"):
                # Treat else-if as an else branch containing a nested IF.
                rewritten = else_line[len("else "):]
                nested_lines = [rewritten] + list(lines[i + 1 :])
                nested_parser_pos = 0
                nested_if, consumed = self._parse_if(nested_lines, nested_parser_pos)
                else_body = [nested_if]
                i = i + consumed
            else:
                i += 1
                if _line_has_begin(else_line) or (i < len(lines) and lines[i].strip() == "begin"):
                    if i < len(lines) and lines[i].strip() == "begin":
                        i += 1
                    else_body, i = self.parse_nodes(lines, i, stop_on_else_or_end=True)
                    if i < len(lines) and lines[i].strip() == "end":
                        i += 1
                else:
                    if i < len(lines):
                        else_body = [SvStatement(_clean_statement(lines[i].strip()))]
                        i += 1
        return SvIf(condition=condition, then_body=then_body, else_body=else_body, if_number=if_number), i

    def _collect_balanced_statement(self, lines: Sequence[str], i: int, end_token: str) -> Tuple[str, int]:
        collected: List[str] = []
        while i < len(lines):
            line = lines[i].strip()
            collected.append(_clean_statement(line))
            i += 1
            if line.startswith(end_token):
                break
        return " ".join(part for part in collected if part), i


def _strip_comments(text: str) -> str:
    text = re.sub(r"/\*.*?\*/", "", text, flags=re.DOTALL)
    lines = []
    for line in text.splitlines():
        lines.append(line.split("//", 1)[0])
    return "\n".join(lines)


def _normalise_lines(text: str) -> List[str]:
    text = _strip_comments(text)
    # Put structural tokens on their own lines where possible.
    text = re.sub(r"\bbegin\b", "\nbegin\n", text)
    text = re.sub(r"\bendcase\b", "\nendcase\n", text)
    text = re.sub(r"\bend\b", "\nend\n", text)
    text = re.sub(r"\belse\b", "\nelse", text)
    # Split semicolon-terminated statements.
    text = text.replace(";", ";\n")
    return [line.strip() for line in text.splitlines() if line.strip()]


def _clean_statement(line: str) -> str:
    return " ".join(line.strip().rstrip(";").split())


def _line_has_begin(line: str) -> bool:
    return bool(re.search(r"\bbegin\b", line))


def _extract_condition(line: str) -> str:
    match = re.search(r"if\s*\((.*)\)", line)
    if not match:
        return ""
    return " ".join(match.group(1).split())


def _extract_always_blocks(source_text: str) -> List[_AlwaysBlock]:
    # A simple line-normalized extractor. It is intentionally conservative but
    # handles common always_ff/always_comb/always_latch/always blocks with begin/end.
    raw_lines = _normalise_lines(source_text)
    blocks: List[_AlwaysBlock] = []
    i = 0
    block_no = 1
    while i < len(raw_lines):
        line = raw_lines[i]
        if not re.match(r"always(?:_ff|_comb|_latch)?\b", line):
            i += 1
            continue
        signal_match = re.search(r"@\s*\((.*?)\)", line)
        signal = " ".join(signal_match.group(1).split()) if signal_match else "implicit"
        body: List[str] = []
        # Move to first begin if present.
        if "begin" not in line:
            i += 1
            if i < len(raw_lines) and raw_lines[i] == "begin":
                i += 1
        else:
            i += 1
        depth = 1
        while i < len(raw_lines) and depth > 0:
            current = raw_lines[i]
            if current == "begin":
                depth += 1
                body.append(current)
            elif current == "end":
                depth -= 1
                if depth > 0:
                    body.append(current)
            else:
                body.append(current)
            i += 1
        blocks.append(_AlwaysBlock(number=block_no, signal=signal, body_lines=body))
        block_no += 1
    return blocks


def _quote(value: str) -> str:
    return value.replace("\\", "\\\\").replace('"', '\\"')


def _target_text(target: str) -> str:
    return target


def _action_for_statement(stmt: SvStatement, always_no: int, stmt_no: int, context: str) -> str:
    safe = _quote(stmt.text)
    if context == "always":
        return f'svOperator_always_{always_no}_{stmt_no}("{safe}")'
    return f'svOperator_{context}_{stmt_no}("{safe}")'


def _translate_nodes(
    nodes: Sequence[SvNode],
    entry: str,
    continuation: str,
    always_no: int,
    allocator: _IdAllocator,
    equations: List[str],
    context: str = "always",
) -> None:
    if not nodes:
        if entry != continuation:
            equations.append(f"{entry} = {_target_text(continuation)},")
        return

    first = nodes[0]
    rest = list(nodes[1:])

    if isinstance(first, SvStatement):
        next_beh = allocator.new() if rest else continuation
        stmt_no = _next_statement_number(equations, always_no, context)
        action = _action_for_statement(first, always_no, stmt_no, context)
        equations.append(f"{entry} = {action}.{next_beh},")
        if rest:
            _translate_nodes(rest, next_beh, continuation, always_no, allocator, equations, context=context)
        return

    if isinstance(first, SvIf):
        join_beh = allocator.new() if rest else continuation
        then_entry = allocator.new() if first.then_body else join_beh
        else_entry = allocator.new() if first.else_body else join_beh
        if_action = f"if_{first.if_number}_{always_no}"
        equations.append(f"{entry} = {if_action}.{then_entry} + !{if_action}.{else_entry},")
        if first.then_body:
            _translate_nodes(
                first.then_body,
                then_entry,
                join_beh,
                always_no,
                allocator,
                equations,
                context=f"if_{first.if_number}_{always_no}",
            )
        if first.else_body:
            _translate_nodes(
                first.else_body,
                else_entry,
                join_beh,
                always_no,
                allocator,
                equations,
                context=f"else_{first.if_number}_{always_no}",
            )
        if rest:
            _translate_nodes(rest, join_beh, continuation, always_no, allocator, equations, context=context)
        return


def _next_statement_number(equations: Sequence[str], always_no: int, context: str) -> int:
    # Human-readable numbering only; uniqueness is per generated context prefix.
    prefix = f"svOperator_{context}_"
    if context == "always":
        prefix = f"svOperator_always_{always_no}_"
    count = sum(1 for eq in equations if prefix in eq)
    return count + 1


def TranslateSystemVerilogBehaviour(file: str) -> str:
    """Translate a SystemVerilog file to Behaviour Algebra.

    The translation is structural and intentionally conservative:
      * each always/always_ff/always_comb/always_latch block becomes one parallel behaviour;
      * each always behaviour starts with signal(...);
      * if/else becomes if_N_M.Bthen + !if_N_M.Belse;
      * imperative statements inside branches become numbered svOperator_* actions.
    """
    source = Path(file).resolve()
    if not source.exists():
        raise FileNotFoundError(str(source))
    text = source.read_text(encoding="utf-8", errors="replace")
    blocks = _extract_always_blocks(text)
    output = source.with_suffix(".beh")
    allocator = _IdAllocator(0x1000)
    equations: List[str] = []

    with open(output, "w", encoding="utf-8") as out:
        out.write("// System Verilog Behaviour Algebra translation\n")
        out.write(f"// Source: {source}\n")
        out.write(f"// Parallel always processes: {len(blocks)}\n")
        out.write("// Parallel composition uses ||.\n")
        out.write("// Each always process starts with signal(...).\n\n")

        if not blocks:
            out.write("B0 = END,\n")
            return str(output)

        starts: List[str] = []
        always_entry_equations: List[str] = []
        for block in blocks:
            start = allocator.new()
            starts.append(start)

            parser = _SvParser()
            nodes, _ = parser.parse_nodes(block.body_lines)
            after_signal = allocator.new() if nodes else "END"
            always_entry_equations.append(f'{start} = signal("{_quote(block.signal)}").{after_signal},')
            _translate_nodes(nodes, after_signal, "END", block.number, allocator, equations, context="always")

        out.write(f"B0 = {' || '.join(starts)},\n")
        for equation in always_entry_equations:
            out.write(equation + "\n")
        out.write("\n")
        for equation in equations:
            out.write(equation + "\n")

    return str(output)
