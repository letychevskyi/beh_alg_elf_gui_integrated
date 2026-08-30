from __future__ import annotations

import re
from dataclasses import dataclass
from pathlib import Path
from typing import Dict, List, Tuple


# LOOP/REP translation introduces controller and body behaviour names.
_CONTROL_KIND = r"(?:LOOP|LOOPE|LOOPZ|LOOPNE|LOOPNZ|REP|REPE|REPZ|REPNE|REPNZ)"
_ADDRESS_BEHAVIOUR = rf"B(?:0x)?[0-9a-fA-F]+(?:_{_CONTROL_KIND})?"
_CONTROL_BODY_BEHAVIOUR = rf"BODY_{_CONTROL_KIND}_B(?:0x)?[0-9a-fA-F]+"
_BEHAVIOUR_NAME = rf"(?:{_ADDRESS_BEHAVIOUR}|{_CONTROL_BODY_BEHAVIOUR})"
BEHAVIOUR_PATTERN = re.compile(rf"(?<![A-Za-z0-9_]){_BEHAVIOUR_NAME}(?![A-Za-z0-9_])")
EQUATION_PATTERN = re.compile(rf"^(?P<prefix>\s*)(?P<lhs>{_BEHAVIOUR_NAME})\s*=")

CONTROL_FLOW_MARKERS = (
    "rip(",
    "jmpCond(",
    "!jmpCond(",
    "UndetBeh(",
    "Undefined",
    "ReturnToLastCall(",
)


@dataclass(frozen=True)
class RemoveUnreachableResult:
    text: str
    removed_count: int
    iterations: int
    remaining_equations: int


@dataclass(frozen=True)
class ReduceLinearZoneResult:
    text: str
    merged_count: int
    iterations: int
    remaining_equations: int


@dataclass(frozen=True)
class _Equation:
    index: int
    line: str
    lhs: str
    rhs: str
    prefix: str


@dataclass(frozen=True)
class _LinearEquation:
    equation: _Equation
    actions: List[str]
    target: str


def _split_equation_line(line: str) -> Tuple[str | None, str]:
    """Return (lhs_behaviour, rhs_text). lhs_behaviour is None for non-equation lines."""
    match = EQUATION_PATTERN.match(line)
    if not match:
        return None, ""
    lhs = match.group("lhs")
    rhs = line[match.end():]
    return lhs, rhs


def _iter_equations(lines: List[str]) -> List[_Equation]:
    equations: List[_Equation] = []
    for idx, line in enumerate(lines):
        match = EQUATION_PATTERN.match(line)
        if not match:
            continue
        equations.append(
            _Equation(
                index=idx,
                line=line,
                lhs=match.group("lhs"),
                rhs=line[match.end():].strip(),
                prefix=match.group("prefix") or "",
            )
        )
    return equations


def _remove_trailing_comma(rhs: str) -> str:
    rhs = rhs.strip()
    if rhs.endswith(","):
        return rhs[:-1].rstrip()
    return rhs




def _has_top_level_plus(text: str) -> bool:
    """Return True only for plus signs outside parentheses/brackets/quotes.

    This is needed because instruction operands may contain '+', for example:
      mov(rax,QWORD PTR [rip+0x20d885]).B80176b
    Such plus signs are part of an operand and must not be treated as a
    Behaviour Algebra branch-choice operator.
    """
    paren_depth = 0
    bracket_depth = 0
    in_quote = False
    escape = False

    for ch in text:
        if escape:
            escape = False
            continue
        if ch == "\\":
            escape = True
            continue
        if ch == '"':
            in_quote = not in_quote
            continue
        if in_quote:
            continue

        if ch == "(":
            paren_depth += 1
        elif ch == ")" and paren_depth > 0:
            paren_depth -= 1
        elif ch == "[":
            bracket_depth += 1
        elif ch == "]" and bracket_depth > 0:
            bracket_depth -= 1
        elif ch == "+" and paren_depth == 0 and bracket_depth == 0:
            return True

    return False


def _split_action_chain(rhs: str) -> List[str]:
    """
    Split an action chain by dots that are outside parentheses and quotes.

    Example:
      mov(rax, rbx).cmp(eax, 1).B401020
      -> ["mov(rax, rbx)", "cmp(eax, 1)", "B401020"]
    """
    parts: List[str] = []
    buf: List[str] = []
    depth = 0
    in_quote = False
    escape = False

    for ch in rhs:
        if escape:
            buf.append(ch)
            escape = False
            continue
        if ch == "\\":
            buf.append(ch)
            escape = True
            continue
        if ch == '"':
            buf.append(ch)
            in_quote = not in_quote
            continue
        if not in_quote:
            if ch == "(":
                depth += 1
            elif ch == ")" and depth > 0:
                depth -= 1
            elif ch == "." and depth == 0:
                part = "".join(buf).strip()
                if part:
                    parts.append(part)
                buf = []
                continue
        buf.append(ch)

    tail = "".join(buf).strip()
    if tail:
        parts.append(tail)
    return parts


def _is_linear_non_control_equation(eq: _Equation) -> _LinearEquation | None:
    """
    Recognise equations that represent a linear non-control-flow behaviour:
      B1 = mov(...).B2,
      B1 = mov(...).cmp(...).B3,

    Excludes branches, calls/jumps, UndetBeh, Undefined, returns, and sums.
    """
    rhs = _remove_trailing_comma(eq.rhs)
    if not rhs:
        return None
    # A top-level '+' means a behavioural choice, for example conditional branch:
    #   jmpCond("jae").B56733 + !jmpCond("jae").B43446
    # However '+' may also occur inside instruction operands, for example
    #   mov(rax,QWORD PTR [rip+0x20d885]).B80176b
    # In that case it must not block linear-zone reduction.
    if _has_top_level_plus(rhs):
        return None
    if any(marker in rhs for marker in CONTROL_FLOW_MARKERS):
        return None

    parts = _split_action_chain(rhs)
    if len(parts) < 2:
        return None

    target = parts[-1]
    if not BEHAVIOUR_PATTERN.fullmatch(target):
        return None

    actions = parts[:-1]
    if not actions:
        return None

    # Actions should look like mnemonic(...). This excludes raw behaviour aliases such as B1 = B2.
    for action in actions:
        if BEHAVIOUR_PATTERN.fullmatch(action):
            return None
        if not re.match(r"^[A-Za-z_.$][A-Za-z0-9_.$]*\s*\(.*\)$", action):
            return None

    return _LinearEquation(equation=eq, actions=actions, target=target)


def _format_linear_equation(lhs: str, actions: List[str], target: str, prefix: str = "") -> str:
    return f"{prefix}{lhs} = {'.'.join(actions)}.{target},"


def _rhs_reference_counts(equations: List[_Equation]) -> Dict[str, int]:
    counts: Dict[str, int] = {}
    for eq in equations:
        for beh in BEHAVIOUR_PATTERN.findall(eq.rhs):
            counts[beh] = counts.get(beh, 0) + 1
    return counts


def _remove_unreferenced_lhs_once(lines: List[str]) -> Tuple[List[str], int]:
    """
    Remove equations whose LHS behaviour is not referenced in any RHS.

    B0 is treated as the root entry behaviour and is always kept.

    This follows the requested rule with the project entry-root exception:
      - find behaviours on the left side of equations;
      - find behaviours occurring on right sides;
      - remove equations whose LHS does not occur on any RHS;
      - repeat outside this function until fixed point.
    """
    equations: List[Tuple[int, str, str]] = []
    rhs_references: set[str] = set()

    for idx, line in enumerate(lines):
        lhs, rhs = _split_equation_line(line)
        if lhs is None:
            continue
        equations.append((idx, lhs, rhs))
        rhs_references.update(BEHAVIOUR_PATTERN.findall(rhs))

    indexes_to_remove = {idx for idx, lhs, _rhs in equations if lhs not in rhs_references and lhs.lower() != "b0"}
    if not indexes_to_remove:
        return lines, 0

    new_lines = [line for idx, line in enumerate(lines) if idx not in indexes_to_remove]
    return new_lines, len(indexes_to_remove)


def remove_unreachable_code_from_text(text: str) -> RemoveUnreachableResult:
    """
    Iteratively remove unreachable Behaviour Algebra equations.

    IMPORTANT: The implementation follows the project requirement exactly:
    any behaviour that appears on the left-hand side but does not appear on any
    right-hand side is removed. The process is repeated until no more equations
    can be removed.
    """
    keep_newline = text.endswith("\n")
    lines = text.splitlines()

    total_removed = 0
    iterations = 0

    while True:
        lines, removed = _remove_unreferenced_lhs_once(lines)
        if removed == 0:
            break
        total_removed += removed
        iterations += 1

    remaining = sum(1 for line in lines if EQUATION_PATTERN.match(line))
    result_text = "\n".join(lines)
    if keep_newline and result_text:
        result_text += "\n"

    return RemoveUnreachableResult(
        text=result_text,
        removed_count=total_removed,
        iterations=iterations,
        remaining_equations=remaining,
    )


def remove_unreachable_code_from_file(path: str, output_path: str | None = None) -> Tuple[str, RemoveUnreachableResult]:
    """
    Remove unreachable equations from a .beh file.

    If output_path is not provided, overwrites the same .beh file.
    Returns (written_file_path, result).
    """
    source = Path(path).resolve()
    if not source.exists():
        raise FileNotFoundError(str(source))

    text = source.read_text(encoding="utf-8", errors="replace")
    result = remove_unreachable_code_from_text(text)

    if output_path is None:
        output = source
    else:
        output = Path(output_path).resolve()

    output.write_text(result.text, encoding="utf-8")
    return str(output), result


def _reduce_linear_zone_once(lines: List[str]) -> Tuple[List[str], int]:
    """
    Merge one pass of adjacent/linear non-control-flow behaviours.

    A merge is applied when:
      B1 = action1(...).B2,
      B2 = action2(...).B3,
    and both equations are linear non-control-flow equations.

    To preserve correctness, B2 is removed only if it is referenced exactly once
    from RHS equations. This avoids deleting a behaviour that is also a branch
    target or an entry point from another equation.
    """
    equations = _iter_equations(lines)
    by_lhs: Dict[str, _LinearEquation] = {}
    for eq in equations:
        lin = _is_linear_non_control_equation(eq)
        if lin is not None:
            by_lhs[eq.lhs] = lin

    if not by_lhs:
        return lines, 0

    ref_counts = _rhs_reference_counts(equations)
    indexes_to_remove: set[int] = set()
    replacements: Dict[int, str] = {}
    merged = 0

    # One pass.  We merge B -> T only when T is itself a linear non-control equation.
    # We skip equations already scheduled for removal to avoid overlapping merges in one pass.
    for eq in equations:
        if eq.index in indexes_to_remove:
            continue
        current = by_lhs.get(eq.lhs)
        if current is None:
            continue
        target = current.target
        target_equation = by_lhs.get(target)
        if target_equation is None:
            continue
        if target_equation.equation.index in indexes_to_remove:
            continue
        if ref_counts.get(target, 0) != 1:
            # Target has additional incoming references, so removing it would break those links.
            continue

        new_actions = current.actions + target_equation.actions
        new_target = target_equation.target
        replacements[eq.index] = _format_linear_equation(eq.lhs, new_actions, new_target, eq.prefix)
        indexes_to_remove.add(target_equation.equation.index)
        merged += 1

    if merged == 0:
        return lines, 0

    new_lines: List[str] = []
    for idx, line in enumerate(lines):
        if idx in indexes_to_remove:
            continue
        new_lines.append(replacements.get(idx, line))
    return new_lines, merged


def reduce_linear_zone_from_text(text: str) -> ReduceLinearZoneResult:
    """
    Collapse chains of non-control-flow behaviours.

    Example:
      B22345 = mov(...).B22347,
      B22347 = cmp(...).B22349,
      B22349 = mov(...).B2234a,

    becomes:
      B22345 = mov(...).cmp(...).mov(...).B2234a,

    The optimisation is repeated until no more safe linear merges are available.
    """
    keep_newline = text.endswith("\n")
    lines = text.splitlines()

    total_merged = 0
    iterations = 0

    while True:
        lines, merged = _reduce_linear_zone_once(lines)
        if merged == 0:
            break
        total_merged += merged
        iterations += 1

    remaining = sum(1 for line in lines if EQUATION_PATTERN.match(line))
    result_text = "\n".join(lines)
    if keep_newline and result_text:
        result_text += "\n"

    return ReduceLinearZoneResult(
        text=result_text,
        merged_count=total_merged,
        iterations=iterations,
        remaining_equations=remaining,
    )


def reduce_linear_zone_from_file(path: str, output_path: str | None = None) -> Tuple[str, ReduceLinearZoneResult]:
    source = Path(path).resolve()
    if not source.exists():
        raise FileNotFoundError(str(source))

    text = source.read_text(encoding="utf-8", errors="replace")
    result = reduce_linear_zone_from_text(text)

    if output_path is None:
        output = source
    else:
        output = Path(output_path).resolve()

    output.write_text(result.text, encoding="utf-8")
    return str(output), result


# Mock function for the future optimisation step.
def concretize_undetermined_control_flow_mock(text: str) -> str:
    return (
        "// Concretize Undetermined Control Flow: MOCK IMPLEMENTATION\n"
        "// Future implementation will resolve UndetBeh(...) targets where possible.\n\n"
        + text
    )
