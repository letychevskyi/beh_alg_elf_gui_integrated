from __future__ import annotations

import re
from dataclasses import dataclass
from pathlib import Path
from typing import Sequence


ACTIONS_DIR = Path(__file__).resolve().parent.parent / "Actions"
INSTRUCTION_ACTIONS = Path(__file__).resolve().parent.parent / "instructions.act"
INSTRUCTION_CONSTANTS = INSTRUCTION_ACTIONS.with_suffix(".ini")


def project_action_path(source: str | Path) -> Path:
    path = Path(source).with_suffix(".act")
    if path.resolve() == INSTRUCTION_ACTIONS.resolve() or (
        path.exists() and INSTRUCTION_ACTIONS.exists() and path.samefile(INSTRUCTION_ACTIONS)
    ):
        raise ValueError(f"Reserved file: {INSTRUCTION_ACTIONS}")
    return path


def replace_inline_guard_actions_in_text(behaviour_text: str) -> tuple[str, list[tuple[str, str]]]:
    """Extract inline conditions when exporting a behaviour project."""
    names: dict[str, str] = {}

    def replace(match: re.Match[str]) -> str:
        condition = " ".join(match[1].split())
        name = names.setdefault(condition, f"guard{len(names) + 1}")
        return name + "."

    text = re.sub(r"\(([^()\n]+?)\s*->\s*1\)\.", replace, behaviour_text)
    return text, [(name, condition) for condition, name in names.items()]


def project_actions(source: str | Path, guards: Sequence[tuple[str, str]]) -> tuple[Path, str]:
    path = project_action_path(source)
    text = path.read_text(encoding="utf-8-sig") if path.is_file() else ""
    return path, update_guard_actions_project_text(text, guards)


KB_BEHAVIOURS_BEGIN = "// KnowledgeBase behaviours begin"
KB_BEHAVIOURS_END = "// KnowledgeBase behaviours end"
GUARD_ACTIONS_BEGIN = "// Generated guard actions begin"
GUARD_ACTIONS_END = "// Generated guard actions end"


@dataclass(frozen=True)
class KnowledgeBaseContent:
    path: Path
    descriptions: str
    behaviours: str
    actions: str
    environment: str


def parse_knowledge_base(path: str | Path) -> KnowledgeBaseContent:
    kb_path = Path(path).resolve()
    if not kb_path.exists():
        raise FileNotFoundError(str(kb_path))

    sections: dict[str, list[str]] = {
        "DESCRIPTIONS": [],
        "BEHAVIOURS": [],
        "ACTIONS": [],
        "ENVIRONMENT": [],
    }
    current: str | None = None
    with open(kb_path, "r", encoding="utf-8", errors="replace") as fh:
        for line in fh:
            section_match = re.match(r"^\s*\[([A-Za-z_]+)\]\s*$", line)
            if section_match:
                current = section_match.group(1).upper()
                sections.setdefault(current, [])
                continue
            if current:
                sections[current].append(line)

    return KnowledgeBaseContent(
        path=kb_path,
        descriptions="".join(sections.get("DESCRIPTIONS", [])).strip(),
        behaviours="".join(sections.get("BEHAVIOURS", [])).strip(),
        actions="".join(sections.get("ACTIONS", [])).strip(),
        environment="".join(sections.get("ENVIRONMENT", [])).strip(),
    )


def _replace_marked_section(text: str, marker_begin: str, marker_end: str, replacement: str) -> str:
    pattern = re.compile(
        rf"\n*{re.escape(marker_begin)}[^\n]*\n.*?\n{re.escape(marker_end)}\n*",
        flags=re.DOTALL,
    )
    if pattern.search(text):
        return pattern.sub("\n\n" + replacement.rstrip() + "\n", text).rstrip() + "\n"
    return text.rstrip() + "\n\n" + replacement.rstrip() + "\n"


def _split_top_level_semicolon(text: str) -> list[str]:
    parts: list[str] = []
    start = 0
    depth = 0
    for idx, ch in enumerate(text):
        if ch in "([{":
            depth += 1
        elif ch in ")]}" and depth > 0:
            depth -= 1
        elif ch == ";" and depth == 0:
            parts.append(text[start:idx])
            start = idx + 1
    parts.append(text[start:])
    return parts


def _wrap_sequence_segment(segment: str) -> str:
    leading_len = len(segment) - len(segment.lstrip())
    trailing_len = len(segment) - len(segment.rstrip())
    leading = segment[:leading_len]
    trailing = segment[len(segment) - trailing_len:] if trailing_len else ""
    core = segment[leading_len:len(segment) - trailing_len if trailing_len else len(segment)]

    comma_suffix = ""
    while core.rstrip().endswith(","):
        core = core.rstrip()
        core = core[:-1]
        comma_suffix = "," + comma_suffix

    stripped = core.strip()
    if not stripped or stripped.startswith("("):
        return segment
    return f"{leading}({stripped}){comma_suffix}{trailing}"


def parenthesize_sequence_tail(expression: str) -> str:
    parts = _split_top_level_semicolon(expression)
    if len(parts) <= 1:
        return expression
    normalized = [parts[0]]
    normalized.extend(_wrap_sequence_segment(part) for part in parts[1:])
    return ";".join(normalized)


def normalize_behaviour_sequence_parentheses(text: str) -> str:
    lines: list[str] = []
    for line in text.splitlines(keepends=True):
        newline = "\n" if line.endswith("\n") else ""
        body = line[:-1] if newline else line
        if ";" in body and not body.lstrip().startswith("//"):
            body = parenthesize_sequence_tail(body)
        lines.append(body + newline)
    return "".join(lines)


def build_behaviour_project_text(behaviour_text: str, kb: KnowledgeBaseContent | None = None) -> str:
    path = kb.path if kb else ACTIONS_DIR / "helpers.beh"
    helpers = kb.behaviours if kb else path.read_text(encoding="utf-8-sig")
    if not helpers:
        return behaviour_text
    behaviours = normalize_behaviour_sequence_parentheses(helpers)
    block = (
        f"{KB_BEHAVIOURS_BEGIN}: {path}\n"
        f"{behaviours}\n"
        f"{KB_BEHAVIOURS_END}"
    )
    return _replace_marked_section(behaviour_text, KB_BEHAVIOURS_BEGIN, KB_BEHAVIOURS_END, block)


def build_guard_actions_text(guard_actions: Sequence[tuple[str, str]]) -> str:
    if not guard_actions:
        return ""
    lines = [GUARD_ACTIONS_BEGIN]
    lines.extend(f"{name} : {condition} -> 1," for name, condition in guard_actions)
    lines.append(GUARD_ACTIONS_END)
    return "\n".join(lines)


def update_guard_actions_project_text(action_text: str, guard_actions: Sequence[tuple[str, str]]) -> str:
    guard_text = build_guard_actions_text(guard_actions)
    pattern = re.compile(
        rf"\n*{re.escape(GUARD_ACTIONS_BEGIN)}[^\n]*\n.*?\n{re.escape(GUARD_ACTIONS_END)}\n*",
        flags=re.DOTALL,
    )
    base = pattern.sub("\n", action_text).rstrip()
    if not guard_text:
        return base + ("\n" if base else "")
    # Separate the generated definitions from an existing final action.
    last = next((line.split("//")[0].rstrip() for line in reversed(base.splitlines())
                 if line.split("//")[0].strip()), "")
    separator = "\n," if last and not last.endswith(",") else ""
    return base + separator + "\n\n" + guard_text + "\n"


def build_actions_project_text(
    kb: KnowledgeBaseContent,
    guard_actions: Sequence[tuple[str, str]] = (),
) -> str:
    parts = [
        "// Behaviour Algebra actions",
        f"// Source knowledge base: {kb.path}",
        "",
        kb.actions or "// No actions in knowledge base.",
    ]
    return update_guard_actions_project_text("\n".join(parts).rstrip() + "\n", guard_actions)


def build_environment_project_text(kb: KnowledgeBaseContent) -> str:
    if not kb.environment:
        return ""
    return "\n".join([
        "# Behaviour Algebra environment",
        f"# Source knowledge base: {kb.path}",
        "",
        kb.environment,
    ]).rstrip() + "\n"
