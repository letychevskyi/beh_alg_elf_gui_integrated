"""Trace serialization and per-model run storage."""

import json
import re
from datetime import datetime
from fractions import Fraction
from pathlib import Path
from tempfile import TemporaryDirectory

from .algebra import fmt, parse, parts


def general_memory(expression):
    """Read explicit cell equalities from a GENERAL environment."""
    cells = {}
    for fact in parts(parse(expression)):
        if not isinstance(fact, tuple) or fact[0] != "==":
            continue
        _, key, value = fact
        if isinstance(key, str) and key.startswith("Mem("):
            cells[key] = (
                int(value) if isinstance(value, Fraction) and value.denominator == 1 else fmt(value)
            )
    return cells


def compact_steps(record):
    steps = []
    for step in record["steps"]:
        before, after = step["environment_before"], step["environment_after"]
        if hasattr(after, "mem_changes"):
            changes = after.mem_changes
        elif before is after or before == after:
            changes = {}
        else:
            old = general_memory(before.expression)
            changes = {k: v for k, v in general_memory(after.expression).items() if old.get(k) != v}
        steps.append({"action": step["resolved_action"], "mem_changes": changes})
    return steps


def read_trace(path):
    """Accept the compact format and previous bit-vector traces."""
    data = json.loads(Path(path).read_text(encoding="utf-8-sig"))
    if not isinstance(data, dict) or not isinstance(data.get("steps"), list):
        raise TypeError("Expected a trace with steps")
    pairs = []
    for i, step in enumerate(data["steps"], 1):
        if not isinstance(step, dict):
            raise TypeError(f"Invalid step {i}")
        action = step.get("action", step.get("resolved_action"))
        changes = step.get("mem_changes")
        if (
            not isinstance(action, str)
            or not isinstance(changes, dict)
            or any(
                not re.fullmatch(r"Mem\(.+\)", key) or not isinstance(value, (int, str))
                for key, value in changes.items()
            )
        ):
            raise ValueError(f"Invalid action or memory changes at step {i}")
        pairs.append((action, changes))
    return pairs


def publish_run(source, staged, accumulate):
    """Keep the previous run readable until generation and serialization succeed."""
    root = staged.parent
    if source.stem in (".", ".."):
        raise ValueError(source.name)
    target = root / source.stem
    if accumulate:
        target = root / f"{source.stem}_{datetime.now():%Y%m%d_%H%M%S_%f}"
    if not target.exists():
        return staged.rename(target)
    if target.is_symlink() or not target.is_dir() or accumulate:
        raise FileExistsError(target)

    summary = target / "summary.json"
    previous = set()
    if summary.exists():
        old = json.loads(summary.read_text(encoding="utf-8"))
        if Path(old.get("source", "")).name != source.name:
            raise FileExistsError(summary)
        previous = {
            p
            for p in target.glob("trace_*.json")
            if p.is_file()
            and (m := re.fullmatch(r"trace_(\d{6,})\.json", p.name))
            and 1 <= int(m[1]) <= old["emitted_traces"]
        }
        previous.add(summary)
    incoming = list(staged.iterdir())
    for path in incoming:
        dest = target / path.name
        if dest.exists() and dest not in previous:
            raise FileExistsError(dest)
    with TemporaryDirectory(dir=root) as backup:
        moved, installed = [], []
        try:
            for path in previous:
                moved.append(path.rename(Path(backup) / path.name))
            for path in incoming:
                installed.append(path.rename(target / path.name))
        except OSError:
            for path in installed:
                path.rename(staged / path.name)
            for path in moved:
                path.rename(target / path.name)
            raise
    return target
