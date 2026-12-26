"""Adapter for the neighbouring _BEHAVIOUR_ALGEBRA_LIB project."""
import json
import re
from dataclasses import asdict, is_dataclass
from tempfile import TemporaryDirectory
from pathlib import Path
from threading import Lock

from .traces import compact_steps, publish_run
from .knowledge_base import INSTRUCTION_ACTIONS, INSTRUCTION_CONSTANTS

from .algebra import (NodeType, lib, parse_act_text, parse_beh_text, parse_env_text,
                      split_top_level, strip_line_comments)

_run_lock = Lock()
_BINARY = re.compile(r"\b0b([01w]+)\b")
DEFAULTS = {
    "INTERPRETED": False,
    "USE_LOCAL_INI": False,
    "ACCUMULATE_RUNS": False,
    "SEMANTICS": "BIT_VECTOR",
    **vars(lib.ModellingSettings()),
    **vars(lib.ModellingLimits()),
    **vars(lib.TraceOptions()),
}
DEFAULTS.update(START_BEH="", START_ARGS="", BEH_INPUT=DEFAULTS["BEH_INPUT"].value)
CHOICES = {
    "SEMANTICS": ("BIT_VECTOR", "GENERAL"),
    "ACTION_EVALUATION_MODE": ("AUTO", "CONCRETE", "INTERVAL", "SUBSTITUTION"),
    "SOLVER": ("Z3",),
    "DUPLICATE_TRACE_POLICY": ("keep_all", "drop_exact_duplicates"),
}


def options(values):
    """Validate editor values and build a JSON-compatible configuration."""
    result = DEFAULTS.copy()
    if "SEMANTICS" in values and "INTERPRETED" not in values:
        values = {**values, "INTERPRETED": True}
    for key, default in DEFAULTS.items():
        value = values.get(key, default)
        if isinstance(default, bool):
            if not isinstance(value, bool):
                raise ValueError(key)
        elif key in CHOICES:
            if value not in CHOICES[key]:
                raise ValueError(key)
        elif key in ("START_BEH", "START_ARGS"):
            value = value.strip()
        elif key == "BEH_INPUT" and value == "by_mode":
            pass
        elif value in ("", None) and key != "NUMERIC_PRECISION":
            value = None
        elif str(value).isdecimal() and int(value) > 0:
            value = int(value)
        else:
            raise ValueError(key)
        result[key] = value
    return result


def _check(issues):
    if issues:
        raise ValueError("\n".join(issue.format() for issue in issues[:10]))


def _resolve_x86_add(text):
    # x86_mov_add.knb overloads ADD for the instruction and its arithmetic helper.
    # The library keys graphs by name alone. Preserve the four-argument entry.
    if "ADD(" not in text and "ADD " not in text:
        return text
    definitions = re.findall(r"^\s*ADD\s*\(([^()]*)\)\s*=", text, re.MULTILINE)
    if sorted(len(split_top_level(args, ",")) for args in definitions) != [4, 5]:
        return text
    text = strip_line_comments(text)
    helper = "ADD_5"
    while re.search(rf"\b{helper}\b", text):
        helper += "_"

    def rename(match):
        if len(split_top_level(match[1], ",")) == 5:
            return helper + match[0][3:]
        return match[0]

    return re.sub(r"\bADD\s*\(([^()]*)\)", rename, text)


def instruction_constants():
    constants = {}
    lines = INSTRUCTION_CONSTANTS.read_text(encoding="utf-8-sig").splitlines()
    for number, line in enumerate(lines, 1):
        line = line.partition("#")[0].strip()
        if not line:
            continue
        match = re.fullmatch(r"([A-Za-z_]\w*)\s*=\s*([+-]?(?:0[xX][0-9a-fA-F]+|[0-9]+))", line)
        if not match or match[1] in constants or match[1] in {"True", "False", "Forall"}:
            raise ValueError(f"{INSTRUCTION_CONSTANTS}:{number}: {line}")
        name, value = match.groups()
        constants[name] = str(int(value, 16 if "x" in value.lower() else 10))
    return constants


def _expand(text, constants):
    def replace(match):
        name = match[0]
        if name not in constants:
            return name
        if re.match(r"\s*=(?!=)", text[match.end():]):
            raise ValueError(f"Cannot assign to constant {name}")
        value = constants[name]
        return f"({value})" if value.startswith("-") else value

    return re.sub(r'\b[A-Za-z_]\w*\b(?!\s*\()', replace, text)


def parse_graphs(text, constants=None):
    text = _BINARY.sub(r"_binary_\1", text)
    parsed = parse_beh_text(_resolve_x86_add(text.lstrip("\ufeff")))
    _check(parsed.issues)
    if not parsed.system.graphs:
        raise ValueError("EMPTY_MODEL")
    constants = instruction_constants() if constants is None else constants
    for graph in parsed.system.graphs.values():
        scope = {k: v for k, v in constants.items() if k not in graph.formal_parameters}
        pending = [graph]
        while pending:
            container = pending.pop()
            pending.extend(container.subgraphs)
            for branch in container.branches:
                for node in branch.nodes:
                    if node.actual_parameters:
                        node.actual_parameters = [_expand(arg, scope) for arg in node.actual_parameters]
    return parsed.system.graphs


def initial_condition(source, constants):
    path = source.with_suffix(".ini")
    if not path.is_file() or path.samefile(INSTRUCTION_CONSTANTS):
        return "True"
    text = path.read_text(encoding="utf-8-sig")
    text = re.sub(r"^[ \t]*#.*$", "", text, flags=re.MULTILINE)
    value, issues = parse_env_text(_expand(text, constants))
    _check(issues)
    return value


def parse_actions(text, path):
    text = _BINARY.sub(r"_binary_\1", text)
    actions, issues = parse_act_text(text)
    errors = {}
    for issue in issues:
        # Keep unsupported named definitions blocking only when used.
        match = re.search(r", action ([A-Za-z_]\w*)", issue.location or "")
        if not match:
            raise ValueError(f"{path}: {issue.format()}")
        errors[match[1]] = f"{path}: {issue.format()}"
    return actions, errors


def model_actions(source, shared=None):
    """Common instruction definitions take precedence over old exported copies."""
    if shared is None:
        shared = parse_actions(INSTRUCTION_ACTIONS.read_text(encoding="utf-8-sig"), INSTRUCTION_ACTIONS)
    actions, errors = (mapping.copy() for mapping in shared)
    local = Path(source).with_suffix(".act")
    if local.is_file() and local.resolve() != INSTRUCTION_ACTIONS.resolve():
        extra, invalid = parse_actions(local.read_text(encoding="utf-8-sig"), local)
        reserved = {key.partition("(")[0].strip() for key in actions} | errors.keys()
        actions.update((key, value) for key, value in extra.items()
                       if key.partition("(")[0].strip() not in reserved)
        errors.update((name, issue) for name, issue in invalid.items() if name not in reserved)
    return actions, errors


def interpreted_inputs(source, shared, config, constants):
    actions, errors = model_actions(source, shared)
    for key, (pre, label, post) in actions.items():
        params = key.partition("(")[2].rstrip(")").split(",")
        scope = constants.copy()
        for param in params:
            scope.pop(param.strip(), None)
        for index in re.findall(r"\bForall\s*\(\s*(\w+)\s*,", pre + " " + post):
            if index in scope:
                raise ValueError(f"{key}: Forall index conflicts with constant {index}")
        actions[key] = [_expand(pre, scope), label, _expand(post, scope)]
    config["START_ARGS"] = _BINARY.sub(r"_binary_\1", _expand(config["START_ARGS"], constants))
    condition = initial_condition(source, constants) if config["USE_LOCAL_INI"] else "True"
    return actions, errors, condition


def _check_action_references(graphs, errors):
    if not errors:
        return
    pending = list(graphs.values())
    while pending:
        container = pending.pop()
        pending.extend(container.subgraphs)
        for branch in container.branches:
            for node in branch.nodes:
                if node.node_type == NodeType.ACTION:
                    name = node.name.lstrip("!¬")
                    if name in errors:
                        raise ValueError(errors[name])


def _write(path, data):
    with path.open("x", encoding="utf-8") as stream:
        json.dump(data, stream, ensure_ascii=False, indent=2,
                  default=lambda obj: asdict(obj) if is_dataclass(obj) else str(obj))
        stream.write("\n")


class TraceFiles:
    """The engine tests IDs and publishes records by assignment. Keep only IDs in RAM."""
    def __init__(self, directory):
        self.directory = directory
        self.ids = set()

    def __contains__(self, key):
        return key in self.ids

    def __setitem__(self, key, record):
        path = self.directory / f"trace_{len(self.ids) + 1:06d}.json"
        _write(path, {"steps": compact_steps(record)})
        self.ids.add(key)


def action_runtime(config, actions, settings, condition, constants):
    if config["SEMANTICS"] == "GENERAL":
        return lib.InterpretedActionRuntime(actions, settings), lib.EnvironmentState(condition)
    from .bit_runtime import BitRuntime
    from .memory_map import DEFAULT_STACK_BYTES
    base = constants.get("X86_EFFECTIVE_ADDRESS_BASE")
    runtime = BitRuntime(actions, settings, int(base) if base is not None else None,
                         stack_bytes=int(constants.get("X86_STACK_BYTES", DEFAULT_STACK_BYTES)))
    return runtime, runtime.initial(condition)


def _bit_forward(graphs, actions, condition, config, settings, limits, trace_options, stop, directory, constants):
    from behaviour_modelling.session import Modelling

    mode = lib.AUTO_FULL_FORWARD_INTERPRETED
    runtime, initial = action_runtime(config, actions, settings, condition, constants)
    session = lib.Session(settings, limits.for_mode(mode), mode=mode, trace_options=trace_options)
    model = Modelling(behaviours=graphs, actions=actions, environment=lib.EnvironmentHolder(initial),
                      session=session, control=lib.Control(STOP=stop), traces=TraceFiles(directory))
    engine = lib.StructuralModellingEngine(model, initial)
    runtime.check = engine.check
    engine.runtime = runtime
    return engine.run_forward()


def generate(graphs, source, values, stop, shared=None, constants=None):
    config = options(values)
    source = Path(source).resolve()
    mode = lib.AUTO_FULL_FORWARD
    actions, condition = {}, "True"
    if config["INTERPRETED"]:
        mode = lib.AUTO_FULL_FORWARD_INTERPRETED
        constants = instruction_constants() if constants is None else constants
        actions, errors, condition = interpreted_inputs(source, shared, config, constants)
        _check_action_references(graphs, errors)

    settings = lib.ModellingSettings(**{k: config[k] for k in vars(lib.ModellingSettings())})
    settings.START_BEH = settings.START_BEH or None
    settings.START_ARGS = tuple(split_top_level(settings.START_ARGS, ",")) if settings.START_ARGS else ()
    limits = lib.ModellingLimits(**{k: config[k] for k in vars(lib.ModellingLimits())
                                    if config[k] != "by_mode"})
    trace_options = lib.TraceOptions(**{k: config[k] for k in vars(lib.TraceOptions())})
    root = source.parent / "traces"
    root.mkdir(parents=True, exist_ok=True)
    with _run_lock, TemporaryDirectory(dir=root, prefix=".run-") as staging:
        directory = Path(staging)
        if config["INTERPRETED"] and config["SEMANTICS"] == "BIT_VECTOR":
            try:
                summary = _bit_forward(graphs, actions, condition, config, settings, limits,
                                       trace_options, stop, directory, constants)
            except Exception as exc:
                diagnostic = getattr(exc, "diagnostic", None) or lib.Diagnostic("BIT_VECTOR_ERROR", str(exc))
                summary = lib.Summary(status="INPUT_ERROR", reason=diagnostic.code,
                                      error=diagnostic, incomplete=True)
        else:
            model = lib.modelling
            model.settings, model.limits, model.trace_options = settings, limits, trace_options
            model.control = lib.Control(STOP=stop)
            model.traces = TraceFiles(directory)
            try:
                summary = lib.unfoldBehAlg(graphs, actions, lib.EnvironmentState(condition), mode)
            finally:
                model.traces = {}
                model.behaviours = {}
                model.session = None
        if summary.error:
            raise ValueError(f"{summary.error.code}: {summary.error.message}")
        if summary.status not in ("COMPLETED", "CUTOFF", "STOPPED"):
            raise ValueError(f"{summary.status}: {summary.reason}")
        _write(directory / "summary.json", {**asdict(summary), "source": str(source),
                                            "mode": mode, "settings": config})
        if summary.status == "STOPPED" and not summary.emitted_traces:
            return summary, root
        directory = publish_run(source, directory, config["ACCUMULATE_RUNS"])
    return summary, directory
