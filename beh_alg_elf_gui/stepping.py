"""Live, single-path execution over parsed behaviour graphs."""
from __future__ import annotations

from dataclasses import dataclass, replace
from pathlib import Path
import re

from .simulation import action_runtime, instruction_constants, interpreted_inputs, lib, options, split_top_level
from behaviour_modelling.behavior_system import NodeType


@dataclass(frozen=True)
class Frame:
    name: str
    scope: dict
    container: object
    nodes: tuple = ()
    index: int = 0
    caller: Frame | None = None

    @property
    def entry(self):
        return not self.nodes and hasattr(self.container, "graph_id")

    def advance(self):
        if self.index + 1 == len(self.nodes):
            return self.caller
        return replace(self, index=self.index + 1)


class StepSession:
    def __init__(self, graphs, source, values, shared=None, constants=None):
        config = options(values)
        source = Path(source)
        constants = instruction_constants() if constants is None else constants
        actions, self.errors, condition = interpreted_inputs(source, shared, config, constants)
        self.defined = {key.partition("(")[0].strip() for key in actions}
        settings = lib.ModellingSettings(**{k: config[k] for k in vars(lib.ModellingSettings())})
        self.runtime, self.environment = action_runtime(config, actions, settings, condition, constants)
        self.graphs = graphs
        args = split_top_level(config["START_ARGS"], ",") if config["START_ARGS"] else ()
        self.frame = self.enter(config["START_BEH"] or next(iter(graphs)), args, None)
        self.history = []
        self.blocked = ""
        self.last = ""
        self.breakpoints = set()
        self.instructions = {n for n in graphs if re.fullmatch(r"B[0-9a-fA-F]+", n)}
        if not self.instructions:
            self.instructions = set(graphs)

    def enter(self, name, args, caller):
        if name not in self.graphs:
            raise ValueError(f"Unknown behaviour {name}")
        graph = self.graphs[name]
        if graph.has_parallel_composition:
            raise ValueError(f"{name}: parallel composition (||)")
        if len(args) != len(graph.formal_parameters):
            raise ValueError(f"{name}: expected {len(graph.formal_parameters)} arguments, got {len(args)}")
        scope = dict(zip(graph.formal_parameters, args))
        return Frame(name, scope, graph, caller=caller)

    @property
    def at_breakpoint(self):
        return bool(self.frame and self.frame.entry and self.frame.name in self.breakpoints)

    @property
    def at_instruction(self):
        return bool(self.frame and self.frame.entry and self.frame.name in self.instructions)

    def choices(self):
        if not self.frame or self.blocked:
            return []
        if self.frame.nodes:
            return [self.frame.nodes[self.frame.index]]
        return [b.nodes[0] for b in self.frame.container.branches]

    def call(self, node):
        args = self.runtime.resolve_parameters(node.actual_parameters, self.frame.scope)
        return node.name + ("(" + ",".join(args) + ")" if args else "")

    def back(self):
        if self.history:
            self.frame, self.environment, self.last = self.history.pop()
            self.blocked = ""

    def step(self, branch=0):
        if not self.frame or self.blocked:
            return False
        old = self.frame, self.environment, self.last
        try:
            action = self.choices()[branch].node_type == NodeType.ACTION
            self._advance(branch)
        except Exception as exc:
            self.frame, self.environment, self.last = old
            # Back must allow another branch even when the first action failed.
            if not self.history or len(self.choices()) > 1:
                self.history.append(old)
            self.blocked = str(exc) or type(exc).__name__
            return False
        self.history.append(old)
        return action

    def _advance(self, branch):
        frame = self.frame
        if not frame.nodes:
            frame = replace(frame, nodes=tuple(frame.container.branches[branch].nodes))
        node = frame.nodes[frame.index]
        if node.node_type == NodeType.ACTION:
            call = self.call(node)
            name = node.name.lstrip("!¬")
            if name in self.errors:
                raise ValueError(self.errors[name])
            if name in self.defined:
                result = self.runtime.execute(self.environment, call)
                if result.status != lib.SAT:
                    raise ValueError(f"{call} • {result.status} {result.diagnostic or ''}")
                self.environment = result.environment_after
                self.last = call
            else:
                self.last = call + " (∅)"
            frame = frame.advance()
            if not frame:
                self.frame = None
                return
            node = frame.nodes[frame.index]
        if node.node_type == NodeType.DELTA:
            frame = None
        elif node.node_type == NodeType.BEHAVIOR:
            args = self.runtime.resolve_parameters(node.actual_parameters, frame.scope)
            frame = self.enter(node.name, args, frame.advance())
        elif node.node_type == NodeType.SUBGRAPH:
            sub = next(s for s in frame.container.subgraphs if s.subgraph_id == node.target_container_id)
            frame = Frame(frame.name, frame.scope, sub, caller=frame.advance())
        self.frame = frame
