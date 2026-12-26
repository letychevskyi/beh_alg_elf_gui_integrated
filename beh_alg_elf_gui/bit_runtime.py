"""Bit-vector action adapter for the library's DFS and the step debugger."""

import operator
import re
from dataclasses import replace

import z3

from .algebra import (
    _find_assignment_equal,
    analyse,
    assignment_target,
    call_parts,
    expression,
    lib,
    parse,
)
from .bit_operations import SIGNATURES, number, operation, resize, truth
from .memory_map import DEFAULT_STACK_BYTES, PROGRAM_BASE, REGISTERS
from .mov_expressions import mov_expression

BINARY = re.compile(r"\b0b([01w]+)\b")
OPS = {
    "+": operator.add,
    "-": operator.sub,
    "*": operator.mul,
    "/": operator.floordiv,
    "==": operator.eq,
    "!=": operator.ne,
    "<": operator.lt,
    ">": operator.gt,
    "<=": operator.le,
    ">=": operator.ge,
}
REGISTER_NAMES = {name.upper(): layout for name, layout in REGISTERS.items()}


def destinations(key, value):
    """Expand named register writes and normalize physical cells to bytes."""
    if key in REGISTER_NAMES:
        base, size = REGISTER_NAMES[key]
        word = resize(value, 8 * size)
        for i in range(size):
            yield f"Mem({base + i})", z3.simplify(z3.Extract(8 * i + 7, 8 * i, word))
        return
    if key.startswith("Mem("):
        if z3.is_bool(value) or type(value) is bool:
            value = z3.If(value, z3.BitVecVal(1, 8), z3.BitVecVal(0, 8))
        value = resize(value, 8)
    yield key, z3.simplify(value) if z3.is_expr(value) else value


def tree(text):
    return expression(BINARY.sub(r"_binary_\1", text.replace("¬", "!")), True)


def display(value):
    if not z3.is_expr(value):
        return str(value)
    value = z3.simplify(value)
    if z3.is_bv_value(value):
        return str(value.as_long())
    if z3.is_true(value) or z3.is_false(value):
        return str(value)
    return value.sexpr()


def scopes(header, scope, evaluate, check):
    if not header:
        yield scope
        return
    name, lo, hi = header
    for index in range(number(evaluate(lo, scope)), number(evaluate(hi, scope)) + 1):
        check()
        yield {**scope, name: index}


class Expressions:
    def __init__(self, cells, check, address_base=None):
        self.cells = cells
        self.check = check
        self.address_base = address_base
        self.constraints = []

    def target(self, node, scope):
        if node[0] == "atom":
            return node[1]
        if node[0] != "call" or node[1] in SIGNATURES:
            raise ValueError(f"Invalid destination {node}")
        indices = [str(number(self.eval(arg, scope))) for arg in node[2]]
        return f"{node[1]}({','.join(indices)})"

    def read(self, key):
        if key in self.cells:
            return self.cells[key]
        if key == "P" and self.address_base is not None:
            return resize(self.word(self.address_base), 65) + PROGRAM_BASE
        if key in REGISTER_NAMES:
            return self.word(*REGISTER_NAMES[key])
        if key.startswith("Mem("):
            return z3.BitVecVal(0, 8)
        return z3.BitVec("initial_" + key, 64)

    def word(self, base, size=8):
        if size == 1:
            return self.read(f"Mem({base})")
        return z3.simplify(z3.Concat(*(self.read(f"Mem({base + i})") for i in reversed(range(size)))))

    def eval(self, node, scope):
        op, name, *rest = node
        if op == "atom":
            if name in scope:
                return scope[name]
            if name in ("True", "False"):
                return name == "True"
            if name.isdecimal():
                return int(name)
            if name.lower().startswith("0x"):
                return z3.BitVecVal(int(name, 16), 4 * (len(name) - 2))
            if name.startswith("_binary_"):
                bits = name[8:]
                if "w" not in bits:
                    return z3.BitVecVal(int(bits, 2), len(bits))
                parts = [
                    z3.FreshConst(z3.BitVecSort(1), "w") if b == "w" else z3.BitVecVal(int(b), 1)
                    for b in bits
                ]
                return z3.Concat(*parts) if len(parts) > 1 else parts[0]
            return self.read(name)
        if op == "forall":
            return z3.And(
                *[truth(self.eval(node[4], s)) for s in scopes(node[1:4], scope, self.eval, self.check)]
            )
        if op == "call":
            if name == "Mem":
                return self.read(self.target(node, scope))
            if name == "ite" and len(node[2]) == 3:
                condition, yes, no = node[2]
                test = z3.simplify(z3.BoolVal(True) & truth(self.eval(condition, scope)))
                if z3.is_true(test) or z3.is_false(test):
                    return self.eval(yes if z3.is_true(test) else no, scope)
                args = [test]
                for guard, branch in ((test, yes), (z3.Not(test), no)):
                    start = len(self.constraints)
                    args.append(self.eval(branch, scope))
                    self.constraints[start:] = [z3.Implies(guard, c) for c in self.constraints[start:]]
                return operation(name, args)
            args = [self.eval(a, scope) for a in node[2]]
            if name == "bitwidth" and len(args) == 1:
                return args[0].size() if z3.is_bv(args[0]) else 64
            if name == "Q" and len(args) == 1:
                return self.word(number(args[0]))
            if name not in SIGNATURES:
                result = mov_expression(self, name, args)
                if result is not None:
                    return result
                return self.read(self.target(node, scope))
            if name in ("udiv", "urem", "sdiv", "srem", "smod") and len(args) == 2:
                self.constraints.append(args[1] != 0)
            return operation(name, args)
        a = self.eval(name, scope)
        if op in ("&&", "||"):
            test = z3.simplify(z3.And(truth(a)))
            if op == "&&" and z3.is_false(test) or op == "||" and z3.is_true(test):
                return test
        if op == "!":
            return z3.Not(truth(a))
        if not rest:
            return -a if op == "-" else a
        b = self.eval(rest[0], scope)
        if op in ("&&", "||"):
            return (z3.And if op == "&&" else z3.Or)(truth(a), truth(b))
        if z3.is_bool(a) or z3.is_bool(b):
            a, b = truth(a), truth(b)
        elif z3.is_bv(a) or z3.is_bv(b):
            width = max(v.size() if z3.is_bv(v) else max(1, v.bit_length()) for v in (a, b))
            a, b = resize(a, width), resize(b, width)
            if op in ("<", "<=", ">", ">=", "/"):
                return {"<": z3.ULT, "<=": z3.ULE, ">": z3.UGT, ">=": z3.UGE, "/": z3.UDiv}[op](a, b)
        return OPS[op](a, b)


class Snapshot(lib.EnvironmentState):
    """Keep typed expressions with the immutable snapshot, outside its JSON fields."""

    def __init__(self, cells, path, original=None, changes=None, stack=None):
        self.cells = cells
        self.stack = stack
        self.path = path
        self.mem_changes = changes or {}
        facts = [f"({key}=={display(value)})" for key, value in sorted(cells.items())]
        if not z3.is_true(path):
            facts.append(display(path))
        super().__init__(original or "&&".join(facts) or "True")


class BitRuntime(lib.NeutralActionRuntime):
    def __init__(
        self, actions, settings, address_base=None, check=lambda: None, stack_bytes=DEFAULT_STACK_BYTES
    ):
        self.settings, self.check = settings, check
        self.stack_bytes = stack_bytes
        self.address_base = address_base
        self.definitions = {}
        self.state_ids = {}
        for key, (pre, _, post) in actions.items():
            name, params = call_parts(key)
            if name in self.definitions or len(set(params)) != len(params):
                raise ValueError(f"Ambiguous action {key}")
            self.definitions[name] = params, pre, post

    def initial(self, text):
        cells = {}
        ev = Expressions(cells, self.check, self.address_base)

        def load(node, scope):
            if node[0] == "&&":
                load(node[1], scope)
                load(node[2], scope)
            elif node[0] == "forall":
                for s in scopes(node[1:4], scope, ev.eval, self.check):
                    load(node[4], s)
            elif node[0] == "==" and (
                node[1][0] == "atom" and node[1][1].isidentifier() or node[1][:2] == ("call", "Mem")
            ):
                key = ev.target(node[1], scope)
                value = ev.eval(node[2], scope)
                for dest, part in destinations(key, value):
                    if dest not in cells:
                        cells[dest] = part
                    else:
                        ev.constraints.append(ev.read(dest) == part)
            else:
                ev.constraints.append(truth(ev.eval(node, scope)))

        load(tree(text), {})
        return Snapshot(cells, z3.simplify(z3.And(*ev.constraints)), text)

    def inspect_state(self, snapshot):
        # The general visited-state checker can safely compare exact typed identities.
        key = (
            snapshot.stack,
            tuple(sorted((k, v.sexpr() if z3.is_expr(v) else str(v)) for k, v in snapshot.cells.items())),
            snapshot.path.sexpr(),
        )
        index = self.state_ids.setdefault(key, len(self.state_ids))
        return analyse(parse(f"snapshot_id=={index}"), self.check)

    def status(self, formula):
        self.check()
        if z3.is_true(formula):
            return lib.SAT
        if z3.is_false(formula):
            return lib.UNSAT
        solver = z3.Solver()
        if self.settings.SOLVER_TIMEOUT_MS:
            solver.set(timeout=self.settings.SOLVER_TIMEOUT_MS)
        solver.add(formula)
        status = solver.check()
        self.check()
        if status == z3.unknown:
            raise ValueError(solver.reason_unknown())
        return lib.SAT if status == z3.sat else lib.UNSAT

    def execute(self, old, call, source=None):
        negated = call.startswith(("!", "¬"))
        name, args = call_parts(call[1:] if negated else call)
        if name not in self.definitions:
            raise ValueError(f"Missing action {name}")
        params, pre, post = self.definitions[name]
        if len(params) != len(args):
            raise ValueError(f"Wrong arity: {call}")
        result = lib.ActionExecutionResult(
            lib.SAT, old, old, source or call, call, "BIT_VECTOR", params, tuple(zip(params, args))
        )
        ev = Expressions(old.cells, self.check, self.address_base)
        scope = {p: ev.eval(tree(a), {}) for p, a in zip(params, args)}
        guard = truth(ev.eval(tree(pre), scope))
        path = z3.simplify(z3.And(old.path, z3.Not(guard) if negated else guard, *ev.constraints))
        if self.status(path) == lib.UNSAT:
            return replace(result, status=lib.UNSAT)
        writes = {}
        conditions = []
        if not negated:
            for item in post.strip().rstrip(";").split(";"):
                if not item.strip():
                    continue
                pos = _find_assignment_equal(item)
                if pos < 0:
                    conditions.append(tree(item))
                    continue
                header, target = assignment_target(item[:pos].strip())
                rhs = tree(item[pos + 1 :])
                for s in scopes(header, scope, ev.eval, self.check):
                    key = ev.target(target, s)
                    if key in writes or key in scope:
                        raise ValueError(f"Invalid or duplicate target {key}")
                    value = ev.eval(rhs, s)
                    for dest, part in destinations(key, value):
                        if dest in writes:
                            raise ValueError(f"Duplicate target {dest}")
                        writes[dest] = part
        changes = {}
        for key, value in writes.items():
            if not key.startswith("Mem("):
                continue
            if value.eq(ev.read(key)):
                continue
            changes[key] = value.as_long() if z3.is_bv_value(value) else display(value)
        ev.cells = old.cells | writes
        extra = [truth(ev.eval(q, scope)) for q in conditions]
        if extra or ev.constraints:
            path = z3.simplify(z3.And(path, *extra, *ev.constraints))
            if self.status(path) == lib.UNSAT:
                return replace(result, status=lib.UNSAT)
        stack = old.stack
        if name == "stackInit" and not negated:
            top = number(ev.read("RSP"))
            if not 0 < self.stack_bytes <= top:
                raise ValueError(f"Invalid stack size {self.stack_bytes} at RSP={top:#x}")
            # Mem indices include the program offset. A range reserves no dense byte array.
            stack = range(PROGRAM_BASE + top - self.stack_bytes, PROGRAM_BASE + top)
        return replace(result, environment_after=Snapshot(ev.cells, path, changes=changes, stack=stack))
