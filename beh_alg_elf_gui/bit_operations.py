"""Use the library's fixed-width signatures and arithmetic, and Z3 for open terms."""

from dataclasses import dataclass

import z3

from .algebra import SIGNATURES, compute, result_width


@dataclass
class Operand:
    width: int
    value: object


def number(x):
    if z3.is_bv(x):
        x = z3.simplify(x)
        if z3.is_bv_value(x):
            return x.as_long()
    if type(x) is int:
        return x
    raise ValueError(f"Expected a concrete integer, got {x}")


def vector(x, width):
    if width <= 0:
        raise ValueError(f"Invalid bit width {width}")
    if z3.is_bv(x):
        return x
    return z3.BitVecVal(number(x), width)


def resize(x, width, signed=False):
    if not z3.is_bv(x):
        return vector(x, width)
    if x.size() > width:
        return z3.Extract(width - 1, 0, x)
    return (z3.SignExt if signed else z3.ZeroExt)(width - x.size(), x)


def truth(x):
    if z3.is_bool(x):
        return x
    return z3.BoolVal(x) if isinstance(x, bool) else x != 0


def operation(op, args):
    sig = SIGNATURES[op]
    if len(sig) != len(args):
        raise ValueError(f"{op} expects {len(sig)} arguments")
    n = next((x.size() for k, x in zip(sig, args) if k == "V" and z3.is_bv(x)), 64)
    operands = []
    for k, x in zip(sig, args):
        if k == "N" or k == "K" and type(x) is int:
            x = number(x)
            if x < 0:
                raise ValueError(f"{op}: negative parameter")
            operands.append(Operand(-1, x))
        elif k == "P":
            operands.append(Operand(0, truth(x)))
        else:
            x = z3.simplify(vector(x, 1 if k == "B" else n))
            operands.append(Operand(x.size(), x))
    width = result_width(op, operands)
    values = [a.value for a in operands]
    if op == "ite":
        return z3.simplify(z3.If(*values))
    if all(type(v) is int or z3.is_bv_value(v) for v in values):
        result = compute(op, n, width, *map(number, values))
        return z3.BitVecVal(result, width) if width else z3.BoolVal(result)
    return z3.simplify(symbolic(op, n, width, *values))


def symbolic(op, n, w, x, y=None, z=None, u=None):
    """Encode the same operations over arbitrary-width symbolic words."""
    bit = lambda i: z3.Extract(i, i, x)
    flag = lambda p: z3.If(p, z3.BitVecVal(1, 1), z3.BitVecVal(0, 1))
    if op in ("shl", "lshr", "ashr", "rol", "ror"):
        if type(y) is int:
            y = y % n if op in ("rol", "ror") else min(y, n)
        elif y.size() > n:
            y = z3.URem(y, n) if op in ("rol", "ror") else z3.If(z3.UGE(y, n), n, y)
        y = resize(y, n)
    if op.endswith(("_full", "_sat", "_overflow", "_underflow")) and op[1:4] in ("add", "sub", "mul"):
        signed = op.startswith("s")
        size = 2 * n if op[1:4] == "mul" else n + 1
        a, b = resize(x, size, signed), resize(y, size, signed)
        v = {"add": a + b, "sub": a - b, "mul": a * b}[op[1:4]]
        if op.endswith("_full"):
            return v
        if not signed:
            if op.endswith("_sat"):
                return z3.If(z3.Extract(n, n, v) == 1, 0 if "sub" in op else -1, resize(v, n))
            return z3.Extract(size - 1, n, v) != 0
        if op.endswith("_sat"):
            limit = 1 << (n - 1)
            return z3.If(v < -limit, -limit, z3.If(v >= limit, limit - 1, resize(v, n)))
        return resize(resize(v, n), size, True) != v
    match op:
        case "not":
            return ~x
        case "neg":
            return -x
        case "inc":
            return x + 1
        case "dec":
            return x - 1
        case "abs":
            return z3.If(x < 0, -x, x)
        case "reverse":
            return z3.Concat(*(bit(i) for i in range(n))) if n > 1 else x
        case "byteswap":
            return z3.Concat(*(z3.Extract(i + 7, i, x) for i in range(0, n, 8))) if n > 8 else x
        case "and":
            return x & y
        case "or":
            return x | y
        case "xor":
            return x ^ y
        case "nand":
            return ~(x & y)
        case "nor":
            return ~(x | y)
        case "xnor":
            return ~(x ^ y)
        case "add":
            return x + y
        case "sub":
            return x - y
        case "adc":
            return x + y + resize(z, n)
        case "sbb":
            return x - y - resize(z, n)
        case "mul":
            return x * y
        case "udiv":
            return z3.UDiv(x, y)
        case "urem":
            return z3.URem(x, y)
        case "sdiv":
            return x / y
        case "srem":
            return z3.SRem(x, y)
        case "smod":
            return x % y
        case "umin":
            return z3.If(z3.ULT(x, y), x, y)
        case "umax":
            return z3.If(z3.UGT(x, y), x, y)
        case "smin":
            return z3.If(x < y, x, y)
        case "smax":
            return z3.If(x > y, x, y)
        case "shl":
            return x << y
        case "lshr":
            return z3.LShR(x, y)
        case "ashr":
            return x >> y
        case "rol":
            return z3.RotateLeft(x, y)
        case "ror":
            return z3.RotateRight(x, y)
        case "concat":
            return z3.Concat(x, y)
        case "extract":
            return z3.Extract(y, z, x)
        case "getbit":
            return bit(y)
        case "setbit":
            return (x & ~(1 << y)) | (resize(z, n) << y)
        case "replace":
            return (x & ~(((1 << (y - z + 1)) - 1) << z)) | (resize(u, n) << z)
        case "repeat":
            return z3.RepeatBitVec(y, x)
        case "zext" | "trunc" | "sext":
            return resize(x, w, op == "sext")
        case "popcount" | "hamming" | "parity" | "reduce_xor":
            if op == "hamming":
                x = x ^ y
            return sum(resize(bit(i), w) for i in range(n))
        case "clz" | "ctz" | "clo" | "cto":
            result = z3.BitVecVal(n, w)
            for i in range(n - 1, -1, -1):
                result = z3.If(bit(i if op[1] == "t" else n - 1 - i) == int(op[-1] == "z"), i, result)
            return result
        case "reduce_and":
            return flag(x == -1)
        case "reduce_or":
            return flag(x != 0)
        case "eq":
            return x == y
        case "neq":
            return x != y
        case "ult":
            return z3.ULT(x, y)
        case "ule":
            return z3.ULE(x, y)
        case "ugt":
            return z3.UGT(x, y)
        case "uge":
            return z3.UGE(x, y)
        case "slt":
            return x < y
        case "sle":
            return x <= y
        case "sgt":
            return x > y
        case "sge":
            return x >= y
        case "is_zero" | "division_by_zero":
            return x == 0
        case "is_nonzero":
            return x != 0
        case "is_all_ones":
            return x == -1
        case "is_negative":
            return x < 0
        case "is_positive":
            return x > 0
        case "is_even":
            return bit(0) == 0
        case "is_odd":
            return bit(0) == 1
        case "is_one_hot" | "is_power_of_two":
            return z3.And(x != 0, x & (x - 1) == 0)
        case "bit_is_set":
            return bit(y) == 1
        case "bit_is_clear":
            return bit(y) == 0
        case "is_aligned":
            return z3.BoolVal(True) if y == 1 else (x == 0 if y >= 1 << n else z3.URem(x, y) == 0)
        case "mask_all":
            return x & y == y
        case "mask_any":
            return x & y != 0
        case "mask_none":
            return x & y == 0
        case "masked_equal":
            return (x ^ y) & z == 0
        case "sdiv_overflow":
            return z3.And(x == 1 << (n - 1), y == -1)
        case "neg_overflow":
            return x == 1 << (n - 1)
    raise ValueError(op)
