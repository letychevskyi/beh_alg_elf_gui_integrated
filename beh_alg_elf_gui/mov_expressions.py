"""MOV_FAMILY formula helpers. Reads always use the pre-action snapshot."""

import z3

from .bit_operations import number, resize
from .memory_map import PROGRAM_BASE, REGISTERS, x87_slot


def mov_expression(ev, name, args):
    if name == "rdle":
        base, size = map(number, args)
        if size not in (1, 2, 4, 8):
            raise ValueError("Invalid scalar width")
        return ev.word(base, size)
    if name == "byteat":
        value, index = args
        lo = 8 * number(index)
        return z3.Extract(lo + 7, lo, value)
    if name == "progidx":
        return PROGRAM_BASE + number(args[0])
    if name in ("nextidx", "decidx"):
        value, width = args[0], number(args[-1])
        if width in (16, 32, 64):
            width //= 8
        if width not in (2, 4, 8):
            raise ValueError("Invalid address width")
        if name == "decidx":
            updated = value - 1
        else:
            step = number(args[1])
            df = z3.Extract(10, 10, ev.read("RFLAGS"))
            updated = z3.If(df == 1, value - step, value + step)
        return resize(resize(updated, 8 * width), 64)
    if name == "stidx":
        top = number(z3.Extract(13, 11, ev.read("FSW")))
        return x87_slot(number(args[0]), top)[0]
    if name in ("cridx", "dridx"):
        return REGISTERS[name[:2] + str(number(args[0]))][0]
    if name == "dupidx":
        i, size, half = map(number, args)
        return i // (2 * size) * 2 * size + half * size + i % size
    if name == "signmask":
        base, length, size = map(number, args)
        if not 0 < size <= length <= 64 or length % size:
            raise ValueError("Invalid sign mask dimensions")
        bits = [z3.Extract(7, 7, ev.word(base + i, 1)) for i in range(length - 1, -1, -size)]
        return resize(z3.Concat(*bits) if len(bits) > 1 else bits[0], 64)
    if name in ("masklen", "maskidx"):
        length, size, mask = map(number, args[:3])
        if not 0 < size <= length <= 64:
            raise ValueError("Invalid mask dimensions")
        active = [i for i in range(length) if mask >> (i // size) & 1]
        return len(active) if name == "masklen" else active[number(args[3])]
    if name == "laneval":
        base, m, n, i, mode = map(number, args)
        x = ev.word(base + (i // n) * m, m)
        if mode in (4, 5):
            x = mov_expression(ev, "satlane", [x, n, int(mode == 4)])
        else:
            x = resize(x, 8 * n, signed=mode == 1)
        return mov_expression(ev, "byteat", [x, i % n])
    if name == "satlane":
        x, size, signed = args
        bits = number(size) * 8
        if number(signed):
            limit = 1 << (bits - 1)
            x = z3.If(x < -limit, -limit, z3.If(x > limit - 1, limit - 1, x))
        else:
            limit = (1 << bits) - 1
            x = z3.If(z3.UGT(x, limit), limit, x)
        return resize(x, bits)
    if name == "tilevalid":
        t, row, col = map(number, args)
        idx = (t - REGISTERS["tmm0"][0]) // 1024
        cfg = REGISTERS["tilecfg"][0]
        return z3.And(
            z3.UGT(ev.word(cfg + 48 + idx, 1), row), z3.UGT(ev.word(cfg + 16 + 2 * idx, 2), col)
        )
    return None
