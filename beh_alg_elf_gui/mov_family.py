"""Intel-syntax MOV family -> byte-indexed actions from MOV_FAMILY."""

import re

from .memory_map import GPRS
from .x86_kb_translator import memory_index, parse_operand, split_operands

SIZE = {"b": 1, "w": 2, "d": 4, "q": 8}
STRINGS = {"movs", "movsb", "movsw", "movsd", "movsq"}


def string_size(mn, operands):
    if mn not in STRINGS or re.search(r"[xyz]mm", operands, re.IGNORECASE):
        return None
    if mn != "movs":
        return SIZE[mn[-1]]
    for text in split_operands(operands):
        size = parse_operand(text).mem_bytes
        if size in SIZE.values():
            return size
    raise ValueError("Missing MOVS element width")


def translate_mov_family(mn, operands, addr):
    """Return a sequence without its outgoing RIP edge."""
    if not re.match(r"^(?:v?mov|v?pmov|kmov|bndmov|v?maskmov|vpmaskmov|vpcmov|tilemovrow)", mn):
        return None
    if mn in ("mov", "movabs") and not re.search(
        r"\b(?:cr\d|dr\d|[cdefgs]s)\b(?!:)", operands, re.IGNORECASE
    ):
        return None
    raw = split_operands(operands.lower())
    if mn == "vpcmov":
        arities = (4,)
    elif mn in ("tilemovrow", "vmaskmovps", "vmaskmovpd", "vpmaskmovd", "vpmaskmovq"):
        arities = (3,)
    elif mn in (
        "vmovss",
        "vmovsd",
        "vmovsh",
        "vmovhlps",
        "vmovlhps",
        "vmovlps",
        "vmovlpd",
        "vmovhps",
        "vmovhpd",
    ):
        arities = (2, 3)
    else:
        arities = (2,)
    if len(raw) not in arities:
        raise ValueError("Invalid MOV operands")
    mask = re.search(r"\{(k[1-7])\}", raw[0])
    zero = int("{z}" in raw[0])
    if mask:
        raw[0] = re.sub(r"\{(?:k[1-7]|z)\}", "", raw[0]).strip()
    ops = list(map(parse_operand, raw))
    dst, src = ops[0], ops[-1]
    store = dst.kind == "mem"
    if dst.kind not in ("reg", "mem"):
        raise ValueError("Missing destination")
    if zero and store:
        raise ValueError("Zero masking on a store")
    prefix = ""
    indices = []
    if sum(op.kind == "mem" for op in ops) > 1:
        raise ValueError("Multiple memory operands")
    for text, op in zip(raw, ops):
        if op.kind == "mem":
            prefix, index = memory_index(op, addr)
        elif op.kind == "reg":
            index = str(op.reg_index)
            if text.startswith("bnd"):
                index = f"X86_MPX_BND_BASE+{16 * int(text[-1])}"
        elif mn == "tilemovrow" and op.kind == "imm":
            index = str(int(op.imm, 0) & 15)
        else:
            raise ValueError("Unsupported MOV operand")
        indices.append(index)
    d, s = indices[0], indices[-1]
    a = indices[1] if len(indices) == 3 else d
    n = dst.bytes or dst.mem_bytes or src.bytes
    m = src.bytes or src.mem_bytes
    vec = mn.startswith("v")
    base = mn[1:] if vec else mn
    high = 64 if vec else 16
    mmx = any(re.fullmatch(r"mm[0-7]", x) for x in raw)
    if mmx:
        prefix += "mmx_enter."

    def emit(action):
        tag = f".mmxtag({d})" if re.fullmatch(r"mm[0-7]", raw[0]) else ""
        return prefix + action + tag

    def transfer(length, height, elem=1, bits=None, clear=0):
        if mask:
            bits, clear = mask[1].upper(), zero
        if bits:
            if store:
                if clear:
                    raise ValueError("Zero masking on a store")
                return emit(f"maskstore({length},{d},{s},{elem},{bits})")
            return emit(f"vselect({length},{height},{d},{s},{elem},{bits},{clear})")
        return emit(f"vcopy({length},{height},{d},{s})")

    if mn == "mov":
        for i, text in enumerate(raw):
            if re.fullmatch(r"(cr|dr)\d", text):
                kind, j = text[:2], text[2:]
                return emit(f"write{kind}({j},{s})" if i == 0 else f"read{kind}({d},{j})")
        if raw[0] in ("ss", "ds", "es", "fs", "gs"):
            return emit(f"loadseg({d},{s})")
        if raw[0] == "cs":
            raise ValueError("Cannot load CS using MOV")
        return emit(f"mov(2,{d},{s},0)" if store or n == 2 else f"movzx(2,{n},{d},{s},{int(n == 4)})")
    if mn in ("movzx", "movsx", "movsxd"):
        if mn == "movsxd":
            if raw[0] not in GPRS:
                raise ValueError("Invalid MOVSXD destination")
            m = m or min(n, 4)
            if m == n and n in (2, 4):
                return emit(f"mov({n},{d},{s},{int(n == 4)})")
        if raw[0] not in GPRS or m not in (1, 2, 4) or m >= n or (mn == "movsxd") != (m == 4):
            raise ValueError("Invalid extension widths")
        return emit(f"{mn[:5]}({m},{n},{d},{s},{int(n == 4)})")
    if mn in ("movbe", "movrs", "movnti", "movdiri"):
        n = src.bytes if store else dst.bytes
        if not n or (dst.mem_bytes or src.mem_bytes or n) != n:
            raise ValueError("Invalid transfer width")
        if mn in ("movdiri", "movnti") and (not store or n not in (4, 8)):
            raise ValueError("Invalid direct or non-temporal store")
        if mn == "movdiri":
            return emit(f"movdir({n},{d},{s})")
        if mn == "movbe" and (n not in (2, 4, 8) or not (store or src.kind == "mem")):
            raise ValueError("MOVBE requires one memory operand and 2, 4 or 8 bytes")
        action = "movbe" if mn == "movbe" else "mov"
        return emit(f"{action}({n},{d},{s},{int(not store and n == 4)})")
    if mn == "movdir64b":
        return emit(f"movdir(64,progidx(Q({d})),{s})")
    if mn == "bndmov":
        return transfer(16, 16)
    if mn == "tilemovrow":
        if not raw[0].startswith("zmm") or not raw[1].startswith("tmm"):
            raise ValueError("Invalid TILEMOVROW registers")
        row = s if src.kind == "imm" else f"extract(Mem({s}),3,0)"
        return emit(f"tilerow({d},{a},{row})")
    if mn == "vpcmov" and len(indices) == 4:
        return emit(f"vchoose({n},64,{','.join(indices)})")
    if re.fullmatch("kmov[bwdq]", mn):
        size = SIZE[mn[-1]]
        return transfer(size, size if store else 8)
    if base in ("movd", "movq", "movw", "movdq2q", "movq2dq"):
        size = {"movw": 2, "movd": 4}.get(base, 8)
        height = size if store else 8 if raw[0] in GPRS or raw[0].startswith("mm") else high
        return transfer(size, height, size)
    if base in ("movss", "movsd", "movsh", "movntss", "movntsd"):
        size = {"s": 4, "d": 8, "h": 2}[base[-1]]
        if store or src.kind == "mem":
            return transfer(size, size if store else high, size)
        if mask:
            return emit(f"vscalar({size},{d},{s},{a},{mask[1].upper()},{zero})")
        return emit(f"vjoin({size},{high},{d},{s},{a}+{size})")
    if base in ("movhps", "movhpd", "movlps", "movlpd", "movhlps", "movlhps"):
        if store:
            return emit(f"mov(8,{d},{s}+{8 if base[3] == 'h' else 0},0)")
        if base == "movhlps":
            lo, hi = s + "+8", a + "+8"
        elif base[3] == "h" or base == "movlhps":
            lo, hi = a, s
        else:
            lo, hi = s, a + "+8"
        return emit(f"vjoin(8,{high},{d},{lo},{hi})")
    if base in ("movddup", "movsldup", "movshdup"):
        args = f"{n},{high},{d},{s},{8 if base == 'movddup' else 4},{int(base == 'movshdup')}"
        if mask:
            return emit(f"vdup_mask({args},{mask[1].upper()},{zero})")
        return emit(f"vdup({args})")
    if base in ("maskmovq", "maskmovdqu"):
        return emit(f"maskstore({n},progidx(RDI),{d},1,signmask({s},{n},1))")
    if mn in ("vmaskmovps", "vmaskmovpd", "vpmaskmovd", "vpmaskmovq"):
        size = 8 if mn.endswith(("pd", "q")) else 4
        return transfer(n, high, size, f"signmask({a},{n},{size})", int(not store))
    if base in ("movmskps", "movmskpd", "pmovmskb") or re.fullmatch("pmov[bwdq]2m", base):
        size = {"movmskps": 4, "movmskpd": 8, "pmovmskb": 1}.get(base) or SIZE[base[4]]
        return emit(f"packmask({m},{size},{d},{s})")
    if re.fullmatch("pmovm2[bwdq]", base):
        return emit(f"expandmask({n},{high},{d},{SIZE[base[-1]]},Q({s}))")
    conv = re.fullmatch(r"pmov(sx|zx|us|s)?([bwdq])([bwdq])", base)
    if conv:
        x, y = SIZE[conv[2]], SIZE[conv[3]]
        action = {"sx": "widen_s", "zx": "widen_u", None: "narrow", "s": "narrow_s", "us": "narrow_u"}[
            conv[1]
        ]
        if x == y or (x < y) != action.startswith("widen") or not (n if x < y else m):
            raise ValueError("Invalid packed conversion")
        count = n // y if x < y else m // x
        if mask:
            args = f"{x},{y},{count},{count * y if store else high},{d},{s}"
            return emit(f"vconvert_mask({args},X86_MOV_{action.upper()},{mask[1].upper()},{zero})")
        return emit(f"{action}({x},{y},{count},{count * y if store else high},{d},{s})")
    if re.fullmatch(r"mov(?:[au]p[sd]|dq[au](?:8|16|32|64)?|nt(?:q|dq|ps|pd|dqa)|rs[bwdq])", base):
        size = re.search(r"(8|16|32|64)$", base)
        elem = (
            int(size[1]) // 8
            if size
            else SIZE[base[-1]]
            if base.startswith("movrs")
            else 8
            if base.endswith("pd")
            else 4
        )
        return transfer(n, n if store else high, elem)
    return None
