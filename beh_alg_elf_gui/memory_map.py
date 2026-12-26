"""x86-64 byte indices and lengths from X86_64_Mem_MOV_UA, Appendix A."""

PROGRAM_BASE = 0x10000
DEFAULT_STACK_TOP = 0x7FFFFFFFF000
DEFAULT_STACK_BYTES = 8 * 1024 * 1024
X86_IMMEDIATE_BASE, X86_EFFECTIVE_ADDRESS_BASE, X86_TEMP_VALUE_BASE = 0x3480, 0x3488, 0x3490

# Aliases share the low bytes of each 64-byte Mem slot.
REGISTERS: dict[str, tuple[int, int]] = {}
for slot, names in enumerate((
    "al ax eax rax", "bl bx ebx rbx", "cl cx ecx rcx", "dl dx edx rdx",
    "sil si esi rsi", "dil di edi rdi", "bpl bp ebp rbp", "spl sp esp rsp",
    *(f"r{i}b r{i}w r{i}d r{i}" for i in range(8, 32)),
)):
    base = 1 + slot * 64 if slot < 16 else 0x3080 + (slot - 16) * 64
    for name, width in zip(names.split(), (1, 2, 4, 8)):
        REGISTERS[name] = (base, width)
    if slot < 4:
        REGISTERS[names[0] + "h"] = (2 + slot * 64, 1)

GPRS = REGISTERS.copy()
X86_MPX_BND_BASE = 0x34A0
for i in range(4):
    REGISTERS[f"bnd{i}"] = (X86_MPX_BND_BASE + 16*i, 16)
REGISTERS.update({
    "rip": (0x408, 8), "eip": (0x408, 4), "ip": (0x408, 2),
    "rflags": (0x410, 8), "eflags": (0x410, 4), "flags": (0x410, 2),
    "gdtr": (0x480, 10), "idtr": (0x490, 10), "ldtr": (0x4a0, 16), "tr": (0x4b0, 16),
    "cr8": (0x4f8, 8), "mxcsr": (0x540, 4), "xcr0": (0x548, 8),
    "efer": (0x550, 8), "ia32_efer": (0x550, 8),
    "fcw": (0x600, 2), "fsw": (0x602, 2), "ftw": (0x604, 2), "fop": (0x606, 2),
    "fip": (0x608, 8), "fdp": (0x610, 8), "fcs": (0x618, 2), "fds": (0x61a, 2),
    "tilecfg": (0x1040, 64),
})
for i, segment in enumerate(("cs", "ss", "ds", "es", "fs", "gs")):
    REGISTERS[segment] = (0x420 + 16*i, 2)
    REGISTERS[segment + ".base"] = (0x428 + 16*i, 8)
for i in (0, 2, 3, 4):
    REGISTERS[f"cr{i}"] = (0x4c0 + 8*i, 8)
for i in (0, 1, 2, 3, 6, 7):
    REGISTERS[f"dr{i}"] = (0x500 + 8*i, 8)
for i in range(8):
    REGISTERS[f"x87.r{i}"] = (0x580 + 16*i, 10)
    REGISTERS[f"mm{i}"] = (0x580 + 16*i, 8)
    REGISTERS[f"k{i}"] = (0x1000 + 8*i, 8)
    REGISTERS[f"tmm{i}"] = (0x1080 + 1024*i, 1024)
for i in range(32):
    for kind, width in (("xmm", 16), ("ymm", 32), ("zmm", 64)):
        REGISTERS[f"{kind}{i}"] = (0x800 + 64*i, width)


def x87_slot(index: int, top: int) -> tuple[int, int]:
    return REGISTERS[f"x87.r{(top + index) % 8}"]
