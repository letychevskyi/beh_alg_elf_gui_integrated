import json
import unittest
from pathlib import Path
from tempfile import TemporaryDirectory

from beh_alg_elf_gui.memory_map import REGISTERS, x87_slot
from beh_alg_elf_gui.translator import (
    TranslateAlgebraBehaviour, analyse_behaviour_algebra_file, translate_disassembly_text,
)


def rhs(instruction):
    text = translate_disassembly_text(f"401000: {instruction}\n401002: nop\n")
    return text.splitlines()[0].removeprefix("B401000 = ").removesuffix(",")


class TranslationTests(unittest.TestCase):
    def test_equations_and_entry(self):
        source = """; Process start entry_point = 0x401000
; Synthetic stack_top = 0x7fff0000
401000: 90 nop
401001: eb 01 jmp 401004
401004: c3 ret
"""
        self.assertEqual(translate_disassembly_text(source), (
            "B0 = stackInit(0x7fff0000).rip(0x401000).B401000,\n"
            "B401000 = nop().rip(0x401001).B401001,\n"
            "B401001 = rip(0x401004).B401004,\n"
            "B401004 = poprip.UNDET(u),\n"
        ))
        self.assertEqual(translate_disassembly_text("; no instructions\n"), "")

    def test_register_map(self):
        for name, index, width in (
            ("ah", 2, 1), ("dh", 194, 1), ("sil", 257, 1), ("rsp", 449, 8),
            ("r15w", 961, 2), ("rip", 0x408, 8), ("gs.base", 0x478, 8),
            ("cr8", 0x4f8, 8), ("dr0", 0x500, 8), ("mm7", 0x5f0, 8),
            ("xmm31", 0xfc0, 16), ("zmm31", 0xfc0, 64), ("k7", 0x1038, 8),
            ("tmm7", 0x2c80, 1024), ("r16d", 0x3080, 4), ("r31", 0x3440, 8),
        ):
            self.assertEqual(REGISTERS[name], (index, width), name)
        self.assertEqual(x87_slot(3, 6), (0x590, 10))

    def test_mov(self):
        for op, expected in {
            "al,bl": "mov(1,1,65,0)", "ax,bx": "mov(2,1,65,0)",
            "eax,ebx": "mov(4,1,65,1)", "rax,rbx": "mov(8,1,65,0)",
            "eax,eax": "mov(4,1,1,1)", "ah,bh": "mov(1,2,66,0)",
            "ax,65": "constant(0x0041).mov(2,1,X86_IMMEDIATE_BASE,0)", "ax,[65]": "mov(2,1,0x10041,0)",
            "eax,0x1234": "constant(0x00001234).mov(4,1,X86_IMMEDIATE_BASE,1)",
            "rax,0xffffffff": "constant(0xffffffffffffffff).mov(8,1,X86_IMMEDIATE_BASE,0)",
            "ax,[0x2000]": "mov(2,1,0x12000,0)",
            "word ptr [0x2000],ax": "mov(2,0x12000,1,0)",
            "dword ptr [0x2000],ebx": "mov(4,0x12000,65,0)",
            "word ptr [0x2000],7": "constant(0x0007).mov(2,0x12000,X86_IMMEDIATE_BASE,0)",
            "eax,[rax]": "addr(Q(1)).mov(4,1,P,1)",
            "[rax],bx": "addr(Q(1)).mov(2,P,65,0)",
            "word ptr [rax],7": "addr(Q(1)).constant(0x0007).mov(2,P,X86_IMMEDIATE_BASE,0)",
            "ax,[rax+2*rdx]": "addr(add(Q(1),shl(Q(193),1))).mov(2,1,P,0)",
            "[rax+rdx*2],ax": "addr(add(Q(1),shl(Q(193),1))).mov(2,P,1,0)",
            "word ptr [rax+2*rdx],0x1234": "addr(add(Q(1),shl(Q(193),1))).constant(0x1234).mov(2,P,X86_IMMEDIATE_BASE,0)",
            "rax,qword ptr fs:0x28": "addr(add(Q(1128),0x0000000000000028)).mov(8,1,P,0)",
            "rax,[rip-2]": "mov(8,1,0x411000,0)",
            "al,[0xffffffffffffffff]": "mov(1,1,0x1000000000000ffff,0)",
        }.items():
            self.assertEqual(rhs("mov " + op), expected + ".rip(0x401002).B401002", op)
        self.assertIn("constant(0x00000000ffffffff)", rhs("movabs rax,0xffffffff"))

    def test_invalid_mov(self):
        for operands in ("eax,bx", "ax,byte ptr [rax]", "[rax],7", "[rax],[rbx]",
                         "al,256", "ax,[rax*3]", "ax,[bl]", "ax,[0xffffffffffffffff]", "ax,[rax+bad]", "ax{k1},bx"):
            self.assertTrue(rhs("mov " + operands).startswith("Undefined"), operands)

    def test_common_operands(self):
        self.assertTrue(rhs("cmp eax,ebx").startswith("cmp(4,1,65)."))
        self.assertTrue(rhs("add eax,ebx").startswith("add(4,1,65)."))
        self.assertTrue(rhs("vmovdqa32 zmm2{k1}{z},zmm31").startswith("vselect(64,64,2176,4032,4,K1,1)"))

    def test_instruction_length_and_wrapped_bytes(self):
        source = "100: 48 b8 01 00 00 00 00 movabs rax,1\n107: 00 00 00\n200: 90 nop"
        self.assertIn(".rip(0x10a).B10a,", translate_disassembly_text(source))
        self.assertIn(".rip(0x201).B201,", translate_disassembly_text(source))

    def test_all_condition_aliases(self):
        for aliases in ("o", "no", "b c nae", "ae nb nc", "e z", "ne nz", "be na",
                        "a nbe", "s", "ns", "p pe", "np po", "l nge", "ge nl", "le ng", "g nle"):
            c = "c" + aliases.split()[0]
            tail = "rip(0x401002).B401002"
            for alias in aliases.split():
                self.assertEqual(rhs(f"j{alias} 401010"), f"{c}.rip(0x401010).B401010 + !{c}.{tail}")
                self.assertEqual(rhs(f"cmov{alias} eax,ebx"), f"{c}.mov(4,1,65,1).{tail} + !{c}.mov(4,1,1,1).{tail}")
                self.assertEqual(rhs(f"set{alias} al"), f"{c}.put8(1,1).{tail} + !{c}.put8(1,0).{tail}")
        for alias in ("b", "nb", "e", "ne", "be", "nbe", "u", "nu"):
            self.assertIn(".fcopy(3).", rhs(f"fcmov{alias} st(0),st(3)"))
        self.assertTrue(rhs("cmove ax,[rax]").startswith("addr(Q(1)).readtmp(2,P).(ce.mov(2,1,X86_TEMP_VALUE_BASE,0)."))
        self.assertTrue(rhs("cfcmove ax,[rax]").startswith("ce.addr(Q(1)).vcopy(2,8,1,P)."))
        self.assertTrue(rhs("setne byte ptr [rax]").startswith("addr(Q(1)).(cne.put8(P,1)."))

    def test_loops(self):
        for name, condition in (("loop", "nz"), ("loope", "again_e"), ("loopz", "again_e"),
                                ("loopne", "again_ne"), ("loopnz", "again_ne")):
            self.assertEqual(rhs(name + " 401000"), f"countdown(64).({condition}.rip(0x401000).B401000 + !{condition}.rip(0x401002).B401002)")
        self.assertIn("countdown(32)", rhs("67 e2 fd loop 401000"))
        for name, width in (("jcxz", 16), ("jecxz", 32), ("jrcxz", 64)):
            self.assertTrue(rhs(name + " 401010").startswith(f"zero{width}."))
        for prefix, op, c in (("rep", "movsb", "nz"), ("repe", "cmpsw", "again_e"),
                              ("repz", "scasd", "again_e"), ("repne", "scasq", "again_ne"),
                              ("repnz", "cmpsb", "again_ne")):
            self.assertEqual(rhs(f"{prefix} {op}"), f"k0.rip(0x401002).B401002 + !k0.{op}_step.({c}.rip(0x401000).B401000 + !{c}.rip(0x401002).B401002)")
        self.assertIn("stosq_step", rhs("rep stos QWORD PTR es:[rdi],rax"))

    def test_control(self):
        for insn, expected in {
            "e8 00 00 00 00 call 401005": "pushrip(0x401005).rip(0x401005).B401005",
            "call [rsp]": "addr(Q(449)).readtarget(P).pushrip(0x401002).UNDET(u)",
            "jmp rax": "target(Q(1)).UNDET(u)", "ret 8": "poprip.drop(8).UNDET(u)",
            "retfq": "farret(0).UNDET(u)", "syscall": "syscall_enter(0x401002).UNDET(u)",
            "48 0f 07 sysret": "syscall_return(64).UNDET(u)", "iretq": "iretframe(64).UNDET(u)",
            "int 0x80": "interrupt(0x80,0x401002).UNDET(u)", "int3": "interrupt(3,0x401002).UNDET(u)",
            "into": "of.interrupt(4,0x401002).UNDET(u) + !of.rip(0x401002).B401002",
            "icebp": "debugtrap(0x401002).UNDET(u)", "hlt": "halt.wait_event.UNDET(u)",
            "ud2": "fault(6,0x401000).UNDET(u)", "sysenter": "sysenter_enter.UNDET(u)",
            "sysexitq": "sysexit_return(64).UNDET(u)", "rsm": "restore_smm.UNDET(u)",
            "uiret": "restore_user_interrupt.UNDET(u)", "vmcall": "hypercall.UNDET(u)",
            "vmresume": "vm_enter.Bguest + vm_fail.rip(0x401002).B401002",
            "vmrun": "enter_guest.Bguest", "getsec": "secure_leaf(eax).UNDET(u)",
            "enclu": "enclave_leaf(eax).UNDET(u)", "xabort 3": "abort_code(3).Bfallback",
            "xbegin 401020": "begin(0x401020).rip(0x401002).B401002 + abort_tx.Bfallback",
            "xend": "commit.rip(0x401002).B401002 + abort_tx.Bfallback",
            "xtest": "test_tx.rip(0x401002).B401002", "endbr64": "check_entry.rip(0x401002).B401002",
        }.items():
            self.assertEqual(rhs(insn), expected, insn)

    def test_file_and_trace(self):
        with TemporaryDirectory() as folder:
            source = Path(folder) / "test.asm"
            source.write_text("100: mov rax,0x200\n107: call rax\n109: nop\n200: ret\n")
            path = TranslateAlgebraBehaviour(str(source), files={"generate_trace_json": True})
            text = Path(path).read_text()
            self.assertTrue(text.endswith(translate_disassembly_text(source.read_text())))
            self.assertEqual(analyse_behaviour_algebra_file(path).undetbeh_count, 2)
            trace = json.loads(source.with_suffix(".trace.json").read_text())
            self.assertEqual(next(iter(trace.values()))["action_chain"], "constant(0x0000000000000200).mov(8,1,X86_IMMEDIATE_BASE,0)")
