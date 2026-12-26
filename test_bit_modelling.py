import json
import unittest
from pathlib import Path
from tempfile import TemporaryDirectory
from threading import Event

import z3

from beh_alg_elf_gui.algebra import SIGNATURES
from beh_alg_elf_gui.bit_runtime import Expressions, tree
from beh_alg_elf_gui.simulation import generate, lib, parse_graphs
from beh_alg_elf_gui.stepping import StepSession
from beh_alg_elf_gui.x86_kb_translator import translate_mov
from beh_alg_elf_gui.translator import TranslateAlgebraBehaviour


class BitModellingTests(unittest.TestCase):
    def setUp(self):
        temp = TemporaryDirectory()
        self.addCleanup(temp.cleanup)
        self.path = Path(temp.name) / "demo.beh"

    def model(self, beh, act, ini=None):
        self.path.with_suffix(".act").write_text(act)
        self.config = {"USE_LOCAL_INI": ini is not None}
        if ini is not None:
            self.path.with_suffix(".ini").write_text(ini)
        self.graphs = parse_graphs(beh)
        return StepSession(self.graphs, self.path, self.config)

    def run_model(self, mode="BIT_VECTOR"):
        summary, directory = generate(
            self.graphs, self.path, {**self.config, "INTERPRETED": True, "SEMANTICS": mode}, Event()
        )
        return summary, [json.loads(f.read_text()) for f in directory.glob("trace_*.json")]

    def test_library_catalogue(self):
        # Derive inputs from the installed catalogue and compare both paths to its public evaluator.
        x = z3.BitVec("X", 8)
        ev = Expressions({}, lambda: None)
        self.assertGreaterEqual(len(SIGNATURES), 97)
        for op, sig in SIGNATURES.items():
            args = {"V": "0x03", "K": "2", "N": "2", "B": "0b1", "U": "0x05", "P": "is_odd(X)"}
            params = [args[k] for k in sig]
            params[sig.index("V")] = "X"
            if op in ("extract", "replace"):
                params[1:3] = ["5", "2"]
                if op == "replace":
                    params[3] = "0x5"
            if op in ("zext", "sext"):
                params[1] = "16"
            expr = f"{op}({','.join(params)})"
            with self.subTest(expr=expr):
                symbolic = ev.eval(tree(expr), {"X": x})
                for value in (0, 1, 0x7F, 0x80, 0xFF):
                    lit = z3.BitVecVal(value, 8)
                    expected = lib.evaluate_bits(expr, {"X": f"0x{value:02x}"}).pattern
                    concrete = ev.eval(tree(expr), {"X": lit})
                    resolved = z3.simplify(z3.substitute(symbolic, (x, lit)))
                    for actual in (concrete, resolved):
                        if type(expected) is bool:
                            self.assertEqual(actual.sexpr(), str(expected).lower())
                        else:
                            self.assertEqual(actual.size(), len(expected) - 2)
                            self.assertEqual(actual.as_long(), int(expected, 2))

    def test_extract_forall_and_back(self):
        s = self.model(
            "B=write(0xCDEF).check.Delta",
            "write(x): 1 -> Forall(i,0<=i<=1) Mem(i)=extract(x,8*i+7,8*i),"
            "check: extract(52719,15,8)==0 -> 1",
        )
        initial = s.environment
        s.step()
        self.assertEqual(s.environment.expression, "(Mem(0)==239)&&(Mem(1)==205)")
        s.step()
        self.assertIn("UNSAT", s.blocked)
        s.back()
        self.assertIs(s.environment, initial)
        self.assertEqual(self.run_model()[0].dead_end_count, 1)

    def test_symbolic_branches(self):
        s = self.model(
            "B=write.(yes.Delta + no.Delta)",
            "write: extract(X,15,8)==205 -> Mem(0)=extract(X,15,8),"
            "yes: eq(Mem(0),0xCD) -> Mem(1)=inc(Mem(0)),"
            "no: Mem(0)==0 -> 1",
        )
        s.step()
        s.step(1)
        self.assertIn("UNSAT", s.blocked)
        s.back()
        s.step(0)
        self.assertFalse(s.blocked)
        summary, traces = self.run_model()
        self.assertEqual(summary.dead_end_count, 1)
        self.assertEqual([[step["action"] for step in t["steps"]] for t in traces], [["write", "yes"]])
        self.assertEqual([list(step["mem_changes"]) for step in traces[0]["steps"]], [["Mem(0)"], ["Mem(1)"]])

    def test_unknown_bits_stay_correlated(self):
        self.model(
            "B=copy.(ok.Delta + bad.Delta)",
            "copy: 1 -> Mem(1)=extract(X,2,0); Mem(2)=extract(X,2,0),"
            "ok: Mem(1)==2 -> 1, bad: Mem(1)!=Mem(2) -> 1",
            "X==0b101w",
        )
        self.assertEqual(self.run_model()[0].completed_count, 1)

    def test_general_retains_arithmetic(self):
        self.model("B=setx.Delta", "setx: 1 -> Mem(1)=256")
        self.assertEqual(self.run_model()[1][0]["steps"][0]["mem_changes"], {})
        self.assertEqual(
            self.run_model("GENERAL")[1][0]["steps"][0]["mem_changes"], {"Mem(1)": 256}
        )

    def test_project_template(self):
        initial = Path(__file__).with_name("Actions").joinpath("initial.ini").read_text()
        s = self.model(
            "B=" + translate_mov("mov", "ax,0x1234") + ".Delta",
            "",
            initial,
        )
        s.step()
        s.step()
        self.assertFalse(s.blocked)
        self.assertIn("(Mem(1)==52)", s.environment.expression)
        self.assertIn("(Mem(2)==18)", s.environment.expression)
        self.assertNotIn("X86_IMMEDIATE_BASE", s.environment.expression)

    def test_mov_indexed_immediate(self):
        chain = translate_mov("mov", "word ptr [rax+2*rdx],0x0041")
        s = self.model(f"B={chain}.Delta", "", "RAX==0x100 && RDX==3 && Mem(0x10108)==255")
        for _ in range(3):
            s.step()
            self.assertFalse(s.blocked)
        result = s.environment.expression
        for offset, byte in enumerate((65, 0, 255)):
            self.assertIn(f"(Mem({0x10106+offset})=={byte})", result)
        self.assertEqual(self.run_model()[1][0]["steps"][-1]["mem_changes"], {"Mem(65798)": 65})

    def test_mov_eax_self_zeroes_high_bytes(self):
        chain = translate_mov("mov", "eax,eax")
        s = self.model(f"B={chain}.Delta", "", "RAX==0xFFFFFFFF12345678")
        s.step()
        self.assertFalse(s.blocked)
        for index, byte in enumerate((0x78, 0x56, 0x34, 0x12, 0, 0, 0, 0), 1):
            self.assertIn(f"(Mem({index})=={byte})", s.environment.expression)

    def test_register_aliases_and_parallel_writes(self):
        s = self.model(
            "B=swap.verify.Delta",
            "swap: 1 -> AL=AH; AH=AL, verify: AX==0x3412 && Mem(1)==0x12 -> 1",
            "AX==0x1234",
        )
        s.step()
        s.step()
        self.assertFalse(s.blocked)
        self.assertEqual(s.environment.expression, "(Mem(1)==18)&&(Mem(2)==52)")
        self.assertEqual(self.run_model()[0].completed_count, 1)

    def test_invalid_width(self):
        s = self.model("B=bad.Delta", "bad: 1 -> Mem(0)=extract(0xFF,8,0)")
        s.step()
        self.assertIn("extract", s.blocked)
        with self.assertRaisesRegex(ValueError, "extract"):
            self.run_model()

    def test_x86_bases_leave_short_names_free(self):
        s = self.model(
            "B=save.locate.Delta",
            "save: 1 -> E=2; T=3; IND=4; Mem(X86_TEMP_VALUE_BASE)=5,"
            "locate: P==65536 && Mem(0x3490)==5 -> Mem(X86_IMMEDIATE_BASE)=E+T+IND",
            "Forall(i,0<=i<=7) Mem(X86_EFFECTIVE_ADDRESS_BASE+i)==0",
        )
        s.step()
        s.step()
        self.assertFalse(s.blocked)
        self.assertIn("(Mem(13440)==9)", s.environment.expression)
        self.assertEqual(self.run_model()[0].completed_count, 1)

    def test_three_concrete_movs(self):
        asm = Path(__file__).with_name("Tests") / "001_mov" / "001_mov.asm"
        local = self.path.with_suffix(".asm")
        local.write_text(asm.read_text())
        self.assertEqual(Path(TranslateAlgebraBehaviour(str(local))), self.path)
        self.graphs = parse_graphs(self.path.read_text())
        self.config = {}
        s = StepSession(self.graphs, self.path, {})
        self.assertEqual(s.environment.cells, {})
        changes = []
        while s.frame:
            if s.step():
                changes.append(s.environment.mem_changes)
            self.assertFalse(s.blocked)
        summary, traces = self.run_model()
        self.assertEqual(summary.completed_count, 1)
        steps = traces[0]["steps"]
        self.assertEqual([step["mem_changes"] for step in steps], changes)
        self.assertTrue(all(set(step) == {"action", "mem_changes"} for step in steps))
        self.assertEqual(changes[4], {"Mem(1032)": 5})
        self.assertEqual(changes[6], {"Mem(1032)": 13})
        copies = [step["mem_changes"] for step in steps if step["action"].startswith("mov(")]
        self.assertEqual(len(copies), 3)
        expected = (0x78, 0x56, 0x34, 0x12, 0, 0, 0, 0)
        for copy, (base, width) in zip(copies, ((1, 8), (73728, 8), (129, 2))):
            self.assertEqual(copy, {f"Mem({base+i})": byte for i, byte in enumerate(expected[:width]) if byte})

    def test_only_changed_memory_is_serialized(self):
        self.path.with_suffix(".ini").write_text("Mem(1)==7")
        s = self.model("B=put(7).put(7).put(0).Delta", "put(v): 1 -> Mem(1)=v; x=v")
        self.assertFalse(s.environment.cells)
        _, traces = self.run_model()
        self.assertEqual([step["mem_changes"] for step in traces[0]["steps"]],
                         [{"Mem(1)": 7}, {}, {"Mem(1)": 0}])

    def test_process_start_and_zero_memory(self):
        from beh_alg_elf_gui.memory_map import PROGRAM_BASE
        s = self.model(
            "B=stackInit(0x70000000).rip(0x400120).write.check.Delta",
            "write: RSP==0x70000000 && RIP==0x400120 && RFLAGS==0x202 && RCX==0 "
            "&& Mem(0x10000+RSP-1)==0 -> CX=0x5678; Mem(0x10000+RSP-1)=0xA5,"
            "check: RCX==0x5678 && Mem(0x10000+RSP-1)==0xA5 && Mem(0x400200)==0 -> 1",
        )
        s.step()
        self.assertEqual(s.environment.stack, range(PROGRAM_BASE+0x6f800000, PROGRAM_BASE+0x70000000))
        self.assertEqual(s.environment.mem_changes["Mem(1040)"], 2)
        self.assertEqual(s.environment.mem_changes["Mem(1041)"], 2)
        for _ in range(3):
            self.assertTrue(s.step(), s.blocked)
        self.assertFalse(s.blocked)
        self.assertLess(len(s.environment.cells), 40)
        summary, traces = self.run_model()
        self.assertEqual(summary.completed_count, 1)
        self.assertEqual(traces[0]["steps"][2]["mem_changes"],
                         {"Mem(129)": 120, "Mem(130)": 86, f"Mem({0x70000000+PROGRAM_BASE-1})": 165})
        for _ in range(4):
            s.back()
        self.assertIsNone(s.environment.stack)

    def test_loader_is_first_process_entry(self):
        from unittest.mock import patch
        from beh_alg_elf_gui.disassembler import DisassemblyOptions, disassemble_combined
        from beh_alg_elf_gui.elf_utils import ElfScanResult, LoaderInfo

        loader = LoaderInfo(name="ld.so", path="ld.so", found=True, entry_point=0x120)
        scan = ElfScanResult("main", [], [], [], [], 0, 0, 0, 0, 0, entry_point=0x240, interpreter="ld.so", loader=loader)
        asm = self.path.with_suffix(".asm")

        def disassemble(path, base, intel, out, **kwargs):
            entry = loader.entry_point if path == loader.path else scan.entry_point
            out.write(f"{base+entry:x}: mov cx,0x5678\n")

        with patch("beh_alg_elf_gui.disassembler.objdump_available", return_value=True), \
             patch("beh_alg_elf_gui.disassembler._run_objdump_to_file", side_effect=disassemble):
            disassemble_combined(scan, DisassemblyOptions(str(asm), synthetic_stack_top=0x70000000))
        TranslateAlgebraBehaviour(str(asm))
        s = StepSession(parse_graphs(self.path.read_text()), self.path, {})
        self.assertTrue(s.step(), s.blocked)
        self.assertEqual(s.last, "stackInit(0x70000000)")
        self.assertTrue(s.step(), s.blocked)
        self.assertEqual(s.last, "rip(0x400120)")
        self.assertEqual(s.frame.name, "B400120")
