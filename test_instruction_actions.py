import json
from pathlib import Path
from tempfile import TemporaryDirectory
from threading import Event
import unittest
from unittest.mock import patch

from beh_alg_elf_gui.knowledge_base import INSTRUCTION_ACTIONS, project_actions
from beh_alg_elf_gui.simulation import generate, instruction_constants, parse_actions, parse_graphs
from beh_alg_elf_gui.stepping import StepSession


class InstructionActionsTests(unittest.TestCase):
    def test_project_extracts_repeated_inline_conditions(self):
        from beh_alg_elf_gui.knowledge_base import replace_inline_guard_actions_in_text

        text, guards = replace_inline_guard_actions_in_text(
            "B0 = (x == 1 -> 1).B1,\nB1 = (x  == 1 -> 1).Delta\n"
        )
        self.assertEqual(text, "B0 = guard1.B1,\nB1 = guard1.Delta\n")
        self.assertEqual(guards, [("guard1", "x == 1")])

    def setUp(self):
        temp = TemporaryDirectory()
        self.addCleanup(temp.cleanup)
        self.source = Path(temp.name) / "demo.beh"

    def test_empty_application_file(self):
        self.assertTrue(INSTRUCTION_ACTIONS.is_file())
        self.assertTrue((INSTRUCTION_ACTIONS.parent / "main.py").is_file())
        common = self.source.parent / "empty.act"
        common.write_text("")
        with patch("beh_alg_elf_gui.simulation.INSTRUCTION_ACTIONS", common):
            s = StepSession(parse_graphs("B = put8(449,65).Delta"), self.source, {})
            initial = s.environment
            s.step()
            self.assertIs(s.environment, initial)
            self.assertFalse(s.blocked)

    def test_shared_action_without_local_file(self):
        shared = parse_actions("put8(d,v): 1 -> Mem(d) = v", INSTRUCTION_ACTIONS)
        graphs = parse_graphs("B = put8(449,65).Delta")
        s = StepSession(graphs, self.source, {}, shared=shared)
        s.step()
        self.assertEqual(s.environment.expression, "(Mem(449)==65)")
        _, directory = generate(graphs, self.source, {"INTERPRETED": True}, Event(), shared=shared)
        trace = json.loads((directory / "trace_000001.json").read_text())
        self.assertEqual(trace["steps"][0]["mem_changes"], {"Mem(449)": 65})

    def test_shared_forall_in_both_execution_modes(self):
        common = self.source.parent / "instructions.act"
        common.write_text(
            "fill(n): 1 -> Forall(i, 0<=i<=n-1) Mem(i)=i+1, "
            "check: Forall(i, 0<=i<=2) Mem(i)>0 -> ok=1"
        )
        graphs = parse_graphs("B = fill(3).check.Delta")
        with patch("beh_alg_elf_gui.simulation.INSTRUCTION_ACTIONS", common):
            session = StepSession(graphs, self.source, {})
            session.step()
            session.step()
            self.assertFalse(session.blocked)
            result = session.environment.expression
            for fact in ("Mem(0)==1", "Mem(1)==2", "Mem(2)==3", "ok==1"):
                self.assertIn(fact, result)
            _, directory = generate(graphs, self.source, {"INTERPRETED": True}, Event())
            trace = json.loads((directory / "trace_000001.json").read_text())
            self.assertEqual(trace["steps"][0]["mem_changes"], {"Mem(0)": 1, "Mem(1)": 2, "Mem(2)": 3})
            self.assertEqual(trace["steps"][1]["mem_changes"], {})

    def test_constants_are_inputs_not_state(self):
        ini = self.source.parent / "instructions.ini"
        self.source.with_suffix(".ini").write_text("v == MASK")
        self.source.with_suffix(".act").write_text("verify: M(0)==MASK -> ok=1")
        shared = parse_actions("fill(n): v==MASK -> Forall(i,0<=i<=n-1) M(i)=MASK", INSTRUCTION_ACTIONS)
        with patch("beh_alg_elf_gui.simulation.INSTRUCTION_CONSTANTS", ini):
            for mask in (15, 255):
                ini.write_text(f"MASK = {mask:#x} # byte\nSIZE = 2")
                graphs = parse_graphs("B = fill(SIZE).verify.Delta")
                session = StepSession(graphs, self.source, {"USE_LOCAL_INI": True}, shared=shared)
                self.assertEqual(session.environment.expression, f"v == {mask}")
                session.step()
                session.step()
                self.assertFalse(session.blocked)
                result = session.environment.expression
                self.assertIn(f"M(1)=={mask}", result)
                self.assertIn("ok==1", result)
                self.assertNotIn("MASK", result)
                self.assertNotIn("SIZE", result)
                _, directory = generate(graphs, self.source, {"INTERPRETED": True, "USE_LOCAL_INI": True}, Event(), shared=shared)
                trace = json.loads((directory / "trace_000001.json").read_text())
                self.assertEqual([step["mem_changes"] for step in trace["steps"]], [{}, {}])

    def test_reserved_ini_and_constant_errors(self):
        ini = self.source.parent / "instructions.ini"
        with patch("beh_alg_elf_gui.simulation.INSTRUCTION_CONSTANTS", ini):
            ini.write_text("SIZE = 2\nSIZE = 3")
            with self.assertRaisesRegex(ValueError, "instructions.ini:2"):
                instruction_constants()
            ini.write_text("SIZE = 2")
            source = ini.with_suffix(".beh")
            graphs = parse_graphs("B = change.Delta")
            self.assertEqual(StepSession(graphs, source, {}).environment.expression, "True")
            source.with_suffix(".act").write_text("change: 1 -> SIZE = 4")
            with self.assertRaisesRegex(ValueError, "constant SIZE"):
                StepSession(graphs, source, {})

    def test_reload_and_local_additions(self):
        common = self.source.parent / "shared.act"
        self.source.with_suffix(".act").write_text("setx: 1 -> x = 9, local: 1 -> y = 2")
        graphs = parse_graphs("B = setx.local.Delta")
        with patch("beh_alg_elf_gui.simulation.INSTRUCTION_ACTIONS", common):
            for value in (1, 3):
                common.write_text(f"setx: 1 -> x = {value}")
                s = StepSession(graphs, self.source, {})
                s.step()
                s.step()
                self.assertIn(f"x=={value}", s.environment.expression)
                self.assertIn("y==2", s.environment.expression)

    def test_guard_update_keeps_shared_file_separate(self):
        self.source.with_suffix(".act").write_text("local: 1 -> x = 1")
        path, text = project_actions(self.source, [("guard1", "x == 1")])
        self.assertNotIn("stackInit", text)
        path.write_text(text)
        s = StepSession(parse_graphs("B = local.guard1.Delta"), self.source, {})
        s.step()
        s.step()
        self.assertEqual(s.last, "guard1")
        with self.assertRaises(ValueError):
            project_actions(INSTRUCTION_ACTIONS.with_suffix(".beh"), [])
