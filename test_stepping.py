import os
from pathlib import Path
import tempfile
import unittest
from unittest.mock import patch

from beh_alg_elf_gui.simulation import lib, parse_graphs
from beh_alg_elf_gui.stepping import StepSession
from beh_alg_elf_gui.step_window import source_ranges


class StepTests(unittest.TestCase):
    def setUp(self):
        temp = tempfile.TemporaryDirectory()
        self.addCleanup(temp.cleanup)
        self.source = Path(temp.name) / "demo.beh"
        self.source.with_suffix(".ini").write_text("# Initial\nx == 0")
        self.source.with_suffix(".act").write_text(
            'setx(v): x == 0 -> "" x = v, bad: x == 9 -> "" x = 7'
        )

    def session(self, text, **config):
        return StepSession(parse_graphs(text), self.source, {"USE_LOCAL_INI": True, **config})

    def test_live_mixed(self):
        with patch.object(lib, "unfoldBehAlg", side_effect=AssertionError):
            s = self.session("B0 = missing(1).B10, B10 = setx(3).bad.other.Delta")
            first = s.environment
            s.breakpoints.add("B10")
            s.step()
            self.assertTrue(s.at_breakpoint)
            self.assertIs(s.environment, first)
            s.step()
            self.assertEqual(s.environment.expression, "(x==3)")
            self.assertFalse(s.at_breakpoint)
            s.step()
            self.assertIn("UNSAT", s.blocked)
            self.assertFalse(s.choices())
            s.step()
            self.assertEqual(len(s.history), 2)
            s.back()
            self.assertIs(s.environment, first)
            self.assertFalse(s.blocked)
            s.step()
            self.assertEqual(s.environment.expression, "(x==3)")
            self.assertFalse((self.source.parent / "traces").exists())

    def test_nested(self):
        s = self.session("B0 = A(4);done.Delta, A(n) = (setx(n) + other)", START_BEH="B0")
        for _ in range(5):
            if len(s.choices()) == 2:
                break
            s.step()
        self.assertEqual(len(s.choices()), 2)
        s.step(0)
        self.assertEqual(s.last, "setx(4)")
        self.assertEqual(s.environment.expression, "(x==4)")
        s.back()
        s.step(1)
        self.assertEqual(s.environment.expression, "x == 0")
        s.step()
        self.assertIsNone(s.frame)
        s.back()
        self.assertEqual(s.choices()[0].name, "done")

    def test_absent_files_and_loop(self):
        for suffix in (".ini", ".act"):
            self.source.with_suffix(suffix).unlink()
        s = self.session("B1 = run.B1")
        s.breakpoints.add("B1")
        s.step()
        self.assertTrue(s.at_breakpoint)
        self.assertEqual(s.environment.expression, "True")

    def test_first_guard_rejected_then_alternate(self):
        s = self.session("B = bad.Delta + !bad.setx(5).Delta")
        s.step(0)
        self.assertTrue(s.blocked)
        s.step(1)
        self.assertTrue(s.blocked)
        s.back()
        self.assertEqual(len(s.choices()), 2)
        s.step(1)
        s.step()
        self.assertEqual(s.environment.expression, "(x==5)")

    def test_wrong_arity_is_not_missing(self):
        s = self.session("B = setx.Delta")
        s.step()
        self.assertTrue(s.blocked)
        self.assertEqual(s.environment.expression, "x == 0")

    def test_invalid_definition_is_blocking(self):
        self.source.with_suffix(".act").write_text('broken: True -> Forall(i, 0 <= i < 8) M(i) = 0')
        s = self.session("B = skip.broken.Delta")
        s.step()
        s.step()
        self.assertTrue(s.blocked)
        self.assertEqual(s.environment.expression, "x == 0")

    def test_mapping(self):
        graphs = parse_graphs("B0 = a.Bab, Bab = b.Delta")
        self.assertEqual([n for n, *_ in source_ranges("  00AB: 90 nop", True, graphs)], ["Bab"])
        self.assertEqual([n for n, *_ in source_ranges("B0 = a.Bab, Bab = b.Delta", False, graphs)], ["B0", "Bab"])

    @unittest.skipUnless(os.environ.get("RUN_TK_TESTS"), "requires Tk display")
    def test_window(self):
        from beh_alg_elf_gui.gui import BehaviourAlgebraElfGui
        from beh_alg_elf_gui.step_window import StepWindow
        common = self.source.parent / "instructions.act"
        constants = common.with_suffix(".ini")
        constants.write_text("STEP_VALUE = 1")
        constants_path = patch("beh_alg_elf_gui.simulation.INSTRUCTION_CONSTANTS", constants)
        constants_path.start()
        self.addCleanup(constants_path.stop)
        common.write_text("startup: 1 -> x = 1")
        actions_path = patch("beh_alg_elf_gui.gui.INSTRUCTION_ACTIONS", common)
        actions_path.start()
        self.addCleanup(actions_path.stop)
        with patch.object(BehaviourAlgebraElfGui, "_load_app_config", return_value={"modelling": {"USE_LOCAL_INI": True}}):
            app = BehaviourAlgebraElfGui()
        self.addCleanup(app.destroy)
        app.withdraw()
        self.assertEqual(set(app.actions), {"startup"})
        self.assertEqual(app.constants, {"STEP_VALUE": "1"})
        common.write_text("a: 1 -> y = STEP_VALUE")
        for language in ("uk", "en"):
            app.language_var.set(language)
            app._create_menu()
            labels = {app.menubar.entrycget(i, "label"): i for i in range(app.menubar.index("end") + 1)
                      if app.menubar.type(i) == "cascade"}
            self.assertNotIn("База знань", labels)
            self.assertNotIn("Knowledge Base", labels)
            actions = app.nametowidget(app.menubar.entrycget(labels[app._tr("menu_actions")], "menu"))
            self.assertIsNotNone(actions.index(app._tr("create_algebraic_project")))
            optimization = app.nametowidget(app.menubar.entrycget(labels[app._tr("menu_optimization")], "menu"))
            self.assertEqual(
                [optimization.entrycget(i, "label") for i in range(optimization.index("end") + 1)],
                [app._tr("optimize_beh"), app._tr("reduce_linear_zone")],
            )
            self.assertEqual(set(app._toolbar_button_by_key),
                             {"open_elf", "toolbar_translate", "model", "step_mode", "trace_viewer"})
        app._show_error = lambda title, error: self.fail(error)
        app.current_beh_path = str(self.source)
        app.disasm_text.insert("1.0", "  0010: 90 nop")
        app._replace_behaviours("B0 = a.B10,\nB10 = setx(STEP_VALUE+1).bad.Delta")
        constants.write_text("STEP_VALUE = 2")
        app.step_current()
        w = next(c for c in app.winfo_children() if isinstance(c, StepWindow))
        w.toggle(w.sources[0][0], "1.3")
        w.buttons[3].invoke()
        self.assertEqual(set(app.actions), {"a"})
        self.assertIn("y==2", w.session.environment.expression)
        self.assertTrue(w.session.at_breakpoint)
        self.assertIsNone(w.running)
        w.buttons[1].invoke()
        w.buttons[1].invoke()
        self.assertTrue(w.session.blocked)
        self.assertTrue(all(b.instate(["disabled"]) for b in w.buttons[1:]))
        w.buttons[0].invoke()
        self.assertFalse(w.session.blocked)
        w.toggle(w.sources[1][0], "2.8")
        self.assertFalse(w.session.breakpoints)
        w.buttons[2].invoke()
        self.assertEqual(w.running, "instruction")
        w.buttons[4].invoke()
        self.assertIsNone(w.pending)
        self.assertIn("x==3", w.session.environment.expression)
        w.close()

    @unittest.skipUnless(os.environ.get("RUN_TK_TESTS"), "requires Tk display")
    def test_trace_viewer(self):
        from threading import Event
        from beh_alg_elf_gui.gui import BehaviourAlgebraElfGui
        from beh_alg_elf_gui.simulation import generate
        from beh_alg_elf_gui.step_window import StepWindow
        from beh_alg_elf_gui.trace_viewer import TraceViewer, HIGHLIGHT

        with patch.object(BehaviourAlgebraElfGui, "_load_app_config", return_value={}):
            app = BehaviourAlgebraElfGui()
        self.addCleanup(app.destroy)
        app.withdraw()
        app.current_beh_path = str(self.source)
        self.source.with_suffix(".act").write_text("put(v): True -> Mem(1)=v")
        text = "B=put(5).put(5).put(7).Delta"
        graphs = parse_graphs(text)
        generate(graphs, self.source, {"INTERPRETED": True}, Event())
        app.view_traces()
        viewer = next(w for w in app.winfo_children() if isinstance(w, TraceViewer))
        self.assertEqual(viewer.state_mem, {"Mem(1)": 5})
        self.assertEqual(viewer.memory.tag_cget("changed", "background"), HIGHLIGHT)
        self.assertTrue(viewer.memory.tag_ranges("changed"))
        viewer.next.invoke()
        self.assertFalse(viewer.memory.tag_ranges("changed"))
        viewer.next.invoke()
        self.assertEqual(viewer.state_mem, {"Mem(1)": 7})
        viewer.previous.invoke()
        self.assertEqual(viewer.state_mem, {"Mem(1)": 5})
        viewer.destroy()
        window = StepWindow(app, StepSession(graphs, self.source, {}), text, "")
        window.buttons[1].invoke()
        self.assertTrue(window.memory.tag_ranges("changed"))
        window.buttons[1].invoke()
        self.assertFalse(window.memory.tag_ranges("changed"))
        window.close()

    @unittest.skipUnless(os.environ.get("RUN_TK_TESTS"), "requires Tk display")
    def test_open_translate_model_and_replay(self):
        from beh_alg_elf_gui.gui import BehaviourAlgebraElfGui
        from beh_alg_elf_gui.trace_viewer import TraceViewer

        asm = self.source.parent / "001_mov.asm"
        asm.write_bytes((Path(__file__).parent / "Tests" / "001_mov" / asm.name).read_bytes())
        with patch.object(BehaviourAlgebraElfGui, "_load_app_config", return_value={}):
            app = BehaviourAlgebraElfGui()
        self.addCleanup(app.destroy)
        app.withdraw()
        app.config_path = self.source.parent / "settings.json"
        errors = []
        app._show_error = lambda title, message: errors.append(message)
        with patch("beh_alg_elf_gui.gui.filedialog.askopenfilename", return_value=str(asm)):
            app.open_disassembler()

        def wait_for_completion():
            if app._busy:
                app.after(30, wait_for_completion)
            else:
                app.quit()

        for command in (app.translate_current, app.model_current):
            command()
            timeout = app.after(10000, app.quit)
            app.after(30, wait_for_completion)
            app.mainloop()
            app.after_cancel(timeout)
            self.assertFalse(app._busy)
            self.assertFalse(errors)
        self.assertEqual(Path(app.current_beh_path), asm.with_suffix(".beh"))
        app.view_traces()
        viewer = next(w for w in app.winfo_children() if isinstance(w, TraceViewer))
        self.assertEqual(viewer.path.parent, asm.parent / "traces" / asm.stem)
        viewer.select(len(viewer.pairs)-1)
        self.assertEqual(viewer.pairs[-1][1], {"Mem(129)": 120, "Mem(130)": 86})
        self.assertEqual(viewer.state_mem["Mem(1)"], 120)
        self.assertEqual(viewer.state_mem["Mem(1032)"], 13)
        self.assertEqual(viewer.registers.table.set("CX", "value"), "0x5678")
        self.assertEqual(viewer.registers.table.set("RAX", "value"), "0x0000000012345678")
        self.assertIn("mov(0x2,0x81,0x12000,0x0)", viewer.timeline.get("1.0", "end"))
        self.assertIn("Mem(0x82) = 0x56", viewer.timeline.get("1.0","end"))
        viewer.select(0)
        self.assertNotIn("CX", viewer.registers.table.get_children())
        viewer.destroy()

    @unittest.skipUnless(os.environ.get("RUN_TK_TESTS"), "requires Tk display")
    def test_registers_and_numeric_views(self):
        from beh_alg_elf_gui.gui import BehaviourAlgebraElfGui
        from beh_alg_elf_gui.memory_map import REGISTERS
        from beh_alg_elf_gui.step_window import StepWindow

        with patch.object(BehaviourAlgebraElfGui, "_load_app_config", return_value={}):
            app = BehaviourAlgebraElfGui()
        self.addCleanup(app.destroy)
        app.withdraw()
        self.source.with_suffix(".act").write_text("put(i,v): 1 -> Mem(i)=v")
        text = "B=put(129,120).put(130,86).put(65,15).Delta"
        s = StepSession(parse_graphs(text), self.source, {})
        w = StepWindow(app, s, text, "401000: mov cl,120")
        table = w.registers.table
        self.assertFalse(table.get_children())
        self.assertIn("put(0x81,0x78)", w.choice.get())
        self.assertIn("mov cl,0x78", w.sources[0][0].get("1.0","end"))
        w.buttons[1].invoke()
        w.buttons[1].invoke()
        self.assertEqual(table.set("CX", "value"), "0x5678")
        self.assertEqual(table.set("RCX", "value"), "0x0000000000005678")
        self.assertNotIn("RBX", table.get_children())
        self.assertIn("changed", table.item("CH", "tags"))
        self.assertNotIn("changed", table.item("CL", "tags"))
        choice = w.choice.get()
        snapshot = s.environment
        for base, byte, word in [(2,"0b01111000","0b0101011001111000"), (10,"120","22136"), (16,"0x78","0x5678")]:
            w.radix_buttons[base].invoke()
            self.assertIn(f"Mem(0x81)=={byte}", w.env.get("1.0","end"))
            self.assertIn(byte, w.memory.get("1.0","end"))
            self.assertEqual(table.set("CX","value"), word)
            self.assertEqual(w.choice.get(), choice)
            self.assertIs(s.environment, snapshot)
        w.register_toggle.invoke()
        self.assertEqual(len(table.get_children()), len(REGISTERS))
        self.assertEqual(table.set("RBX","value"), "0x0000000000000000")
        w.register_toggle.invoke()
        w.buttons[1].invoke()
        self.assertIn("RBX", table.get_children())
        self.assertIn("CX", table.get_children())
        w.back()
        self.assertNotIn("RBX", table.get_children())
        w.close()

    @unittest.skipUnless(os.environ.get("RUN_TK_TESTS"), "requires Tk display")
    def test_long_source_scrolling_and_instruction_highlight(self):
        from beh_alg_elf_gui.gui import BehaviourAlgebraElfGui
        from beh_alg_elf_gui.step_window import StepWindow
        from beh_alg_elf_gui.value_view import HIGHLIGHT
        from tkinter import ttk

        with patch.object(BehaviourAlgebraElfGui, "_load_app_config", return_value={}):
            app = BehaviourAlgebraElfGui()
        self.addCleanup(app.destroy)
        app.geometry("840x540")
        app.update_idletasks()
        text = "B10 = constant(0x1234).mov(2,1,13440,0).rip(0x20).B20," + " // " + "x"*300
        text += "\n" + "// line\n"*80 + "B20 = mov(2,129,1,0).Delta"
        session = StepSession(parse_graphs(text), self.source, {})
        window = StepWindow(app, session, text, "10: mov ax,0x1234\n20: mov cx,ax")
        window.update_idletasks()
        view = window.sources[1][0]
        for widget in (view,window.sources[0][0],window.env,window.memory,window.registers.table):
            self.assertEqual({str(w.cget("orient")) for w in widget.master.winfo_children()
                              if isinstance(w,ttk.Scrollbar)}, {"horizontal","vertical"})
        view.xview_moveto(0.35)
        window.update_idletasks()
        self.assertGreater(view.xview()[0], 0.2)
        window.buttons[1].invoke()
        window.update_idletasks()
        self.assertGreater(view.xview()[0], 0.2)
        window.buttons[2].invoke()
        for _ in range(8):
            if not window.running:
                break
            window.after_cancel(window.pending)
            window.tick()
        window.update_idletasks()
        self.assertEqual(session.frame.name,"B20")
        self.assertEqual(view.xview()[0],0)
        self.assertIsNotNone(view.bbox("current.first"))
        tree=window.registers.table
        self.assertEqual(str(tree.tag_configure("changed","background")),HIGHLIGHT)
        for name in ("AX","RAX","RIP"):
            self.assertIn("changed",tree.item(name,"tags"))
        window.close()
