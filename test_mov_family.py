"""End-to-end MOV_FAMILY tests. Run examples from temporary paths to preserve GUI traces."""

import json
import unittest
from pathlib import Path
from tempfile import TemporaryDirectory
from threading import Event

from beh_alg_elf_gui.memory_map import PROGRAM_BASE, REGISTERS
from beh_alg_elf_gui.simulation import generate, model_actions, parse_graphs
from beh_alg_elf_gui.stepping import StepSession
from beh_alg_elf_gui.translator import TranslateAlgebraBehaviour

ROOT = Path(__file__).parent / "Tests"


def expected_value(cells, target):
    if ":" in target:
        address, width = target.split(":")
        base, width = PROGRAM_BASE + int(address, 0), int(width)
    else:
        base, width = REGISTERS[target]
    return sum(cells.get(f"Mem({base + i})", 0) << (8 * i) for i in range(width))


def execute_steps(graphs, path):
    session = StepSession(graphs, path, {})
    for _ in range(512):
        if not session.frame:
            return {
                k: v.as_long() for k, v in session.environment.cells.items() if k.startswith("Mem(")
            }
        branches = session.choices()
        session.step()
        if len(branches) == 2 and "UNSAT" in session.blocked:
            session.back()
            session.step(1)
        if session.blocked or "∅" in session.last:
            raise AssertionError((session.last, session.blocked))
    raise AssertionError("Did not reach Delta")


class MovFamilyTests(unittest.TestCase):
    def test_examples(self):
        self.assertEqual(model_actions("example.beh")[1], {})
        for asm in sorted(ROOT.glob("*/*.asm")):
            with self.subTest(asm=asm.name), TemporaryDirectory() as tmp:
                file = asm.parent / "expected.json"
                expected = json.loads(file.read_text())
                output = Path(tmp) / "example.beh"
                TranslateAlgebraBehaviour(str(asm), str(output))
                text = output.read_text()
                self.assertNotIn("Undefined", text)
                graphs = parse_graphs(text)
                cells = execute_steps(graphs, output)
                for key, value in expected.items():
                    self.assertEqual(hex(expected_value(cells, key)), value, key)
                summary, directory = generate(
                    graphs, output, {"INTERPRETED": True, "SEMANTICS": "BIT_VECTOR"}, Event()
                )
                self.assertEqual(summary.completed_count, 1, summary)
                trace = json.loads((directory / "trace_000001.json").read_text())
                recorded = {}
                for step in trace["steps"]:
                    recorded.update(step["mem_changes"])
                self.assertEqual(
                    {k: v for k, v in cells.items() if v}, {k: v for k, v in recorded.items() if v}
                )

    def test_tile_row_with_data(self):
        # A configured 2x3 tile, with nonzero padding in row 1.
        graph = parse_graphs("B = tilerow(2048,4224,1).Delta")
        session = StepSession(graph, ROOT / "tile.beh", {})
        session.environment = session.runtime.initial(
            "Mem(4161)==1 && Mem(4176)==3 && Mem(4208)==2 && "
            "Mem(4288)==17 && Mem(4289)==34 && Mem(4290)==51 && Mem(4291)==255"
        )
        session.step()
        self.assertFalse(session.blocked, session.blocked)
        cells = {k: v.as_long() for k, v in session.environment.cells.items()}
        self.assertEqual(expected_value(cells, "zmm0"), 0x332211)
        self.assertEqual(cells["Mem(4161)"], 0)

    def test_backward_string_and_32bit_wrap(self):
        session = StepSession(parse_graphs("B = movstep(2,4).Delta"), ROOT / "str.beh", {})
        session.environment = session.runtime.initial("RFLAGS==0x602 && RSI==1 && RDI==4")
        session.step()
        self.assertFalse(session.blocked, session.blocked)
        cells = {k: v.as_long() for k, v in session.environment.cells.items()}
        self.assertEqual(expected_value(cells, "rsi"), 0xFFFFFFFF)
        self.assertEqual(expected_value(cells, "rdi"), 2)

    def test_all_flag_combinations(self):
        from beh_alg_elf_gui.simulation import lib

        session = StepSession(parse_graphs("B = ce.Delta"), ROOT / "cc.beh", {})
        for flags in range(32):
            c, p, z, s, o = (bool(flags & (1 << i)) for i in range(5))
            value = sum(1 << i for i, flag in zip((0, 2, 6, 7, 11), (c, p, z, s, o)) if flag)
            state = session.runtime.initial(f"RFLAGS=={value}")
            expected = {
                "co": o,
                "cno": not o,
                "cb": c,
                "cae": not c,
                "ce": z,
                "cne": not z,
                "cbe": c or z,
                "ca": not (c or z),
                "cs": s,
                "cns": not s,
                "cp": p,
                "cnp": not p,
                "cl": s != o,
                "cge": s == o,
                "cle": z or s != o,
                "cg": not z and s == o,
            }
            for name, enabled in expected.items():
                result = session.runtime.execute(state, name)
                self.assertEqual(result.status, lib.SAT if enabled else lib.UNSAT, (value, name))
