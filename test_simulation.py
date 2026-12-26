import json
import unittest
from pathlib import Path
from tempfile import TemporaryDirectory
from threading import Event
from unittest.mock import patch

from beh_alg_elf_gui.simulation import DEFAULTS, generate, options, parse_graphs
from beh_alg_elf_gui.traces import read_trace
from beh_alg_elf_gui.translator import TranslateAlgebraBehaviour


class SimulationTests(unittest.TestCase):
    def setUp(self):
        tmp = TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.source = Path(tmp.name) / "sample.beh"

    def test_translated_file(self):
        asm = self.source.with_suffix(".asm")
        asm.write_text("; Process start entry_point = 0x401000\n401000: 90 nop\n401001: c3 ret\n")
        TranslateAlgebraBehaviour(str(asm), str(self.source))
        graphs = parse_graphs(self.source.read_text())
        self.assertEqual(list(graphs), ["B0", "B401000", "B401001"])
        self.assertEqual(graphs["B0"].name, "B0")
        summary, path = generate(graphs, self.source, {}, Event())
        self.assertEqual(summary.status, "COMPLETED")
        self.assertEqual(path.parent, self.source.parent / "traces")
        trace = json.loads((path / "trace_000001.json").read_text())
        self.assertEqual([step["action"] for step in trace["steps"][-2:]], ["poprip", "UNDET(u)"])
        self.assertEqual(json.loads((path / "summary.json").read_text())["mode"], "AUTO_FULL_FORWARD")

    def test_limits_and_separate_runs(self):
        graphs = parse_graphs("B = a.B + b.Delta, C(x) = run(x).Delta")
        first, path = generate(graphs, self.source, {}, Event())
        self.assertEqual(first.limit_hits, {"BEH_INPUT": 1})
        self.assertEqual(first.emitted_traces, 3)
        second, other = generate(graphs, self.source, {"START_BEH": "C", "START_ARGS": "12", "ACCUMULATE_RUNS": True}, Event())
        self.assertNotEqual(path, other)
        self.assertEqual(second.emitted_traces, 1)
        self.assertEqual(len(list(path.glob("trace_*.json"))), 3)
        self.assertEqual(read_trace(other / "trace_000001.json"), [("run(12)", {})])
        (path / "notes.txt").write_text("keep")
        limited, latest = generate(graphs, self.source, {"TRACE_COUNT": "1"}, Event())
        self.assertEqual(limited.emitted_traces, 1)
        self.assertEqual(latest, path)
        self.assertEqual(len(list(path.glob("trace_*.json"))), 1)
        self.assertEqual((path / "notes.txt").read_text(), "keep")
        original = (path / "trace_000001.json").read_bytes()
        with self.assertRaises(ValueError):
            generate(graphs, self.source, {"INTERPRETED": True}, Event())
        self.assertEqual((path / "trace_000001.json").read_bytes(), original)

    def test_x86_add_overloads(self):
        graphs = parse_graphs("B = ADD(1,2,4,0),\nADD(x,y,n,t) = ADD(x,n,y,t,100),\n"
                              "ADD(x,xb,y,yt,z) = store(z).Delta")
        self.assertEqual(list(graphs), ["B", "ADD", "ADD_5"])
        summary, path = generate(graphs, self.source, {}, Event())
        self.assertEqual(summary.completed_count, 1)
        self.assertEqual(read_trace(path / "trace_000001.json"), [("store(100)", {})])

    def test_interpreted(self):
        graphs = parse_graphs("B = start.Delta")
        self.source.with_suffix(".act").write_text('start: x == 0 -> "" x = 1')
        self.source.with_suffix(".ini").write_text("# Environment\nx == 0")
        summary, path = generate(graphs, self.source, {"INTERPRETED": True}, Event())
        self.assertEqual(summary.completed_count, 1)
        trace = json.loads((path / "trace_000001.json").read_text())
        self.assertEqual(trace["steps"][0]["mem_changes"], {})

    def test_parser_tracks_lines_without_recounting_prefixes(self):
        self.source.with_suffix(".act").write_text(
            'start: x == 0 -> "" x = 1,\n// comment\n\n bad', encoding="utf-8"
        )
        with patch("behaviour_modelling.parsers.text_utils.line_number_at") as recount:
            with self.assertRaisesRegex(ValueError, "line 5, behaviour B"):
                parse_graphs("B = a.Delta,\nC = b.Delta,\n// comment\n\n B = c.Delta")
            graphs = parse_graphs("B = start.Delta")
            with self.assertRaisesRegex(ValueError, "line 4, action 2"):
                generate(graphs, self.source, {"INTERPRETED": True}, Event())
            recount.assert_not_called()

    def test_invalid_input_and_stop(self):
        with self.assertRaises(ValueError):
            parse_graphs("B = a.Delta, B = b.Delta")
        with self.assertRaises(ValueError):
            options({"TRACE_COUNT": "0"})
        self.assertEqual(options({}), DEFAULTS)
        stop = Event()
        stop.set()
        summary, path = generate(parse_graphs("B = a.B"), self.source, {}, stop)
        self.assertEqual(summary.status, "STOPPED")
        self.assertFalse(list(path.glob("trace_*.json")))
