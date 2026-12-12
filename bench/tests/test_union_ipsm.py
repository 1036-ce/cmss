import contextlib
import io
import json
from pathlib import Path
import tempfile
import unittest

import cmss_bench


GRAPH = """digraph g {
    node [color=black];
    edge [color=black];
    0 [color=blue];
    -3 [color=red];
    0 -> -3 [key=new_edge,
        color=red];
    -3 -> -3 [color=red];
}
"""


class UnionTests(unittest.TestCase):
    def setUp(self):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.root = Path(tmp.name)
        self.output = self.root / "union_ipsm.dot"

    def graph(self, slot, data=GRAPH):
        out = self.root / "runtime" / ("master" if slot is None else f"fuzzer{slot}")
        out.mkdir(parents=True, exist_ok=True)
        (out / "ipsm.dot").write_text(data)

    def invoke(self, count, expected):
        if count is not None:
            (self.root / "request.json").write_text(json.dumps({"instances": count}))
        log = io.StringIO()
        with contextlib.redirect_stdout(log), contextlib.redirect_stderr(log):
            self.assertEqual(cmss_bench.main(["union-ipsm", str(self.root)]), expected)
        return log.getvalue()

    def test_union_colors_direction_self_loop_and_repeat(self):
        self.graph(0)
        self.graph(1, "digraph g {0 [color=red]; -3 [color=blue]; 0 -> -3 [color=blue]; -3 -> 0 [color=red];}")
        log = self.invoke(2, 0)
        self.assertIn("states: 2", log)
        self.assertIn("transitions: 3", log)
        result = self.output.read_text()
        self.assertIn("0 -> -3 [key=new_edge, color=blue]", result)
        self.assertIn("-3 -> 0", result)
        self.assertIn("-3 -> -3", result)
        self.assertIn("\t-3 [color=blue]", result)
        self.assertIn("\t0 [color=blue]", result)
        self.invoke(2, 0)
        self.assertEqual(result, self.output.read_text())

    def test_partial_union_excludes_entire_broken_file(self):
        self.graph(0)
        self.graph(2, "digraph g {99 [color=red]; broken;}")
        log = self.invoke(4, 1)
        self.assertIn("instances: 1/4", log)
        for slot in (1, 2, 3):
            self.assertIn(f"fuzzer{slot}/ipsm.dot", log)
        self.assertNotIn("99", self.output.read_text())

    def test_single_and_no_valid_graph_preserves_last_output(self):
        self.graph(0)
        self.invoke(1, 0)
        saved = self.output.read_bytes()
        self.graph(0, GRAPH[:-2])
        self.invoke(1, 1)
        self.assertEqual(saved, self.output.read_bytes())

    def test_master_is_authoritative_even_when_damaged(self):
        self.graph(0)
        self.graph(None, "digraph g {0 [color=blue]; 4294967295 [color=blue]; 0 -> 4294967295 [color=blue];}")
        self.assertIn("master graph: 1/1", self.invoke(3, 0))
        saved = self.output.read_text()
        self.assertIn("0 -> 4294967295 [key=new_edge, color=blue]", saved)
        self.assertNotIn("-3", saved)
        self.assertNotIn("red", saved)
        for invalid in (GRAPH[:-2], "digraph g {}", "digraph g {1 [color=blue]; 1 -> 2 [color=red];}"):
            self.graph(None, invalid)
            self.assertIn("master/ipsm.dot", self.invoke(3, 1))
            self.assertEqual(self.output.read_text(), saved)

    def test_legacy_inference_counts_missing_slots_and_prefers_recorded_count(self):
        self.graph(1)
        self.assertIn("instances: 1/2", self.invoke(None, 1))
        (self.root / "result.json").write_text('{"instances": 3}')
        self.assertIn("instances: 1/3", self.invoke(None, 1))
        self.graph(0)
        self.assertIn("instances: 2/2", self.invoke(2, 0))

    def test_bad_metadata_and_publish_error(self):
        self.graph(0)
        for count in (True, 0, 129, "3"):
            self.invoke(count, 2)
            self.assertFalse(self.output.exists())
        self.output.mkdir()
        before = set(self.root.iterdir())
        self.invoke(1, 2)
        self.assertEqual(set(self.root.iterdir()), before)
