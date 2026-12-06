"""Checks for catalog integrity and false-success prevention in bench stages."""

import contextlib
import copy
import io
import json
from pathlib import Path
import struct
import subprocess
import tempfile
import unittest
from unittest import mock

from bench.common import catalog, config, execution, fuzz, replay


def sequence(*parts):
    return b"".join(struct.pack("<I", len(part)) + part for part in parts)


class CatalogTests(unittest.TestCase):
    def test_message_boundaries_reject_truncation(self):
        self.assertEqual(catalog.messages(sequence(b"abc", b"")), [b"abc", b""])
        for data in (b"\x01", struct.pack("<I", 10) + b"a"):
            with self.subTest(data=data), self.assertRaises(ValueError):
                catalog.messages(data)

    def test_master_queue_deduplicates_content_and_retains_both_sources(self):
        with tempfile.TemporaryDirectory() as temporary:
            root = Path(temporary)
            runtime = root / "runtime"
            directory = runtime / "master/replayable-queue"
            directory.mkdir(parents=True)
            (directory / "id:000000,orig:sid0").write_bytes(sequence(b"OPTIONS test\r\n\r\n"))
            (directory / "id:000001,src:sid1").write_bytes(sequence(b"OPTIONS test\r\n\r\n"))
            collector = catalog.Catalog(runtime, root / "catalog")
            collector.scan("startup")
            value = collector.save()
            self.assertEqual(len(value["sequences"]), 1)
            self.assertEqual(len(value["sequences"][0]["sources"]), 2)
            self.assertEqual(len(list((root / "catalog/sequences").glob("*"))), 1)

    def test_invalid_final_sample_is_reported_not_silently_skipped(self):
        with tempfile.TemporaryDirectory() as temporary:
            root = Path(temporary)
            directory = root / "runtime/master/replayable-queue"
            directory.mkdir(parents=True)
            (directory / "broken").write_bytes(struct.pack("<I", 99) + b"x")
            (directory / "empty").write_bytes(b"")
            collector = catalog.Catalog(root / "runtime", root / "catalog")
            collector.scan("final_snapshot", final=True)
            invalid = collector.save()["invalid_files"]
            self.assertIn("master/replayable-queue/broken", invalid)
            self.assertIn("master/replayable-queue/empty", invalid)

    def test_missing_master_queue_and_snapshot_metrics_ignore_ipsm_and_hidden(self):
        with tempfile.TemporaryDirectory() as temporary:
            root = Path(temporary)
            runtime = root / "runtime"
            runtime.mkdir()
            collector = catalog.Catalog(runtime, root / "catalog")
            collector.scan("startup")
            self.assertEqual(collector.save()["sequences"], [])

            (runtime / "master").mkdir()
            (runtime / "master/ipsm.dot").write_text("digraph g {}\n")
            qdir = runtime / "master/queue"
            qdir.mkdir()
            (qdir / ".tmp.123.hidden").write_bytes(b"ignore")
            (qdir / "id:000000,orig:sid0").write_bytes(b"seed-a")
            (qdir / "id:000001,src:sid1").write_bytes(b"seed-b")
            f0 = runtime / "fuzzer0"
            f0.mkdir()
            (f0 / "fuzzer_stats").write_text(
                "execs_done : 10\npaths_found : 2\npaths_imported : 0\n"
                "paths_total : 2\nunique_crashes : 0\nunique_hangs : 0\n"
            )
            metrics = fuzz.snapshot_metrics(runtime, 1)
            self.assertEqual(metrics["master_files"], 2)
            self.assertEqual(metrics["master_unique_sha256"], 2)


class ReplayTests(unittest.TestCase):
    def test_zero_replayer_exit_without_new_gcov_data_fails(self):
        with tempfile.TemporaryDirectory() as temporary:
            root = Path(temporary)
            binary = root / "server"
            binary.with_suffix(".gcda").write_bytes(b"old coverage")
            sample = root / "sample.raw"
            sample.write_bytes(sequence(b"OPTIONS test\r\n\r\n"))
            process = mock.Mock(returncode=None)
            process.poll.side_effect = lambda: process.returncode
            process.wait.side_effect = lambda **unused: setattr(process, "returncode", 0)
            settings = {"target": str(binary), "target_args": ["8554"], "replayer": "/unused",
                        "replay_args": ["RTSP", "8554"], "per_sample_timeout_seconds": 5}
            with mock.patch.object(replay.subprocess, "Popen", return_value=process), \
                    mock.patch.object(replay.subprocess, "run", return_value=mock.Mock(returncode=0)), \
                    mock.patch.object(replay.socket, "create_connection"), \
                    mock.patch.object(replay.time, "sleep"):
                value = replay.replay_one(settings, sample, root, root, 1, root)
            self.assertEqual(value["status"], "FAIL")
            self.assertIn(".gcda", value["reason"])

    def test_failed_replay_cannot_produce_overall_coverage_pass(self):
        with tempfile.TemporaryDirectory() as temporary:
            root = Path(temporary)
            source = root / "source"
            source.mkdir()
            (source / "note.gcno").write_bytes(b"fixture")
            (root / "targets/live555/assets").mkdir(parents=True)
            value = copy.deepcopy(config.load("live555"))
            value["bench"]["coverage"]["source_root"] = str(source)
            manifest = {"invalid_files": {}, "sequences": [{"sha256": "sample", "first_observed_seconds": 0, "phase": "startup"}]}
            counters = {"lines_covered": 1, "lines_total": 2, "lines_percent": 50,
                        "branches_covered": 1, "branches_total": 2, "branches_percent": 50}
            with mock.patch.object(replay, "replay_one", return_value={"status": "FAIL", "reason": "fixture replay error"}), \
                    mock.patch.object(replay, "collect", return_value=counters):
                result = replay.run(value, manifest, root, "live555", root / "targets")
            self.assertEqual(result["status"], "FAIL")
            self.assertEqual(result["failed"], 1)
            self.assertTrue((root / "coverage/result.json").is_file())


class HostTests(unittest.TestCase):
    def test_missing_image_does_not_create_container_or_automatically_rebuild(self):
        with tempfile.TemporaryDirectory() as temporary:
            root = Path(temporary)
            calls = []

            def command(argv, log, **unused):
                calls.append(argv)
                return "" if argv[1:3] == ["image", "ls"] else "29.10.1"

            with mock.patch.object(execution, "load", return_value=config.load("live555")), \
                    mock.patch.object(execution.shutil, "which", return_value="/usr/bin/docker"), \
                    mock.patch.object(execution, "command", side_effect=command), \
                    contextlib.redirect_stdout(io.StringIO()):
                code = execution.run("live555", 65, output=root / "output", root=root)
            self.assertEqual(code, 2)
            self.assertFalse(any(argv[1] in ("create", "build") for argv in calls))
            result = json.loads((root / "output/result.json").read_text())
            self.assertEqual(result["status"], "BLOCKED")

    def test_container_exit_zero_cannot_hide_failed_coverage(self):
        with tempfile.TemporaryDirectory() as temporary:
            root = Path(temporary)
            output = root / "output"

            def command(argv, log, **unused):
                if argv[1:3] == ["image", "ls"]:
                    return "sha256:fixture"
                if argv[1:3] == ["image", "inspect"]:
                    return json.dumps([{"Id": "sha256:fixture"}])
                if argv[1] == "run":
                    return json.dumps({"api": 1, "metadata": {}})
                if argv[1] == "create":
                    (output / "container-result.json").write_text(json.dumps(
                        {"status": "FAIL", "coverage": {"status": "FAIL"}, "reason": "gcov fixture failure"}))
                    return "fixture-container"
                if argv[1] == "inspect":
                    return "false" if "{{.State.Running}}" in argv else json.dumps({"ExitCode": 0})
                return "29.10.1"

            attach = mock.Mock(returncode=0)
            attach.poll.return_value = 0
            with mock.patch.object(execution, "load", return_value=config.load("live555")), \
                    mock.patch.object(execution.shutil, "which", return_value="/usr/bin/docker"), \
                    mock.patch.object(execution, "command", side_effect=command), \
                    mock.patch.object(execution.subprocess, "Popen", return_value=attach), \
                    contextlib.redirect_stdout(io.StringIO()):
                code = execution.run("live555", 65, output=output, root=root)
            self.assertEqual(code, 1)
            self.assertEqual(json.loads((output / "result.json").read_text())["status"], "FAIL")


if __name__ == "__main__":
    unittest.main()
