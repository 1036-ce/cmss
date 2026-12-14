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


class FuzzTests(unittest.TestCase):
    def test_startup_publishes_launch_counts_before_fuzzers_enter_their_loops(self):
        with tempfile.TemporaryDirectory() as temporary:
            root = Path(temporary).resolve()
            target = root / "targets/live555"
            (target / "assets").mkdir(parents=True)
            (target / "corpus").mkdir()
            value = copy.deepcopy(config.load("live555"))
            value["bench"]["workdir"] = "{run_dir}"
            process = mock.Mock(pid=1337000)
            process.poll.return_value = None
            tree = mock.Mock()
            tree.stop.return_value = {"exit_code": 0}
            launches = iter([[], [{"pid": 1337001}], [{"pid": 1337003}, {"pid": 1337001}]])
            snapshots = []

            def collect():
                records = next(launches, None)
                if records is None:
                    raise RuntimeError("fixture ended during startup")
                execution.write_json(root / "runtime/launch-state.json", records)

            def path(name):
                return root / "targets" if name == "/opt/cmss/bench" else Path(name)

            tree.collect.side_effect = collect
            with mock.patch.object(fuzz, "Path", side_effect=path), \
                    mock.patch.object(fuzz, "SHM", root / "unused-shm"), \
                    mock.patch.object(fuzz.subprocess, "run"), \
                    mock.patch.object(fuzz.subprocess, "Popen", return_value=process), \
                    mock.patch.object(fuzz, "ProcessTree", return_value=tree), \
                    mock.patch.object(fuzz, "info", return_value={"state": "S"}), \
                    mock.patch.object(fuzz.time, "sleep", side_effect=lambda unused:
                                      snapshots.append(json.loads((root / "state.json").read_text()))):
                result, _ = fuzz.run(value, 3, 60, root, "live555")
            self.assertEqual(snapshots, [{"phase": "startup", "started_instances": n, "instances": 3}
                                         for n in (0, 1, 2)])
            self.assertEqual(result["reason"], "fixture ended during startup")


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

            def replay_one(*unused):
                self.assertEqual(json.loads((root / "state.json").read_text()),
                                 {"phase": "coverage", "replayed": 0, "total": 1})
                return {"status": "FAIL", "reason": "fixture replay error"}

            with mock.patch.object(replay, "replay_one", side_effect=replay_one), \
                    mock.patch.object(replay, "collect", return_value=counters):
                result = replay.run(value, manifest, root, "live555", root / "targets")
            self.assertEqual(result["status"], "FAIL")
            self.assertEqual(result["failed"], 1)
            self.assertTrue((root / "coverage/result.json").is_file())


class ProgressTests(unittest.TestCase):
    def test_startup_refreshes_launched_count_and_keeps_it_when_unavailable(self):
        stream = io.StringIO()
        progress = execution.Progress(60, stream)
        progress.update({"phase": "startup", "started_instances": 0, "instances": 3})
        progress.update({"phase": "startup", "started_instances": 2, "instances": 3})
        before = stream.getvalue()
        for started, total in ((2, 3), (None, 3), (True, 3), (1.5, 3), (-1, 3), (4, 3), (0, 0)):
            progress.update({"phase": "startup", "started_instances": started, "instances": total})
        progress.update({"phase": "startup"})  # Older images omit instance counts.
        self.assertEqual(stream.getvalue(), before)
        progress.update({"phase": "startup", "started_instances": 3, "instances": 3})
        progress.update({"phase": "fuzzing", "seconds": 0})
        progress.finish()
        self.assertEqual(stream.getvalue(), "\r[bench] startup 0/3\r[bench] startup 2/3"
                         "\r[bench] startup 3/3\n\r[bench] fuzzing 0.0% ETA 00:01:00\n")

    def test_fuzzing_eta_uses_running_seconds_and_rounds_remaining_time_up(self):
        for duration, elapsed, expected in ((60, 15, "25.0% ETA 00:00:45"),
                                             (60, 59.9, "99.8% ETA 00:00:01"),
                                             (60, 60, "100.0% ETA 00:00:00"),
                                             (60, 80, "100.0% ETA 00:00:00"),
                                             (60, -5, "0.0% ETA 00:01:00"),
                                             (90061, 0, "0.0% ETA 25:01:01")):
            with self.subTest(duration=duration, elapsed=elapsed):
                stream = io.StringIO()
                progress = execution.Progress(duration, stream)
                progress.update({"phase": "fuzzing", "seconds": elapsed})
                before = stream.getvalue()
                for missing in (None, "15", True, float("nan"), float("inf")):
                    progress.update({"phase": "fuzzing", "seconds": missing})
                self.assertEqual(stream.getvalue(), before)
                progress.finish()
                self.assertEqual(stream.getvalue(), f"\r[bench] fuzzing {expected}\n")

    def test_coverage_displays_exact_counts_including_empty_queue(self):
        stream = io.StringIO()
        progress = execution.Progress(60, stream)
        progress.update({"phase": "coverage", "replayed": 0, "total": 0})
        progress.update({"phase": "coverage", "replayed": 0, "total": 12})
        progress.update({"phase": "coverage", "replayed": 7, "total": 12})
        progress.update({"phase": "coverage", "replayed": 12, "total": 12})
        progress.finish()
        self.assertEqual(stream.getvalue(), "\r[bench] coverage 0/0\r[bench] coverage 0/12"
                         "\r[bench] coverage 7/12\r[bench] coverage 12/12\n")

    def test_refresh_flush_and_stage_line_lifecycle(self):
        stream = mock.Mock(wraps=io.StringIO())
        progress = execution.Progress(60, stream)
        progress.update({"phase": "startup"})
        self.assertEqual(stream.flush.call_count, 1)
        progress.update({"phase": "startup", "seconds": 1000})
        self.assertEqual(stream.flush.call_count, 1)
        progress.update({"phase": "fuzzing", "seconds": 15})
        progress.update({"phase": "fuzzing", "seconds": 15.001})
        self.assertEqual(stream.flush.call_count, 3)  # newline, then changed content
        progress.update({"phase": "fuzzing", "seconds": 30})
        progress.update({"phase": "coverage", "replayed": 1, "total": 4})
        progress.update({"phase": "finished", "status": "FAIL"})
        progress.finish()
        progress.finish()
        self.assertEqual(stream.getvalue(),
                         "\r[bench] startup\n\r[bench] fuzzing 25.0% ETA 00:00:45"
                         "\r[bench] fuzzing 50.0% ETA 00:00:30\n"
                         "\r[bench] coverage 1/4\n\r[bench] finished\n")

    def test_percent_clamps_and_rejects_unavailable_values(self):
        for completed, total, expected in ((15, 60, 25), (1, 3, 100 / 3), (0, 4, 0),
                                            (-2, 4, 0), (5, 4, 100), (1e308, 1e-308, 100),
                                            (0, 0, None), (1, -1, None), (None, 2, None),
                                            ("1", 2, None), (True, 2, None), (2, False, None),
                                            (float("nan"), 2, None), (2, float("inf"), None)):
            with self.subTest(completed=completed, total=total):
                actual = execution.Progress.percent(completed, total)
                if expected is None:
                    self.assertIsNone(actual)
                else:
                    self.assertAlmostEqual(actual, expected)

    def test_shorter_refresh_erases_tail_without_extra_newline(self):
        stream = io.StringIO()
        progress = execution.Progress(60, stream)
        progress.update({"phase": "coverage", "replayed": 100, "total": 100})
        progress.update({"phase": "coverage", "replayed": 0, "total": 100})
        progress.finish()
        self.assertEqual(stream.getvalue(), "\r[bench] coverage 100/100\r[bench] coverage 0/100  \n")

    def test_missing_or_unreadable_progress_preserves_last_display(self):
        stream = io.StringIO()
        progress = execution.Progress(60, stream)
        progress.update({"phase": "coverage", "replayed": 1, "total": 4})
        before = stream.getvalue()
        for state in ({"phase": "coverage"}, {"phase": "coverage", "replayed": 1, "total": 0},
                      {"phase": "coverage", "replayed": -1, "total": 4},
                      {"phase": "coverage", "replayed": True, "total": 4},
                      {"phase": "coverage", "replayed": 2.5, "total": 4},
                      {"phase": "coverage", "replayed": 2, "total": "4"},
                      {"phase": "coverage", "replayed": float("nan"), "total": 4},
                      {}, [], None, {"phase": []}):
            progress.update(state)
        path = mock.Mock()
        for error in (FileNotFoundError(), PermissionError(), UnicodeError()):
            path.read_text.side_effect = error
            progress.read(path)
        path.read_text.side_effect = None
        path.read_text.return_value = "{incomplete"
        progress.read(path)
        self.assertEqual(stream.getvalue(), before)
        path.read_text.return_value = '{"phase": "coverage", "replayed": 2, "total": 4}'
        progress.read(path)
        self.assertTrue(stream.getvalue().endswith("\r[bench] coverage 2/4"))

    def test_unavailable_new_stage_never_reuses_previous_stage_percentage(self):
        stream = io.StringIO()
        progress = execution.Progress(60, stream)
        progress.update({"phase": "fuzzing", "seconds": 60})
        progress.update({"phase": "coverage"})
        progress.finish()
        self.assertEqual(stream.getvalue(), "\r[bench] fuzzing 100.0% ETA 00:00:00\n\r[bench] coverage\n")


class HostTests(unittest.TestCase):
    def run_snapshots(self, root, snapshots, status="PASS", target="live555", final_state=None, instances=None):
        output = root / target
        attach = mock.Mock(returncode=0)
        frames = iter(snapshots)

        def poll():
            state = next(frames, None)
            if state is None:
                if final_state is not None:
                    (output / "state.json").write_text(json.dumps(final_state))
                return 0
            if isinstance(state, BaseException):
                raise state
            (output / "state.json").write_text(state if isinstance(state, str) else json.dumps(state))
            return None

        attach.poll.side_effect = poll

        def command(argv, log, **unused):
            if argv[1:3] == ["image", "ls"]:
                return "sha256:fixture"
            if argv[1:3] == ["image", "inspect"]:
                return json.dumps([{"Id": "sha256:fixture"}])
            if argv[1] == "run":
                return json.dumps({"api": 1, "metadata": {}})
            if argv[1] == "create":
                execution.write_json(output / "container-result.json",
                                     {"status": status, **({"reason": "fixture failure"} if status == "FAIL" else {})})
                return "fixture-container"
            if argv[1] == "inspect":
                return "false" if "{{.State.Running}}" in argv else json.dumps({"ExitCode": 0})
            return "29.10.1"

        stream = io.StringIO()
        settings = config.load(target)
        with mock.patch.object(execution, "load", return_value=settings), \
                mock.patch.object(execution.shutil, "which", return_value="/usr/bin/docker"), \
                mock.patch.object(execution, "command", side_effect=command), \
                mock.patch.object(execution.subprocess, "Popen", return_value=attach), \
                mock.patch.object(execution.time, "sleep") as sleep, \
                contextlib.redirect_stdout(stream):
            code = execution.run(target, 60, output=output, root=root, instances=instances)
        self.assertTrue(all(call == mock.call(1) for call in sleep.call_args_list))
        self.assertTrue(json.loads((output / "result.json").read_text())["container_removed"])
        return code, stream.getvalue()

    def test_ptrace_capability_is_limited_to_forked_daapd(self):
        with tempfile.TemporaryDirectory() as temporary:
            root = Path(temporary)
            for target in sorted(config.SUPPORTED_TARGETS):
                with self.subTest(target=target):
                    code, _ = self.run_snapshots(root, [], target=target)
                    self.assertEqual(code, 0)
                    result = json.loads((root / target / "result.json").read_text())
                    self.assertEqual("--cap-add=SYS_PTRACE" in result["create_command"], target == "forked-daapd")
                    self.assertIn("--shm-size=2g", result["create_command"])

    def test_large_instance_containers_receive_shared_memory_capacity(self):
        for instances in (16, 32, 64, 128):
            with self.subTest(instances=instances), tempfile.TemporaryDirectory() as temporary:
                root = Path(temporary)
                code, _ = self.run_snapshots(root, [], instances=instances)
                self.assertEqual(code, 0)
                result = json.loads((root / "live555/result.json").read_text())
                create = result["create_command"]
                self.assertEqual(create.count("--shm-size=2g"), 1)
                self.assertLess(create.index("--shm-size=2g"), create.index("sha256:fixture"))
                self.assertEqual(result["instances"], instances)

    def test_readiness_configuration_and_timeout_do_not_skip_initial_seeds(self):
        ready_targets = {target for target in config.SUPPORTED_TARGETS
                         if config.load(target)["bench"]["env"].get("CMSS_TARGET_READY") == "socket"}
        self.assertEqual(ready_targets, {"kamailio", "forked-daapd"})
        settings = config.load("forked-daapd")["bench"]
        args = settings["afl_fuzz_args"]
        self.assertNotIn("-D", args)
        self.assertEqual(args[args.index("-t") + 1], "15000")
        self.assertEqual(settings["startup_timeout_seconds"], 600)

    def test_polling_formats_snapshots_and_reads_terminal_state(self):
        with tempfile.TemporaryDirectory() as temporary:
            code, text = self.run_snapshots(Path(temporary), [
                "{incomplete", [], {"phase": "startup"}, {"phase": "startup"},
                {"phase": "startup", "started_instances": 0, "instances": 3},
                {"phase": "startup", "started_instances": 2, "instances": 3},
                {"phase": "startup"},
                {"phase": "fuzzing", "seconds": 15}, {"phase": "fuzzing", "seconds": 15.001},
                "{temporarily unreadable", {"phase": "coverage", "replayed": 0, "total": 2},
                {"phase": "coverage", "replayed": 1, "total": 2}],
                final_state={"phase": "finished", "status": "PASS"})
        self.assertEqual(code, 0)
        self.assertIn("results:", text)
        self.assertIn("\r[bench] starting container\n\r[bench] startup"
                      "\r[bench] startup 0/3\r[bench] startup 2/3\n"
                      "\r[bench] fuzzing 25.0% ETA 00:00:45\n\r[bench] coverage 0/2"
                      "\r[bench] coverage 1/2\n\r[bench] finished\n[bench] PASS:", text)
        self.assertNotIn("100.0%", text)

    def test_failed_and_interrupted_runs_end_line_without_completing_progress(self):
        for interrupted in (False, True):
            with self.subTest(interrupted=interrupted), tempfile.TemporaryDirectory() as temporary:
                snapshots = [{"phase": "fuzzing", "seconds": 12}]
                if interrupted:
                    snapshots.append(KeyboardInterrupt())
                code, text = self.run_snapshots(Path(temporary), snapshots, status="FAIL")
                self.assertEqual(code, 1)
                self.assertIn("\r[bench] fuzzing 20.0% ETA 00:00:48\n[bench] FAIL:", text)
                self.assertIn("Interrupted by user" if interrupted else "fixture failure", text)
                self.assertNotIn("100.0%", text)

    def test_consecutive_targets_start_with_fresh_progress(self):
        with tempfile.TemporaryDirectory() as temporary:
            for target in ("live555", "openssl"):
                code, text = self.run_snapshots(Path(temporary), [
                    {"phase": "fuzzing", "seconds": 0},
                    {"phase": "coverage", "replayed": 1, "total": 2}], target=target)
                self.assertEqual(code, 0)
                self.assertIn("\r[bench] starting container\n\r[bench] fuzzing 0.0% ETA 00:01:00\n", text)
                self.assertIn("\r[bench] coverage 1/2\n[bench] PASS:", text)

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
