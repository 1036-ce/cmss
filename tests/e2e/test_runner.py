"""Failure-path checks for the standalone local E2E harness."""

import contextlib
import importlib.util
import io
import json
from pathlib import Path
import shutil
import subprocess
import sys
import tempfile
import unittest
from unittest import mock


HERE = Path(__file__).resolve().parent
spec = importlib.util.spec_from_file_location("cmss_local_e2e", HERE / "cmss.py")
runner = importlib.util.module_from_spec(spec)
spec.loader.exec_module(runner)


class RunnerTests(unittest.TestCase):
    def invoke(self, directory, extra=()):
        output = directory / "output"
        with mock.patch.object(runner, "SHM", directory / "mss_shm"), \
                mock.patch.object(runner, "LOCK", directory / "e2e.lock"), \
                contextlib.redirect_stdout(io.StringIO()):
            code = runner.main(["--output", str(output), *extra])
        return code, json.loads((output / "result.json").read_text())

    def test_occupied_shared_memory_is_untouched_and_build_not_started(self):
        with tempfile.TemporaryDirectory() as temporary:
            directory = Path(temporary)
            shared = directory / "mss_shm"
            shared.write_bytes(b"owned by another run")
            with mock.patch.object(runner.LocalE2E, "run") as run:
                code, result = self.invoke(directory)
            self.assertEqual(code, 2)
            self.assertEqual(result["status"], "BLOCKED")
            self.assertEqual(shared.read_bytes(), b"owned by another run")
            run.assert_not_called()

    def test_missing_local_server_does_not_start_build(self):
        with tempfile.TemporaryDirectory() as temporary:
            directory = Path(temporary)
            with mock.patch.object(runner.LocalE2E, "run") as run:
                code, result = self.invoke(directory, ["--server", str(directory / "missing")])
            self.assertEqual(code, 2)
            self.assertEqual(result["status"], "BLOCKED")
            self.assertIn("--server", result["reason"])
            run.assert_not_called()

    def test_locked_test_does_not_start_build(self):
        import fcntl
        with tempfile.TemporaryDirectory() as temporary:
            directory = Path(temporary)
            with (directory / "e2e.lock").open("a") as lock:
                fcntl.flock(lock, fcntl.LOCK_EX | fcntl.LOCK_NB)
                with mock.patch.object(runner.LocalE2E, "run") as run:
                    code, result = self.invoke(directory)
            self.assertEqual(code, 2)
            self.assertIn("Another local E2E", result["reason"])
            run.assert_not_called()

    def test_stalled_live_fuzzer_fails_progress_check(self):
        with mock.patch.object(runner, "read_rchar", return_value=100):
            with self.assertRaisesRegex(RuntimeError, "no read progress"):
                runner.update_progress(123, 100, 0, 20)
        with mock.patch.object(runner, "read_rchar", return_value=101):
            self.assertEqual(runner.update_progress(123, 100, 0, 20), (101, 20))

    def test_stopped_or_reparented_fuzzer_is_rejected(self):
        for state, parent in [("T", 1), ("Z", 1), ("S", 2)]:
            with self.subTest(state=state, parent=parent), mock.patch.object(
                    runner, "process_info", return_value={"state": state, "ppid": parent, "start_ticks": 10}):
                with self.assertRaisesRegex(RuntimeError, "wrong parent"):
                    runner.check_fuzzer(123, 1, Path("/unused"), 10)

    def test_build_failure_does_not_prepare_or_launch_old_binaries(self):
        with tempfile.TemporaryDirectory() as temporary:
            output = Path(temporary)
            args = mock.Mock(server=HERE / "cmss.py", cc="gcc-13", cxx="g++-13")
            case = runner.LocalE2E(args, output, {})
            with mock.patch.object(runner.shutil, "copytree"), \
                    mock.patch.object(runner.shutil, "copy2"), \
                    mock.patch.object(runner.subprocess, "run", side_effect=subprocess.CalledProcessError(2, "make")), \
                    mock.patch.object(case, "prepare") as prepare, \
                    mock.patch.object(runner.subprocess, "Popen") as popen, \
                    contextlib.redirect_stdout(io.StringIO()):
                with self.assertRaises(subprocess.CalledProcessError):
                    case.run()
            prepare.assert_not_called()
            popen.assert_not_called()

    def test_concurrent_launchers_allocate_unique_slots_and_reject_extra(self):
        with tempfile.TemporaryDirectory() as temporary:
            directory = Path(temporary)
            launcher = directory / "launch.py"
            shutil.copy2(HERE / "launch.py", launcher)
            (directory / "launch.json").write_text(json.dumps(
                {"ports": [33001, 33002, 33003], "commands": [["/bin/true"]] * 3}))
            # These short-lived /bin/true children test allocation only; they are not E2E fuzzers.
            processes = [subprocess.Popen([sys.executable, str(launcher)]) for _ in range(3)]
            self.assertEqual([process.wait(timeout=5) for process in processes], [0, 0, 0])
            records = json.loads((directory / "launch-state.json").read_text())
            self.assertEqual([record["slot"] for record in records], [0, 1, 2])
            self.assertEqual({record["pid"] for record in records}, {process.pid for process in processes})
            extra = subprocess.run([sys.executable, str(launcher)], capture_output=True, text=True)
            self.assertNotEqual(extra.returncode, 0)
            self.assertEqual(json.loads((directory / "launch-state.json").read_text()), records)


if __name__ == "__main__":
    unittest.main()
