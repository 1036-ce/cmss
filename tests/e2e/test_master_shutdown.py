#!/usr/bin/env python3
"""Controller fault checks using a small client fixture, not real fuzzers."""
import argparse
import fcntl
import json
import os
from pathlib import Path
import signal
import subprocess
import tempfile
import time

from cmss import LOCK, ROOT, SHM

CASES = ("normal", "missing", "nonzero", "signaled", "wrong-pid",
         "write-error", "open-error", "fork-failure", "wait-eintr")


def run_case(binaries, mode, output):
    result = {"case": mode, "status": "FAIL", "fixture_is_real_fuzzer": False}
    env = dict(os.environ, CMSS_TEST_MODE=mode)
    if mode == "write-error":
        (output / "cvg_map.tmp").symlink_to("/dev/full")
    if mode == "open-error":
        (output / "cvg_map.tmp").mkdir()
    executable = binaries / ("checks/cmss-shutdown-faults"
                            if mode in ("fork-failure", "wait-eintr") else "cmss")
    with (output / "process.log").open("w") as log:
        process = subprocess.Popen([str(executable), "2",
                                    str(binaries / "checks/shutdown-client")],
                                   cwd=output, env=env, stdout=log, stderr=log,
                                   start_new_session=True)
    try:
        if mode != "fork-failure":
            deadline = time.monotonic() + 10
            while len(list(output.glob("ready-*"))) != 2:
                if process.poll() is not None or time.monotonic() > deadline:
                    raise RuntimeError("Controller fixture failed to become ready")
                time.sleep(.01)
            process.send_signal(signal.SIGINT)
        result["exit_code"] = process.wait(timeout=3 if mode == "fork-failure" else 10)
        result["shared_memory_released"] = not SHM.exists()
        successful = mode in ("normal", "wait-eintr")
        if (process.returncode == 0) != successful:
            raise RuntimeError("Controller exit code does not reflect child results")
        export_error = mode in ("write-error", "open-error")
        name = "cvg_map" if successful else "cvg_map.partial"
        if export_error:
            if (output / "cvg_map").is_file() or (output / "cvg_map.partial").exists():
                raise RuntimeError("Export error published a result bitmap")
        else:
            if (output / ("cvg_map.partial" if successful else "cvg_map")).exists():
                raise RuntimeError("Controller published the wrong bitmap kind")
            data = (output / name).read_bytes()
            expected = (253,) if mode == "missing" else (254, 255) if mode == "fork-failure" else (252,)
            if len(data) != 65536 or data[0] not in expected or data[1:] != bytes([255]) * 65535:
                raise RuntimeError("Exported bitmap does not preserve merged coverage")
        logs = (output / "master.log").read_text()
        if mode == "missing":
            if "missing" not in logs.lower() or "sid=0" not in logs:
                raise RuntimeError("Missing completion has no instance-specific diagnosis")
        elif mode in ("nonzero", "signaled"):
            pid = (output / "ready-0").read_text().strip()
            reason = "status=7" if mode == "nonzero" else "signal=9"
            if reason not in logs or f"pid={pid}" not in logs:
                raise RuntimeError("Abnormal exit has no PID-specific diagnosis")
        elif mode == "wrong-pid":
            if "unexpected or duplicate completion sid=0" not in logs:
                raise RuntimeError("Invalid completion owner was not diagnosed")
        elif export_error:
            if "export failed" not in logs.lower() or "coverage saved" in logs.lower():
                raise RuntimeError("Export error was not accurately diagnosed")
        elif mode == "fork-failure" and "incomplete startup" not in logs:
            raise RuntimeError("Partial startup was not diagnosed")
        if not result["shared_memory_released"]:
            raise RuntimeError("Controller left shared memory")
        result["status"] = "PASS"
    except (OSError, RuntimeError, subprocess.SubprocessError) as error:
        result["reason"] = str(error)
    finally:
        if process.poll() is None:
            # A failed regression may miss the first stop signal. Try only the
            # recorded fixture PIDs before terminating this test's own session.
            for path in output.glob("ready-*"):
                try:
                    os.kill(int(path.read_text()), signal.SIGINT)
                except (OSError, ValueError):
                    pass
            try:
                process.wait(timeout=3)
            except subprocess.TimeoutExpired:
                os.killpg(process.pid, signal.SIGKILL)
                process.wait(timeout=5)
            result["forced_cleanup"] = True
        (output / "result.json").write_text(json.dumps(result, indent=2) + "\n")
    return result


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--binaries", type=Path, required=True)
    parser.add_argument("--output", type=Path)
    parser.add_argument("--case", choices=(*CASES, "all"), default="all")
    args = parser.parse_args()
    with LOCK.open("a") as lock:
        fcntl.flock(lock, fcntl.LOCK_EX | fcntl.LOCK_NB)
        if SHM.exists():
            raise RuntimeError("mss_shm is occupied; refusing to touch it")
        base = ROOT / "target/issue-001-step4"
        base.mkdir(parents=True, exist_ok=True)
        output = args.output.resolve() if args.output else Path(tempfile.mkdtemp(prefix="run-", dir=base))
        if args.output:
            output.mkdir(parents=True, exist_ok=False)
        cases = CASES if args.case == "all" else (args.case,)
        results = []
        for mode in cases:
            directory = output / mode if args.case == "all" else output
            if args.case == "all":
                directory.mkdir()
            results.append(run_case(args.binaries.resolve(), mode, directory))
            print(mode, results[-1]["status"], flush=True)
            if SHM.exists():
                raise RuntimeError("Failed test left shared memory; stopping without deleting it")
        summary = {"status": "PASS" if all(r["status"] == "PASS" for r in results) else "FAIL",
                   "cases": results}
        if args.case == "all":
            (output / "result.json").write_text(json.dumps(summary, indent=2) + "\n")
    print(output)
    print(json.dumps(summary, indent=2))
    return 0 if summary["status"] == "PASS" else 1


if __name__ == "__main__":
    raise SystemExit(main())
