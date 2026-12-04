#!/usr/bin/env python3
"""Bounded IPC checks with real controller/client processes, not fuzzers."""
import argparse
import fcntl
import json
import os
from pathlib import Path
import signal
import subprocess
import tempfile
import time
from cmss import ROOT, LOCK, SHM, process_info, digest, manifest, source_files

CASES = ("resume", "stop", "slow-timeout", "request-timeout", "lock-death", "budget", "config-timeout")

def run(args, output, mode):
    output.mkdir()
    result = {"case": mode, "status": "FAIL", "fixture_is_real_fuzzer": False}
    started = time.monotonic()
    with (output / "process.log").open("w") as log:
        p = subprocess.Popen([str(args.binaries / "checks/cmss-ipc"), "2", str(args.binaries / "checks/ipc-client")],
                             cwd=output, env=dict(os.environ, CMSS_IPC_CASE=mode),
                             stdout=log, stderr=log, start_new_session=True)
    owned = {}
    requested_stop = False
    try:
        while p.poll() is None:
            for path in output.glob("ready-*"):
                pid = int(path.read_text())
                try: owned.setdefault(pid, process_info(pid)["start_ticks"])
                except FileNotFoundError: pass
            if mode in ("resume", "stop") and (output / "confirmed-0").exists():
                if int((output / "confirmed-0").read_text()) == 80:
                    if mode == "resume": (output / "resume").touch()
                    elif not requested_stop:
                        p.send_signal(signal.SIGINT); requested_stop = True
            if mode == "resume" and (output / "received-1").exists():
                if int((output / "received-1").read_text()) == 80 and not requested_stop:
                    p.send_signal(signal.SIGINT); requested_stop = True
            if time.monotonic() - started > (65 if mode == "config-timeout" else 40):
                raise RuntimeError("IPC scenario exceeded its exit bound")
            time.sleep(.01)
        logs = "\n".join(f.read_text() for f in output.glob("*.log"))
        success = mode in ("resume", "stop")
        if (p.returncode == 0) != success: raise RuntimeError("Incorrect controller success/failure exit")
        if not success:
            token = "budget-exhausted" if mode == "budget" else "timeout"
            if token not in logs: raise RuntimeError("Failure has no specific diagnosis")
            minimum = 45 if mode == "config-timeout" else 20
            if mode != "budget" and time.monotonic() - started < minimum - 1:
                raise RuntimeError("Scenario failed before the configured timeout")
        if mode == "resume":
            if int((output / "received-1").read_text()) != 80: raise RuntimeError("Missing numbered delivery")
        if success and len(list((output / "master").iterdir())) != 80:
            raise RuntimeError("Confirmed reports were not all archived")
        result.update(status="PASS", exit_code=p.returncode, seconds=time.monotonic()-started)
    except (OSError, ValueError, RuntimeError, subprocess.SubprocessError) as error:
        result["reason"] = str(error)
    finally:
        forced = []
        if p.poll() is None:
            p.send_signal(signal.SIGINT)
            try: p.wait(timeout=18)
            except subprocess.TimeoutExpired:
                forced.append(p.pid); p.kill(); p.wait(timeout=3)
        remaining = []
        for pid, identity in owned.items():
            try:
                if process_info(pid)["start_ticks"] == identity:
                    remaining.append(pid)
                    if process_info(pid)["state"] != "Z": os.kill(pid, signal.SIGKILL); forced.append(pid)
            except FileNotFoundError: pass
        result.update(forced_cleanup_pids=forced, remaining_pids=remaining, shared_memory_released=not SHM.exists())
        if forced or remaining or SHM.exists(): result["status"] = "FAIL"
        (output / "result.json").write_text(json.dumps(result, indent=2)+"\n")
    return result

def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--binaries", type=Path, default=ROOT / "target/release")
    parser.add_argument("--case", choices=(*CASES, "all"), default="all")
    parser.add_argument("--output", type=Path)
    args = parser.parse_args(); args.binaries = args.binaries.resolve()
    with LOCK.open("a") as lock:
        fcntl.flock(lock, fcntl.LOCK_EX | fcntl.LOCK_NB)
        if SHM.exists(): raise RuntimeError("mss_shm already owned; refusing to remove it")
        base = ROOT / "target/issue-004"; base.mkdir(parents=True, exist_ok=True)
        output = args.output.resolve() if args.output else Path(tempfile.mkdtemp(prefix="process-", dir=base))
        if args.output: output.mkdir(parents=True, exist_ok=False)
        before = manifest(source_files()); results = []
        for mode in CASES if args.case == "all" else (args.case,):
            print("IPC starting", mode, flush=True)
            results.append(run(args, output / mode, mode)); print(mode, results[-1]["status"], flush=True)
            if SHM.exists() or results[-1]["status"] != "PASS": break
        result = {"status": "PASS" if all(r["status"] == "PASS" for r in results) else "FAIL", "cases": results,
                  "source_manifest": before, "controller_sha256": digest(args.binaries / "checks/cmss-ipc"),
                  "client_sha256": digest(args.binaries / "checks/ipc-client")}
        if before != manifest(source_files()): result.update(status="FAIL", reason="Sources changed")
        (output / "result.json").write_text(json.dumps(result, indent=2)+"\n"); print(output)
    return 0 if result["status"] == "PASS" else 1
if __name__ == "__main__": raise SystemExit(main())
