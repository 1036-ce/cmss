#!/usr/bin/env python3
"""Issue-008 startup bounds, queue/latency observability, and idle-wait checks."""
import argparse
import fcntl
import json
import os
from pathlib import Path
import re
import shutil
import signal
import subprocess
import tempfile
import time

from cmss import LOCK, ROOT, SHM, digest, manifest, process_info, read_stats, source_files
from test_coverage_exit import wait_for
from test_network_isolation import base_env, make_inputs, pick_ports, write_launch_conf

CASES = (
    "arg-boundaries-no-side-effects",
    "single-instance-boundary",
    "metrics-and-latency-correlation",
    "idle-wait-and-stop-response",
)


def read_proc_cpu_seconds(pid):
    ticks_per_sec = os.sysconf(os.sysconf_names["SC_CLK_TCK"])
    fields = Path(f"/proc/{pid}/stat").read_text().rsplit(")", 1)[1].split()
    return (int(fields[11]) + int(fields[12])) / ticks_per_sec


def snapshot_tree(root):
    entries = {}
    for p in sorted(root.rglob("*")):
        rel = p.relative_to(root).as_posix()
        entries[rel] = "dir" if p.is_dir() else digest(p)
    return entries


def run_case(args, root, mode):
    runtime = root / "runtime"
    runtime.mkdir()
    result = {"case": mode, "status": "FAIL"}
    cmss = args.binaries / "cmss"
    proc = None

    try:
        if mode == "arg-boundaries-no-side-effects":
            sentinel = runtime / "sentinel.txt"
            sentinel.write_text("keep\n")
            dir_target = runtime / "dir_target"
            dir_target.mkdir()
            nonexec = runtime / "nonexec"
            nonexec.write_text("#!/bin/sh\nexit 0\n")
            nonexec.chmod(0o644)
            before_tree = snapshot_tree(runtime)

            shutdown_client = str(args.binaries / "checks/shutdown-client")
            invocations = [
                [],
                ["2"],
                ["", shutdown_client],
                [" 2", shutdown_client],
                ["2 ", shutdown_client],
                ["+2", shutdown_client],
                ["abc", shutdown_client],
                ["2a", shutdown_client],
                ["-1", shutdown_client],
                ["0", shutdown_client],
                ["129", shutdown_client],
                ["9999999999999999999999", shutdown_client],
                ["2", str(runtime / "missing-launcher")],
                ["2", str(dir_target)],
                ["2", str(nonexec)],
            ]
            for argv in invocations:
                p = subprocess.Popen([str(cmss), *argv], cwd=runtime, stdout=subprocess.PIPE,
                                     stderr=subprocess.PIPE, text=True, start_new_session=True)
                try:
                    out, err = p.communicate(timeout=5)
                except subprocess.TimeoutExpired:
                    p.send_signal(signal.SIGINT)
                    try:
                        out, err = p.communicate(timeout=10)
                    except subprocess.TimeoutExpired:
                        os.killpg(p.pid, signal.SIGKILL)
                        p.communicate(timeout=5)
                    raise RuntimeError(f"Expected immediate rejection for argv={argv}, but cmss kept running")
                if p.returncode == 0 or not (err or out).strip():
                    raise RuntimeError(f"Expected non-zero + diagnostic for argv={argv}, got rc={p.returncode}")
                if SHM.exists() or snapshot_tree(runtime) != before_tree:
                    raise RuntimeError(f"Side effect detected for invalid argv={argv}")
            result.update(tested_invocations=len(invocations), status="PASS")

        elif mode == "single-instance-boundary":
            with (runtime / "process.log").open("w") as log:
                proc = subprocess.Popen([str(cmss), "1", str(args.binaries / "checks/shutdown-client")],
                                        cwd=runtime, stdout=log, stderr=log, start_new_session=True)
            wait_for(lambda: (runtime / "ready-0").exists(), 10, "single instance ready")
            proc.send_signal(signal.SIGINT)
            rc = proc.wait(timeout=10)
            cvg = runtime / "cvg_map"
            if rc != 0 or not cvg.is_file() or len(cvg.read_bytes()) != 65536:
                raise RuntimeError(f"Single instance failed rc={rc}")
            if SHM.exists() or (runtime / ".cmss-task.lock").exists():
                raise RuntimeError("Single instance leaked shm or lock")
            result.update(exit_code=rc, status="PASS")

        elif mode == "metrics-and-latency-correlation":
            helper = args.binaries / "cmss-launch"
            server = runtime / "rtsp-endpoint-server"
            shutil.copy2(args.binaries / "checks/rtsp-endpoint-server", server)
            p0, p1 = pick_ports(2)
            make_inputs(runtime, 2, [p0, p1])
            conf = write_launch_conf(runtime, 2, "live555-rtsp", [p0, p1],
                                     args.binaries / "afl-fuzz", server)
            env = base_env(args.binaries)
            if CMSS_SHM_NAME := os.environ.get("CMSS_SHM_NAME"):
                env["CMSS_SHM_NAME"] = CMSS_SHM_NAME
            env["CMSS_LOG_LEVEL"] = "debug"
            env["CMSS_SUMMARY_INTERVAL_MS"] = "400"

            with (runtime / "process.log").open("w") as log:
                proc = subprocess.Popen([str(cmss), "2", str(helper), str(conf)],
                                        cwd=runtime, env=env, stdout=log, stderr=log,
                                        start_new_session=True)

            def fuzzers_ready():
                if proc.poll() is not None:
                    raise RuntimeError("CMSS exited during startup")
                recs = []
                for idx in (0, 1):
                    sf = runtime / f"work{idx}/launched.json"
                    if not sf.exists() or not (runtime / f"fuzzer{idx}/fuzzer_stats").exists():
                        return None
                    recs.append(json.loads(sf.read_text()))
                return recs

            records = wait_for(fuzzers_ready, 25, "two fuzzers ready")
            master_log = runtime / "master.log"
            wait_for(lambda: master_log.exists() and "master: metrics summary final=0" in master_log.read_text() and
                     "processed GET_SEED" in master_log.read_text(),
                     15, "periodic 400ms summary and GET_SEED trace")

            proc.send_signal(signal.SIGINT)
            rc = proc.wait(timeout=20)
            if rc != 0:
                raise RuntimeError(f"Expected clean exit 0, got rc={rc}")

            mlog = master_log.read_text()
            for token in (
                "idle wait strategy=sem_clockwait",
                "master: metrics summary final=0",
                "master: metrics summary final=1",
                "master: instance metrics sid=0",
                "master: instance metrics sid=1",
                "tasks_served=",
                "proc_ms=",
            ):
                if token not in mlog:
                    raise RuntimeError(f"Missing expected token {token!r} in master.log")
            if "DEBUG" not in mlog:
                raise RuntimeError("CMSS_LOG_LEVEL=debug did not enable DEBUG trace logs")
            m = re.search(
                r"master: metrics summary final=1.*?get_seed_rx=(\d+)\s+tasks_tx=(\d+)\s+pool=(\d+)\s+states=(\d+)\s+"
                r"uplink_hwm=(\d+)\s+downlink_hwm_max=(\d+)\s+uplink_slot_hwm=(\d+)\s+downlink_slot_hwm=(\d+)",
                mlog,
            )
            if not m:
                raise RuntimeError("Final metrics summary missing centralized scheduler/slot HWM fields")
            vals = [int(x) for x in m.groups()]
            if any(v <= 0 for v in vals):
                raise RuntimeError(f"Expected positive centralized summary metrics, got {vals}")
            final_section = mlog.rsplit("master: metrics summary final=1", 1)[1]
            for sid in (0, 1):
                im = re.search(
                    rf"master: instance metrics sid={sid}\s+alive=\d+\s+execs=(\d+)\s+tasks_served=(\d+)\s+submits=(\d+)",
                    final_section,
                )
                if not im or int(im.group(2)) <= 0 or int(im.group(3)) < 0:
                    raise RuntimeError(f"Missing or zero instance metrics for sid={sid} in final summary")
            cvg_check = subprocess.run([str(args.binaries / "validate_cvgmap"), "-c", str(runtime / "cvg_map")],
                                       cwd=runtime, capture_output=True, text=True, timeout=5)
            if cvg_check.returncode != 0 or "covered_edges=" not in cvg_check.stdout:
                raise RuntimeError(f"validate_cvgmap failed rc={cvg_check.returncode} out={cvg_check.stdout} err={cvg_check.stderr}")
            result.update(exit_code=rc, summary_metrics=vals, status="PASS")

        elif mode == "idle-wait-and-stop-response":
            env = dict(os.environ, CMSS_SUMMARY_INTERVAL_MS="1000")
            with (runtime / "process.log").open("w") as log:
                proc = subprocess.Popen([str(cmss), "2", str(args.binaries / "checks/shutdown-client")],
                                        cwd=runtime, env=env, stdout=log, stderr=log,
                                        start_new_session=True)
            wait_for(lambda: (runtime / "ready-0").exists() and (runtime / "ready-1").exists(),
                     10, "two idle shutdown clients ready")
            cpu_before = read_proc_cpu_seconds(proc.pid)
            time.sleep(3.0)
            cpu_after = read_proc_cpu_seconds(proc.pid)
            idle_cpu = cpu_after - cpu_before

            stop_t0 = time.monotonic()
            proc.send_signal(signal.SIGINT)
            rc = proc.wait(timeout=10)
            stop_elapsed = time.monotonic() - stop_t0

            mlog = (runtime / "master.log").read_text()
            if rc != 0 or SHM.exists() or (runtime / ".cmss-task.lock").exists():
                raise RuntimeError(f"Idle wait clean exit failed rc={rc}")
            if "idle wait strategy=sem_clockwait" not in mlog:
                raise RuntimeError("Master did not log sem_clockwait idle strategy")
            if "master: metrics summary final=0" not in mlog:
                raise RuntimeError("Periodic metrics summary missing during 3s idle run")
            if idle_cpu > 0.20:
                raise RuntimeError(f"Idle master CPU usage too high: {idle_cpu:.3f}s over 3s")
            if stop_elapsed >= 1.0:
                raise RuntimeError(f"Stop response too slow: {stop_elapsed:.3f}s")
            result.update(idle_cpu_seconds=round(idle_cpu, 4),
                          stop_response_seconds=round(stop_elapsed, 4),
                          exit_code=rc, status="PASS")

    except (OSError, ValueError, RuntimeError, subprocess.SubprocessError) as error:
        result["reason"] = str(error)
    finally:
        if proc is not None and proc.poll() is None:
            proc.send_signal(signal.SIGINT)
            try:
                proc.wait(timeout=10)
            except subprocess.TimeoutExpired:
                os.killpg(proc.pid, signal.SIGKILL)
                proc.wait(timeout=5)
                result["forced_cleanup"] = True
                result["status"] = "FAIL"
        result["shared_memory_released"] = not SHM.exists()
        if not result["shared_memory_released"]:
            result["status"] = "FAIL"
        (root / "result.json").write_text(json.dumps(result, indent=2) + "\n")
    return result


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--binaries", type=Path, default=ROOT / "target/release")
    parser.add_argument("--cases", default=",".join(CASES))
    parser.add_argument("--output", type=Path)
    args = parser.parse_args()
    args.binaries = args.binaries.resolve()

    with LOCK.open("a") as lock:
        fcntl.flock(lock, fcntl.LOCK_EX | fcntl.LOCK_NB)
        if SHM.exists():
            raise RuntimeError("mss_shm is already occupied; refusing to touch it")
        base = ROOT / "target/issue-008"
        base.mkdir(parents=True, exist_ok=True)
        out = args.output.resolve() if args.output else Path(tempfile.mkdtemp(prefix="obs-", dir=base))
        if args.output:
            out.mkdir(parents=True, exist_ok=False)
        before = manifest(source_files())
        results = []
        for mode in args.cases.split(","):
            if mode not in CASES:
                raise ValueError(f"Unknown case: {mode}")
            case_dir = out / mode
            case_dir.mkdir()
            results.append(run_case(args, case_dir, mode))
            print(mode, results[-1]["status"], results[-1].get("reason", ""), flush=True)
            if SHM.exists():
                raise RuntimeError("Case left mss_shm occupied; stopping")
        summary = {
            "status": "PASS" if all(r["status"] == "PASS" for r in results) else "FAIL",
            "cases": results,
            "source_manifest": before,
        }
        if before != manifest(source_files()):
            summary.update(status="FAIL", reason="Sources changed during test")
        (out / "result.json").write_text(json.dumps(summary, indent=2) + "\n")
    print(out)
    print(json.dumps({k: v for k, v in summary.items() if k != "source_manifest"}, indent=2))
    return 0 if summary["status"] == "PASS" else 1


if __name__ == "__main__":
    raise SystemExit(main())
