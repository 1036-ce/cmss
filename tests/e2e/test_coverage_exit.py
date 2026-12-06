#!/usr/bin/env python3
"""Short real-process coverage checks; not the required 60-second E2E."""
import argparse
import fcntl
import json
import os
from pathlib import Path
import shutil
import signal
import subprocess
import tempfile
import time

from cmss import (LocalE2E, LOCK, ROOT, SHM, check_fuzzer, digest, manifest,
                  preflight, process_info, read_stats, source_files)

PHASES = ("before-fork", "during-fork", "initialization", "loop", "no-new-seeds", "nonzero",
          "signaled", "missing", "partial-start", "wait-eintr")
EXIT_FAULTS = ("nonzero", "signaled", "missing")
EARLY_STOPS = ("before-fork", "during-fork")


def wait_for(predicate, seconds, description):
    deadline = time.monotonic() + seconds
    while time.monotonic() < deadline:
        value = predicate()
        if value:
            return value
        time.sleep(.02)
    raise RuntimeError(f"Timed out: {description}")


def snapshot(binaries, directory, name, shared_fd=None):
    path = directory / name
    command = [str(binaries / "checks/test-cvg-finalize"), "--snapshot", str(path)]
    if shared_fd is not None: command.append(str(shared_fd))
    probe = subprocess.run(command, pass_fds=() if shared_fd is None else (shared_fd,), check=True,
                           capture_output=True, text=True, timeout=5)
    return json.loads(probe.stdout), path.read_bytes()


def run_case(args, output):
    result = {"status": "FAIL", "phase": args.phase,
              "fault_injection": args.phase if args.phase in (*EXIT_FAULTS, *EARLY_STOPS, "partial-start", "wait-eintr") else None}
    case = LocalE2E(args, output, result)
    case.build = ROOT
    expected_code = 1 if args.phase in (*EXIT_FAULTS, "partial-start") else 0
    expected_map = None
    shared_fd = None
    try:
        launcher = case.prepare()
        config_path = case.runtime / "launch.json"
        config = json.loads(config_path.read_text())
        stdbuf = shutil.which("stdbuf")
        if not stdbuf:
            raise RuntimeError("stdbuf is required to observe initialization logs")
        for command in config["commands"]:
            command[0] = str(args.binaries / "afl-fuzz")
            if args.phase == "initialization":
                command[command.index("-D") + 1] = "200000"
            if args.phase == "no-new-seeds":
                # Existing -B interface: known coverage suppresses new queue
                # discoveries. This is an artificial baseline, not a benchmark.
                command[1:1] = ["-B", "known-bitmap"]
        if args.phase == "no-new-seeds":
            (case.runtime / "known-bitmap").write_bytes(bytes(65536))
        if args.phase in EXIT_FAULTS:
            config["commands"][0][0] = str(args.binaries / "checks/afl-fuzz-exit-faults")
        if args.phase in EARLY_STOPS:
            for command in config["commands"]:
                command[0] = str(args.binaries / "checks/afl-fuzz-exit-faults")
        expected_binaries = {slot: Path(command[0]) for slot, command in enumerate(config["commands"])}
        config["commands"] = [[stdbuf, "-oL", *command] for command in config["commands"]]
        config_path.write_text(json.dumps(config) + "\n")
        env = {k: v for k, v in os.environ.items()
               if not k.startswith(("AFL_", "CMSS_TEST_"))}
        env.update(AFL_PATH=str(args.binaries / "lib/afl"), AFL_NO_UI="1",
                   AFL_SKIP_CPUFREQ="1", AFL_NO_AFFINITY="1",
                   AFL_I_DONT_CARE_ABOUT_MISSING_CRASHES="1")
        if args.phase in (*EXIT_FAULTS, *EARLY_STOPS):
            env["CMSS_TEST_EXIT"] = args.phase
        executable = args.binaries / "cmss"
        if args.phase in ("partial-start", "wait-eintr"):
            executable = args.binaries / "checks/cmss-shutdown-faults"
            env["CMSS_TEST_MODE"] = "fork-failure" if args.phase == "partial-start" else "wait-eintr"
        result["command"] = [str(executable), "2", str(launcher)]
        with (case.runtime / "process.log").open("w") as log:
            case.process = subprocess.Popen(result["command"], cwd=case.runtime,
                                            env=env, stdout=log, stderr=log,
                                            start_new_session=True)
        if args.phase == "partial-start":
            # The delayed first child is stopped before exec after fork #2
            # fails. Do not claim two fuzzers entered their loops in this case.
            wait_for(lambda: case.process.poll() is not None, 5, "partial startup rollback")
            partial = (case.runtime / "cvg_map.partial").read_bytes()
            logs = (case.runtime / "master.log").read_text()
            if (case.process.returncode != 1 or len(partial) != 65536 or
                    "requested=2 started=1" not in logs):
                raise RuntimeError("Partial startup did not yield a diagnosed partial result")
            result.update(requested=2, started_children=1, real_fuzzers_verified=0,
                          limitation="first child stopped before exec", status="PASS")
            return result

        def records_ready():
            case.remember_children()
            if case.process.poll() is not None:
                raise RuntimeError("CMSS exited during initialization")
            path = case.runtime / "launch-state.json"
            records = json.loads(path.read_text()) if path.exists() else []
            if len(records) != 2:
                return None
            for record in records:
                pid = record["pid"]
                expected_binary = expected_binaries[record["slot"]]
                if Path(f"/proc/{pid}/exe").resolve() != expected_binary:
                    return None
                check_fuzzer(pid, case.process.pid, expected_binary,
                             process_info(pid)["start_ticks"])
            return records

        records = wait_for(records_ready, 20, "two real fuzzers")
        result["launch_records"] = records
        result["real_fuzzers_verified"] = 2
        if args.phase in EARLY_STOPS:
            wait_for(lambda: len(list(case.runtime.glob("before-fork-ready-*"))) == 2,
                     10, "signal handlers installed before the first fork")
            for record in records:
                ready = case.runtime / f"before-fork-ready-{record['pid']}"
                if ready.read_text().strip() != "0":
                    raise RuntimeError("Fuzzer forked before the early-stop barrier")
            result["stopped_before_first_fork"] = True
        elif args.phase == "initialization":
            wait_for(lambda: (
                (case.runtime / "process.log").read_bytes().count(b"Attempting dry run") >= 2 and
                (case.runtime / "process.log").read_bytes().count(b"probing local target") >= 1
            ), 20, "initial seed coverage")
            if any(b"into fuzzing loop" in path.read_bytes()
                   for path in case.runtime.glob("slave*.log")):
                raise RuntimeError("Initialization stop was too late")
        else:
            wait_for(case.ready, 45, "all fuzzers in the loop")
        # Retain this run's object for read-only final snapshots even if the
        # supervised controller has already unlinked its name after failure.
        shared_fd = os.open(SHM, os.O_RDONLY)
        before_pids, before_map = snapshot(args.binaries, case.runtime, "before-stop-shared-map", shared_fd)
        if before_pids != [0, 0]:
            raise RuntimeError("A running fuzzer published final completion")
        if args.phase in EARLY_STOPS:
            if before_map != bytes([255]) * 65536:
                raise RuntimeError("Unexpected early-stop shared coverage mutation")
            result["no_early_merge"] = True
        elif args.phase == "no-new-seeds":
            if before_map != bytes([0]) * 65536:
                raise RuntimeError("Expected -B all-zero baseline in shared cvg_map")
        elif args.phase == "initialization":
            if before_map == bytes([255]) * 65536:
                raise RuntimeError("Expected dry-run coverage to be claimed directly into shared cvg_map")
        case.remember_children()
        result["pids"] = [record["pid"] for record in records]
        # Request whole-task shutdown before individual barrier releases. A
        # required fuzzer exiting without this request is now a task failure.
        case.process.send_signal(signal.SIGINT)
        for pid in result["pids"]:
            os.kill(pid, signal.SIGINT)
            if args.phase in EARLY_STOPS:
                (case.runtime / f"before-fork-release-{pid}").touch()

        def exited():
            case.remember_children()
            return all(not Path(f"/proc/{pid}").exists() or
                       process_info(pid)["state"] == "Z" for pid in result["pids"])

        wait_for(exited, 3 if args.phase in EARLY_STOPS else 15, "fuzzer shutdown")
        result["forks_after_stop_request"] = len(list(case.runtime.glob("unexpected-fork-*")))
        if args.phase == "before-fork" and list(case.runtime.glob("unexpected-fork-*")):
            raise RuntimeError("Fuzzer started a target after the early stop request")
        completed, final_map = snapshot(args.binaries, case.runtime, "final-shared-map", shared_fd)
        result["completed_pids"] = completed
        local_maps = sorted(case.runtime.glob("fuzzer*/fuzz_bitmap"))
        if local_maps:
            raise RuntimeError(f"Unexpected per-instance fuzz_bitmap files created: {local_maps}")
        if args.phase in EARLY_STOPS and final_map != bytes([255]) * 65536:
            raise RuntimeError("Aborted early-stop phase must not pollute shared cvg_map")
        if args.phase not in EARLY_STOPS and final_map == bytes([255]) * 65536:
            raise RuntimeError("No instrumented coverage was exercised in shared cvg_map")
        if any(after & ~before for before, after in zip(before_map, final_map)):
            raise RuntimeError("A previously cleared shared bit was restored")
        result.update(final_union_equal=True, monotonic_between_snapshots=True,
                      local_map_count=0)
        if args.phase == "missing":
            fault_pid = records[0]["pid"]
            if (completed.count(0) != 1 or fault_pid in completed or
                    set(completed) - {0} != set(result["pids"]) - {fault_pid}):
                raise RuntimeError("Missing-record fault was not injected as intended")
            result["missing_sid"] = completed.index(0)
        elif set(completed) != set(result["pids"]):
            raise RuntimeError("Incorrect final-merge owner PID")
        stats = [read_stats(path) for path in sorted(case.runtime.glob("fuzzer*/fuzzer_stats"))]
        result["paths_found"] = [int(item["paths_found"]) for item in stats]
        result["paths_imported"] = [int(item["paths_imported"]) for item in stats]
        if args.phase == "no-new-seeds":
            if result["paths_found"] != [0, 0] or result["paths_imported"] != [0, 0]:
                raise RuntimeError("The no-new-seed case discovered or imported a seed")
            result["known_bitmap_baseline"] = "all-zero artificial -B bitmap"
        markers = (case.runtime / "process.log").read_bytes().count(
            b"We're done here. Have a nice day!")
        if markers != 2:
            raise RuntimeError("Fuzzers did not reach their normal shutdown boundary")
        result["shutdown_boundary_markers"] = markers
        result["status"] = "PASS"
    except (OSError, RuntimeError, subprocess.SubprocessError, ValueError) as error:
        result["reason"] = str(error)
    finally:
        case.stop()
        if shared_fd is not None: os.close(shared_fd)
        rows = Path("/proc/sysvipc/shm").read_text().splitlines()
        fields = rows[0].split()
        result["remaining_sysv_segments"] = [
            row for row in (dict(zip(fields, line.split())) for line in rows[1:])
            if int(row["cpid"]) in result.get("pids", [])]
        if (result.get("forced_cleanup_pids") or result.get("remaining_live_pids") or
                result["remaining_sysv_segments"] or
                result.get("exit_code") != expected_code or result.get("shutdown_timeout") or
                not result.get("shared_memory_released", True)):
            result.update(status="FAIL", cleanup_or_exit_failure=True)
        if result["status"] == "PASS":
            output_name = "cvg_map.partial" if expected_code else "cvg_map"
            other_name = "cvg_map" if expected_code else "cvg_map.partial"
            published = case.runtime / output_name
            if not published.exists() or (case.runtime / other_name).exists():
                result.update(status="FAIL", reason="Incorrect published bitmap kind")
            elif expected_map is not None and published.read_bytes() != expected_map:
                result.update(status="FAIL", reason="Published bitmap differs from snapshot")
            logs = (case.runtime / "master.log").read_text()
            if args.phase in ("nonzero", "signaled"):
                reason = "status=7" if args.phase == "nonzero" else "signal=9"
                if reason not in logs or f"pid={result['pids'][0]}" not in logs:
                    result.update(status="FAIL", reason="Missing fault PID diagnosis")
            if args.phase == "missing" and f"missing final merge completion sid={result['missing_sid']}" not in logs:
                result.update(status="FAIL", reason="Missing completion diagnosis")
        (output / "result.json").write_text(json.dumps(result, indent=2) + "\n")
    return result


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--phase", choices=(*PHASES, "all"), required=True)
    parser.add_argument("--output", type=Path)
    parser.add_argument("--binaries", type=Path, default=ROOT / "target/release")
    parser.add_argument("--server", type=Path,
                        default=ROOT / "runs/legacy-live555/testOnDemandRTSPServer")
    args = parser.parse_args()
    args.instances, args.cc, args.cxx = 2, "gcc-13", "g++-13"
    args.server, args.binaries = args.server.resolve(), args.binaries.resolve()
    with LOCK.open("a") as lock:
        fcntl.flock(lock, fcntl.LOCK_EX | fcntl.LOCK_NB)
        preflight(args)
        before = manifest(source_files())
        base = ROOT / "target/issue-001-step5"
        base.mkdir(parents=True, exist_ok=True)
        output = args.output.resolve() if args.output else Path(tempfile.mkdtemp(prefix="run-", dir=base))
        if args.output:
            output.mkdir(parents=True, exist_ok=False)
        original_phase = args.phase
        results = []
        for phase in PHASES if original_phase == "all" else (original_phase,):
            args.phase = phase
            directory = output / phase if original_phase == "all" else output
            if original_phase == "all":
                directory.mkdir()
            results.append(run_case(args, directory))
            print(phase, results[-1]["status"], flush=True)
            if not results[-1].get("shared_memory_released", False):
                break
        summary = {"status": "PASS" if len(results) == (len(PHASES) if original_phase == "all" else 1)
                   and all(r["status"] == "PASS" for r in results) else "FAIL",
                   "cases": results, "source_manifest": before,
                   "binary_sha256": {str(p): digest(p) for p in (
                       args.binaries / "cmss", args.binaries / "afl-fuzz",
                       args.binaries / "checks/cmss-shutdown-faults",
                       args.binaries / "checks/afl-fuzz-exit-faults") if p.exists()}}
        if before != manifest(source_files()):
            summary.update(status="FAIL", reason="Sources changed during the test")
        if original_phase == "all":
            (output / "result.json").write_text(json.dumps(summary, indent=2) + "\n")
    print(output)
    print(json.dumps({k: v for k, v in summary.items() if k != "source_manifest"}, indent=2))
    return 0 if summary["status"] == "PASS" else 1


if __name__ == "__main__":
    raise SystemExit(main())
