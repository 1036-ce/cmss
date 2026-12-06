#!/usr/bin/env python3
"""Real CMSS seed propagation at controlled main-loop and mutation boundaries."""
import argparse
import fcntl
import hashlib
import json
import os
from pathlib import Path
import re
import shutil
import signal
import struct
import subprocess
import tempfile
import time

from cmss import (LocalE2E, LOCK, ROOT, SHM, check_fuzzer, digest, manifest,
                  preflight, process_info, read_stats, source_files)
from test_coverage_exit import wait_for


def messages(path):
    data = path.read_bytes() if path.exists() else b""
    frames, offset = [], 0
    while offset + 4 <= len(data):
        size, = struct.unpack_from("=I", data, offset)
        if not 0 < size <= 65536:
            raise RuntimeError("Invalid fixture capture frame")
        if offset + 4 + size > len(data):
            break
        frames.append(data[offset+4:offset+4+size]); offset += 4 + size
    return frames


def run_case(args, output, phase):
    result = {"phase": phase, "status": "FAIL", "notification_source": "test driver using production IPC as sid 0"}
    case = LocalE2E(args, output, result); case.build = ROOT
    records = []
    try:
        launcher = case.prepare()
        config_path = case.runtime / "launch.json"
        config = json.loads(config_path.read_text())
        stdbuf = shutil.which("stdbuf")
        if not stdbuf:
            raise RuntimeError("stdbuf is required")
        commands = []
        for slot, port in enumerate(config["ports"]):
            directory = case.runtime / f"input{slot}"
            for path in directory.iterdir():
                path.unlink()
            (directory / "base").write_bytes(b"OPTIONS /base RTSP/1.0\r\nCSeq: 1\r\n\r\n")
            commands.append([stdbuf, "-oL", str(args.fuzzer), "-i", directory.name,
                             "-N", f"tcp://127.0.0.1/{port}", "-P", "RTSP", "-D", "10000",
                             "-t", "30000" if phase == "mixed" else "1000", "-m", "none", str(case.runtime / "testOnDemandRTSPServer"),
                             str(port), f"wire{slot}"])
        config["commands"] = commands; config_path.write_text(json.dumps(config)+"\n")
        env = {k: v for k, v in os.environ.items() if not k.startswith(("AFL_", "CMSS_SYNC_"))}
        env.update(AFL_PATH=str(args.binaries / "lib/afl"), AFL_NO_UI="1", AFL_NO_AFFINITY="1",
                   AFL_SKIP_CPUFREQ="1", AFL_I_DONT_CARE_ABOUT_MISSING_CRASHES="1",
                   CMSS_SYNC_MODE="main" if phase == "main" else "mutation")
        if phase == "stop": env["CMSS_SYNC_STOP_IMPORT"] = "1"
        if phase == "mixed": env["CMSS_SYNC_MIXED_ACK"] = "1"
        with (case.runtime / "process.log").open("w") as log:
            case.process = subprocess.Popen([str(args.binaries / "cmss"), "2", str(launcher)],
                                            cwd=case.runtime, env=env, stdout=log, stderr=log,
                                            start_new_session=True)

        def ready():
            case.remember_children()
            if case.process.poll() is not None: raise RuntimeError("CMSS exited during startup")
            path = case.runtime / "launch-state.json"
            current = json.loads(path.read_text()) if path.exists() else []
            if len(current) != 2: return None
            for record in current:
                pid = record["pid"]
                marker = case.runtime / f"test-sync-ready-{pid}"
                if not marker.exists(): return None
                check_fuzzer(pid, case.process.pid, args.fuzzer, process_info(pid)["start_ticks"])
            return current

        records = wait_for(ready, 30, "two real fuzzers at the requested entry")
        result["launch_records"] = records
        stats = [read_stats(case.runtime / f"fuzzer{sid}/fuzzer_stats") for sid in (0, 1)]
        sender, receiver = [int(s["fuzzer_pid"]) for s in stats]
        result.update(sender_pid=sender, receiver_pid=receiver)
        # Fixed binary sample with a zero-free SHA512 digest. This exercises
        # the formerly out-of-bounds key construction in the real master path.
        second = b"PLAY /second RTSP/1.0\r\nCSeq: 2\r\n\r\n"
        first = b"OPTIONS /SYNC_MAGIC_4d819b76 RTSP/1.0\r\nX: a\x00b\r\nN: 0\r\n\r\n"
        sample = first+second
        sample_hash = hashlib.sha512(sample).digest()
        if b"\0" in sample_hash: raise RuntimeError("Fixture digest must be zero-free")
        result["sample_sha512"] = sample_hash.hex()
        seed_name = "source/queue/id:900000,sync"
        seed = case.runtime / seed_name; seed.parent.mkdir(parents=True); seed.write_bytes(sample)
        result["sample_sha256"] = digest(seed)

        def ipc(*arguments):
            return subprocess.check_output([str(args.binaries / "checks/sync-ipc"), *map(str, arguments)],
                                           cwd=case.runtime, text=True, timeout=5).strip()

        ipc("notify", 0, seed_name)
        wait_for(lambda: int(ipc("pending", 1)) > 0, 5, "master broadcast queued for receiver")
        result["notification_pending_before_entry"] = True
        archives = [p for p in (case.runtime / "master").iterdir() if p.is_file() and p.name.startswith("seed:") and p.read_bytes() == sample]
        if len(archives) != 1: raise RuntimeError("Expected one completed master archive before publication")
        published_name = archives[0].relative_to(case.runtime).as_posix()
        if len(published_name.encode()) >= 128: raise RuntimeError("Archive path exceeds wire capacity")
        seed.unlink()
        result.update(source_deleted_before_import=True, published_archive=published_name)
        if phase == "mixed":
            (case.runtime / "test-sync-report").write_bytes(sample)
            pending_before = int(ipc("pending", 1))
            mixed_start = time.monotonic()
        (case.runtime / f"test-sync-release-{receiver}").touch()
        if phase == "mixed":
            wait_for(lambda: (case.runtime / f"test-sync-mixed-sent-{receiver}").exists(),
                     5, "real receiver's own numbered report")
            wait_for(lambda: int(ipc("pending", 1)) > pending_before,
                     5, "ACK queued behind the existing SYNC during target execution")
            result["mixed_ack_queued_after_sync"] = True
        receiver_log = case.runtime / "slave1.log"
        if phase == "stop":
            wait_for(lambda: not Path(f"/proc/{receiver}").exists() or process_info(receiver)["state"] == "Z",
                     8, "stop during imported execution")
        else:
            expression = re.compile(re.escape(f"import seed {published_name} accepted=1 paths_imported=")+r"(\d+)")
            def admitted():
                text = receiver_log.read_text()
                if process_info(receiver)["state"] == "Z": raise RuntimeError("Receiver exited before import")
                return expression.search(text)
            accepted = wait_for(admitted, 35 if phase == "mixed" else 8, "receiver replay and queue admission")
            if phase == "mixed":
                result["mixed_pause_seconds"] = time.monotonic() - mixed_start
                if result["mixed_pause_seconds"] < 20:
                    raise RuntimeError("Mixed ACK scenario did not cross the real request deadline")
            if int(accepted.group(1)) != 1: raise RuntimeError("Unexpected import accounting")
            if phase == "mutation":
                text = receiver_log.read_text()
                start = text.index("fuzz_one start")
                received = text.index(f"receive seed {published_name}")
                finished = text.find("fuzz_one done", start)
                if not start < received or (finished >= 0 and finished < received):
                    raise RuntimeError("Notification was not consumed inside the mutation entry")
            queue = case.runtime / "fuzzer1/queue"
            if not any(p.is_file() and p.read_bytes() == sample for p in queue.iterdir()):
                raise RuntimeError("Imported sample is absent from the actual queue")
            slot = next(r["slot"] for r in records if r["pid"] == receiver)
            frames = messages(case.runtime / f"wire{slot}")
            if not any(frames[i:i+2] == [first, second] for i in range(len(frames)-1)):
                raise RuntimeError("Actual transmitted requests differ from raw sample boundaries/bytes")
            ipc("deliver", 1, published_name)  # bypass master dedup to exercise receiver dedup
            duplicate = f"import seed {published_name} accepted=0 paths_imported=1"
            wait_for(lambda: duplicate in receiver_log.read_text(), 8, "duplicate import rejection")
            if sum(p.is_file() and p.read_bytes()==sample for p in queue.iterdir()) != 1:
                raise RuntimeError("Duplicate sample was enqueued twice")
            archive = [p for p in (case.runtime / "master").iterdir() if p.is_file() and p.name.startswith("seed:")]
            if not any(p.read_bytes() == sample for p in archive):
                raise RuntimeError("Master archive is not raw/binary-safe")
            result.update(actual_wire_equal=True, duplicate_rejected=True, queue_sample_count=1)
        result["status"] = "PASS"
    except (OSError, ValueError, RuntimeError, subprocess.SubprocessError) as error:
        result["reason"] = str(error)
    finally:
        case.remember_children()
        if phase != "stop" and case.process and case.process.poll() is None:
            case.process.send_signal(signal.SIGINT)
        for record in records:
            try: os.kill(record["pid"], signal.SIGINT)
            except ProcessLookupError: pass
            (case.runtime / f"test-sync-release-{record['pid']}").touch()
        case.stop()
        rows = Path("/proc/sysvipc/shm").read_text().splitlines()
        fields = rows[0].split()
        result["remaining_sysv_segments"] = [
            row for row in (dict(zip(fields, line.split())) for line in rows[1:])
            if int(row["cpid"]) in case.owned]
        expected_exit = 1 if phase == "stop" else 0
        result["expected_controller_exit"] = expected_exit
        if (result.get("exit_code") != expected_exit or result.get("forced_cleanup_pids") or
                result["remaining_sysv_segments"] or
                result.get("remaining_live_pids") or not result.get("shared_memory_released", True)):
            result.update(status="FAIL", cleanup_failure=True)
        if result["status"] == "PASS":
            final = read_stats(case.runtime / "fuzzer1/fuzzer_stats")
            expected = 0 if phase == "stop" else 1
            if int(final["paths_imported"]) != expected:
                result.update(status="FAIL", reason="Final paths_imported does not match admissions")
            result["final_paths_imported"] = int(final["paths_imported"])
        (output / "result.json").write_text(json.dumps(result, indent=2)+"\n")
    return result


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--binaries", type=Path, default=ROOT / "target/release")
    parser.add_argument("--fuzzer", type=Path)
    parser.add_argument("--phase", choices=("main", "mutation", "stop", "mixed", "all"), default="all")
    parser.add_argument("--output", type=Path)
    args = parser.parse_args(); args.binaries = args.binaries.resolve()
    args.fuzzer = args.fuzzer.resolve() if args.fuzzer else args.binaries / "checks/sync-fuzzer"
    args.server = args.binaries / "checks/sync-server"
    args.instances, args.cc, args.cxx = 2, "gcc-13", "g++-13"
    with LOCK.open("a") as lock:
        fcntl.flock(lock, fcntl.LOCK_EX | fcntl.LOCK_NB); preflight(args)
        base = ROOT / "target/issue-002"; base.mkdir(parents=True, exist_ok=True)
        output = args.output.resolve() if args.output else Path(tempfile.mkdtemp(prefix="propagation-", dir=base))
        if args.output: output.mkdir(parents=True, exist_ok=False)
        before = manifest(source_files()); results = []
        for phase in ("main", "mutation", "stop", "mixed") if args.phase == "all" else (args.phase,):
            directory = output / phase if args.phase == "all" else output
            if args.phase == "all": directory.mkdir()
            results.append(run_case(args, directory, phase)); print(phase, results[-1]["status"], flush=True)
            if SHM.exists(): break
        summary = {"status": "PASS" if all(r["status"]=="PASS" for r in results) else "FAIL",
                   "cases": results, "source_manifest": before, "fuzzer_sha256": digest(args.fuzzer)}
        if before != manifest(source_files()): summary.update(status="FAIL", reason="Sources changed")
        if args.phase == "all": (output / "result.json").write_text(json.dumps(summary, indent=2)+"\n")
    print(output); print(json.dumps({k:v for k,v in summary.items() if k!="source_manifest"}, indent=2))
    return 0 if summary["status"]=="PASS" else 1


if __name__ == "__main__": raise SystemExit(main())
