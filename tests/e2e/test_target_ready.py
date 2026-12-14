#!/usr/bin/env python3
"""CMSS + real AFL regression for work before the instrumented main()."""
import argparse
import fcntl
import json
import os
from pathlib import Path
import signal
import shutil
import socket
import subprocess
import tempfile
import time

from cmss import LOCK, ROOT, SHM, read_stats


def run_case(binaries, root, mode, enabled):
    runtime = root / mode
    runtime.mkdir()
    env = os.environ.copy()
    env.update(AFL_PATH=str(binaries / "lib/afl"), AFL_NO_UI="1", AFL_NO_AFFINITY="1",
               AFL_SKIP_CPUFREQ="1", AFL_I_DONT_CARE_ABOUT_MISSING_CRASHES="1",
               CMSS_TEST_READY_MODE=mode)
    if mode == "stop":
        env["CMSS_TEST_READY_MODE"] = "never"
    env.pop("CMSS_TARGET_READY", None)
    if enabled:
        env["CMSS_TARGET_READY"] = "socket"
    if mode == "invalid":
        env["CMSS_TARGET_READY"] = "typo"
    ports = []
    reservations = []
    tcp = mode.startswith("tcp")
    for slot in range(2):
        sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM if tcp else socket.SOCK_DGRAM)
        sock.bind(("127.0.0.1", 0))
        ports.append(sock.getsockname()[1])
        reservations.append(sock)
    env.pop("CMSS_PROTOCOL_ADAPTER", None)
    commands = []
    for slot, port in enumerate(ports):
        (runtime / f"work{slot}").mkdir()
        directory = runtime / f"input{slot}"
        directory.mkdir()
        (directory / "seed").write_bytes(b"GET / HTTP/1.0\r\n\r\n" if tcp else b"OPTIONS sip:test@127.0.0.1 SIP/2.0\r\nCSeq: 1 OPTIONS\r\n\r\n")
        timeout = "300" if mode in ("never", "tcp6-only") else "5000" if mode == "stop" else "3000" if mode == "tcp6-slow" else "1000"
        commands.append([str(binaries / "afl-fuzz"), "-i", f"input{slot}", "-N", f"{'tcp' if tcp else 'udp'}://127.0.0.1/{port}",
                         "-P", "HTTP" if tcp else "SIP", "-t", timeout, "-m", "none",
                         *(["-D", "350000"] if mode == "minimum-delay" else []),
                         str(binaries / "checks/ready-server"), str(port), f"capture{slot}"])
    (runtime / "launch.json").write_text(json.dumps({"commands": commands, "ports": ports}))
    launcher = runtime / "launch.py"
    shutil.copyfile(Path(__file__).with_name("launch.py"), launcher)
    launcher.chmod(0o755)
    for sock in reservations:
        sock.close()
    command = [str(binaries / "cmss"), "2", str(launcher)]
    with (runtime / "process.log").open("w") as log:
        process = subprocess.Popen(command, cwd=runtime, env=env, stdout=log, stderr=log)
        started = time.monotonic()
        try:
            if mode in ("normal", "minimum-delay", "tcp4", "tcp6", "udp6", "tcp6-slow"):
                while time.monotonic() - started < (90 if mode == "tcp6-slow" else 30):
                    if process.poll() is not None:
                        raise AssertionError("CMSS exited before all fuzzers were ready")
                    logs = [runtime / f"slave{i}.log" for i in range(2)]
                    if all(p.exists() and b"into fuzzing loop" in p.read_bytes() for p in logs):
                        break
                    time.sleep(.05)
                else:
                    raise AssertionError("Fuzzers did not become ready")
                initial = [int(read_stats(runtime / f"fuzzer{i}/fuzzer_stats")["execs_done"]) for i in range(2)]
                time.sleep(2)
                process.send_signal(signal.SIGINT)
                assert process.wait(timeout=20) == 0
                final = [int(read_stats(runtime / f"fuzzer{i}/fuzzer_stats")["execs_done"]) for i in range(2)]
                assert all(b > a for a, b in zip(initial, final)), (initial, final)
                if mode == "minimum-delay":
                    for slot in range(2):
                        captures = [int(n) for n in (runtime / f"capture{slot}").read_text().splitlines()]
                        assert captures and min(captures) >= 350000, captures
                if mode == "tcp6-slow":
                    for slot in range(2):
                        captures = [int(n) for n in (runtime / f"capture{slot}").read_text().splitlines()]
                        assert captures and min(captures) >= 1200000, captures
                return {"status": "PASS", "initial_execs": initial, "final_execs": final}
            if mode == "stop":
                deadline = time.monotonic() + 10
                def children(pid):
                    try:
                        return [int(n) for n in Path(f"/proc/{pid}/task/{pid}/children").read_text().split()]
                    except FileNotFoundError:
                        return []
                while True:
                    assert process.poll() is None
                    assert time.monotonic() < deadline
                    fuzzers = children(process.pid)
                    if len(fuzzers) == 2 and all(any(children(p) for p in children(f)) for f in fuzzers):
                        break
                    time.sleep(.01)
                stopped = time.monotonic()
                process.send_signal(signal.SIGINT)
                assert process.wait(timeout=5) == 0
                assert time.monotonic() - stopped < 3
                return {"status": "PASS", "stop_seconds": time.monotonic() - stopped}
            assert process.wait(timeout=15) != 0
            content = (runtime / "process.log").read_text(errors="replace")
            content += "\n".join(p.read_text(errors="replace") for p in runtime.glob("slave*.log"))
            assert "No instrumentation detected" not in content, content
            expected = {"never": "readiness timeout", "tcp6-only": "readiness timeout", "exit": "exited before socket readiness", "crash": "crash",
                        "invalid": "invalid cmss_target_ready"}[mode]
            assert expected in content.lower(), content
            if mode == "tcp6-only":
                assert not list(runtime.glob("capture*")), "Sent traffic to an IPv6-only listener"
            return {"status": "PASS", "expected_failure": expected}
        finally:
            if process.poll() is None:
                process.send_signal(signal.SIGINT)
                process.wait(timeout=20)
            assert not SHM.exists(), "Shared memory was not released"


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument("--binaries", type=Path, required=True)
    parser.add_argument("--legacy", action="store_true")
    args = parser.parse_args()
    base = ROOT / "target/target-ready"
    base.mkdir(exist_ok=True)
    root = Path(tempfile.mkdtemp(prefix="run-", dir=base))
    print(f"[target-ready] Results: {root}", flush=True)
    result = {"status": "FAIL", "cases": {}}
    with LOCK.open("a") as lock:
        fcntl.flock(lock, fcntl.LOCK_EX | fcntl.LOCK_NB)
        if SHM.exists():
            raise RuntimeError("Shared memory is occupied")
        try:
            for mode in (["normal"] if args.legacy else ["normal", "minimum-delay", "tcp4", "tcp6", "udp6", "tcp6-slow", "tcp6-only", "never", "exit", "crash", "stop", "invalid"]):
                result["cases"][mode] = run_case(args.binaries.resolve(), root, mode, not args.legacy)
            result["status"] = "PASS"
        finally:
            (root / "result.json").write_text(json.dumps(result, indent=2) + "\n")
    print(json.dumps(result), flush=True)


if __name__ == "__main__":
    main()
