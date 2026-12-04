#!/usr/bin/env python3
"""Build current CMSS sources and run an independent local Live555 smoke test."""

import argparse
from datetime import datetime, timezone
import fcntl
import hashlib
import json
import math
import os
from pathlib import Path
import shutil
import signal
import socket
import subprocess
import sys
import time


ROOT = Path(__file__).resolve().parents[2]
SHM = Path("/dev/shm") / os.environ.get("CMSS_SHM_NAME", "mss_shm").removeprefix("/")
LOCK = Path("/tmp/cmss-e2e.lock")


class Blocked(RuntimeError):
    pass


def digest(path):
    return hashlib.sha256(path.read_bytes()).hexdigest()


def source_files():
    return [ROOT / "Makefile", *sorted((ROOT / "src").rglob("*")),
            *sorted((ROOT / "tests/instrumentation").rglob("*"))]


def manifest(paths):
    return {str(path.relative_to(ROOT)): digest(path) for path in paths if path.is_file()}


def process_info(pid):
    fields = (Path(f"/proc/{pid}/stat").read_text().rsplit(")", 1)[1]).split()
    return {"state": fields[0], "ppid": int(fields[1]), "start_ticks": int(fields[19])}


def read_rchar(pid):
    fields = dict(line.split(":", 1) for line in Path(f"/proc/{pid}/io").read_text().splitlines())
    return int(fields["rchar"])


def read_stats(path):
    return dict((key.strip(), value.strip()) for line in path.read_text().splitlines()
                if ":" in line for key, value in [line.split(":", 1)])


def check_fuzzer(pid, parent, binary, identity):
    info = process_info(pid)
    if info["state"] in "ZTXt" or info["ppid"] != parent:
        raise RuntimeError(f"Fuzzer {pid} exited, stopped or has wrong parent: {info}")
    if info["start_ticks"] != identity or Path(f"/proc/{pid}/exe").resolve() != binary:
        raise RuntimeError(f"Fuzzer {pid} is not this run's real afl-fuzz")


def update_progress(pid, previous, changed, now):
    current = read_rchar(pid)
    if current != previous:
        return current, now
    if now - changed >= 20:
        raise RuntimeError(f"Fuzzer {pid} has had no read progress for 20 seconds")
    return current, changed


class LocalE2E:
    def __init__(self, args, output, result):
        self.args, self.output, self.result = args, output, result
        self.runtime = output / "runtime"
        self.build = output / "build"
        self.process = None
        self.owned = {}
        self.stopped = False

    def remember_children(self):
        pending = [self.process.pid] if self.process else []
        visited = set()
        while pending:
            pid = pending.pop()
            if pid in visited:
                continue
            visited.add(pid)
            try:
                info = process_info(pid)
                if pid == self.process.pid and pid in self.owned and self.owned[pid] != info["start_ticks"]:
                    continue
                self.owned[pid] = info["start_ticks"]
                children = Path(f"/proc/{pid}/task/{pid}/children").read_text()
                pending.extend(map(int, children.split()))
            except (FileNotFoundError, ProcessLookupError):
                continue

    def live_owned(self):
        live = []
        for pid, identity in self.owned.items():
            try:
                info = process_info(pid)
                if info["start_ticks"] == identity and info["state"] not in "ZX":
                    live.append(pid)
            except (FileNotFoundError, ProcessLookupError):
                pass
        return live

    def stop(self):
        if not self.process or self.stopped:
            return
        self.remember_children()
        if self.process.poll() is None:
            self.process.send_signal(signal.SIGINT)
            try:
                self.process.wait(timeout=20)
            except subprocess.TimeoutExpired:
                self.result["shutdown_timeout"] = True
        live = self.live_owned()
        self.result["forced_cleanup_pids"] = live
        for pid in live:
            try:
                # Recheck identity immediately before signalling a recorded descendant.
                if process_info(pid)["start_ticks"] == self.owned[pid]:
                    os.kill(pid, signal.SIGKILL)
            except (FileNotFoundError, ProcessLookupError):
                pass
        if self.process.poll() is None:
            self.process.wait(timeout=5)
        deadline = time.monotonic() + 2
        while self.live_owned() and time.monotonic() < deadline:
            time.sleep(.05)
        self.result["exit_code"] = self.process.returncode
        self.result["shared_memory_released"] = not SHM.exists()
        self.result["remaining_live_pids"] = self.live_owned()
        self.stopped = True
        # CMSS owns shm_unlink. Never delete an unknown or replacement shared object.

    def prepare(self):
        self.runtime.mkdir()
        server = self.runtime / "testOnDemandRTSPServer"
        shutil.copy2(self.args.server, server)
        shutil.copy2(ROOT / "tutorials/live555/rtsp.dict", self.runtime / "rtsp.dict")
        for asset in (ROOT / "tutorials/live555/sample_media_sources").iterdir():
            if asset.is_file():
                shutil.copy2(asset, self.runtime / asset.name)
        launcher = self.runtime / "launch.py"
        shutil.copy2(ROOT / "tests/e2e/launch.py", launcher)
        launcher.chmod(0o755)
        reservations, commands, ports = [], [], []
        try:
            for slot in range(self.args.instances):
                reservation = socket.socket()
                reservations.append(reservation)
                reservation.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
                reservation.bind(("127.0.0.1", 0))
                port = reservation.getsockname()[1]
                ports.append(port)
                input_dir = self.runtime / f"input{slot}"
                input_dir.mkdir()
                for seed in sorted((ROOT / "tutorials/live555/in-rtsp").iterdir()):
                    if seed.is_file():
                        (input_dir / seed.name).write_bytes(
                            seed.read_bytes().replace(b":8554/", f":{port}/".encode()))
                commands.append([str(self.build / "target/release/afl-fuzz"),
                                 "-i", input_dir.name, "-N", f"tcp://127.0.0.1/{port}",
                                 "-P", "RTSP", "-D", "10000", "-t", "1000", "-m", "none",
                                 "-x", "rtsp.dict", str(server), str(port)])
            (self.runtime / "launch.json").write_text(json.dumps(
                {"ports": ports, "commands": commands}, indent=2) + "\n")
        finally:
            for reservation in reservations:
                reservation.close()
        self.result["ports"] = ports
        self.result["target_sha256"] = digest(server)
        return launcher

    def ready(self):
        conf_path = self.runtime / "cmss-launch.conf"
        if conf_path.exists():
            records = []
            for slot in range(self.args.instances):
                state_path = self.runtime / f"work{slot}/launched.json"
                if not state_path.exists():
                    return None
                records.append(json.loads(state_path.read_text()))
        else:
            records_path = self.runtime / "launch-state.json"
            records = json.loads(records_path.read_text()) if records_path.exists() else []
        for record in records:
            if process_info(record["pid"])["state"] in "ZTXt":
                raise RuntimeError(f"Launcher or fuzzer {record['pid']} exited during startup")
        stats = []
        for sid in range(self.args.instances):
            log = self.runtime / f"slave{sid}.log"
            path = self.runtime / f"fuzzer{sid}/fuzzer_stats"
            if not log.exists() or b"into fuzzing loop" not in log.read_bytes() or not path.exists():
                return None
            item = read_stats(path)
            if not all(key in item for key in ("fuzzer_pid", "execs_done")):
                return None
            stats.append(item)
        if len(records) != self.args.instances:
            raise RuntimeError("CMSS launch record count mismatch")
        if conf_path.exists():
            for sid, (record, stat) in enumerate(zip(records, stats)):
                if record["slot"] != sid or int(stat["fuzzer_pid"]) != record["pid"]:
                    raise RuntimeError(f"Instance {sid} identity mismatch between launch slot and fuzzer_stats")
        elif {int(s["fuzzer_pid"]) for s in stats} != {r["pid"] for r in records}:
            raise RuntimeError("CMSS fuzzer identities do not match the launch records")
        self.result["launch_records"] = records
        return stats

    def run(self):
        before = manifest(source_files())
        harness = manifest(sorted((ROOT / "tests/e2e").glob("*.py")))
        self.result.update(source_manifest=before, harness_manifest=harness,
                           server=str(self.args.server), server_sha256=digest(self.args.server))
        self.build.mkdir()
        shutil.copy2(ROOT / "Makefile", self.build / "Makefile")
        shutil.copytree(ROOT / "src", self.build / "src")
        shutil.copytree(ROOT / "tests/instrumentation", self.build / "tests/instrumentation")
        command = ["make", "-j2", f"CC={self.args.cc}", f"CXX={self.args.cxx}",
                   "PROFILE=release", "all", "test-fuzz"]
        self.result["build_command"] = command
        env = {key: value for key, value in os.environ.items() if not key.startswith("AFL_")}
        for name in ("MAKEFLAGS", "MFLAGS", "MAKEOVERRIDES"):
            env.pop(name, None)
        print(f"[e2e] Building current sources: {self.output / 'build.log'}", flush=True)
        with (self.output / "build.log").open("w") as log:
            subprocess.run(command, cwd=self.build, env=env, stdout=log,
                           stderr=subprocess.STDOUT, check=True)
        self.prepare()
        if SHM.exists():
            raise Blocked(f"Shared memory appeared before launch: {SHM}; refusing to touch it")
        conf_path = self.runtime / "cmss-launch.conf"
        lines = [
            "[task]",
            f"instances = {self.args.instances}",
            "adapter = live555-rtsp",
            "",
        ]
        for slot, port in enumerate(self.result["ports"]):
            (self.runtime / f"work{slot}").mkdir()
            lines.extend([
                f"[instance.{slot}]",
                "protocol = tcp",
                "host = 127.0.0.1",
                f"port = {port}",
                f"input_dir = input{slot}",
                f"fuzzer = {self.build / 'target/release/afl-fuzz'}",
                f"target = {self.runtime / 'testOnDemandRTSPServer'}",
                f"state_file = work{slot}/launched.json",
                f"resource = work{slot}",
                "fuzzer_arg = -P",
                "fuzzer_arg = RTSP",
                "fuzzer_arg = -D",
                "fuzzer_arg = 10000",
                "fuzzer_arg = -t",
                "fuzzer_arg = 1000",
                "fuzzer_arg = -m",
                "fuzzer_arg = none",
                "fuzzer_arg = -x",
                "fuzzer_arg = rtsp.dict",
                f"target_arg = {port}",
                "",
            ])
        conf_path.write_text("\n".join(lines))
        settings = {"AFL_PATH": str(self.build / "target/release/lib/afl"),
                    "AFL_NO_UI": "1", "AFL_SKIP_CPUFREQ": "1", "AFL_NO_AFFINITY": "1",
                    "AFL_I_DONT_CARE_ABOUT_MISSING_CRASHES": "1"}
        env.update(settings)
        self.result["environment"] = settings
        helper = self.build / "target/release/cmss-launch"
        subprocess.run([str(helper), "--validate", str(conf_path)],
                       cwd=self.runtime, env=env, check=True)
        command = [str(self.build / "target/release/cmss"), str(self.args.instances),
                   str(helper), str(conf_path)]
        self.result["command"] = command
        with (self.runtime / "process.log").open("w") as log:
            self.process = subprocess.Popen(command, cwd=self.runtime, env=env,
                                            stdout=log, stderr=log, start_new_session=True)
        started = time.monotonic()
        while True:
            self.remember_children()
            if self.process.poll() is not None:
                raise RuntimeError("CMSS exited before all fuzzers entered their loops")
            stats = self.ready()
            if stats:
                break
            if time.monotonic() - started >= 45:
                raise RuntimeError("Not all fuzzers entered their loops within 45 seconds")
            time.sleep(.2)
        self.result["startup_seconds"] = time.monotonic() - started
        pids = [int(item["fuzzer_pid"]) for item in stats]
        identities = [process_info(pid)["start_ticks"] for pid in pids]
        self.result.update(fuzzer_pids=pids, initial_execs=[int(item["execs_done"]) for item in stats])
        binary = self.build / "target/release/afl-fuzz"
        previous = [read_rchar(pid) for pid in pids]
        stable_start = time.monotonic()
        changed = [stable_start] * len(pids)
        samples = []
        next_report = 20
        print(f"[e2e] All {len(pids)} real fuzzers ready; running {self.args.duration:g}s", flush=True)
        while True:
            now = time.monotonic()
            self.remember_children()
            if self.process.poll() is not None:
                raise RuntimeError("CMSS exited during the observation period")
            for index, pid in enumerate(pids):
                check_fuzzer(pid, self.process.pid, binary, identities[index])
                previous[index], changed[index] = update_progress(pid, previous[index], changed[index], now)
            elapsed = now - stable_start
            samples.append({"seconds": round(elapsed, 3), "rchar": previous.copy()})
            if elapsed >= self.args.duration:
                break
            if elapsed >= next_report:
                print(f"[e2e] {elapsed:.1f}s: all {len(pids)} fuzzers alive with read progress", flush=True)
                next_report += 20
            time.sleep(min(1, self.args.duration - elapsed))
        self.result.update(stable_seconds=elapsed, progress_samples=samples)
        self.stop()
        final = [read_stats(self.runtime / f"fuzzer{sid}/fuzzer_stats") for sid in range(len(pids))]
        final_execs = [int(item["execs_done"]) for item in final]
        markers = (self.runtime / "process.log").read_bytes().count(b"We're done here. Have a nice day!")
        endpoints = [{"slot": r["slot"], "pid": r["pid"], "protocol": r["protocol"],
                      "host": r["host"], "port": r["port"]} for r in self.result["launch_records"]]
        imported = [int(item.get("paths_imported", 0)) for item in final]
        self.result.update(final_stats=final, final_execs=final_execs, normal_exit_markers=markers,
                           endpoints=endpoints, paths_imported=imported)
        if self.result["exit_code"] != 0 or self.result["forced_cleanup_pids"] or self.result.get("shutdown_timeout"):
            raise RuntimeError("CMSS did not stop normally without forced cleanup")
        if not self.result["shared_memory_released"] or self.result["remaining_live_pids"]:
            raise RuntimeError("CMSS left running descendants or shared memory")
        if markers != len(pids) or any(end <= start for start, end in zip(self.result["initial_execs"], final_execs)):
            raise RuntimeError("Some fuzzers did not finish normally with execution growth")
        if before != manifest(source_files()) or harness != manifest(sorted((ROOT / "tests/e2e").glob("*.py"))):
            raise RuntimeError("Sources or test scripts changed during the run")
        if digest(self.args.server) != self.result["server_sha256"]:
            raise RuntimeError("The local target changed during the run")


def preflight(args):
    if sys.platform != "linux":
        raise Blocked("This local test requires Linux /proc and POSIX shared memory")
    if SHM.exists():
        raise Blocked(f"Shared memory is already occupied: {SHM}; not removing it")
    for tool in ("make", args.cc, args.cxx):
        if shutil.which(tool) is None:
            raise Blocked(f"Required local build tool is missing: {tool}")
    if not args.server.is_file() or not os.access(args.server, os.X_OK):
        raise Blocked(f"Prepare an instrumented local Live555 or pass --server: {args.server}")
    if b"__AFL_SHM_ID" not in args.server.read_bytes():
        raise Blocked(f"The local target has no AFL instrumentation signature: {args.server}")
    for relative in ("tutorials/live555/in-rtsp", "tutorials/live555/sample_media_sources"):
        directory = ROOT / relative
        if not directory.is_dir() or not any(path.is_file() for path in directory.iterdir()):
            raise Blocked(f"Required local resources are missing: {directory}")
    if not (ROOT / "tutorials/live555/rtsp.dict").is_file():
        raise Blocked("Local RTSP dictionary is missing")


def main(argv=None):
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--instances", type=int, default=3)
    parser.add_argument("--duration", type=float, default=60)
    parser.add_argument("--server", type=Path, default=ROOT / "runs/legacy-live555/testOnDemandRTSPServer")
    parser.add_argument("--output", type=Path)
    parser.add_argument("--cc", default="gcc-13")
    parser.add_argument("--cxx", default="g++-13")
    args = parser.parse_args(argv)
    if not 2 <= args.instances <= 128:
        parser.error("--instances must be between 2 and 128")
    if not math.isfinite(args.duration) or args.duration < 60:
        parser.error("--duration must be finite and at least 60 seconds")
    args.server = args.server.resolve()
    output = args.output.resolve() if args.output else ROOT / "target/e2e" / datetime.now().strftime("run-%Y-%m-%d-%H-%M-%S-%f")
    if output.exists():
        parser.error(f"Output directory already exists: {output}")
    output.mkdir(parents=True)
    result = {"status": "FAIL", "output": str(output), "instances": args.instances,
              "duration_seconds": args.duration, "started_at": datetime.now(timezone.utc).isoformat()}
    case = LocalE2E(args, output, result)
    print(f"[e2e] Results: {output}", flush=True)
    with LOCK.open("a") as lock:
        try:
            try:
                fcntl.flock(lock, fcntl.LOCK_EX | fcntl.LOCK_NB)
            except BlockingIOError:
                raise Blocked(f"Another local E2E holds {LOCK}")
            preflight(args)
            case.run()
            result["status"] = "PASS"
        except Blocked as error:
            result.update(status="BLOCKED", reason=str(error))
        except (OSError, ValueError, RuntimeError, subprocess.SubprocessError, KeyboardInterrupt) as error:
            result["reason"] = str(error) or "Interrupted by user"
        finally:
            if case.process:
                try:
                    case.stop()
                except (OSError, subprocess.SubprocessError) as error:
                    result.update(status="FAIL", cleanup_error=str(error))
            result["finished_at"] = datetime.now(timezone.utc).isoformat()
            (output / "result.json").write_text(json.dumps(result, indent=2) + "\n")
    print(f"[e2e] {result['status']}: {result.get('reason', 'all local fuzzers progressed and exited normally')}", flush=True)
    return {"PASS": 0, "FAIL": 1, "BLOCKED": 2}[result["status"]]


if __name__ == "__main__":
    sys.exit(main())
