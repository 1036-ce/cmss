#!/usr/bin/env python3
"""Issue-007 network instance isolation, stable identity, and RTSP semantic sync checks."""
import argparse
import fcntl
import hashlib
import json
import os
from pathlib import Path
import shutil
import signal
import socket
import struct
import subprocess
import tempfile
import time

from cmss import LOCK, ROOT, SHM, digest, manifest, process_info, read_stats, source_files
from test_coverage_exit import wait_for

CASES = (
    "stable-identity-and-semantic-sync",
    "port-occupied",
    "runtime-bind-conflict",
    "resource-conflict",
    "duplicate-sid-registration",
    "no-adapter-rejects-cross-endpoint",
    "unmigratable-endpoints-rejected",
)


def pick_ports(count):
    socks, ports = [], []
    try:
        for _ in range(count):
            s = socket.socket()
            s.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
            s.bind(("127.0.0.1", 0))
            ports.append(s.getsockname()[1])
            socks.append(s)
    finally:
        for s in socks:
            s.close()
    return ports


def frames(path):
    data = path.read_bytes() if path.exists() else b""
    out, off = [], 0
    while off + 4 <= len(data):
        size, = struct.unpack_from("=I", data, off)
        if not 0 < size <= 65536 or off + 4 + size > len(data):
            raise RuntimeError("Invalid capture frame")
        out.append(data[off + 4:off + 4 + size])
        off += 4 + size
    return out


def make_inputs(runtime, count, ports):
    for slot, port in enumerate(ports):
        d = runtime / f"input{slot}"
        d.mkdir(exist_ok=True)
        for p in d.iterdir():
            p.unlink()
        (d / "base").write_bytes(f"OPTIONS rtsp://127.0.0.1:{port}/base RTSP/1.0\r\nCSeq: 1\r\n\r\n".encode())


def write_launch_conf(runtime, instances, adapter, ports, fuzzer, server,
                      cleanup_scripts=None, resources=None, state_files=True, extra_fuzzer_args=()):
    lines = ["[task]", f"instances = {instances}", f"adapter = {adapter}", ""]
    for idx in range(instances):
        work = runtime / f"work{idx}"
        work.mkdir(exist_ok=True)
        res = resources[idx] if resources else work
        lines.extend([
            f"[instance.{idx}]",
            "protocol = tcp",
            "host = 127.0.0.1",
            f"port = {ports[idx]}",
            f"input_dir = input{idx}",
            f"fuzzer = {fuzzer}",
            f"target = {server}",
            f"resource = {res}",
            "fuzzer_arg = -P",
            "fuzzer_arg = RTSP",
            "fuzzer_arg = -D",
            "fuzzer_arg = 10000",
            "fuzzer_arg = -t",
            "fuzzer_arg = 1000",
            "fuzzer_arg = -m",
            "fuzzer_arg = none",
        ])
        if state_files:
            lines.append(f"state_file = work{idx}/launched.json")
        if cleanup_scripts:
            lines.append(f"cleanup_script = {cleanup_scripts[idx]}")
        for a in extra_fuzzer_args:
            lines.append(f"fuzzer_arg = {a}")
        lines.extend([
            "target_arg = 127.0.0.1",
            f"target_arg = {ports[idx]}",
            f"target_arg = wire{idx}",
            "",
        ])
    conf = runtime / "cmss-launch.conf"
    conf.write_text("\n".join(lines))
    return conf


def base_env(binaries):
    env = {k: v for k, v in os.environ.items() if not k.startswith(("AFL_", "CMSS_"))}
    env.update(
        AFL_PATH=str(binaries / "lib/afl"),
        AFL_NO_UI="1",
        AFL_NO_AFFINITY="1",
        AFL_SKIP_CPUFREQ="1",
        AFL_I_DONT_CARE_ABOUT_MISSING_CRASHES="1",
    )
    return env


def run_case(args, root, mode):
    runtime = root / "runtime"
    runtime.mkdir()
    result = {"case": mode, "status": "FAIL"}
    ports = pick_ports(3)
    p0, p1, sentinel_port = ports
    result["ports"] = [p0, p1]
    proc = None
    sentinel_sock = None
    records = []

    try:
        cmss = args.binaries / "cmss"
        helper = args.binaries / "cmss-launch"
        server = runtime / "rtsp-endpoint-server"
        shutil.copy2(args.binaries / "checks/rtsp-endpoint-server", server)
        make_inputs(runtime, 2, [p0, p1])
        env = base_env(args.binaries)

        if mode in ("stable-identity-and-semantic-sync",
                    "no-adapter-rejects-cross-endpoint",
                    "unmigratable-endpoints-rejected"):
            # Launch sync-fuzzer directly; slave<sid>.log is flushed per line by log.c.
            fuzzer_bin = args.binaries / "checks/sync-fuzzer"
            adapter = "none" if mode == "no-adapter-rejects-cross-endpoint" else "live555-rtsp"
            cleanup_scripts = None
            sentinel_file = runtime / "external-sentinel.txt"
            sentinel_file.write_text("preserve\n")
            if mode == "stable-identity-and-semantic-sync":
                cleanup_scripts = []
                for idx in (0, 1):
                    sc = runtime / f"cleanup{idx}.sh"
                    sc.write_text(f"#!/bin/sh\ntouch work{idx}/cleaned\n")
                    sc.chmod(0o700)
                    cleanup_scripts.append(sc)
            conf = write_launch_conf(runtime, 2, adapter, [p0, p1], fuzzer_bin, server,
                                     cleanup_scripts=cleanup_scripts)
            env["CMSS_SYNC_MODE"] = "mutation"

            if mode == "unmigratable-endpoints-rejected":
                sentinel_sock = socket.socket()
                sentinel_sock.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
                sentinel_sock.bind(("127.0.0.1", sentinel_port))
                sentinel_sock.listen(4)
                sentinel_sock.setblocking(False)

            with (runtime / "process.log").open("w") as log:
                proc = subprocess.Popen([str(cmss), "2", str(helper), str(conf)],
                                        cwd=runtime, env=env, stdout=log, stderr=log,
                                        start_new_session=True)

            def sync_ready():
                if proc.poll() is not None:
                    raise RuntimeError("CMSS exited during startup")
                recs = []
                for idx in (0, 1):
                    sf = runtime / f"work{idx}/launched.json"
                    if not sf.exists():
                        return None
                    r = json.loads(sf.read_text())
                    if not (runtime / f"test-sync-ready-{r['pid']}").exists():
                        return None
                    if not (runtime / f"fuzzer{idx}/fuzzer_stats").exists():
                        return None
                    recs.append(r)
                return recs

            records = wait_for(sync_ready, 25, "two sync fuzzers ready")
            stats = [read_stats(runtime / f"fuzzer{idx}/fuzzer_stats") for idx in (0, 1)]
            for idx in (0, 1):
                if records[idx]["slot"] != idx or int(stats[idx]["fuzzer_pid"]) != records[idx]["pid"]:
                    raise RuntimeError(f"Slot/SID mismatch for instance {idx}")
            result["endpoints"] = [{"slot": r["slot"], "pid": r["pid"], "port": r["port"]} for r in records]
            receiver_pid = records[1]["pid"]
            receiver_log = runtime / "slave1.log"

            def ipc(*arguments):
                return subprocess.check_output(
                    [str(args.binaries / "checks/sync-ipc"), *map(str, arguments)],
                    cwd=runtime, env=env, text=True, timeout=5).strip()

            if mode == "stable-identity-and-semantic-sync":
                body = f"BIN\x00rtsp://127.0.0.1:{p0}/body-literal".encode()
                m1 = f"DESCRIBE rtsp://127.0.0.1:{p0}/SYNC_MAGIC_4d819b76 RTSP/1.0\r\nCSeq: 2\r\n\r\n".encode()
                m2 = f"PLAY rtsp://127.0.0.1:{p0}/tail RTSP/1.0\r\nCSeq: 3\r\nContent-Length: {len(body)}\r\n\r\n".encode()
                sample = m1 + m2 + body
                seed_src = runtime / "source/queue/id:900000,sync"
                seed_src.parent.mkdir(parents=True)
                seed_src.write_bytes(sample)
                ipc("notify", 0, "source/queue/id:900000,sync")
                wait_for(lambda: int(ipc("pending", 1)) > 0, 5, "master broadcast queued")
                archives = [p for p in (runtime / "master").iterdir() if p.is_file() and p.name.startswith("seed:")]
                if len(archives) != 1 or archives[0].read_bytes() != sample:
                    raise RuntimeError("Master archive missing or altered")
                archive_digest = hashlib.sha256(archives[0].read_bytes()).hexdigest()
                published = archives[0].relative_to(runtime).as_posix()
                seed_src.unlink()
                (runtime / f"test-sync-release-{receiver_pid}").touch()

                wait_for(lambda: f"import seed {published} accepted=1 paths_imported=1" in receiver_log.read_text(),
                         10, "adapted import accepted")

                exp1 = f"DESCRIBE rtsp://127.0.0.1:{p1}/SYNC_MAGIC_4d819b76 RTSP/1.0\r\nCSeq: 2\r\n\r\n".encode()
                exp2 = f"PLAY rtsp://127.0.0.1:{p1}/tail RTSP/1.0\r\nCSeq: 3\r\nContent-Length: {len(body)}\r\n\r\n".encode()
                exp_all = exp1 + exp2 + body

                qfiles = [p for p in (runtime / "fuzzer1/queue").iterdir() if p.is_file()]
                matched_q = [p for p in qfiles if p.read_bytes() == exp_all]
                if len(matched_q) != 1 or "sync:cmss_fuzzer0,src:000000" not in matched_q[0].name:
                    raise RuntimeError("Receiver queue missing adapted entry with provenance filename")

                if hashlib.sha256(archives[0].read_bytes()).hexdigest() != archive_digest:
                    raise RuntimeError("Master archive bytes mutated after adaptation")

                meta_text = (runtime / "fuzzer1/cmss_import_meta.log").read_text()
                if (f"archive={published}" not in meta_text or "from_sid=0" not in meta_text or
                        "adapter=live555-rtsp" not in meta_text or "rewrites=2" not in meta_text or
                        f"endpoint=127.0.0.1:{p1}" not in meta_text):
                    raise RuntimeError("Missing import provenance metadata")

                wire1 = frames(runtime / "wire1")
                if not any(wire1[i:i + 3] == [exp1, exp2, body] for i in range(len(wire1) - 2)):
                    raise RuntimeError("Receiver target wire did not receive adapted requests in exact order")

                wire0 = frames(runtime / "wire0")
                if any(b"SYNC_MAGIC_4d819b76" in frame for frame in wire0):
                    raise RuntimeError("Receiver leaked imported request to sender server port")

                if not (runtime / "work0/cleaned").exists() or not (runtime / "work1/cleaned").exists():
                    raise RuntimeError("Per-instance cleanup script did not execute")
                if sentinel_file.read_text() != "preserve\n":
                    raise RuntimeError("External sentinel file modified")

                result.update(imported_queue_file=matched_q[0].name, archive=published,
                              wire1_frames=len(wire1), wire0_cross_talk=False)

            elif mode == "no-adapter-rejects-cross-endpoint":
                sample = f"DESCRIBE rtsp://127.0.0.1:{p0}/SYNC_MAGIC_4d819b76 RTSP/1.0\r\nCSeq: 2\r\n\r\n".encode()
                seed_src = runtime / "source/queue/id:900001,sync"
                seed_src.parent.mkdir(parents=True)
                seed_src.write_bytes(sample)
                ipc("notify", 0, "source/queue/id:900001,sync")
                wait_for(lambda: int(ipc("pending", 1)) > 0, 5, "broadcast queued")
                (runtime / f"test-sync-release-{receiver_pid}").touch()
                wait_for(lambda: "reject sync seed" in receiver_log.read_text(), 10, "none-adapter rejection")
                if any(b"SYNC_MAGIC_4d819b76" in frame for frame in frames(runtime / "wire1")):
                    raise RuntimeError("Rejected cross-endpoint seed reached receiver wire")

            elif mode == "unmigratable-endpoints-rejected":
                samples = [
                    ("s0", f"DESCRIBE rtsp://127.0.0.1:{sentinel_port}/SYNC_MAGIC_4d819b76 RTSP/1.0\r\nCSeq: 2\r\n\r\n".encode()),
                    ("s1", b"DESCRIBE rtsp://192.0.2.1:8554/SYNC_MAGIC_4d819b76 RTSP/1.0\r\nCSeq: 2\r\n\r\n"),
                    ("s2", f"SETUP rtsp://127.0.0.1:{p0}/track1 RTSP/1.0\r\nCSeq: 3\r\nTransport: RTP/AVP;unicast;destination=192.0.2.1;client_port=5000-5001\r\n\r\n".encode()),
                ]
                (runtime / "source/queue").mkdir(parents=True)
                for req_id, (tag, content) in enumerate(samples, start=1):
                    p = runtime / "source/queue" / f"id:{tag}"
                    p.write_bytes(content)
                    ipc("notify", 0, f"source/queue/id:{tag}", req_id)
                wait_for(lambda: len([p for p in (runtime / "master").iterdir() if p.is_file() and p.name.startswith("seed:")]) == 3 and int(ipc("pending", 1)) >= 400,
                         5, "all three broadcasts queued")
                (runtime / f"test-sync-release-{receiver_pid}").touch()
                wait_for(lambda: receiver_log.read_text().count("reject sync seed") == 3,
                         10, "three unmigratable rejections")
                try:
                    conn, _ = sentinel_sock.accept()
                    conn.close()
                    raise RuntimeError("External sentinel port received an unexpected connection")
                except BlockingIOError:
                    pass

            proc.send_signal(signal.SIGINT)
            for r in records:
                try:
                    os.kill(r["pid"], signal.SIGINT)
                except ProcessLookupError:
                    pass
                (runtime / f"test-sync-release-{r['pid']}").touch()
            rc = proc.wait(timeout=20)
            result["exit_code"] = rc
            if rc != 0 or SHM.exists() or (runtime / ".cmss-task.lock").exists():
                raise RuntimeError(f"Clean exit/resource release failed rc={rc}")
            final_stats = read_stats(runtime / "fuzzer1/fuzzer_stats")
            expected_imp = 1 if mode == "stable-identity-and-semantic-sync" else 0
            if int(final_stats["paths_imported"]) != expected_imp:
                raise RuntimeError(f"paths_imported={final_stats['paths_imported']} expected={expected_imp}")
            result["paths_imported"] = int(final_stats["paths_imported"])
            result["status"] = "PASS"

        else:
            # Failure-path scenarios with real cmss + cmss-launch + afl-fuzz.
            fuzzer_bin = args.binaries / "afl-fuzz"
            resources = None
            launcher_bin = helper
            conf_arg = None

            if mode == "port-occupied":
                sentinel_sock = socket.socket()
                sentinel_sock.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
                sentinel_sock.bind(("127.0.0.1", p1))
                sentinel_sock.listen(1)
                conf_arg = write_launch_conf(runtime, 2, "live555-rtsp", [p0, p1], fuzzer_bin, server)
            elif mode == "runtime-bind-conflict":
                env["CMSS_FORCE_BIND_FAIL"] = "1"
                conf_arg = write_launch_conf(runtime, 2, "live555-rtsp", [p0, p1], fuzzer_bin, server)
            elif mode == "resource-conflict":
                shared_work = runtime / "work0"
                shared_work.mkdir(exist_ok=True)
                resources = [shared_work, shared_work]
                conf_arg = write_launch_conf(runtime, 2, "live555-rtsp", [p0, p1], fuzzer_bin, server,
                                             resources=resources)
            elif mode == "duplicate-sid-registration":
                conf_arg = write_launch_conf(runtime, 2, "live555-rtsp", [p0, p1], fuzzer_bin, server)
                dup_launcher = runtime / "dup-launcher.py"
                cmd1 = [
                    str(fuzzer_bin), "-i", "input1", "-N", f"tcp://127.0.0.1/{p1}",
                    "-P", "RTSP", "-D", "10000", "-t", "1000", "-m", "none",
                    str(server), "127.0.0.1", str(p1), "wire1",
                ]
                dup_launcher.write_text(
                    "#!/usr/bin/env python3\n"
                    "import os, sys\n"
                    "orig = os.environ.get('CMSS_INSTANCE_INDEX')\n"
                    "os.environ['CMSS_INSTANCE_INDEX'] = '0'\n"
                    "if orig == '0':\n"
                    f"    os.execv({str(helper)!r}, [{str(helper)!r}, sys.argv[1]])\n"
                    "else:\n"
                    "    os.environ['CMSS_PROTOCOL_ADAPTER'] = 'live555-rtsp'\n"
                    f"    os.execv({cmd1[0]!r}, {cmd1!r})\n"
                )
                dup_launcher.chmod(0o700)
                launcher_bin = dup_launcher

            with (runtime / "process.log").open("w") as log:
                proc = subprocess.Popen([str(cmss), "2", str(launcher_bin), str(conf_arg)],
                                        cwd=runtime, env=env, stdout=log, stderr=log,
                                        start_new_session=True)
            rc = proc.wait(timeout=20)
            result["exit_code"] = rc
            if rc == 0 or SHM.exists() or (runtime / ".cmss-task.lock").exists():
                raise RuntimeError(f"Expected failure exit and clean resource release, got rc={rc}")
            proc_log = (runtime / "process.log").read_text(errors="replace")
            expected_diag = {
                "port-occupied": f"bind preflight failed for tcp://127.0.0.1:{p1}",
                "runtime-bind-conflict": "Unable to execute target application",
                "resource-conflict": "config error: resource conflict",
                "duplicate-sid-registration": "duplicate registration for sid=0",
            }[mode]
            if expected_diag not in proc_log:
                raise RuntimeError(f"Expected diagnostic {expected_diag!r} missing in process.log")
            if mode == "port-occupied" and sentinel_sock.fileno() < 0:
                raise RuntimeError("Sentinel socket closed unexpectedly")
            result["status"] = "PASS"

    except (OSError, ValueError, RuntimeError, subprocess.SubprocessError) as error:
        result["reason"] = str(error)
    finally:
        if sentinel_sock is not None:
            sentinel_sock.close()
        if proc is not None and proc.poll() is None:
            proc.send_signal(signal.SIGINT)
            for r in records:
                (runtime / f"test-sync-release-{r['pid']}").touch()
                try:
                    os.kill(r["pid"], signal.SIGINT)
                except ProcessLookupError:
                    pass
            try:
                proc.wait(timeout=18)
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
        base = ROOT / "target/issue-007"
        base.mkdir(parents=True, exist_ok=True)
        out = args.output.resolve() if args.output else Path(tempfile.mkdtemp(prefix="network-", dir=base))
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
            summary.update(status="FAIL", reason="sources changed during test")
        (out / "result.json").write_text(json.dumps(summary, indent=2) + "\n")
        print(out)
    return 0 if summary["status"] == "PASS" else 1


if __name__ == "__main__":
    raise SystemExit(main())
