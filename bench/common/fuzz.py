"""Run CMSS with isolated real fuzzers inside one benchmark container."""

import hashlib
import json
import os
from pathlib import Path
import shutil
import subprocess
import time

from .catalog import Catalog
from .state import ProcessTree, info, rchar, stats, write_json


TOOLS = Path("/opt/cmss/target/release")
SHM = Path("/dev/shm/mss_shm")


def snapshot_metrics(runtime, count):
    values = [stats(runtime / f"fuzzer{sid}/fuzzer_stats") for sid in range(count)]
    qdir = runtime / "master/queue"
    master = [path for path in qdir.glob("*") if path.is_file() and not path.name.startswith(".")] if qdir.is_dir() else []
    return {"per_instance": values,
            "totals": {key: sum(int(row[key]) for row in values)
                       for key in ("execs_done", "paths_found", "paths_imported", "paths_total",
                                   "unique_crashes", "unique_hangs")},
            "master_files": len(master),
            "master_unique_sha256": len({hashlib.sha256(path.read_bytes()).hexdigest() for path in master})}


def run(config, count, duration, output, target_name):
    settings = config["bench"]
    runtime = Path(settings["workdir"].format(run_dir=str(output / "runtime"))).resolve()
    if not runtime.is_relative_to(output) or runtime == output:
        raise ValueError("bench.workdir must be a fresh directory under this run's /work")
    runtime.mkdir(parents=True)
    target = Path("/opt/cmss/bench") / target_name
    for asset in (target / "assets").iterdir():
        if asset.is_file():
            (runtime / asset.name).symlink_to(asset)
    commands = []
    for slot in range(count):
        directory = runtime / f"input{slot}"
        shutil.copytree(target / "corpus", directory)
        variables = {"input_dir": directory.name, "run_dir": str(runtime)}
        commands.append([str(TOOLS / "afl-fuzz"),
                         *(value.format(**variables) for value in settings["afl_fuzz_args"]),
                         settings["target"], *(value.format(**variables) for value in settings["target_args"])])
    launcher = runtime / "launch.py"
    shutil.copy2(Path(__file__).with_name("launch.py"), launcher)
    launcher.chmod(0o755)
    write_json(runtime / "launch.json", {"commands": commands, "target": target_name})
    if SHM.exists():
        raise RuntimeError("Container shared memory already exists before CMSS starts")
    # Probe only a disposable network namespace, never the host namespace.
    subprocess.run(["unshare", "--net", "ip", "link", "set", "lo", "up"], check=True, timeout=10)
    env = os.environ.copy()
    env.update(settings["env"])
    command = [str(TOOLS / "cmss"), str(count), str(launcher)]
    result = {"status": "FAIL", "command": command, "runtime": str(runtime), "instances": count,
              "requested_seconds": duration, "environment": settings["env"]}
    catalog = Catalog(runtime, output / "catalog")
    tree = None
    stopped = False
    try:
        with (runtime / "process.log").open("w") as log:
            process = subprocess.Popen(command, cwd=runtime, env=env, stdout=log, stderr=log,
                                       start_new_session=True)
        tree = ProcessTree(process)
        started = time.monotonic()
        pids = []
        while True:
            tree.collect()
            if list(runtime.glob("instances/*/infrastructure-error")):
                raise RuntimeError("Target reset or required sidecar failed; see instances/* logs")
            if process.poll() is not None:
                raise RuntimeError("CMSS exited during startup")
            state_path = runtime / "launch-state.json"
            records = json.loads(state_path.read_text()) if state_path.exists() else []
            for record in records:
                if info(record["pid"])["state"] in "ZTXt":
                    raise RuntimeError("A launcher or fuzzer exited during startup")
            pids = [record["pid"] for record in records]
            write_json(output / "state.json", {"phase": "startup", "started_instances": len(pids),
                                              "instances": count})
            catalog.scan("startup", [process.pid, *pids])
            current = []
            for sid in range(count):
                log, path = runtime / f"slave{sid}.log", runtime / f"fuzzer{sid}/fuzzer_stats"
                if not log.exists() or b"into fuzzing loop" not in log.read_bytes() or not path.exists():
                    break
                item = stats(path)
                if not {"fuzzer_pid", "execs_done"} <= item.keys():
                    break
                current.append(item)
            if len(current) == count:
                if {int(item["fuzzer_pid"]) for item in current} != set(pids):
                    raise RuntimeError("Fuzzer PIDs do not match the direct CMSS launch records")
                namespaces = {record["network_namespace"] for record in records}
                if len(namespaces) != count:
                    raise RuntimeError("Fuzzers are sharing a network namespace")
                break
            if time.monotonic() - started >= settings["startup_timeout_seconds"]:
                raise RuntimeError("Not all fuzzers entered their loops before the startup timeout")
            time.sleep(.2)
        result["startup_seconds"] = time.monotonic() - started
        result["launch_records"] = records
        if target_name != "live555" and len({record["mount_namespace"] for record in records}) != count:
            raise RuntimeError("Target instances are sharing a mount namespace")
        pids = [int(item["fuzzer_pid"]) for item in current]
        sidecar_identities = {pid: info(pid)["start"] for record in records for pid in record.get("sidecar_pids", [])}
        result["fuzzer_pids"] = pids
        result["initial_execs"] = [int(item["execs_done"]) for item in current]
        identities = [info(pid)["start"] for pid in pids]
        previous = [rchar(pid) for pid in pids]
        start = time.monotonic()
        catalog.origin = start
        changed = [start] * count
        samples = []
        while True:
            now = time.monotonic()
            tree.collect()
            if list(runtime.glob("instances/*/infrastructure-error")):
                raise RuntimeError("Target reset or required sidecar failed; see instances/* logs")
            if process.poll() is not None or info(process.pid)["state"] in "ZTXt":
                raise RuntimeError("CMSS exited or stopped before the requested time")
            for pid, identity in sidecar_identities.items():
                current_sidecar = info(pid)
                if current_sidecar["start"] != identity or current_sidecar["state"] in "ZTXt":
                    raise RuntimeError(f"Required target sidecar {pid} exited or stopped")
            for index, pid in enumerate(pids):
                identity = info(pid)
                if identity["state"] in "ZTXt" or identity["ppid"] != process.pid or identity["start"] != identities[index]:
                    raise RuntimeError(f"Fuzzer {pid} exited, stopped or changed identity/parent")
                if Path(f"/proc/{pid}/exe").resolve() != TOOLS / "afl-fuzz":
                    raise RuntimeError(f"PID {pid} is not the image's real afl-fuzz")
                if Path(f"/proc/{pid}/ns/net").readlink().as_posix() not in namespaces:
                    raise RuntimeError(f"Fuzzer {pid} changed its network namespace")
                value = rchar(pid)
                if value != previous[index]:
                    previous[index], changed[index] = value, now
                elif now - changed[index] >= settings["stalled_timeout_seconds"]:
                    raise RuntimeError(f"Fuzzer {pid} has stopped making read progress")
            catalog.scan("fuzzing", [process.pid, *pids])
            elapsed = time.monotonic() - start
            samples.append({"seconds": elapsed, "rchar": previous.copy()})
            write_json(output / "state.json", {"phase": "fuzzing", "seconds": elapsed,
                                                "instances": count, "unique_sequences": len(catalog.records)})
            if elapsed >= duration:
                break
            time.sleep(min(1, duration - elapsed))
        result.update(stable_seconds=elapsed, progress_samples=samples)
        result.update(tree.stop(settings["shutdown_timeout_seconds"]))
        stopped = True
        if result["exit_code"] != 0 or result["forced_cleanup_pids"] or result["remaining_live_pids"] or result["shutdown_timeout"]:
            raise RuntimeError("CMSS did not exit normally without forced cleanup")
        result["shared_memory_released"] = not SHM.exists()
        if not result["shared_memory_released"]:
            raise RuntimeError("CMSS did not release its shared memory")
        result["metrics"] = snapshot_metrics(runtime, count)
        if list(runtime.glob("instances/*/infrastructure-error")):
            raise RuntimeError("A target infrastructure failure was recorded")
        final = [int(item["execs_done"]) for item in result["metrics"]["per_instance"]]
        result["final_execs"] = final
        markers = (runtime / "process.log").read_bytes().count(b"We're done here. Have a nice day!")
        result["normal_exit_markers"] = markers
        if markers != count or any(end <= begin for begin, end in zip(result["initial_execs"], final)):
            raise RuntimeError("Not all fuzzers finished normally with execution growth")
        cvg_path = runtime / "cvg_map"
        if not cvg_path.is_file() or cvg_path.stat().st_size != 65536:
            raise RuntimeError(f"Global coverage bitmap was not fully exported: {cvg_path}")
        master_log_text = (runtime / "master.log").read_text() if (runtime / "master.log").is_file() else ""
        result["seed_sync_observations"] = {
            "bootstrap_ready": "bootstrap ready" in master_log_text,
            "final_metrics_summary": "master: metrics summary final=1" in master_log_text,
            "master_replayable_seeds": len(list((runtime / "master/replayable-queue").glob("*")))
            if (runtime / "master/replayable-queue").is_dir() else 0,
            "scope": "Observed centralized CMSS scheduler summary and master/replayable-queue artifacts"}
        result["status"] = "PASS"
    except (OSError, ValueError, RuntimeError, subprocess.SubprocessError, KeyboardInterrupt) as error:
        result["reason"] = str(error) or "Interrupted"
    finally:
        if tree and not stopped:
            result.update(tree.stop(settings["shutdown_timeout_seconds"]))
            result["shared_memory_released"] = not SHM.exists()
        catalog.scan("final_snapshot", final=True)
        result["catalog_sequences"] = len(catalog.records)
        write_json(output / "fuzzing.json", result)
    return result, catalog.save()
