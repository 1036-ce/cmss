#!/usr/bin/env python3
"""Capture real fuzzer, forkserver/direct target and cleanup process identities."""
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
from cmss import LocalE2E, ROOT, LOCK, check_fuzzer, digest, manifest, preflight, process_info, source_files
from test_coverage_exit import wait_for

def identity(pid):
    f=Path(f"/proc/{pid}/stat").read_text().rsplit(")",1)[1].split()
    return {"pid":pid,"ppid":int(f[1]),"pgid":int(f[2]),"session":int(f[3]),"start_ticks":int(f[19]),"state":f[0]}
def snapshot(pids):
    rows={}
    for pid in pids:
        try:rows[pid]=identity(pid)
        except (FileNotFoundError,ProcessLookupError):pass
    return rows
def run(args,out,phase):
    result={"phase":phase,"status":"FAIL","real_fuzzers":2}
    case=LocalE2E(args,out,result);case.build=ROOT
    try:
        launcher=case.prepare();path=case.runtime/"launch.json";config=json.loads(path.read_text());commands=[]
        script=case.runtime/"cleanup.sh"
        if phase in ("cleanup","fault-tree"):
            script.write_text("#!/bin/sh\nprintf '%s\\n' \"$$\" > cleanup-$$\ntrap '' INT TERM HUP\nsleep 300 &\nwait\n")
            script.chmod(0o700)
        for slot,port in enumerate(config["ports"]):
            inputs=case.runtime/f"input{slot}"
            for old in inputs.iterdir():old.unlink()
            (inputs/"base").write_bytes(b"OPTIONS /base RTSP/1.0\r\nCSeq: 1\r\n\r\n")
            command=[str(args.binaries/"afl-fuzz"),"-i",inputs.name,"-N",f"tcp://127.0.0.1/{port}","-P","RTSP","-D","10000","-t","10000","-m","none"]
            if phase in ("cleanup","fault-tree"):command += ["-c",str(script)]
            command += [str(case.runtime/"testOnDemandRTSPServer"),str(port),f"wire{slot}"]
            commands.append(command)
        config["commands"]=commands;path.write_text(json.dumps(config)+"\n")
        env={k:v for k,v in os.environ.items() if not k.startswith("AFL_")}
        env.update(AFL_PATH=str(args.binaries/"lib/afl"),AFL_NO_UI="1",AFL_NO_AFFINITY="1",AFL_SKIP_CPUFREQ="1",
                   AFL_I_DONT_CARE_ABOUT_MISSING_CRASHES="1",CMSS_TREE_HOLD="1")
        if phase=="direct":env["AFL_NO_FORKSRV"]="1"
        if phase=="fault-tree":env["CMSS_SPAWN_DESCENDANT"]="1"
        with (case.runtime/"process.log").open("w") as log:
            case.process=subprocess.Popen([str(args.binaries/"cmss"),"2",str(launcher)],cwd=case.runtime,env=env,stdout=log,stderr=log,start_new_session=True)
        captured={}
        def tree_ready():
            case.remember_children()
            if case.process.poll() is not None:raise RuntimeError("Controller exited before tree capture")
            launch=case.runtime/"launch-state.json"
            records=json.loads(launch.read_text()) if launch.exists() else []
            if len(records)!=2:return None
            observed=snapshot(case.owned)
            for record in records:
                pid=record["pid"];check_fuzzer(pid,case.process.pid,args.binaries/"afl-fuzz",process_info(pid)["start_ticks"])
                if pid in captured:continue
                rows=[]
                row=identity(pid)
                if row["pgid"]!=pid:raise RuntimeError("Fuzzer has no dedicated process group")
                rows.append(dict(row,role="fuzzer"))
                servers=[]
                for child in case.owned:
                    try:
                        if child in observed and Path(f"/proc/{child}/exe").resolve()==case.runtime/"testOnDemandRTSPServer":servers.append(observed[child])
                    except FileNotFoundError:pass
                direct=[s for s in servers if s["ppid"]==pid]
                if not direct:continue
                parent=direct[0]
                if parent["session"]!=parent["pid"] or parent["pgid"]!=parent["pid"]:continue
                rows.append(dict(parent,role="direct-target" if phase=="direct" else "forkserver"))
                if phase!="direct":
                    targets=[s for s in servers if s["ppid"]==parent["pid"]]
                    if not targets:continue
                    if targets[0]["pgid"]!=parent["pgid"]:raise RuntimeError("Unexpected forkserver target group")
                    rows.append(dict(targets[0],role="forkserver-target"))
                if phase in ("cleanup","fault-tree"):
                    scripts=[r for r in observed.values() if r["ppid"]==pid and r["pgid"]==r["pid"] and r["session"]==row["session"]]
                    if not scripts:continue
                    s=scripts[0]
                    if s["pgid"]!=s["pid"]:raise RuntimeError("Cleanup script group missing")
                    rows.append(dict(s,role="cleanup-group-leader"))
                    members=[r for r in observed.values() if r["pgid"]==s["pid"] and r["pid"]!=s["pid"]]
                    if not members:continue
                    script_pids={int(p.read_text()) for p in case.runtime.glob("cleanup-*") if p.read_text().strip()}
                    if not script_pids.intersection({r["pid"] for r in members} | {s["pid"]}):continue
                    rows += [dict(g,role="cleanup-script" if g["pid"] in script_pids else "cleanup-descendant") for g in members]
                captured[pid]=[dict(r,captured_monotonic=time.monotonic()) for r in rows]
            if len(captured)!=2:return None
            flat=[r for group in captured.values() for r in group]
            if phase=="fault-tree":
                descendants=[int(p.read_text()) for p in sorted(case.runtime.glob("descendant-*")) if p.read_text().strip()]
                if len(descendants)<2 or any(d not in observed for d in descendants):return None
                flat += [dict(observed[d],role="target-descendant",captured_monotonic=time.monotonic()) for d in descendants]
            return flat
        crashed_pid=None
        result["tree"]=wait_for(tree_ready,15,"real process tree")
        if phase=="fault-tree":
            crashed_pid=json.loads((case.runtime/"launch-state.json").read_text())[0]["pid"]
            fault_started=time.monotonic()
            os.kill(crashed_pid,signal.SIGABRT)
            case.process.wait(timeout=20)
            elapsed=time.monotonic()-fault_started
            result.update(crashed_fuzzer_pid=crashed_pid,fault_recovery_seconds=elapsed)
            if not 12<=elapsed<20:raise RuntimeError("Controller escalation bound was not exercised")
            if not (case.runtime/"cvg_map.partial").is_file() or (case.runtime/"cvg_map").exists() or (case.runtime/".cmss-task.lock").exists():
                raise RuntimeError("Fault shutdown did not publish partial bitmap and release task lock")
        result["target_sha256"]=digest(args.server)
        result["status"]="PASS"
    except (OSError,ValueError,RuntimeError,subprocess.SubprocessError) as error:result["reason"]=str(error)
    finally:
        case.stop()
        expected_exit=1 if phase=="fault-tree" else 0
        reclaimed_sysv=[]
        rows=Path("/proc/sysvipc/shm").read_text().splitlines()
        fields=rows[0].split()
        for row in (dict(zip(fields,line.split())) for line in rows[1:]):
            if crashed_pid and int(row["cpid"])==crashed_pid and int(row["nattch"])==0:
                subprocess.run(["ipcrm","-m",row["shmid"]],check=True)
                reclaimed_sysv.append(int(row["shmid"]))
        rows=Path("/proc/sysvipc/shm").read_text().splitlines()
        remaining_sysv=[int(row["shmid"]) for row in (dict(zip(fields,line.split())) for line in rows[1:]) if int(row["cpid"]) in case.owned]
        result.update(expected_exit_code=expected_exit,reclaimed_crashed_sysv_shmids=reclaimed_sysv,remaining_sysv_shmids=remaining_sysv)
        if (result.get("exit_code")!=expected_exit or result.get("forced_cleanup_pids") or
                result.get("remaining_live_pids") or remaining_sysv or not result.get("shared_memory_released")):
            result["status"]="FAIL"
        (out/"result.json").write_text(json.dumps(result,indent=2)+"\n")
    return result
def main():
    parser=argparse.ArgumentParser(description=__doc__);parser.add_argument("--binaries",type=Path,default=ROOT/"target/release");parser.add_argument("--output",type=Path)
    args=parser.parse_args();args.binaries=args.binaries.resolve();args.server=args.binaries/"checks/sync-server"
    args.instances,args.cc,args.cxx=2,"gcc-13","g++-13"
    with LOCK.open("a") as lock:
        fcntl.flock(lock,fcntl.LOCK_EX|fcntl.LOCK_NB);preflight(args)
        base=ROOT/"target/issue-006";base.mkdir(exist_ok=True)
        out=args.output.resolve() if args.output else Path(tempfile.mkdtemp(prefix="tree-",dir=base))
        if args.output:out.mkdir(parents=True,exist_ok=False)
        before=manifest(source_files());results=[]
        for phase in ("forkserver","direct","cleanup","fault-tree"):
            directory=out/phase;directory.mkdir();results.append(run(args,directory,phase));print(phase,results[-1]["status"],flush=True)
        result={"status":"PASS" if all(r["status"]=="PASS" for r in results) else "FAIL","cases":results,"source_manifest":before}
        if before!=manifest(source_files()):result.update(status="FAIL",reason="sources changed")
        (out/"result.json").write_text(json.dumps(result,indent=2)+"\n");print(out)
    return 0 if result["status"]=="PASS" else 1
if __name__=="__main__":raise SystemExit(main())
