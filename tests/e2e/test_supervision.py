#!/usr/bin/env python3
"""Supervisor failure checks. Client fixtures are not real fuzzers or E2E."""
import argparse
import ctypes
import fcntl
import json
import os
from pathlib import Path
import signal
import subprocess
import sys
import tempfile
import time
import uuid
from cmss import ROOT, LOCK, digest, manifest, process_info, source_files

CASES=("normal-int","normal-term","normal-hup","repeated-stop","early-zero","init-fail",
       "exec-missing","exec-format","exec-interpreter","fork-failure","startup-stop","wait-eintr",
       "crash-tree","cleanup-stuck","hung-tree","archive-error","wait-stuck")
SIGNALS=[]
def wait_for(predicate,seconds):
    end=time.monotonic()+seconds
    while time.monotonic()<end:
        value=predicate()
        if value:return value
        time.sleep(.01)
    raise RuntimeError("process fixture timed out")
def stat(pid):
    raw=Path(f"/proc/{pid}/stat").read_text().rsplit(")",1)[1].split()
    return {"state":raw[0],"ppid":int(raw[1]),"pgid":int(raw[2]),"session":int(raw[3]),"start_ticks":int(raw[19])}
def run(args,root,mode):
    root.mkdir();name="cmss-006-"+uuid.uuid4().hex;shared=Path("/dev/shm")/name
    result={"case":mode,"status":"FAIL","fixture_is_real_fuzzer":False};owned={};fds={};forced=[];adopted=[]
    env=dict(os.environ,CMSS_SHM_NAME=name,CMSS_SUPERVISION_CASE=mode)
    binary=args.binaries/"cmss";launcher=args.binaries/"checks/supervision-client"
    if mode in ("fork-failure","startup-stop","wait-eintr","wait-stuck"):
        binary=args.binaries/"checks/cmss-shutdown-faults";env["CMSS_TEST_MODE"]=mode
    if mode=="exec-missing":launcher=root/"missing-executable"
    elif mode in ("exec-format","exec-interpreter"):
        launcher=root/"bad-launcher";launcher.write_text("not an executable\n" if mode=="exec-format" else "#!/no-such-cmss-interpreter\n")
        launcher.chmod(0o700)
    def collect():
        for path in root.glob("proc-*"):
            fields=path.read_text().split();pid=int(fields[0])
            if pid not in owned:
                try:
                    current=stat(pid);owned[pid]=dict(current,role=fields[5],sid=int(fields[4]))
                    fds[pid]=os.pidfd_open(pid)
                except ProcessLookupError:pass
                except FileNotFoundError:pass
            elif pid in owned:
                owned[pid].update(role=fields[5],sid=int(fields[4]))
        return owned
    sentinel_signals=root/"unrelated-signals";sentinel_ready=root/"sentinel.ready"
    code=("import signal,time;from pathlib import Path;"
          f"signal.signal(signal.SIGINT,lambda s,f:Path({str(sentinel_signals)!r}).write_text(str(s)));"
          f"signal.signal(signal.SIGTERM,lambda s,f:Path({str(sentinel_signals)!r}).write_text(str(s)));"
          f"signal.signal(signal.SIGHUP,lambda s,f:Path({str(sentinel_signals)!r}).write_text(str(s)));"
          f"Path({str(sentinel_ready)!r}).write_text('ready');time.sleep(120)")
    sentinel=subprocess.Popen([sys.executable,"-c",code]);sentinel_fd=os.pidfd_open(sentinel.pid)
    wait_for(sentinel_ready.exists,5);SIGNALS.clear()
    start=time.monotonic()
    with (root/"process.log").open("w") as log:
        p=subprocess.Popen([str(binary),"2",str(launcher)],cwd=root,env=env,stdout=log,stderr=log)
    result["controller_pid"]=p.pid
    try:
        startup=mode in ("init-fail","exec-missing","exec-format","exec-interpreter","fork-failure","startup-stop")
        if not startup:
            def ready():
                collect()
                expected=8 if mode=="cleanup-stuck" else 6 if mode.startswith("normal-") or mode in ("repeated-stop","crash-tree","hung-tree","archive-error") else 2
                return len(list(root.glob("ready-*")))==2 and len(owned)>=expected
            wait_for(ready,10)
            result["process_tree"]=dict(owned)
            if not args.legacy:
                for pid,id in owned.items():
                    if id["role"]=="client" and id["pgid"]!=pid:raise RuntimeError("Fuzzer process group not isolated")
            if mode in ("early-zero","crash-tree","cleanup-stuck","archive-error"):(root/"trigger").touch()
            else:
                sig=signal.SIGTERM if mode=="normal-term" else signal.SIGHUP if mode=="normal-hup" else signal.SIGINT
                p.send_signal(sig)
                if mode=="repeated-stop":
                    for sig in (signal.SIGINT,signal.SIGTERM,signal.SIGHUP):
                        if p.poll() is None:p.send_signal(sig)
        deadline=4 if args.legacy else 20
        while p.poll() is None and time.monotonic()-start<deadline:
            collect();time.sleep(.01)
        if p.poll() is None:raise RuntimeError("controller did not exit within bound")
        collect();success=mode in ("normal-int","normal-term","normal-hup","repeated-stop","wait-eintr")
        if (p.returncode==0)!=success:raise RuntimeError("incorrect controller exit result")
        result.update(exit_code=p.returncode,seconds=time.monotonic()-start)
        if mode!="wait-stuck" and (shared.exists() or (root/".cmss-task.lock").exists()):raise RuntimeError("task resources retained unexpectedly")
        if mode=="wait-stuck":
            if not shared.exists() or not (root/".cmss-task.lock").exists():raise RuntimeError("unreaped task resources were not retained")
        if not args.legacy:
            if mode == "exec-missing":
                for name in ("cvg_map", "cvg_map.partial", "master", "master.log", ".cmss-task.lock"):
                    if (root / name).exists():
                        raise RuntimeError("Missing executable preflight created outputs")
                if "invalid child executable" not in (root / "process.log").read_text():
                    raise RuntimeError("Missing executable preflight has no diagnostic")
            else:
                bitmap=root/("cvg_map" if success else "cvg_map.partial")
                other=root/("cvg_map.partial" if success else "cvg_map")
                if not bitmap.is_file() or other.exists():raise RuntimeError("unexpected coverage export outcome")
                if success and bitmap.read_bytes()[0]!=252:raise RuntimeError("incomplete merged coverage on normal stop")
                if mode=="archive-error":
                    logs=(root/"master.log").read_text()
                    if "open sync seed missing-seed-file failed" not in logs or "IPC service failed" not in logs or "fuzzing done complete=0" not in logs:
                        raise RuntimeError("archive error did not record both cause and cleanup result")
        if mode in ("crash-tree","cleanup-stuck","hung-tree","wait-stuck") and not 12<=result["seconds"]<20:raise RuntimeError("shutdown grace/escalation bound not exercised")
        for pid in owned:
            try:
                current=stat(pid)
                if current["start_ticks"]==owned[pid]["start_ticks"]:
                    if mode=="wait-stuck" and current["state"]=="Z":
                        result.setdefault("expected_controller_unreaped",[]).append(pid)
                    else:raise RuntimeError(f"task process left: {pid}")
            except FileNotFoundError:pass
        result["status"]="PASS"
    except (OSError,ValueError,RuntimeError,subprocess.SubprocessError) as error:result["reason"]=str(error)
    finally:
        if p.poll() is None:
            p.send_signal(signal.SIGINT)
            try:p.wait(timeout=18)
            except subprocess.TimeoutExpired:forced.append(p.pid);p.kill();p.wait(timeout=3)
        collect()
        result["unrelated_process_untouched"]=sentinel.poll() is None and not sentinel_signals.exists() and not SIGNALS
        if not result["unrelated_process_untouched"]:result["status"]="FAIL"
        try:signal.pidfd_send_signal(sentinel_fd,signal.SIGKILL)
        except ProcessLookupError:pass
        os.close(sentinel_fd);sentinel.wait(timeout=3)
        for pid,fd in fds.items():
            try:
                current=stat(pid)
                if current["start_ticks"]==owned[pid]["start_ticks"] and current["state"]!="Z":
                    signal.pidfd_send_signal(fd,signal.SIGKILL);forced.append(pid)
            except (ProcessLookupError,FileNotFoundError):pass
            os.close(fd)
        # This test is also a subreaper: only baseline/failed runs need its
        # adoption cleanup; production PASS must leave no task descendants.
        until=time.monotonic()+3
        while time.monotonic()<until:
            try:
                pid,_=os.waitpid(-1,os.WNOHANG)
                if pid:adopted.append(pid)
                if not pid:time.sleep(.01);continue
            except ChildProcessError:break
        remaining=[]
        for pid,identity in owned.items():
            try:
                if stat(pid)["start_ticks"]==identity["start_ticks"]:remaining.append(pid)
            except FileNotFoundError:pass
        result.update(forced_cleanup_pids=forced,remaining_pids=remaining,shared_memory_released=not shared.exists(),test_harness_reaped_adoptions=adopted)
        if shared.exists():
            # Only a fully reaped test-owned retained object is manually
            # removed, never an unknown name or a still-active task.
            reservation=(root/".cmss-task.lock").read_text()
            tokens=[path.read_text().split()[1] for path in root.glob("ready-*")]
            if not remaining and p.poll() is not None and f"creator={p.pid} " in reservation and tokens and all(t==tokens[0] for t in tokens) and tokens[0].encode() in shared.read_bytes()[:128]:
                shared.unlink();result["manual_cleanup_retained_test_object"]=True
        if forced or remaining:result["status"]="FAIL"
        (root/"result.json").write_text(json.dumps(result,indent=2)+"\n")
    return result
def main():
    parser=argparse.ArgumentParser(description=__doc__);parser.add_argument("--binaries",type=Path,default=ROOT/"target/release")
    parser.add_argument("--cases",default=",".join(CASES));parser.add_argument("--legacy",action="store_true");parser.add_argument("--output",type=Path)
    args=parser.parse_args();args.binaries=args.binaries.resolve()
    if os.getsid(0)!=os.getpid():os.setsid()
    for sig in (signal.SIGINT,signal.SIGTERM,signal.SIGHUP):signal.signal(sig,lambda s,f:SIGNALS.append(s))
    ctypes.CDLL(None,use_errno=True).prctl(36,1,0,0,0) # test-owned orphan cleanup
    with LOCK.open("a") as lock:
        fcntl.flock(lock,fcntl.LOCK_EX|fcntl.LOCK_NB);base=ROOT/"target/issue-006";base.mkdir(exist_ok=True)
        out=args.output.resolve() if args.output else Path(tempfile.mkdtemp(prefix="process-",dir=base))
        if args.output:out.mkdir(parents=True,exist_ok=False)
        before=manifest(source_files());results=[]
        for mode in args.cases.split(","):
            if mode not in CASES:raise ValueError(mode)
            results.append(run(args,out/mode,mode));print(mode,results[-1]["status"],results[-1].get("reason",""),flush=True)
        summary={"status":"PASS" if all(x["status"]=="PASS" for x in results) else "FAIL","cases":results,"source_manifest":before}
        if before!=manifest(source_files()):summary.update(status="FAIL",reason="sources changed")
        (out/"result.json").write_text(json.dumps(summary,indent=2)+"\n");print(out)
    return 0 if summary["status"]=="PASS" else 1
if __name__=="__main__":raise SystemExit(main())
