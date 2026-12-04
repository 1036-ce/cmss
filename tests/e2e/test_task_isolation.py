#!/usr/bin/env python3
"""Concurrent named task isolation with real CMSS/client processes (not fuzzers)."""
import argparse
import fcntl
import hashlib
import json
import os
from pathlib import Path
import signal
import subprocess
import tempfile
import time
import uuid
from cmss import ROOT, LOCK, digest, manifest, process_info, source_files

def wait_for(predicate, seconds=10):
    until=time.monotonic()+seconds
    while time.monotonic()<until:
        value=predicate()
        if value:return value
        time.sleep(.01)
    raise RuntimeError("Task fixture timed out")

def tree(root):
    return {str(p.relative_to(root)): ("symlink:"+os.readlink(p) if p.is_symlink()
            else "directory" if p.is_dir() else digest(p)) for p in root.rglob("*")}

def main():
    parser=argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--binaries",type=Path,default=ROOT/"target/release")
    parser.add_argument("--output",type=Path)
    args=parser.parse_args();args.binaries=args.binaries.resolve()
    cmss=args.binaries/"cmss";client=args.binaries/"checks/task-client"
    with LOCK.open("a") as lock:
        fcntl.flock(lock,fcntl.LOCK_EX|fcntl.LOCK_NB)
        base=ROOT/"target/issue-005";base.mkdir(parents=True,exist_ok=True)
        out=args.output.resolve() if args.output else Path(tempfile.mkdtemp(prefix="isolation-",dir=base))
        if args.output:out.mkdir(parents=True,exist_ok=False)
        before=manifest(source_files());result={"status":"FAIL","fixture_is_real_fuzzer":False,"cases":[]}
        jobs=[];orphan=None;stale_path=None;stale_digest=None;forced=[];remaining=[]
        prefix="cmss-005-"+uuid.uuid4().hex
        def env(name,tag=0):return dict(os.environ,CMSS_SHM_NAME=name,CMSS_TEST_TAG=str(tag))
        def shm(name):return Path("/dev/shm")/name.removeprefix("/")
        def start(root,name,tag):
            root.mkdir();log=(root/"process.log").open("w")
            p=subprocess.Popen([str(cmss),"2",str(client)],cwd=root,env=env(name,tag),stdout=log,stderr=log)
            log.close();jobs.append((p,root,name));return p
        def ready(p,root):
            if p.poll() is not None:raise RuntimeError("Task exited before readiness")
            paths=[root/f"{kind}-{sid}" for kind in ("ready","received","confirmed") for sid in (0,1)]
            return all(path.exists() for path in paths)
        def rejected(root,name,expected=None,launcher=None):
            root.mkdir(exist_ok=True)
            r=subprocess.run([str(cmss),"2",str(launcher or client)],cwd=root,env=env(name),capture_output=True,text=True,timeout=20)
            if r.returncode!=1:raise RuntimeError("Conflicting/incompatible task was not rejected")
            if expected and expected not in r.stderr:raise RuntimeError("Missing rejection diagnosis")
            return r.stderr
        def stop_job(job):
            p,root,name=job
            p.send_signal(signal.SIGINT);p.wait(timeout=20)
            if p.returncode or shm(name).exists() or (root/".cmss-task.lock").exists():
                raise RuntimeError("Task did not cleanly release its own resources")
        try:
            a=out/"task-a";b=out/"task-b";na=prefix+"-a";nb=prefix+"-b"
            pa=start(a,na,1);pb=start(b,nb,2)
            wait_for(lambda:ready(pa,a) and ready(pb,b))
            ta=(a/"ready-0").read_text().split()[2];tb=(b/"ready-0").read_text().split()[2]
            if ta==tb:raise RuntimeError("Parallel tasks share identity")
            for root,task in ((a,ta),(b,tb)):
                if (root/"ready-1").read_text().split()[2]!=task:raise RuntimeError("Clients attached to different tasks")
                files=list((root/"master").iterdir())
                if len(files)!=2 or any(not f.read_bytes().startswith(task.encode()) for f in files):
                    raise RuntimeError("Cross-task seed contamination")
            identity=(shm(na).stat().st_dev,shm(na).stat().st_ino)
            diagnosis=rejected(out/"same-name",na,"existing object")
            if (shm(na).stat().st_dev,shm(na).stat().st_ino)!=identity or pa.poll() is not None:
                raise RuntimeError("Conflicting startup replaced or interrupted live task")
            if any((out/"same-name"/name).exists() for name in ("master","master.log",".cmss-task.lock")):
                raise RuntimeError("Failed shared creation retained run outputs")
            other=prefix+"-same-root";rejected(a,other,"fresh run directory")
            if shm(other).exists():raise RuntimeError("Conflicting root allocated another object")
            stop_job(jobs[0]);
            if pb.poll() is not None or not shm(nb).exists():raise RuntimeError("Stopping one task affected the other")
            stop_job(jobs[1]);
            for root,tag in ((a,1),(b,2)):
                bits=(root/"cvg_map").read_bytes();expected=255^((1<<(tag*2))|(1<<(tag*2+1)))
                if len(bits)!=65536 or bits[0]!=expected or bits[1:]!=bytes([255])*65535:
                    raise RuntimeError("Cross-task coverage contamination")
                if len(list((root/"master").iterdir()))!=2:raise RuntimeError("Archives removed at shutdown")
            result["cases"].append({"case":"parallel-and-live-collisions","status":"PASS","task_ids":[ta,tb],"names":[na,nb],"diagnosis":diagnosis})

            for i,path in enumerate(("master","fuzzer0","master.log","slave1.log","cvg_map","cvg_map.partial","cvg_map.tmp","cvg_map.partial.tmp",".cmss-task.lock")):
                root=out/f"conflict-{i}";root.mkdir();target=root/path
                if path in ("master","fuzzer0"):
                    target.mkdir();(target/"sentinel").write_bytes(b"preserve-old-data")
                elif path=="cvg_map.tmp":target.symlink_to("missing")
                else:target.write_bytes(b"preserve-old-data")
                original=tree(root);name=prefix+f"-conflict-{i}"
                rejected(root,name,"fresh run directory")
                if tree(root)!=original or shm(name).exists():raise RuntimeError("Old outputs were modified")
            result["cases"].append({"case":"all-output-collisions","status":"PASS","count":9})

            late=out/"late-bitmap-conflict";late_name=prefix+"-late"
            pl=start(late,late_name,0);wait_for(lambda:ready(pl,late))
            (late/"cvg_map").write_bytes(b"external-bitmap-sentinel")
            pl.send_signal(signal.SIGINT);pl.wait(timeout=20)
            if pl.returncode!=1 or (late/"cvg_map").read_bytes()!=b"external-bitmap-sentinel" or (late/"cvg_map.tmp").exists() or shm(late_name).exists():
                raise RuntimeError("Late bitmap conflict overwrote foreign output or leaked task resources")
            result["cases"].append({"case":"late-bitmap-conflict","status":"PASS"})

            for kind in ("cwd","task-id"):
                root=out/f"wrong-{kind}";root.mkdir();(root/"other").mkdir()
                launcher=root/"launcher.py"
                action="os.chdir('other')" if kind=="cwd" else "os.environ['CMSS_TASK_ID']='wrong-task'"
                launcher.write_text("#!/usr/bin/python3\nimport os\n"+action+"\nos.execv("+repr(str(client))+",["+repr(str(client))+"])\n");launcher.chmod(0o700)
                name=prefix+"-wrong-"+kind
                diagnosis=rejected(root,name,launcher=launcher)
                expected="cwd mismatch" if kind=="cwd" else "identity mismatch"
                if expected not in diagnosis:raise RuntimeError("Client identity rejection has no specific reason")
                if shm(name).exists() or (root/".cmss-task.lock").exists() or list(root.glob("ready-*")) or list(root.glob("slave*.log")):
                    raise RuntimeError("Rejected client claimed slots/output or left task resources")
                if list((root/"other").iterdir()):raise RuntimeError("Changed-cwd client created outputs")
            result["cases"].append({"case":"launcher-cwd-and-token-rejected","status":"PASS"})

            stale=out/"abandoned-owner";stale.mkdir();name=prefix+"-abandoned";stale_path=shm(name)
            with (stale/"owner.log").open("w") as log:
                orphan=subprocess.Popen([str(args.binaries/"checks/test-task-resources"),"orphan",str(stale)],env=env(name),stdout=log,stderr=log)
            wait_for(lambda:(stale/"ready-owner").exists())
            task=(stale/"ready-owner").read_text();stale_digest=digest(stale_path)
            orphan.kill();orphan.wait(timeout=5)
            original=tree(stale);diagnosis=rejected(out/"abandoned-retry",name,"existing object")
            if task not in diagnosis or str(orphan.pid) not in diagnosis or digest(stale_path)!=stale_digest or tree(stale)!=original:
                raise RuntimeError("Abandoned identity was erased, changed or not diagnosed")
            rejected(stale,prefix+"-abandoned-root","fresh run directory")
            if digest(stale_path)!=stale_digest:raise RuntimeError("Abandoned object changed")
            result["cases"].append({"case":"abandoned-owner-retained","status":"PASS","creator":orphan.pid,"task_id":task,"diagnosis":diagnosis})
            result["status"]="PASS"
        except (OSError,ValueError,RuntimeError,subprocess.SubprocessError) as error:
            result["reason"]=str(error)
        finally:
            for p,root,name in jobs:
                if p.poll() is None:
                    p.send_signal(signal.SIGINT)
                    try:p.wait(timeout=18)
                    except subprocess.TimeoutExpired:forced.append(p.pid);p.kill();p.wait(timeout=3)
                for marker in root.glob("ready-*"):
                    pid=int(marker.read_text().split()[0])
                    try:process_info(pid);remaining.append(pid)
                    except FileNotFoundError:pass
                if shm(name).exists():result["status"]="FAIL"
            if orphan is not None and orphan.poll() is None:orphan.kill();orphan.wait(timeout=5)
            # Only this fixture's deliberately orphaned object is removed,
            # after its recorded creator has been reaped and bytes verified.
            if stale_path is not None and stale_path.exists():
                if orphan is not None and orphan.poll() is not None and digest(stale_path)==stale_digest:
                    stale_path.unlink();result["manual_cleanup_of_own_orphan"]=True
                else:result["status"]="FAIL"
            result.update(forced_cleanup_pids=forced,remaining_pids=remaining,source_manifest=before)
            if forced or remaining or before!=manifest(source_files()):result["status"]="FAIL"
            (out/"result.json").write_text(json.dumps(result,indent=2)+"\n")
        print(out);print(result["status"],result.get("reason",""))
    return 0 if result["status"]=="PASS" else 1
if __name__=="__main__":raise SystemExit(main())
