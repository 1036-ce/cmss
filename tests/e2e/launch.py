#!/usr/bin/env python3
"""Allocate one local test slot, then exec the freshly built real afl-fuzz."""

import fcntl
import json
import os
from pathlib import Path


def main():
    runtime = Path(__file__).resolve().parent
    config = json.loads((runtime / "launch.json").read_text())
    with (runtime / "launch.lock").open("a") as lock:
        fcntl.flock(lock, fcntl.LOCK_EX)
        path = runtime / "launch-state.json"
        records = json.loads(path.read_text()) if path.exists() else []
        slot = len(records)
        if slot >= len(config["commands"]):
            raise RuntimeError("CMSS launched more fuzzers than requested")
        command = config["commands"][slot]
        records.append({"slot": slot, "pid": os.getpid(),
                        "port": config["ports"][slot], "command": command})
        temporary = path.with_suffix(".tmp")
        temporary.write_text(json.dumps(records, indent=2) + "\n")
        temporary.replace(path)
    os.execv(command[0], command)


if __name__ == "__main__":
    main()
