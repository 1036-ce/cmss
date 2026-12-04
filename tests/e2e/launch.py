#!/usr/bin/env python3
"""Allocate one local test slot, then exec the freshly built real afl-fuzz."""

import fcntl
import json
import os
from pathlib import Path


def main():
    runtime = Path(__file__).resolve().parent
    config = json.loads((runtime / "launch.json").read_text())
    env_slot = os.environ.get("CMSS_INSTANCE_INDEX")
    with (runtime / "launch.lock").open("a") as lock:
        fcntl.flock(lock, fcntl.LOCK_EX)
        path = runtime / "launch-state.json"
        records = json.loads(path.read_text()) if path.exists() else []
        if env_slot is not None:
            if not env_slot.isdigit():
                raise RuntimeError(f"Invalid CMSS_INSTANCE_INDEX: {env_slot!r}")
            slot = int(env_slot)
            if not 0 <= slot < len(config["commands"]):
                raise RuntimeError(f"CMSS_INSTANCE_INDEX out of range: {slot}")
            if any(record["slot"] == slot for record in records):
                raise RuntimeError(f"Duplicate launch for CMSS_INSTANCE_INDEX={slot}")
        else:
            slot = len(records)
            if slot >= len(config["commands"]):
                raise RuntimeError("CMSS launched more fuzzers than requested")
        command = config["commands"][slot]
        records.append({"slot": slot, "pid": os.getpid(),
                        "port": config["ports"][slot], "command": command})
        records.sort(key=lambda record: record["slot"])
        temporary = path.with_suffix(".tmp")
        temporary.write_text(json.dumps(records, indent=2) + "\n")
        temporary.replace(path)
    os.execv(command[0], command)


if __name__ == "__main__":
    main()
