"""Small, operator-triggered live checks using disposable files, with an offline plan."""

import argparse
import hashlib
import json
import os
from pathlib import Path
import secrets
import stat
import subprocess
from time import sleep

from siem_priority.local_collection import now

FIM = Path("/opt/soc-lab/fim")
PRIVILEGE = {"policy": ["sudo", "-n", "-l"], "noop": ["sudo", "-n", "--", "/usr/bin/true"]}


def file_fixture(root, pause=sleep):
    parent = os.open(root, os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW)
    name = f"v2-shadow-smoke-{secrets.token_hex(8)}.txt"
    stages = []
    owner = None
    try:
        fd = os.open(name, os.O_RDWR | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW, 0o600, dir_fd=parent)
        with os.fdopen(fd, "w+b") as fh:
            owner = os.fstat(fh.fileno())

            def record(stage):
                current = os.fstat(fh.fileno())
                fh.seek(0)
                stages.append({"stage": stage, "utc": now(), "inode": current.st_ino,
                               "mode": f"{stat.S_IMODE(current.st_mode):04o}", "sha256": hashlib.sha256(fh.read()).hexdigest()})

            def write(body):
                fh.seek(0)
                fh.write(body)
                fh.truncate()
                fh.flush()
                os.fsync(fh.fileno())

            write(b"approved lab canary\n")
            record("create")
            pause(5)
            write(b"approved lab canary changed\n")
            record("modify")
            pause(5)
            os.fchmod(fh.fileno(), 0o400)
            record("metadata_change")
            pause(5)
    finally:
        try:
            if owner is not None:
                current = os.stat(name, dir_fd=parent, follow_symlinks=False)
                if (owner.st_dev, owner.st_ino) != (current.st_dev, current.st_ino):
                    raise ValueError("Canary inode changed; no cleanup was attempted")
                os.unlink(name, dir_fd=parent)
                stages.append({"stage": "delete", "utc": now(), "inode": owner.st_ino})
        finally:
            os.close(parent)
    return {"fixture": str(root / name), "actor_uid": os.getuid(), "process_pid": os.getpid(),
            "stages": stages, "purpose": "operator comparison only; never an inference input"}


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    subs = parser.add_subparsers(dest="action", required=True)
    subs.add_parser("plan", help="Print the offline smoke-test scope without network, sudo or file changes")
    fixture = subs.add_parser("fim")
    fixture.add_argument("--approval-ref", required=True)
    privilege = subs.add_parser("privilege")
    privilege.add_argument("mode", choices=tuple(PRIVILEGE))
    privilege.add_argument("--approval-ref", required=True)
    args = parser.parse_args()
    if args.action == "plan":
        print(json.dumps({"ssh": ["authorized login/read-only id command", "one credential-free rejection"],
                          "privilege": list(PRIVILEGE), "fim": ["create", "modify", "metadata_change", "delete"],
                          "fixture_directory": str(FIM)}, indent=2))
        return
    if not args.approval_ref.strip() or os.geteuid() == 0:
        parser.error("Live smoke requires a lab approval reference and an unprivileged account")
    if args.action == "fim":
        result = file_fixture(FIM)
    else:
        check = PRIVILEGE[args.mode]
        started = now()
        completed = subprocess.run(check, stdin=subprocess.DEVNULL, capture_output=True, text=True, timeout=15)
        result = {"probe": args.mode, "started_utc": started, "ended_utc": now(), "exit_code": completed.returncode,
                  "stderr": completed.stderr[-1024:], "actor_uid": os.getuid()}
    print(json.dumps({"approval_reference": args.approval_ref, **result}, indent=2))


if __name__ == "__main__":
    main()
