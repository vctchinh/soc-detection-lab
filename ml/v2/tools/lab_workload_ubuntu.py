"""Run fixed, bounded Ubuntu lab actions and collect environment facts."""

import argparse
import json
import os
from pathlib import Path
import re
import signal
import subprocess
import sys
from time import sleep

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "src"))
from siem_priority import local_collection as lc

FIM = Path("/opt/soc-lab/fim")
AGENT_CONFIG = Path("/var/ossec/etc/ossec.conf")
RULES = (Path("/var/lib/suricata/rules/suricata.rules"),
         Path("/etc/suricata/lab-test.rules"), Path("/etc/suricata/suricata.yaml"))
FIM_VARIANTS = {
    "fim-note": ("txt", b"Maintenance checklist\n", b"Review completed\n", (4, 6)),
    "fim-config": ("conf", b"mode=review\n", b"retention_days=7\n", (6, 4)),
    "fim-state": ("state", b"inspection=started\n", b"inspection=complete\n", (5, 7)),
}
COMMANDS = {
    "identity": ("id", "-un"),
    "kernel": ("uname", "-sr"),
    "uptime": ("uptime",),
    "disk": ("df", "-P", "/"),
    "memory": ("free", "-m"),
    "agent-service": ("systemctl", "is-active", "wazuh-agent"),
    "sensor-service": ("systemctl", "is-active", "suricata"),
    "sudo-true": ("sudo", "-n", "--", "/usr/bin/true"),
    "dns-local": ("dig", "-r", "@127.0.0.53", "localhost.", "A", "+tries=1", "+timeout=1",
                  "+ignore", "+noedns", "+noall", "+comments", "+answer"),
}


def ssh_connection():
    parts = os.environ.get("SSH_CONNECTION", "").split()
    if len(parts) != 4:
        return None
    return {"client": parts[0], "client_port": int(parts[1]), "server": parts[2], "server_port": int(parts[3])}


def facts(check_sudo=False):
    result = subprocess.run(["dpkg-query", "-W", "-f=${binary:Package}\t${Version}\n", "wazuh-agent", "suricata"],
                            check=True, capture_output=True, text=True, timeout=5)
    versions = dict(line.split("\t") for line in result.stdout.splitlines())
    try:
        fim_digest = lc.file_sha(AGENT_CONFIG)
    except PermissionError:
        check = subprocess.run(["sudo", "-n", "--", "sha256sum", str(AGENT_CONFIG)], capture_output=True,
                               text=True, timeout=5)
        fim_digest = check.stdout.split()[0] if check.returncode == 0 and check.stdout.split() else None
    if fim_digest and not lc.HASH.fullmatch(fim_digest):
        raise ValueError("invalid FIM configuration digest")
    return {"agent_version": versions["wazuh-agent"], "suricata_version": versions["suricata"],
            "ruleset_sha256": {str(path): lc.file_sha(path) for path in RULES},
            "fim_config_sha256": fim_digest, "fim_path": str(FIM),
            "fim_writable": FIM.is_dir() and not FIM.is_symlink() and os.access(FIM, os.W_OK),
            "sudo_command_available": check_sudo and subprocess.run(COMMANDS["sudo-true"], capture_output=True,
                                                                     timeout=5).returncode == 0,
            "ubuntu_utc": lc.now(), "ssh_connection": ssh_connection()}


def fim_cycle(path, delay, pattern=None):
    _, initial, update, delays = pattern or ("txt", b"SIEM lab workload\n", b"SIEM lab workload modification\n", (delay, delay))
    stages = []
    created = False
    try:
        with path.open("xb") as stream:
            created = True
            stream.write(initial)
            stream.flush()
            stages.append({"operation": "create", "utc": lc.now()})
            sleep(delays[0])
            stream.write(update)
            stream.flush()
            stages.append({"operation": "modify", "utc": lc.now()})
            sleep(delays[1])
    finally:
        if created:
            path.unlink()
            stages.append({"operation": "delete", "utc": lc.now()})
    return stages


def run_activity(action, acquisition, activity, delay):
    started = lc.now()
    result = {"ubuntu_started_utc": started, "ssh_connection": ssh_connection(), "exit_code": 0}
    if action == "fim" or action in FIM_VARIANTS:
        if FIM.is_symlink():
            raise ValueError("symlinked FIM root")
        pattern = FIM_VARIANTS.get(action)
        extension = pattern[0] if pattern else "txt"
        path = FIM / f"ai-v2-{acquisition}-{activity:04d}.{extension}"
        result.update(path=str(path), fim_stages=fim_cycle(path, delay, pattern))
    else:
        completed = subprocess.run(COMMANDS[action], capture_output=True, timeout=4)
        result["exit_code"] = completed.returncode
        if action == "dns-local":
            status = re.search(rb"status: ([A-Z]+),", completed.stdout)
            answer = re.search(rb"\bANSWER: (\d+)", completed.stdout)
            result.update(dns_scope="ubuntu_loopback_localhost", dns_response_observed=status is not None,
                          dns_answer_observed=bool(answer and int(answer[1]) > 0))
            if status:
                result["dns_rcode_name"] = status[1].decode("ascii")
    result["ubuntu_finished_utc"] = lc.now()
    return result


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    commands = parser.add_subparsers(dest="command", required=True)
    facts_command = commands.add_parser("facts")
    facts_command.add_argument("--check-sudo", action="store_true")
    check = commands.add_parser("check-id")
    check.add_argument("root", type=Path)
    check.add_argument("acquisition", type=lc.name_token)
    activity = commands.add_parser("activity")
    activity.add_argument("action", choices=(*COMMANDS, "fim", *FIM_VARIANTS))
    activity.add_argument("acquisition", type=lc.name_token)
    activity.add_argument("activity", type=int)
    activity.add_argument("--delay", type=int, choices=range(3, 7), default=5)
    args = parser.parse_args()
    try:
        if args.command == "facts":
            output = facts(args.check_sudo)
        elif args.command == "check-id":
            present = [args.root / parent / name for parent, name in (
                ("acquisitions", args.acquisition), (".incoming", args.acquisition),
                ("manifests", args.acquisition + ".workload"))]
            if any(path.exists() or path.is_symlink() for path in present):
                raise ValueError("acquisition ID already exists on Ubuntu")
            output = {"available": True}
        else:
            if not 1 <= args.activity <= 2000:
                raise ValueError("invalid activity number")
            output = run_activity(args.action, args.acquisition, args.activity, args.delay)
        print(json.dumps(output, sort_keys=True))
    except (OSError, ValueError, subprocess.SubprocessError) as error:
        print(str(error), file=sys.stderr)
        raise SystemExit(1) from error


if __name__ == "__main__":
    def interrupt(_signal, _frame):
        raise KeyboardInterrupt

    signal.signal(signal.SIGTERM, interrupt)
    signal.signal(signal.SIGHUP, interrupt)
    main()
