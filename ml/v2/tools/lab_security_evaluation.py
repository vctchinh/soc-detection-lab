"""Run bounded, independently recorded controls beside a locked lab Evaluation."""

import argparse
from datetime import timedelta
import getpass
import json
import os
from pathlib import Path
import shlex
import signal
import sqlite3
import subprocess
import sys
from tempfile import TemporaryDirectory
from time import monotonic, sleep

try:
    import local_collection as lc  # Windows collector directory
except ModuleNotFoundError:
    sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "src"))
    from siem_priority import local_collection as lc

HERE = Path(__file__).resolve().parent
REMOTE = "/home/vanh/SIEM/soc-detection-lab/ml/v2/tools/lab_security_evaluation.py"
ACTOR, CLIENT, SERVER = "vanh", "192.168.92.1", "192.168.92.143"
FIM = Path("/opt/soc-lab/fim")
SCHEMA = "wazuh-security-evaluation-sidecar-1"
EVIDENCE = "security-evaluation.jsonl"
WINDOW = (1500, 3570)  # All supplemental activity occurs after the quiet window.
SSH_TIMEOUT = 20
MAX_LATE = 2
PLANS = {
    260301: ("0a9fcb1e608397d6ea6f0ebd5dd2e82af835e772e087495fdf37e17ce683ac68",
             (1725, 1815, 1852, 2036, 2382, 2561, 2810, 3025)),
    260302: ("c25cd52007f3a7e61ce1d5c6b1407ee948cb3ceea1fcfcdd7bab3319cccf28ee",
             (1587, 1650, 1690, 1994, 2328, 2656, 2916, 3067)),
}
SCENARIOS = (
    ("access-control", "host_access", "read_allowed_and_mode_000_read_denied"),
    ("fim-approved-01", "file_integrity", "canary_changed_then_restored_and_removed"),
    ("auth-policy", "host_access", "denied_without_credentials"),
    ("fim-unexpected-01", "file_integrity", "canary_changed_then_restored_and_removed"),
    ("access-review-01", "host_access", "authorized_ssh_and_read_only_fixture_access"),
    ("fim-approved-02", "file_integrity", "canary_changed_then_restored_and_removed"),
    ("fim-unexpected-02", "file_integrity", "canary_changed_then_restored_and_removed"),
    ("access-review-02", "host_access", "authorized_ssh_and_read_only_fixture_access"),
)
CONTEXT = {
    "access-control": "routine_control_read_allowed_and_local_dac_denied",
    "auth-policy": "connection_without_credentials",
    "access-review-01": "simulated_unexpected_access_to_benign_fixture",
    "access-review-02": "simulated_unexpected_access_to_benign_fixture",
    "fim-approved-01": "recorded_maintenance_on_disposable_canary",
    "fim-approved-02": "recorded_maintenance_on_disposable_canary",
    "fim-unexpected-01": "simulated_deviation_on_disposable_canary",
    "fim-unexpected-02": "simulated_deviation_on_disposable_canary",
}
SSH_OPTIONS = ("-T", "-o", "BatchMode=yes", "-o", "StrictHostKeyChecking=yes",
               "-o", "ConnectTimeout=4", "-o", "ConnectionAttempts=1", "-o", "ControlMaster=no",
               "-o", "ControlPath=none", "-o", "ClearAllForwardings=yes", "-o", "ProxyCommand=none",
               "-o", "ProxyJump=none", "-b", CLIENT)
NO_CREDENTIALS = ("PubkeyAuthentication", "PasswordAuthentication", "KbdInteractiveAuthentication",
                  "GSSAPIAuthentication", "HostbasedAuthentication")


def work_plan(seed):
    digest, slots = PLANS[seed]
    return {"seed": seed, "runner_plan_sha256": digest, "sidecar_window_seconds": list(WINDOW),
            "scenarios": [{"scenario_id": name, "family": family, "scenario_context": CONTEXT[name],
                           "expected_outcome": expected, "offset_seconds": at}
                          for (name, family, expected), at in zip(SCENARIOS, slots, strict=True)]}


def validate_run(run, acquisition, seed):
    plan = work_plan(seed)
    config = run["configuration"]
    schedule = run["plan"]
    if (run["acquisition_id"] != acquisition or run["independence_group"] != acquisition
            or config["seed"] != seed or config["client_ip"] != CLIENT or config["destination"] != f"{ACTOR}@{SERVER}"
            or lc.checksum(lc.json_bytes(config)) != run["configuration_sha256"]
            or lc.checksum(lc.json_bytes({"configuration": config, "schedule": schedule})) != plan["runner_plan_sha256"]):
        raise ValueError("runner acquisition or locked evaluation schedule differs")
    offsets = [activity["offset_seconds"] for activity in schedule["activities"]]
    for case in plan["scenarios"]:
        start = case["offset_seconds"]
        end = start + MAX_LATE + SSH_TIMEOUT
        if (not WINDOW[0] < start < end < WINDOW[1]
                or any(start - 3 <= at <= end + 3 for at in offsets)):
            raise ValueError(f"sidecar slot overlaps a runner slot or a reserved window: {case['scenario_id']}")
    return plan


def ssh_connection():
    import pwd  # The fixture executes on Ubuntu.

    fields = os.environ.get("SSH_CONNECTION", "").split()
    uid = os.geteuid()
    if (len(fields) != 4 or uid == 0 or pwd.getpwuid(uid).pw_name != ACTOR
            or (fields[0], fields[2], fields[3]) != (CLIENT, SERVER, "22")):
        raise ValueError("expected an unprivileged SSH session from the authorized lab client")
    peer, port, server, service = fields
    return {"client": peer, "client_port": int(port), "server": server, "server_port": int(service)}


def access_fixture(compare_permissions):
    """Use an isolated, unprivileged DAC fixture outside the watched directory."""
    with TemporaryDirectory(prefix="soc-security-access-") as tmp:
        path = Path(tmp) / "read-policy.txt"
        payload = b"disposable lab access-control fixture\n"
        path.write_bytes(payload)
        path.chmod(0o600)
        allowed = {"utc": lc.now(), "mode": "0600", "read_sha256": lc.checksum(path.read_bytes())}
        if not compare_permissions:
            return "authorized_ssh_and_read_only_fixture_access", {"path": str(path), "allowed": allowed}
        path.chmod(0o000)
        try:
            path.read_bytes()
        except PermissionError as error:
            denied = {"utc": lc.now(), "mode": "0000", "errno": error.errno, "denied": True}
        else:
            denied = {"utc": lc.now(), "mode": "0000", "denied": False}
        finally:
            path.chmod(0o600)
        restored = lc.checksum(path.read_bytes())
        detail = {"path": str(path), "allowed": allowed, "protected_read": denied,
                  "restored_mode": "0600", "restored_sha256": restored}
        if denied["denied"] and restored == allowed["read_sha256"]:
            return "read_allowed_and_mode_000_read_denied", detail
        return "unexpected_fixture_permission_outcome", detail


def canary_fixture(root, name, simulated_unexpected, pause=sleep):
    initial = b"lab canary\nmode=baseline\n"
    changed = b"lab canary\nmode=simulated-unexpected\n" if simulated_unexpected else b"lab canary\nmode=approved-change\n"
    stages = []
    directory = os.open(root, os.O_RDONLY | os.O_NOFOLLOW | os.O_DIRECTORY)
    try:
        fd = os.open(name, os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW | os.O_RDWR, 0o600, dir_fd=directory)
        with os.fdopen(fd, "r+b") as handle:
            inode = os.fstat(fd)

            def replace(contents, operation, purpose):
                handle.seek(0)
                handle.write(contents)
                handle.truncate()
                handle.flush()
                os.fsync(fd)
                handle.seek(0)
                stages.append({"operation": operation, "purpose": purpose, "utc": lc.now(),
                               "sha256": lc.checksum(handle.read())})

            try:
                replace(initial, "create", "baseline")
                pause(4)
                replace(changed, "modify", "scenario_change")
                pause(4)
            finally:
                try:
                    replace(initial, "modify", "restore")
                    pause(4)
                finally:
                    current = os.stat(name, dir_fd=directory, follow_symlinks=False)
                    if (current.st_dev, current.st_ino) != (inode.st_dev, inode.st_ino):
                        raise ValueError("canary path no longer refers to the created file")
                    os.unlink(name, dir_fd=directory)
                    stages.append({"operation": "delete", "purpose": "cleanup", "utc": lc.now()})
    finally:
        os.close(directory)
    if stages[0]["sha256"] != stages[2]["sha256"] or stages[0]["sha256"] == stages[1]["sha256"]:
        raise ValueError("canary change or restore was not verified")
    return {"path": str(root / name), "fim_stages": stages, "cleanup_unlinked_owned_inode": True}


def remote_fixture(acquisition, scenario, seed, anchor):
    connection = ssh_connection()
    started = lc.now()
    case = next(c for c in work_plan(seed)["scenarios"] if c["scenario_id"] == scenario)
    due = lc.clock(anchor) + timedelta(seconds=case["offset_seconds"])
    if not -2 <= (lc.clock(started) - due).total_seconds() <= 8:
        raise ValueError("Ubuntu fixture reached outside the scheduled launch tolerance")
    if case["family"] == "host_access":
        actual, detail = access_fixture(scenario == "access-control")
    else:
        detail = canary_fixture(FIM, f"sec-eval-{acquisition}-{scenario}.txt", scenario.startswith("fim-unexpected"))
        actual = "canary_changed_then_restored_and_removed"
    return detail | {"actor": ACTOR, "scenario_id": scenario, "acquisition_id": acquisition, "seed": seed,
                     "ssh_connection": connection, "actual_outcome": actual,
                     "ubuntu_started_utc": started, "ubuntu_finished_utc": lc.now()}


def append(stream, record):
    stream.write(lc.json_bytes(record) + b"\n")
    stream.flush()
    os.fsync(stream.fileno())


def launch_case(acquisition, case, seed, anchor):
    scenario = case["scenario_id"]
    command = ["ssh", *SSH_OPTIONS]
    if scenario == "auth-policy":
        command.extend(arg for method in NO_CREDENTIALS for arg in ("-o", f"{method}=no"))
        remote = "true"
    else:
        remote = shlex.join(("python3", REMOTE, "fixture", acquisition, scenario, str(seed), anchor.isoformat()))
    try:
        completed = subprocess.run([*command, f"{ACTOR}@{SERVER}", remote], capture_output=True, timeout=SSH_TIMEOUT)
    except subprocess.TimeoutExpired as error:
        return {"actual_outcome": "client_timeout", "client_evidence": {"stderr": (error.stderr or b"")[-4096:].decode(errors="replace")}}
    stderr = completed.stderr[-4096:].decode(errors="replace")
    client = {"exit_code": completed.returncode, "stderr": stderr, "client_ip": CLIENT,
              "server_ip": SERVER, "server_port": 22}
    if scenario == "auth-policy":
        client["credential_methods_disabled"] = list(NO_CREDENTIALS)
        actual = ("denied_without_credentials" if completed.returncode == 255 and "Permission denied" in stderr
                  else "unexpected_auth_policy_outcome")
        return {"actual_outcome": actual, "client_evidence": client}
    if completed.returncode:
        return {"actual_outcome": "client_or_fixture_failed", "client_evidence": client}
    server = lc.decode(completed.stdout)
    if (server["actor"] != ACTOR or server["scenario_id"] != scenario or server["acquisition_id"] != acquisition
            or server["seed"] != seed
            or server["ssh_connection"]["client"] != CLIENT or server["ssh_connection"]["server"] != SERVER
            or server["ssh_connection"]["server_port"] != 22):
        raise ValueError("fixture evidence differs from the authorized scenario or SSH session")
    return {"actual_outcome": server["actual_outcome"], "client_evidence": client, "server_evidence": server}


def first_activity(entry, acquisition, seed):
    deadline = monotonic() + 90
    while monotonic() < deadline and not (entry / "run_status.json").exists():
        timeline = entry / "activity.jsonl"
        if timeline.is_file():
            with timeline.open("rb") as stream:
                first = stream.readline()
            if first.endswith(b"\n"):
                run = lc.decode((entry / "run.json").read_bytes())
                plan = validate_run(run, acquisition, seed)
                record = lc.decode(first)
                item = run["plan"]["activities"][0]
                if (record["record"] != "start" or record["acquisition_id"] != acquisition or record["activity"] != item):
                    raise ValueError("first runner activity cannot anchor the sidecar")
                anchor = lc.clock(record["utc"]) - timedelta(seconds=item["offset_seconds"])
                age = (lc.clock(lc.now()) - anchor).total_seconds()
                if not 0 <= age < 120:
                    raise ValueError("attach the sidecar at runner startup or during early prelude")
                return plan, anchor, monotonic() - age
        sleep(0.25)
    raise ValueError("active mixed-evaluation runner did not start within 90 seconds")


def watch(work, acquisition, seed, approval):
    entry = work / "workloads" / acquisition
    plan, anchor, anchor_monotonic = first_activity(entry, acquisition, seed)
    path = entry / EVIDENCE
    common = {"schema": SCHEMA, "acquisition_id": acquisition, "seed": seed, "actor": ACTOR}
    with path.open("xb") as stream:
        append(stream, common | {"record": "plan", "utc": lc.now(), "approval_reference": approval,
                                 "runner_anchor_utc": anchor.isoformat(), "plan": plan})
        print(f"Sidecar attached to {acquisition}, evidence {path}", flush=True)
        for case in plan["scenarios"]:
            target = anchor_monotonic + case["offset_seconds"]
            while (remaining := target - monotonic()) > 0 and not (entry / "run_status.json").exists():
                sleep(min(1, remaining))
            status = lc.status(entry / "spool")
            now = lc.clock(lc.now())
            last_read = status["last_source_read_utc"]
            record = common | case
            reason = None
            if ((entry / "run_status.json").exists() or status["stop_requested"] or status["finalized_at_utc"]
                    or status["unavailable_since_utc"] or not last_read
                    or not -2 <= (now - lc.clock(last_read)).total_seconds() <= 10):
                reason = "runner_or_collector_inactive"
            elif (not -0.5 <= (now - anchor).total_seconds() - case["offset_seconds"] <= MAX_LATE
                  or not 0 <= monotonic() - target <= MAX_LATE):
                reason = "missed_slot_or_clock_changed"
            if reason:
                append(stream, record | {"record": "skipped", "utc": now.isoformat(), "actual_outcome": reason})
                continue
            append(stream, record | {"record": "start", "utc": now.isoformat()})
            try:
                result = launch_case(acquisition, case, seed, anchor)
            except (OSError, ValueError, KeyError) as error:
                result = {"actual_outcome": "sidecar_error", "error": str(error)}
            append(stream, record | result | {"record": "finish", "utc": lc.now()})
    return {"evidence": str(path)}


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    commands = parser.add_subparsers(dest="command", required=True)
    plan = commands.add_parser("plan")
    plan.add_argument("--seed", type=int, choices=PLANS, required=True)
    monitor = commands.add_parser("watch")
    monitor.add_argument("--seed", type=int, choices=PLANS, required=True)
    monitor.add_argument("--acquisition", type=lc.name_token, required=True)
    monitor.add_argument("--work", type=Path, default=HERE)
    monitor.add_argument("--approval-reference", required=True)
    commands.add_parser("facts")
    remote = commands.add_parser("fixture")
    remote.add_argument("acquisition", type=lc.name_token)
    remote.add_argument("scenario", choices=[name for name, _, _ in SCENARIOS if name != "auth-policy"])
    remote.add_argument("seed", type=int, choices=PLANS)
    remote.add_argument("runner_anchor_utc")
    args = parser.parse_args()
    try:
        if args.command == "facts":
            result = {"actor": getpass.getuser(), "utc": lc.now(), "fim_path": str(FIM),
                      "fim_writable": FIM.is_dir() and not FIM.is_symlink() and os.access(FIM, os.W_OK),
                      "journal_readable": subprocess.run(["journalctl", "-q", "-t", "sshd", "-n", "1", "-o", "json"],
                                                         capture_output=True, timeout=5).stdout.startswith(b"{")}
        elif args.command == "plan":
            result = work_plan(args.seed)
        elif args.command == "watch":
            if not args.approval_reference.strip():
                raise ValueError("provide the real lab approval reference")
            result = watch(args.work, args.acquisition, args.seed, args.approval_reference)
        else:
            if not args.acquisition.startswith("mixed-evaluation-"):
                raise ValueError("fixture requires a mixed-evaluation acquisition ID")
            result = remote_fixture(args.acquisition, args.scenario, args.seed, args.runner_anchor_utc)
        print(json.dumps(result, sort_keys=True))
    except (OSError, ValueError, KeyError, subprocess.SubprocessError, sqlite3.Error) as error:
        parser.exit(1, f"{error}\n")


if __name__ == "__main__":
    def interrupt(_signal, _frame):
        raise KeyboardInterrupt

    if hasattr(signal, "SIGHUP"):
        signal.signal(signal.SIGHUP, interrupt)
        signal.signal(signal.SIGTERM, interrupt)
    main()
