"""Windows entry point for bounded workloads and the existing Wazuh collector."""

import argparse
from concurrent.futures import ThreadPoolExecutor
from datetime import datetime, timezone
import http.client
import ipaddress
import json
import os
from pathlib import Path
import random
import re
import shlex
import socket
import sqlite3
import struct
import subprocess
import sys
from time import monotonic, sleep
from urllib.parse import urlsplit
from uuid import uuid4

try:
    import local_collection as lc
except ModuleNotFoundError:
    from siem_priority import local_collection as lc

HERE = Path(__file__).resolve().parent
REPO = "/home/vanh/SIEM/soc-detection-lab"
DATASET = "/home/vanh/SIEM/datasets/local-adaptation"
PROFILES = HERE / "lab_workload_profiles.json"
if not PROFILES.is_file():
    PROFILES = HERE.parent / "config/lab_workload_profiles.json"
SCHEMA = "wazuh-scripted-workload-1"
SSH_OPTIONS = ("-T", "-o", "BatchMode=yes", "-o", "StrictHostKeyChecking=yes",
               "-o", "ConnectTimeout=4", "-o", "ConnectionAttempts=1",
               "-o", "ClearAllForwardings=yes", "-o", "ControlMaster=no", "-o", "ControlPath=none")
ACTIVITY_VARIANTS = {
    "ssh": ("identity", "kernel"), "monitor": ("uptime", "memory", "disk"),
    "admin": ("agent-service", "sensor-service", "disk"), "sudo": ("sudo-true",),
}
PROTOCOLS = {"icmp": "icmp", "dns": "udp", "udp": "udp", "http": "tcp"}
TAIL_SECONDS = 20
FIM_FOCUSED_MINUTES = {"host-fit": (50, 90), "host-calibration": (30, 45)}


def lab_ipv4(address):
    parsed = ipaddress.IPv4Address(address)
    if not any(parsed in ipaddress.IPv4Network(cidr) for cidr in ("10.0.0.0/8", "172.16.0.0/12", "192.168.0.0/16")):
        raise ValueError("expected a private IPv4 lab endpoint")
    return parsed


def configuration(args, profile):
    if not 10 <= args.minutes <= 240 or not 7 <= args.interval <= 180 or not 0 <= args.seed < 2**63:
        raise ValueError("duration 10–240 min, interval 7–180 s, seed 0–2^63-1")
    peer, separator, server = args.vm.partition("@")
    if not separator or not re.fullmatch(r"[A-Za-z0-9_][A-Za-z0-9_.-]{0,31}", peer):
        raise ValueError("SSH destination must be user@private-IPv4")
    client, server = lab_ipv4(args.client_ip), lab_ipv4(server)
    subnet = ipaddress.IPv4Network(f"{server}/24", strict=False)
    if client == server or client not in subnet or client in (subnet.network_address, subnet.broadcast_address) or (
            server in (subnet.network_address, subnet.broadcast_address)):
        raise ValueError("client and VM must be distinct hosts on the same lab /24")
    dns = lab_ipv4(args.dns_server) if args.dns_server else None
    if dns and (dns not in subnet or dns in (subnet.network_address, subnet.broadcast_address)):
        raise ValueError("DNS must be a named lab endpoint on the same /24")
    labels = args.dns_name.rstrip(".").split(".")
    if len(args.dns_name) > 200 or len(labels) < 2 or any(
            re.fullmatch(r"[a-zA-Z0-9](?:[a-zA-Z0-9-]{0,61}[a-zA-Z0-9])?", label) is None for label in labels):
        raise ValueError("expected a lab DNS hostname")
    url = urlsplit(args.http_url) if args.http_url else None
    if url and (url.scheme not in ("http", "https") or url.hostname != str(server) or url.username is not None
                or url.password is not None or url.fragment or url.query or len(url.path) > 256):
        raise ValueError("HTTP URL must point directly to the VM and have no userinfo, query or fragment")
    if url:
        _ = url.port
    if args.udp_echo_port is not None and not 1024 <= args.udp_echo_port <= 65535:
        raise ValueError("UDP echo port must be 1024–65535 and already authorized")
    focused = getattr(args, "fim_focused", False)
    if focused:
        minimum, maximum = FIM_FOCUSED_MINUTES.get(args.profile, (0, 0))
        if not minimum <= args.minutes <= maximum or args.allow_sudo or args.auth_policy_check or dns or url or args.udp_echo_port:
            raise ValueError("--fim-focused requires host-fit (50–90 min) or host-calibration (30–45 min),"
                             " without optional activities")
    config = {"profile": args.profile, "role": profile["role"], "split": profile["split"],
            "seed": args.seed, "duration_seconds": args.minutes * 60, "prelude_seconds": 300,
            "interval_seconds": args.interval, "mix": profile["mix"], "opening": profile["opening"],
            "client_ip": str(client), "destination": args.vm, "http_url": args.http_url,
            "dns_server": str(dns) if dns else None, "dns_name": args.dns_name, "udp_echo_port": args.udp_echo_port,
            "allow_sudo": args.allow_sudo, "auth_policy_check": args.auth_policy_check}
    if focused:
        variant, cycles = ("fim-focused-1", 42)
        if args.profile == "host-calibration":
            variant, cycles = "fim-focused-calibration-1", 2 * (args.minutes // 3)
        config.update(workload_variant=variant, prelude_seconds=360, interval_seconds=None,
                      opening=["ssh", "monitor"], mix={"fim": cycles, "admin": 5, "ssh": 1, "monitor": 1})
    return config


def fim_focused_schedule(config, rng):
    prelude, duration = config["prelude_seconds"], config["duration_seconds"]
    count = config["mix"]["fim"]
    quiet_start = prelude + (duration - prelude) // 2 - 60
    quiet_end = quiet_start + 120
    slots = [(3, "ssh", "identity"), (38, "monitor", "uptime")]
    admin_after = {index * count // 42 for index in (2, 10, 17, 26, 35)}
    for i in range(count):
        begin, end = ((prelude + 30, quiet_start - 40) if i < count // 2 else (quiet_end + 10, duration - 40))
        step = (end - begin) / (count // 2 - 1)
        at = round(begin + (i % (count // 2)) * step) + rng.randint(-7, 7)
        variant = rng.choice(("fim-note", "fim-config", "fim-state"))
        slots.append((at, "fim", variant))
        if i in admin_after:
            slots.append((at + 25, "admin", ACTIVITY_VARIANTS["admin"][i % 3]))
    return {"quiet_start_seconds": quiet_start, "quiet_end_seconds": quiet_end,
            "activities": [{"id": idx, "kind": kind, "variant": variant, "offset_seconds": at,
                            "phase": "prelude" if at < prelude else "workload"}
                           for idx, (at, kind, variant) in enumerate(sorted(slots), 1)]}


def schedule(config):
    seed = f"{config['profile']}:{config['seed']}"
    rng = random.Random(seed)
    if config.get("workload_variant") in ("fim-focused-1", "fim-focused-calibration-1"):
        return fim_focused_schedule(config, rng)
    duration, prelude = config["duration_seconds"], config["prelude_seconds"]
    quiet_start = prelude + (duration - prelude) // 3
    quiet_end = quiet_start + min(100, (duration - prelude) // 7)
    opening = iter(config["opening"] + (["auth-policy"] if config["auth_policy_check"] else []))
    weights = config["mix"]
    at, cycles, output = 2, 0, []
    while at < duration - 2:
        if quiet_start <= at < quiet_end:
            at = quiet_end + rng.randint(0, 6)
            continue
        chosen = next(opening, None)
        if chosen is None:
            choices = [name for name in weights if name != "fim" or cycles < 12]
            chosen = rng.choices(choices, [weights[name] for name in choices], k=1)[0]
        cycles += chosen == "fim"
        variant = rng.choice(ACTIVITY_VARIANTS.get(chosen, (chosen,)))
        output.append({"id": len(output) + 1, "kind": chosen, "variant": variant,
                       "offset_seconds": at, "phase": "prelude" if at < prelude else "workload"})
        interval = config["interval_seconds"]
        multiplier = 1.65 if at < prelude else (0.7 if at < quiet_start else 1.15)
        at += max(7, round(interval * multiplier * rng.uniform(0.65, 1.35)))
    return {"quiet_start_seconds": quiet_start, "quiet_end_seconds": quiet_end, "activities": output}


def ssh_command(config, *remote, options=()):
    args = ["ssh", *SSH_OPTIONS, *options, config["destination"]]
    return [*args, shlex.join(remote)] if remote else args


def ssh_json(config, *remote, timeout=18, data=b""):
    reply = subprocess.run(ssh_command(config, *remote), input=data, capture_output=True, timeout=timeout)
    if reply.returncode:
        last = reply.stderr.decode("utf-8", errors="replace").strip().splitlines()
        raise ValueError(f"Ubuntu command failed (exit {reply.returncode}): {last[-1][:220] if last else 'no stderr'}")
    value = lc.decode(reply.stdout)
    if not isinstance(value, dict):
        raise ValueError("expected Ubuntu JSON response")
    return value


def manager_version():
    source = lc.DockerSource("wazuh-manager", lc.DEFAULT_SOURCE)
    reply = source.call(["exec", "wazuh-manager", "/var/ossec/bin/wazuh-control", "info"])
    match = re.search(rb'^WAZUH_VERSION="?v?([0-9][A-Za-z0-9.-]*)"?\s*$', reply, re.MULTILINE)
    if not match:
        raise ValueError("Wazuh Manager version missing from wazuh-control info")
    return match[1].decode("ascii")


def append_event(timeline, event):
    with timeline.open("ab") as stream:
        stream.write(lc.json_bytes(event) + b"\n")
        stream.flush()
        os.fsync(stream.fileno())


def dns_query(connection, server, name, activity_id):
    labels = name.rstrip(".").split(".")
    question = b"".join(bytes([len(label)]) + label.encode("ascii") for label in labels)
    transaction = activity_id
    # One A query with Recursion Desired unset.
    packet = struct.pack("!6H", transaction, 0, 1, 0, 0, 0) + question + b"\x00\x00\x01\x00\x01"
    connection.connect((server, 53))
    connection.send(packet)
    reply = connection.recv(4096)
    if len(reply) < 12:
        raise ValueError("short DNS response")
    received, flags, _, answers, _, _ = struct.unpack("!6H", reply[:12])
    if received != transaction or not flags & 0x8000:
        raise ValueError("unmatched DNS response")
    return {"dns_rcode": flags & 15, "dns_answers": answers}


def network_activity(kind, config, activity_id):
    vm = config["destination"].split("@")[1]
    origin = config["client_ip"]
    if kind == "icmp":
        argv = ["ping", "-4", "-n", "1", "-w", "1500", vm] if os.name == "nt" else [
            "ping", "-n", "-c", "1", "-W", "1", vm]
        res = subprocess.run(argv, capture_output=True, timeout=4)
        return {"status": "ok" if res.returncode == 0 else "error", "exit_code": res.returncode,
                "protocol": "icmp", "remote_ip": vm}
    if kind == "http":
        if not config["http_url"]:
            return {"status": "skipped", "reason": "no_existing_http_endpoint_configured"}
        url = urlsplit(config["http_url"])
        cls = http.client.HTTPSConnection if url.scheme == "https" else http.client.HTTPConnection
        port = url.port or (443 if url.scheme == "https" else 80)
        conn = cls(vm, port, timeout=2, source_address=(origin, 0))
        try:
            conn.connect()
            local_port = conn.sock.getsockname()[1]
            conn.request("HEAD", url.path or "/", headers={"Connection": "close"})
            with conn.getresponse() as response:
                return {"status": "ok", "http_status": response.status, "protocol": "tcp",
                        "client_port": local_port, "remote_ip": vm, "remote_port": port}
        finally:
            conn.close()
    dns = kind == "dns"
    server = config["dns_server"] if dns else vm
    port = 53 if dns else config["udp_echo_port"]
    if not server or port is None:
        return {"status": "skipped", "reason": "no_existing_dns_or_udp_endpoint_configured"}
    with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as conn:
        conn.settimeout(2)
        conn.bind((origin, 0))
        local_port = conn.getsockname()[1]
        detail = {"protocol": "udp", "client_port": local_port, "remote_ip": server, "remote_port": port}
        try:
            if dns:
                detail.update(dns_query(conn, server, config["dns_name"], activity_id))
            else:
                conn.connect((vm, port))
                probe = f"soc-lab-{activity_id:04d}".encode("ascii")
                conn.send(probe)
                if conn.recv(256) != probe:
                    return detail | {"status": "error", "reason": "unexpected_udp_reply"}
        except TimeoutError:
            return detail | {"status": "error", "reason": "udp_response_timeout"}
        return detail | {"status": "ok"}


def perform(item, config, run, ubuntu):
    kind = item["kind"]
    local_dns = kind == "dns" and not config["dns_server"]
    if kind in PROTOCOLS and not local_dns:
        return network_activity(kind, config, item["id"])
    if kind == "auth-policy":
        options = tuple(arg for method in ("Pubkey", "Password", "KbdInteractive", "GSSAPI", "Hostbased")
                        for arg in ("-o", f"{method}Authentication=no"))
        result = subprocess.run(ssh_command(config, "true", options=options),
                                capture_output=True, timeout=8)
        denied = b"Permission denied" in result.stderr and result.returncode == 255
        return {"status": "denied_without_credential" if denied else "unexpected_outcome",
                "exit_code": result.returncode, "protocol": "tcp",
                "remote_ip": config["destination"].split("@")[1], "remote_port": 22}
    if kind == "sudo" and not run["sudo_available"]:
        return {"status": "skipped", "reason": "no_authorized_noninteractive_sudo"}
    if kind == "fim" and not run["fim_writable"]:
        return {"status": "skipped", "reason": "fim_directory_not_writable"}
    detail = ssh_json(config, "python3", ubuntu, "activity", "dns-local" if local_dns else item["variant"],
                      run["acquisition_id"], str(item["id"]), timeout=18)
    connection = detail.get("ssh_connection")
    if (not connection or connection["client"] != config["client_ip"] or connection["server_port"] != 22
            or connection["server"] != config["destination"].split("@")[1]):
        raise ValueError("observed SSH session does not match the planned lab endpoints")
    return detail | {"status": "ok" if detail.get("exit_code") == 0 else "error", "protocol": "tcp",
                     "client_port": connection["client_port"], "remote_ip": connection["server"],
                     "remote_port": connection["server_port"]}


def wait_until(target, collector):
    while (remaining := target - monotonic()) > 0:
        if collector.done():
            collector.result()
            raise ValueError("collector stopped during workload")
        sleep(min(1, remaining))


def workload(timeline, run, ubuntu, collector):
    config = run["configuration"]
    start = monotonic()
    plan = run["plan"]
    for item in plan["activities"]:
        offset = item["offset_seconds"]
        wait_until(start + offset, collector)
        if collector.done():
            collector.result()
            raise ValueError("collector stopped during workload")
        common = {"schema": SCHEMA, "acquisition_id": run["acquisition_id"], "activity": item}
        append_event(timeline, common | {"record": "start", "utc": lc.now()})
        now = monotonic() - start
        if now > offset + 6 or plan["quiet_start_seconds"] - 18 <= now < plan["quiet_end_seconds"]:
            outcome = {"status": "skipped", "reason": "schedule_deadline_missed"}
        else:
            try:
                outcome = perform(item, config, run, ubuntu)
            except (OSError, ValueError, subprocess.SubprocessError) as error:
                outcome = {"status": "error", "reason": type(error).__name__}
        append_event(timeline, common | {"record": "finish", "utc": lc.now(), "outcome": outcome})
    wait_until(start + config["duration_seconds"], collector)


def publish(args, entry, run):
    spool = entry / "spool"
    config = run["configuration"]
    if args.repo != run["remote_repo"] or args.dataset != run["remote_dataset"]:
        raise ValueError("recovery must use the repo and dataset paths recorded by the original run")
    receiver = f"{args.repo}/ml/v2/src/siem_priority/local_collection.py"
    ready = lc.status(spool)
    if not ready["finalized_at_utc"]:
        lc.finalize(spool, lc.build_source(spool), 30, 1024**3)
    transfer = lc.push_pending(spool, lc.SSHTransport(config["destination"], receiver, args.dataset))
    if not transfer["published"]:
        raise ValueError("receiver has not acknowledged publication")
    summary = lc.decode((entry / "run_status.json").read_bytes())
    timeline = (entry / "activity.jsonl").read_bytes()
    if timeline and not timeline.endswith(b"\n"):
        if summary["status"] == "completed":
            raise ValueError("completed workload has an incomplete activity record")
        end = timeline.rfind(b"\n") + 1
        summary["discarded_partial_activity_bytes"] = len(timeline) - end
        timeline = timeline[:end]
    frame = {"run": run, "summary": summary, "timeline": timeline.decode("utf-8")}
    data = lc.json_bytes(frame)
    evidence = f"{args.repo}/ml/v2/tools/lab_workload_evidence.py"
    receipt = ssh_json(config, "python3", evidence, "publish", args.dataset, run["acquisition_id"],
                       timeout=60, data=data)
    if receipt.get("frame_sha256") != lc.checksum(data) or receipt.get("acquisition_id") != run["acquisition_id"]:
        raise ValueError("workload evidence receipt mismatch")
    print("Acquisition and activity checksum verified on Ubuntu.", flush=True)
    support = ssh_json(config, "python3", evidence, "analyze", args.dataset, run["acquisition_id"], timeout=180)
    print(json.dumps(support, indent=2), flush=True)


def ensure_ready(spool, collector):
    deadline = monotonic() + 30
    while monotonic() < deadline:
        if collector.done():
            collector.result()
            raise ValueError("collector stopped before source readiness")
        state = lc.status(spool)
        if state["last_source_read_utc"] and not state["unavailable_since_utc"]:
            return
        sleep(0.25)
    raise ValueError("Manager source did not become readable within 30 seconds")


def run_acquisition(args, config):
    acq = lc.name_token(args.acquisition or f"{args.profile}-{datetime.now(timezone.utc):%Y%m%d-%H%M%S}-{uuid4().hex[:8]}")
    independence = lc.name_token(args.independence_group or acq)
    ubuntu = f"{args.repo}/ml/v2/tools/lab_workload_ubuntu.py"
    ssh_json(config, "python3", ubuntu, "check-id", args.dataset, acq)
    sudo_check = ("--check-sudo",) if args.allow_sudo else ()
    observed = ssh_json(config, "python3", ubuntu, "facts", *sudo_check)
    connection = observed.get("ssh_connection") or {}
    if connection.get("client") != config["client_ip"] or connection.get("server") != config["destination"].split("@")[1] or (
            connection.get("server_port") != 22):
        raise ValueError("SSH connection does not match the configured lab topology")
    version = manager_version()
    if observed["fim_config_sha256"] and args.fim_config_sha256 and args.fim_config_sha256 != observed["fim_config_sha256"]:
        raise ValueError("operator-supplied FIM hash differs from the live configuration hash")
    fim_hash = observed["fim_config_sha256"] or args.fim_config_sha256
    if fim_hash and not lc.HASH.fullmatch(fim_hash):
        raise ValueError("expected SHA-256 of Ubuntu Agent configuration")
    plan = schedule(config)
    run = {"schema": SCHEMA, "acquisition_id": acq, "independence_group": independence, "configuration": config,
           "configuration_sha256": lc.checksum(lc.json_bytes(config)), "plan": plan,
           "remote_repo": args.repo, "remote_dataset": args.dataset,
           "manager_version": version, "ubuntu_facts": observed,
           "fim_config_digest_origin": "read_on_ubuntu" if observed["fim_config_sha256"] else (
               "operator_supplied" if fim_hash else "unavailable"),
           "fim_writable": observed["fim_writable"],
           "sudo_available": args.allow_sudo and observed["sudo_command_available"]}
    declaration = {"manager_version": version, "agent_version": observed["agent_version"],
                   "suricata_version": observed["suricata_version"],
                   "ruleset_identity": "; ".join(f"{sha}  {path}" for path, sha in sorted(observed["ruleset_sha256"].items())) or "unknown",
                   "fim_configuration_identity": f'{observed["fim_path"]} ossec.conf SHA256={fim_hash}' if fim_hash else "unknown",
                   "independence_group": independence, "role": config["role"], "intended_split": config["split"],
                   "scenario": f'Scripted lab workload {args.profile} seed={args.seed} config-sha256={run["configuration_sha256"]}'}
    entry = args.work / "workloads" / acq
    entry.mkdir(parents=True, exist_ok=False)
    print(f"Acquisition {acq} | state {entry}", flush=True)
    spool, timeline = entry / "spool", entry / "activity.jsonl"
    lc.write_doc(entry / "run.json", run)
    lc.exclusive(timeline, b"")
    lc.initialize(spool, acq, declaration, lc.DEFAULT_SOURCE, "wazuh-manager", "end")
    summary = {"status": "completed", "started_utc": lc.now()}
    try:
        with ThreadPoolExecutor(max_workers=1) as pool:
            collector = pool.submit(lc.collect, spool, lc.build_source(spool), 2, 1024**3)
            try:
                ensure_ready(spool, collector)
                summary["source_ready_utc"] = lc.now()
                workload(timeline, run, ubuntu, collector)
            except KeyboardInterrupt:
                summary["status"] = "interrupted"
            except (OSError, ValueError, RuntimeError, sqlite3.Error) as error:
                summary.update(status="failed", reason=str(error))
            finally:
                try:
                    if summary.get("source_ready_utc") and not collector.done():
                        sleep(TAIL_SECONDS)
                except KeyboardInterrupt:
                    summary["status"] = "interrupted"
                finally:
                    lc.request_stop(spool)
            try:
                collector.result()
            except (OSError, ValueError, RuntimeError, sqlite3.Error) as error:
                summary.update(status="failed", reason=str(error))
    finally:
        summary["finished_utc"] = lc.now()
        lc.write_doc(entry / "run_status.json", summary)
    publish(args, entry, run)
    if summary["status"] != "completed":
        raise ValueError(f'acquisition workload {summary["status"]}; inspect run_status.json')


def cli():
    parser = argparse.ArgumentParser(description=__doc__)
    sub = parser.add_subparsers(dest="command", required=True)
    profile_doc = lc.decode(PROFILES.read_bytes())["profiles"]
    for action in ("plan", "run"):
        cmd = sub.add_parser(action)
        cmd.add_argument("profile", choices=profile_doc)
        cmd.add_argument("--minutes", type=int)
        cmd.add_argument("--interval", type=int)
        cmd.add_argument("--seed", type=int, required=True)
        cmd.add_argument("--vm", default="vanh@192.168.92.143")
        cmd.add_argument("--client-ip", default="192.168.92.1")
        cmd.add_argument("--http-url")
        cmd.add_argument("--dns-server")
        cmd.add_argument("--dns-name", default="ubuntu-victim.lab.test")
        cmd.add_argument("--udp-echo-port", type=int)
        cmd.add_argument("--allow-sudo", action="store_true")
        cmd.add_argument("--auth-policy-check", action="store_true")
        cmd.add_argument("--fim-focused", action="store_true",
                         help="sparse Host Fit or Host Calibration schedule with post-prelude FIM cycles")
    run = sub.choices["run"]
    run.add_argument("--acquisition")
    run.add_argument("--independence-group")
    run.add_argument("--fim-config-sha256")
    finish = sub.add_parser("finish", help="publish an existing spool and analyze, without replaying its workload")
    finish.add_argument("acquisition", type=lc.name_token)
    for cmd in (run, finish):
        cmd.add_argument("--repo", default=REPO, type=lc.domain_path)
        cmd.add_argument("--dataset", default=DATASET, type=lc.domain_path)
        cmd.add_argument("--work", type=Path, default=HERE)
    args = parser.parse_args()
    try:
        if args.command == "finish":
            entry = args.work / "workloads" / args.acquisition
            run = lc.decode((entry / "run.json").read_bytes())
            if run["acquisition_id"] != args.acquisition:
                raise ValueError("run ID does not match spool selector")
            with lc.lock(args.work / "automated-workload.lock"):
                status = entry / "run_status.json"
                if not status.exists():
                    lc.write_doc(status, {"status": "abandoned", "finished_utc": lc.now()})
                publish(args, entry, run)
            return
        profile = profile_doc[args.profile]
        if args.fim_focused and args.interval is not None:
            raise ValueError("--fim-focused derives slot spacing from the duration")
        if args.minutes is None:
            args.minutes = 70 if args.fim_focused and args.profile == "host-fit" else profile["minutes"]
        args.interval = profile["interval_seconds"] if args.interval is None else args.interval
        config = configuration(args, profile)
        if args.command == "plan":
            print(json.dumps({"configuration": config, "schedule": schedule(config)}, indent=2))
            return
        args.work.mkdir(parents=True, exist_ok=True)
        with lc.lock(args.work / "automated-workload.lock"):
            run_acquisition(args, config)
    except (OSError, ValueError, RuntimeError, subprocess.SubprocessError, sqlite3.Error) as error:
        print(str(error), file=sys.stderr)
        raise SystemExit(1) from error


if __name__ == "__main__":
    cli()
