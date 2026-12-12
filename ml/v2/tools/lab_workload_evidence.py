"""Publish workload evidence and check correspondence to actual Manager alerts."""

import argparse
from collections import Counter, defaultdict
import os
from pathlib import Path
import subprocess
import sys
from tempfile import TemporaryDirectory

from lab_workload_ubuntu import lc

SCHEMA = "wazuh-scripted-workload-1"
REPO = Path(__file__).resolve().parents[3]
MAX_FRAME = 8 * 1024**2
FIM_RULES = {"554": "create", "550": "modify", "553": "delete"}
OUTCOMES = {"ok", "error", "skipped", "denied_without_credential", "unexpected_outcome"}


def timeline_rows(run, timeline):
    plan = run["plan"]["activities"]
    if len(plan) > 2000 or not isinstance(timeline, str) or (timeline and not timeline.endswith("\n")):
        raise ValueError("incomplete or oversized activity timeline")
    pairs = []
    last_at = None
    for idx, line in enumerate(timeline.encode("utf-8").splitlines()):
        record = lc.decode(line)
        item = record["activity"]
        at = lc.clock(record["utc"])
        if (record["acquisition_id"] != run["acquisition_id"] or record["schema"] != SCHEMA
                or idx // 2 >= len(plan) or item != plan[idx // 2] or item["id"] != idx // 2 + 1
                or (last_at and at < last_at)):
            raise ValueError("activity timeline does not match the run plan or UTC ordering")
        if idx % 2 == 0 and record["record"] == "start":
            pairs.append([record, None])
        elif idx % 2 == 1 and record["record"] == "finish" and record["outcome"]["status"] in OUTCOMES:
            pairs[-1][1] = record
        else:
            raise ValueError("activity records must alternate start and finish")
        last_at = at
    return pairs


def publish(root, acq, data):
    frame = lc.decode(data)
    run, summary, timeline = frame["run"], frame["summary"], frame["timeline"]
    acquisition = root / "acquisitions" / acq
    metadata, _, _ = lc.validate_published(acquisition)
    declaration = metadata["declaration"]
    config = run["configuration"]
    config_digest = lc.checksum(lc.json_bytes(config))
    if (run["schema"] != SCHEMA or run["acquisition_id"] != acq or run["configuration_sha256"] != config_digest
            or config_digest not in declaration["scenario"] or run["independence_group"] != declaration["independence_group"]
            or config["role"] != declaration["role"] or config["split"] != declaration["intended_split"]
            or not isinstance(summary, dict) or summary.get("status") not in (
                "completed", "interrupted", "failed", "abandoned")):
        raise ValueError("workload evidence does not match the published acquisition")
    pairs = timeline_rows(run, timeline)
    if summary["status"] == "completed" and (len(pairs) != len(run["plan"]["activities"])
                                               or any(finish is None for _, finish in pairs)):
        raise ValueError("completed workload must report each planned activity")
    receipt = {"schema": SCHEMA, "acquisition_id": acq, "frame_sha256": lc.checksum(data),
               "acquisition_manifest_sha256": lc.file_sha(acquisition / "SHA256SUMS"),
               "activity_timeline_sha256": lc.checksum(timeline.encode("utf-8"))}
    manifests = root / "manifests"
    manifests.mkdir(mode=0o700, exist_ok=True)
    dest = manifests / f"{acq}.workload"
    with lc.lock(manifests / f".{acq}.workload.lock"):
        if dest.is_symlink():
            raise ValueError("symlinked workload evidence is unsupported")
        if dest.exists():
            if lc.decode((dest / "receipt.json").read_bytes()) != receipt or lc.file_sha(
                    dest / "activity.jsonl") != receipt["activity_timeline_sha256"] or (
                        lc.decode((dest / "run.json").read_bytes()) != run or
                        lc.decode((dest / "run_status.json").read_bytes()) != summary):
                raise ValueError("conflicting retry for immutable workload evidence")
            return receipt
        with TemporaryDirectory(prefix=".workload-", dir=manifests) as tmp:
            stage = Path(tmp) / "complete"
            stage.mkdir(mode=0o700)
            lc.write_doc(stage / "run.json", run)
            lc.write_doc(stage / "run_status.json", summary)
            lc.exclusive(stage / "activity.jsonl", timeline.encode("utf-8"))
            lc.write_doc(stage / "receipt.json", receipt)
            lc.sync_dir(stage)
            stage.rename(dest)
            lc.sync_dir(manifests)
    return receipt


def int_port(value):
    return int(value) if str(value).isascii() and str(value).isdigit() and len(str(value)) <= 5 else None


def correlate(alertfile, pairs, origin, account):
    from siem_priority.ssh import parse_ssh

    fim, ssh, network = defaultdict(list), defaultdict(list), defaultdict(list)
    actions = {}
    for start, finish in pairs:
        item = start["activity"]
        ident = item["id"]
        if finish is None:
            actions[ident] = {"activity": item, "status": "started_without_observed_finish", "matches": []}
            continue
        outcome = finish["outcome"]
        actions[ident] = {"activity": item, "status": outcome["status"], "matches": []}
        if outcome["status"] == "skipped":
            continue
        lo, hi = lc.clock(start["utc"]).timestamp(), lc.clock(finish["utc"]).timestamp()
        detail = (ident, lo - 2, hi + 20)
        if path := outcome.get("path"):
            for stage in outcome.get("fim_stages", []):
                at = lc.clock(stage["utc"]).timestamp()
                fim[path, stage["operation"]].append((ident, at - 2, at + 20))
        if connection := outcome.get("ssh_connection"):
            ssh[origin, account, connection["client_port"]].append(detail)
        proto, remote = outcome.get("protocol"), outcome.get("remote_ip")
        if proto == "icmp":
            network[proto, origin, remote, None, None].append(detail)
        elif proto in ("tcp", "udp") and (local_port := outcome.get("client_port")):
            network[proto, origin, remote, local_port, outcome["remote_port"]].append(detail)

    def match(candidates, at, ordinal, method, rule):
        possible = [ident for ident, lo, hi in candidates if lo <= at <= hi]
        if len(set(possible)) == 1:
            ident = possible[0]
            actions[ident]["matches"].append({"alert_line": ordinal, "rule_id": rule, "method": method})
            return ident
        return None

    lifecycle = []
    session_pid = defaultdict(list)
    counts = Counter()
    with alertfile.open("rb") as stream:
        for ordinal, raw in enumerate(stream, 1):
            counts["manager_alerts"] += 1
            alert, observed = lc.alert(raw)
            at = observed.timestamp()
            rule = str(alert["rule"]["id"])
            syscheck = lc.object_value(alert.get("syscheck"))
            scope = (lc.object_value(alert.get("manager")).get("name"), lc.object_value(alert.get("agent")).get("id"))
            if rule in FIM_RULES and isinstance(syscheck.get("path"), str):
                match(fim[syscheck["path"], FIM_RULES[rule]], at, ordinal, "fim_path_rule_and_window", rule)
            if auth := parse_ssh(alert):
                if auth.outcome:
                    ident = match(ssh[auth.peer, auth.account, auth.peer_port], at, ordinal, "ssh_peer_account_port_window", rule)
                    if ident and auth.process_id is not None:
                        session_pid[scope, auth.account, auth.process_id].extend(
                            item for item in ssh[auth.peer, auth.account, auth.peer_port] if item[0] == ident
                        )
                if auth.session_action and auth.process_id is not None:
                    lifecycle.append((scope, auth.account, auth.process_id, at, ordinal, rule))
            fields = lc.object_value(alert.get("data"))
            if fields.get("event_type") == "alert" and isinstance(fields.get("alert"), dict):
                proto = str(fields.get("proto", "")).lower()
                src, dst = fields.get("src_ip"), fields.get("dest_ip")
                if isinstance(src, str) and isinstance(dst, str):
                    source_port, dest_port = ((None, None) if proto == "icmp" else
                                              (int_port(fields.get("src_port")), int_port(fields.get("dest_port"))))
                    candidates = network[proto, src, dst, source_port, dest_port] + network[
                        proto, dst, src, dest_port, source_port]
                    match(candidates, at, ordinal, "suricata_endpoints_protocol_window", rule)
    for scope, user, pid, at, ordinal, rule in lifecycle:
        match(session_pid[scope, user, pid], at, ordinal, "ssh_lifecycle_pid_window", rule)

    by_kind = defaultdict(Counter)
    linked = set()
    for item in actions.values():
        stats = by_kind[item["activity"]["kind"]]
        stats[item["status"]] += 1
        stats["with_linked_alert"] += bool(item["matches"])
        stats["linked_alerts"] += len(item["matches"])
        linked.update(match["alert_line"] for match in item["matches"])
    return {"manager_alerts": counts["manager_alerts"], "linked_alerts": len(linked),
            "unlinked_alerts": counts["manager_alerts"] - len(linked), "by_activity": dict(by_kind),
            "activities": actions, "window_policy": "unique candidate within [-2s,+20s], per-FIM-stage if present",
            "interpretation": "Technical correspondence only. Missing links are inconclusive. No alert labels created."}


def analyze(root, acq):
    src = root / "manifests" / f"{acq}.workload"
    dest = root / "prepared" / f"{acq}.workload"
    acquisition = root / "acquisitions" / acq
    metadata, stats, _ = lc.validate_published(acquisition)
    receipt = lc.decode((src / "receipt.json").read_bytes())
    run = lc.decode((src / "run.json").read_bytes())
    summary = lc.decode((src / "run_status.json").read_bytes())
    timeline = (src / "activity.jsonl").read_text(encoding="utf-8")
    if (lc.file_sha(acquisition / "SHA256SUMS") != receipt["acquisition_manifest_sha256"] or
            lc.checksum(lc.json_bytes({"run": run, "summary": summary, "timeline": timeline})) != receipt["frame_sha256"]):
        raise ValueError("published workload or acquisition changed")
    dest.parent.mkdir(mode=0o700, exist_ok=True)
    with lc.lock(dest.parent / f".{acq}.workload.lock"):
        if dest.is_symlink():
            raise ValueError("symlinked workload analysis is unsupported")
        if dest.exists():
            existing = lc.decode((dest / "result.json").read_bytes())
            if existing.get("evidence_sha256") != receipt["frame_sha256"] or any(
                    lc.file_sha(dest / name) != digest for name, digest in existing["report_sha256"].items()):
                raise ValueError("existing analysis conflicts with published workload evidence")
            return existing
        with TemporaryDirectory(prefix=".analysis-", dir=dest.parent) as tmp:
            stage = Path(tmp) / "complete"
            stage.mkdir(mode=0o700)
            env = os.environ.copy()
            env["PYTHONPATH"] = f"{REPO}/ml/v2/src:{REPO}/ml/src"
            python = REPO / ".venv/bin/python"
            if not python.is_file():
                raise ValueError("required repo .venv/bin/python is unavailable")
            tool = REPO / "ml/v2/tools/local_collection_support.py"
            support = stage / "support.json"
            subprocess.run([python, "-B", tool, "--root", root, "--output", support], cwd=REPO, env=env,
                           check=True, capture_output=True, timeout=120)
            sys.path.insert(0, str(REPO / "ml/src"))
            configuration = run["configuration"]
            links = correlate(acquisition / "alerts.jsonl", timeline_rows(run, timeline),
                              configuration["client_ip"], configuration["destination"].split("@")[0])
            link_path = stage / "correspondence.json"
            lc.write_doc(link_path, links)
            result = {"schema": SCHEMA, "acquisition_id": acq, "evidence_sha256": receipt["frame_sha256"],
                      "execution_status": summary["status"], "alerts": metadata["event_count"],
                      "collection_integrity": {key: stats[key] for key in ("gap_count", "duplicate_count", "invalid_count")},
                      "linked_alerts": links["linked_alerts"],
                      "support_metrics": str(dest / support.name), "correspondence": str(dest / link_path.name),
                      "report_sha256": {path.name: lc.file_sha(path) for path in (support, link_path)}}
            lc.write_doc(stage / "result.json", result)
            lc.sync_dir(stage)
            stage.rename(dest)
            lc.sync_dir(dest.parent)
            return result


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("action", choices=("publish", "analyze"))
    parser.add_argument("root", type=Path)
    parser.add_argument("acquisition", type=lc.name_token)
    args = parser.parse_args()
    try:
        if args.action == "publish":
            data = sys.stdin.buffer.read(MAX_FRAME + 1)
            if len(data) > MAX_FRAME:
                raise ValueError("workload evidence frame exceeds 8 MiB")
            result = publish(args.root, args.acquisition, data)
        else:
            result = analyze(args.root, args.acquisition)
        print(lc.json_bytes(result).decode("ascii"))
    except (KeyError, OSError, TypeError, ValueError, subprocess.SubprocessError) as error:
        print(str(error), file=sys.stderr)
        raise SystemExit(1) from error


if __name__ == "__main__":
    main()
