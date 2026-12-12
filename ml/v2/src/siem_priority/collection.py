"""Inventory existing evidence and propose matches without assigning priority."""
from collections import Counter, defaultdict
from datetime import datetime, timezone
import gzip
from hashlib import file_digest
import json
from pathlib import Path

from siem_ml.alerts import timestamp, unwrap

from .manifest import SCHEMA
from .ssh import adapt_ssh, source_message


def digest(path):
    with path.open("rb") as stream:
        return file_digest(stream, "sha256").hexdigest()


def lines(path):
    opener = gzip.open if path.suffix == ".gz" else Path.open
    with opener(path, "rt", encoding="utf-8", errors="replace") as stream:
        yield from enumerate(stream, 1)


def write_json(path, value):
    with path.open("x", encoding="utf-8") as stream:
        json.dump(value, stream, ensure_ascii=False, indent=2)
        stream.write("\n")


def message_key(message):
    if message is None or not message.host:
        return None
    return message.host.casefold(), message.program, message.pid, message.body


def read_source(path, source_id, index, legacy_offset=None):
    counts = Counter()
    days = Counter()
    for ordinal, line in lines(path):
        message = source_message(line)
        key = message_key(message)
        if key is None:
            continue
        clock = timestamp(message.clock)
        if clock is None and legacy_offset and message.clock and not message.clock[0].isdigit():
            try:
                clock = datetime.strptime(
                    f"{legacy_offset[0]} {message.clock} {legacy_offset[1]}", "%Y %b %d %H:%M:%S %z"
                ).timestamp()
            except ValueError:
                pass
        if clock is None:
            counts["unusable_clock"] += 1
            continue
        second = int(clock)
        index[key].setdefault(second, []).append({"source_id": source_id, "line": ordinal})
        day = datetime.fromtimestamp(clock, timezone.utc).date().isoformat()
        days[day] += 1
        counts["usable_ssh"] += 1
        counts["accepted_text"] += message.body.startswith("Accepted ")
        counts["failed_text"] += message.body.startswith("Failed ")
    return {"counts": dict(counts), "ssh_rows_by_utc_day": dict(sorted(days.items()))}


def match_source(alert, index):
    message = alert.event.message
    key = message_key(message)
    if key is None:
        return "no_message_key", []
    embedded = timestamp(message.clock)
    by_time = index.get(key, {})
    if embedded is not None:
        matches = [refs for sec, refs in by_time.items() if abs(sec - int(embedded)) <= 1]
    else:
        matches = [refs for sec, refs in by_time.items() if abs(sec - alert.manager_time) <= 120]
    if len(matches) != 1:
        return "multiple_source_times" if matches else "no_source_match", []
    refs = matches[0]
    if len({ref["source_id"] for ref in refs}) != len(refs):
        return "repeated_source_occurrence", []
    # Copies in auth.log and journal can support one observed occurrence.
    return "linked_candidate", refs


def read_alerts(path, partition, counts):
    seen = set()
    for ordinal, line in lines(path):
        if not line.strip():
            continue
        try:
            row = unwrap(json.loads(line))
            alert = adapt_ssh(row, partition=partition, ordinal=ordinal)
        except ValueError as exc:
            counts["excluded_or_invalid"] += 1
            if str(exc) != "out_of_scope":
                counts["check_input"] += 1
            continue
        if alert.dedup_key in seen:
            counts["within_file_duplicate"] += 1
            continue
        seen.add(alert.dedup_key)
        yield ordinal, row, alert


def collect(raw_root, snapshots, auth_paths, manager_paths, output, legacy_offset=None):
    if not raw_root.is_dir() or not snapshots.is_dir():
        raise ValueError("historical raw and snapshot roots must exist")
    sources, runs, cases, groups = [], [], [], []
    index = defaultdict(dict)
    auth_details, manager_details = [], []
    def source(path, kind):
        value = {"id": f"src-{len(sources) + 1:03}", "kind": kind, "path": str(path.resolve()),
                 "sha256": digest(path), "bytes": path.stat().st_size}
        sources.append(value)
        return value["id"]

    for path in dict.fromkeys(p.resolve() for p in auth_paths):
        ref = source(path, "host_auth")
        auth_details.append({"source_id": ref} | read_source(path, ref, index, legacy_offset))

    historical_ids = []
    historical_keys = set()
    snapshot_counts = Counter()
    for directory in sorted(raw_root.glob("R20[1-5]_*/")):
        capture = directory.name
        raw, metadata, truth = (directory / name for name in ("alerts.json", "run.json", "ground_truth.csv"))
        pinned = {name.lstrip("*"): sha for sha, name in
                  (line.split(maxsplit=1) for line in (directory / "SHA256SUMS").read_text().splitlines())}
        raw_id = source(raw, "manager_alerts")
        meta_id = source(metadata, "run_metadata")
        truth_id = source(truth, "episode_metadata")
        for item in sources[-3:]:
            if item["sha256"] != pinned[Path(item["path"]).name]:
                raise ValueError(f"historical checksum mismatch: {item['path']}")
        refs = [raw_id, meta_id, truth_id]
        counts, coverage = Counter(), Counter()
        matches, accepted, keys, processes, alerts = [], [], set(), set(), []
        for line, row, alert in read_alerts(raw, capture, counts):
            keys.add(alert.dedup_key)
            alerts.append(alert)
            counts[alert.event.event_type] += 1
            if alert.event.process_id is not None:
                processes.add(alert.event.process_id)
            state, links = match_source(alert, index)
            coverage[state] += 1
            if links:
                matches.append({"alert_line": line, "auth_rows": links})
            if alert.event.outcome == "success":
                accepted.append({"alert_line": line, "match_status": state,
                                 "current_detector_correlation": str(row.get("rule", {}).get("id")) == "100111"})
        historical_keys.update(keys)
        # Same key policy as feature extraction, with a conservative clock window.
        for item in accepted:
            target = next(alert for alert in alerts if alert.arrival_seq == item["alert_line"])
            e = target.event
            item["same_peer_account_failures_prior_300s"] = sum(
                existing.event.outcome == "failure" and e.peer is not None and e.account is not None
                and existing.observer == target.observer
                and (existing.event.peer, existing.event.account) == (e.peer, e.account)
                and existing.arrival_seq < target.arrival_seq
                and target.manager_time - 300 < existing.manager_time <= target.manager_time
                for existing in alerts
            )
        snapshot = snapshots / capture / "alerts.snapshot.jsonl"
        snapshot_detail = {}
        if snapshot.is_file():
            snap_id = source(snapshot, "snapshot")
            refs.append(snap_id)
            snap_keys = set()
            for _, _, alert in read_alerts(snapshot, capture, Counter()):
                snap_keys.add(alert.dedup_key)
            snapshot_counts.update(snap_keys)
            snapshot_detail = {"source_id": snap_id, "ssh_unique": len(snap_keys), "raw_overlap": len(keys & snap_keys)}
        historical_ids.extend(refs)
        m = json.loads(metadata.read_text())
        runs.append({
            "run_id": capture, "source_ids": refs, "start_utc": m["start_utc"], "end_utc": m["end_utc"],
            "counts": dict(counts), "match_counts": dict(coverage), "process_proxies": len(processes),
            "snapshot": snapshot_detail, "accepted_candidates": accepted, "linked_rows": matches,
        })
        cases.append({"id": capture, "group_id": "historical-ssh-lab", "priority": None,
                      "security_context": "UNKNOWN", "adjudication": "insufficient_evidence", "evidence_ids": refs})
    if historical_ids:
        groups.append({"id": "historical-ssh-lab", "role": "development",
                       "source_ids": historical_ids + [item["source_id"] for item in auth_details],
                       "lineage": ["historical-ssh-lab-20261119"], "independence_verified": False,
                       "prediction_exposure": "seen_v1"})

    manager_keys = set()
    manager_refs = []
    for path in dict.fromkeys(p.resolve() for p in manager_paths):
        manager_id = source(path, "manager_alerts")
        manager_refs.append(manager_id)
        counts, coverage, linked = Counter(), Counter(), []
        for line, _, alert in read_alerts(path, manager_id, counts):
            if alert.dedup_key in historical_keys or alert.dedup_key in snapshot_counts:
                counts["overlaps_historical"] += 1
                continue
            if alert.dedup_key in manager_keys:
                counts["across_file_duplicate"] += 1
                continue
            manager_keys.add(alert.dedup_key)
            counts[alert.event.event_type] += 1
            state, refs = match_source(alert, index)
            coverage[state] += 1
            if refs:
                linked.append({"alert_line": line, "auth_rows": refs})
        manager_details.append({"source_id": manager_id, "counts": dict(counts),
                                "match_counts": dict(coverage), "linked_rows": linked})
        for link in linked:
            evidence_ids = list(dict.fromkeys([manager_id] + [r["source_id"] for r in link["auth_rows"]]))
            cases.append({"id": f"{manager_id}:{link['alert_line']}", "group_id": "manager-import",
                          "priority": None, "security_context": "UNKNOWN",
                          "adjudication": "awaiting_context", "evidence_ids": evidence_ids,
                          "alert_ref": {"source_id": manager_id, "line": link["alert_line"]},
                          "auth_refs": link["auth_rows"]})

    auth_ids = [item["source_id"] for item in auth_details]
    if manager_refs or auth_ids:
        groups.append({"id": "manager-import" if manager_refs else "auth-only-intake", "role": "unassigned",
                       "source_ids": manager_refs + auth_ids, "lineage": ["unreviewed-import"],
                       "independence_verified": False, "prediction_exposure": "unknown"})

    inventory = {"historical_runs": runs, "auth_sources": auth_details, "manager_exports": manager_details,
                 "historical_unique_alerts": len(historical_keys), "snapshot_unique_ssh": len(snapshot_counts),
                 "ssh_keys_in_multiple_snapshots": sum(n > 1 for n in snapshot_counts.values()),
                 "sources": sources}
    manifest = {"schema": SCHEMA, "sources": sources, "groups": groups, "cases": cases}
    output.mkdir(parents=True, exist_ok=False)
    write_json(output / "evidence_inventory.json", inventory)
    write_json(output / "dataset_manifest.json", manifest)
    return {"historical_runs": len(runs), "unique_historical_alerts": len(historical_keys),
            "historical_link_candidates": sum(len(run["linked_rows"]) for run in runs),
            "manager_link_candidates": sum(len(item["linked_rows"]) for item in manager_details)}
