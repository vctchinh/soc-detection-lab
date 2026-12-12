"""Prepare guarded General Native feature rows from pinned ADS alerts and LDS evidence."""
import argparse
from collections import Counter, OrderedDict, defaultdict
from hashlib import sha256
import json
from pathlib import Path
from zipfile import ZipFile

from alert_experiment import ads_phases, native_index, native_match
from siem_ml.alerts import classify, object_or_empty, timestamp, unwrap
from siem_priority.behavior import token, vector
from siem_priority.collection import digest, write_json
from siem_priority.multi_shadow import MAX_SCOPES
from siem_priority.native_behavior import NATIVE, contract_document, native_history, project_native

OUTPUT = Path("ml/outputs/base-ai-v2")
BASELINE = OUTPUT / "alert-prioritization-v2-20261208"
QUALITY = OUTPUT / "quality-completion-20261208"
AUDIT = OUTPUT / "ait-lds-20261208/complete"
PROTOCOL = Path("ml/v2/config/native_experiment.json")
ROLES = ("fit", "calibration", "retrospective")


def load(path):
    return json.loads(path.read_text())


def verify_sums(root):
    entries = (root / "SHA256SUMS").read_text().splitlines()
    for line in entries:
        expected, name = line.split(maxsplit=1)
        if digest(root / name) != expected:
            raise ValueError(f"checkpoint checksum mismatch: {root / name}")
    return len(entries)


def timing_segment(at, intervals):
    if any(start <= at <= end for start, end in intervals):
        return None
    return sum(end < at for _, end in intervals)


def lds_evidence(datasets, acquisition):
    if acquisition is None:
        return ({}, {}, None, None), {}
    name = acquisition["testbed"]
    path = datasets / "AIT-LDS/archives" / f"{name}_no-pcaps.zip"
    audit_path = AUDIT / f"{name}_audit.json"
    if digest(path) != acquisition["sha256"]:
        raise ValueError(f"LDS archive checksum mismatch: {name}")
    audit = load(audit_path)
    if audit["testbed"] != name:
        raise ValueError("LDS audit acquisition mismatch")
    with ZipFile(path) as archive:
        index, observers = native_index(archive, audit)
    sim = tuple(map(timestamp, audit["simulation_utc"]))
    attack = tuple(map(timestamp, audit["attack_log_record_range_utc"]))
    return (index, observers, sim, attack), {"archive_sha256": acquisition["sha256"], "audit_sha256": digest(audit_path)}


def extract(path, expected, intervals, lds, role):
    """One byte-verified pass. Only the new native contract is projected."""
    index, observers, simulation, _ = lds
    groups, counts, scopes, segments = defaultdict(Counter), Counter(), OrderedDict(), {}
    stats, records, checksum = Counter(), [], sha256()
    ordinal = 0
    with path.open("rb") as stream:
        for ordinal, raw in enumerate(stream, 1):
            checksum.update(raw)
            record = json.loads(raw)
            payload = unwrap(record)
            if classify(payload, object_or_empty(payload.get("data"))) != "native":
                continue
            family, subtype, event, reason = project_native(payload)
            cell = groups[f"{family}/{subtype or 'unmapped'}"]
            cell["raw_native"] += 1
            if event is None:
                cell[reason] += 1
                continue
            cell["eligible_shape"] += 1
            if simulation and not simulation[0] <= event.event_time < simulation[1]:
                cell["outside_lds_simulation"] += 1
                continue
            proof = native_match(index, observers, payload, event)
            if proof:
                cell["exact_lds"] += 1
            labeled = bool(proof and proof.get("label_row"))
            if labeled:
                cell["lds_line_excluded"] += 1
            segment = timing_segment(event.event_time, intervals)
            if segment is None:
                cell["timing_excluded"] += 1
            if labeled or segment is None:
                if role != "retrospective":
                    # An exact labeled record outside the envelope breaks reference history.
                    if labeled:
                        scopes.pop((event.route, event.observer, event.scope), None)
                    continue
            if role != "retrospective":
                previous = segments.get(event.observer, segment)
                if segment < previous:
                    values, history = event.context, "late"
                else:
                    if previous != segment:
                        scopes.pop((event.route, event.observer, event.scope), None)
                    segments[event.observer] = segment
                    values, history = native_history(event, scopes, stats, MAX_SCOPES)
            else:
                values, history = native_history(event, scopes, stats, MAX_SCOPES)
            cell[history] += 1
            if history == "duplicate":
                continue
            timing = "known_lds_label" if labeled else "guard_excluded" if segment is None else "guarded_unlabeled"
            cell[timing] += 1
            cell["warm_" + timing] += history == "warm"
            counts[timing] += 1
            records.append({
                "line": ordinal, "family": family, "subtype": subtype, "timing": timing,
                "lineage": "exact_lds_auth" if proof else "ads_with_timing_guard",
                "observer_key": token(event.observer) if event.observer else None,
                "hour_bin": int(event.event_time // 3600), "history": history,
                "context": vector(values, NATIVE, "context"),
                "context_history": vector(values, NATIVE, "context_history") if history == "warm" else None,
            })
    if checksum.hexdigest() != expected:
        raise ValueError(f"ADS input checksum mismatch: {path}")
    return records, {"source_sha256": expected, "source_rows": ordinal,
                     "stats": dict(counts), "groups": dict(groups), "history_stats": dict(stats)}


def prepare(datasets, destination):
    baseline_files, quality_files = verify_sums(BASELINE), verify_sums(QUALITY)
    baseline = load(BASELINE / "prepared/reference_manifest.json")
    support_path = QUALITY / "expanded_support.json"
    support = load(support_path)
    old_gate = load(QUALITY / "expanded_admission_gate.json")
    if old_gate["support_manifest_sha256"] != digest(support_path):
        raise ValueError("expanded admission gate provenance mismatch")
    ads = datasets / "AIT-ADS"
    if digest(ads / "labels.csv") != baseline["ads_timing_sha256"]:
        raise ValueError("ADS phase timing checksum mismatch")
    phases = ads_phases(ads)
    acquisitions = {item["testbed"]: item for item in load(AUDIT / "acquisition_manifest.json")["archives"]}
    protocol = load(PROTOCOL)
    partitions = support["partitions"]
    testbeds = [name for role in ROLES for name in partitions[role]]
    if len(set(testbeds)) != len(testbeds) or set(testbeds) != set(support["testbeds"]):
        raise ValueError("ADS acquisitions must be unique and explicitly assigned to all roles")
    if len({support["testbeds"][name]["sha256"] for name in testbeds}) != len(testbeds):
        raise ValueError("ADS source contents overlap across acquisitions")
    destination.mkdir(parents=True, exist_ok=False)
    write_json(destination / "native_feature_contract.json", contract_document())
    reports = {}
    for role in ROLES:
        for name in partitions[role]:
            pinned = support["testbeds"][name]
            if role != pinned["role"] or not phases.get(name):
                raise ValueError(f"invalid ADS reference partition or timing: {name}")
            guard = protocol["guard_seconds"]
            envelope = (min(start for start, _ in phases[name]) - guard, max(end for _, end in phases[name]) + guard)
            lds, evidence = lds_evidence(datasets, acquisitions.get(name))
            intervals = [envelope]
            if lds[-1]:
                intervals.append((lds[-1][0] - guard, lds[-1][1] + guard))
            path = ads / "ait_ads" / f"{name}_wazuh.json"
            rows, report = extract(path, pinned["sha256"], intervals, lds, role)
            name_out = f"{name}.native.jsonl"
            with (destination / name_out).open("x", encoding="utf-8") as stream:
                for row in rows:
                    stream.write(json.dumps(row, separators=(",", ":"), allow_nan=False) + "\n")
            reports[name] = report | {
                "role": role, "timing_guard_intervals_epoch": intervals, "lds": evidence,
                "features_file": name_out, "features_sha256": digest(destination / name_out),
            }
            print(name, role, report["stats"], flush=True)
    write_json(destination / "prepared_native_manifest.json", {
        "schema": protocol["version"], "protocol_sha256": digest(PROTOCOL), "partitions": partitions,
        "contract_sha256": digest(destination / "native_feature_contract.json"),
        "expanded_support_sha256": digest(support_path), "labels_sha256": baseline["ads_timing_sha256"],
        "source_partition_checksums_unique": True, "verified_prior_checksum_entries": {
            "alert_checkpoint": baseline_files, "quality_checkpoint": quality_files},
        "testbeds": reports,
    })


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--datasets", type=Path, default=Path("../datasets/public"))
    parser.add_argument("--output", type=Path, required=True)
    args = parser.parse_args()
    prepare(args.datasets, args.output)
