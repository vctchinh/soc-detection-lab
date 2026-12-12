"""Freeze and stream generalized Manager-alert features once from pinned AIT-ADS files."""
import argparse
from collections import Counter, defaultdict
from dataclasses import replace
from hashlib import sha256
import gzip
import json
from pathlib import Path
from resource import getrusage, RUSAGE_SELF
from time import perf_counter

from alert_experiment import BoundedSample, ads_phases, captures, native_match
from native_reference import AUDIT, BASELINE, OUTPUT, QUALITY, ROLES, lds_evidence, load, timing_segment, verify_sums
from siem_ml.alerts import object_or_empty, string, unwrap
from siem_priority.behavior import token, vector
from siem_priority.collection import digest, write_json
from siem_priority.generalized import HOST, NETWORK, SharedHistory, alert_clock, contract_document, project_alert

PROTOCOL = Path("ml/v2/config/generalized_experiment.json")
LOCAL = OUTPUT / "local-utilization-20261209"


def freeze_local(siem, support):
    pinned = load(BASELINE / "evaluation/coverage_report.json")["captures"]
    rows = captures(siem / "datasets/raw", siem / "evidence", siem / "fresh-test")
    paths = {}
    late_acquisitions = []
    for path in rows:
        acquisition = path.parent.name
        if acquisition not in pinned:
            late_acquisitions.append(acquisition)
            continue
        if acquisition in paths or digest(path) != pinned[acquisition]["sha256"]:
            raise ValueError(f"evaluation capture changed or is ambiguous: {acquisition}")
        paths[acquisition] = {"path": str(path.resolve()), **pinned[acquisition]}
    if set(paths) != set(pinned) or sum(item["rows"] for item in paths.values()) != 955:
        raise ValueError("frozen 955-alert local set is incomplete")
    snapshot = support["snapshot"]
    source = next(row for row in load(LOCAL / "local_dataset_inventory.json")["files"] if row["path"] == snapshot["largest_path"])
    if digest(Path(source["path"])) != source["sha256"]:
        raise ValueError("local cumulative Manager snapshot checksum mismatch")
    return {"evaluation_captures": paths, "new_acquisitions_reserved_for_next_checkpoint": sorted(late_acquisitions),
            "evaluation_rows": 955, "snapshot": {key: snapshot[key] for key in (
                "largest_path", "unique_manager_keys", "overlap_with_955", "manager_new_to_955")},
            "snapshot_sha256": source["sha256"], "checkpoint_sha256": digest(LOCAL / "SHA256SUMS"),
            "independent_local_reference_rows": support["gating"]["new_verified_routine_rows_outside_eval"],
            "verified_local_tcp_rows": support["gating"]["network_local_verified_tcp_rows"],
            "local_policy": "frozen 955 and cumulative lab lineage excluded from all fit/calibration; new local inputs reserved"}


def scan(path, bed, role, expected_hash, intervals, lds, protocol):
    index, observers, sim, _ = lds
    capacity = protocol["sampling"]["maximum_rows_per_group_acquisition_and_history_cohort"]
    samples = defaultdict(lambda: BoundedSample(capacity))
    counts = Counter()
    family_counts = defaultdict(Counter)
    history_stats = Counter()
    states = {}
    latest_segment = None
    checksum = sha256()
    with path.open("rb") as source:
        for n, line in enumerate(source, 1):
            checksum.update(line)
            counts["input_rows"] += 1
            payload = unwrap(json.loads(line))
            at = alert_clock(payload)
            if at is None:
                counts["missing_manager_clock"] += 1
                continue
            if sim and not sim[0] <= at < sim[1]:
                counts["outside_lds_simulation"] += 1
                continue
            segment = timing_segment(at, intervals)
            if role != "retrospective" and segment is None:
                counts["guard_excluded"] += 1
                continue
            if role != "retrospective" and latest_segment is not None and segment < latest_segment:
                counts["late_across_guard_boundary_excluded"] += 1
                continue
            projected = project_alert(payload)
            event = projected.event
            if event is None:
                counts[projected.reason] += 1
                continue
            key = event.route + "/" + (projected.group or projected.family)
            family_counts[key]["projected"] += 1
            proof = None
            if index and event.route == HOST:
                # LDS auth joins are keyed by original observer address and second.
                observer = string(object_or_empty(payload.get("agent")).get("ip"))
                proof = native_match(index, observers, payload, replace(event, observer=observer))
            labeled = bool(proof and proof.get("label_row"))
            if labeled and role != "retrospective":
                family_counts[key]["known_lds_excluded"] += 1
                if latest_segment in states:
                    states[latest_segment].scopes.pop(("manager", event.observer), None)
                continue
            if role == "retrospective":
                active = 0
            else:
                active = segment
                if segment != latest_segment:
                    if latest_segment in states:
                        history_stats.update(states[latest_segment].stats)
                        states.clear()
                    latest_segment = segment
            if active not in states:
                states[active] = SharedHistory()
            values, quality = states[active].features(projected)
            family_counts[key][quality] += 1
            if values is None or projected.group is None:
                continue
            truth = "known_lds_label" if labeled else "guard_excluded" if segment is None else "guarded_unlabeled"
            family_counts[key][truth] += 1
            sample = {"line": n, "testbed": bed, "route": event.route, "group": projected.group,
                      "timing": truth, "lineage": "exact_lds_auth" if proof else "ads_timing_only",
                      "event_key": token(repr((event.observer, event.identity))) if event.identity else token(line.hex()),
                      "observer_key": token(event.observer) if event.observer else None,
                      "hour_bin": int(at // 3600), "history": quality, "context": vector(values, event.route, "context"),
                      "context_history": vector(values, event.route, "context_history") if quality == "warm" else None}
            sample_key = f"{protocol['seed']}:{bed}:{n}"
            samples[event.route, projected.group, "context"].add(sample_key, n, sample)
            if quality == "warm":
                samples[event.route, projected.group, "warm"].add(sample_key, n, sample)
    if checksum.hexdigest() != expected_hash:
        raise ValueError(f"ADS source changed: {path}")
    for state in states.values():
        history_stats.update(state.stats)
    selected = {}
    for (_, _, cohort), sampler in sorted(samples.items()):
        for row in sampler.rows():
            if row["line"] not in selected:
                selected[row["line"]] = row | {"selected_for": []}
            selected[row["line"]]["selected_for"].append(cohort)
    return sorted(selected.values(), key=lambda row: row["line"]), {
        "all_rows": dict(counts), "group_counts": dict(family_counts), "shared_history_stats": dict(history_stats),
    }


def prepare(output, siem, protocol_path):
    started = perf_counter()
    verified_checkpoints = {path.name: verify_sums(path) for path in (BASELINE, QUALITY, LOCAL)}
    local = freeze_local(siem, load(LOCAL / "local_dataset_support_metrics.json"))
    if local["independent_local_reference_rows"] or local["verified_local_tcp_rows"]:
        raise ValueError("new local reference requires a separately frozen adaptation checkpoint")
    protocol = load(protocol_path)
    expanded = load(QUALITY / "expanded_support.json")
    partitions = expanded["partitions"]
    names = [name for role in ROLES for name in partitions[role]]
    if len(set(names)) != len(names) or set(names) != set(expanded["testbeds"]):
        raise ValueError("overlapping source partitions")
    pins = {name: expanded["testbeds"][name]["sha256"] for name in names}
    if len(set(pins.values())) != len(pins) or set(pins.values()) & {v["sha256"] for v in local["evaluation_captures"].values()}:
        raise ValueError("overlapping source contents")
    public = siem / "datasets/public"
    ads = public / "AIT-ADS"
    timing_sha = digest(ads / "labels.csv")
    if timing_sha != load(BASELINE / "prepared/reference_manifest.json")["ads_timing_sha256"]:
        raise ValueError("ADS phase metadata changed")
    phases = ads_phases(ads)
    acquisitions = {item["testbed"]: item for item in load(AUDIT / "acquisition_manifest.json")["archives"]}
    output.mkdir(parents=True, exist_ok=False)
    prepared = output / "prepared"
    prepared.mkdir()
    write_json(output / "feature_contracts.json", contract_document())
    write_json(output / "frozen_input_manifest.json", {
        "schema": protocol["version"], "protocol_sha256": digest(protocol_path), "partitions": partitions,
        "public_ads_labels_sha256": timing_sha, "public_pins": {
            bed: {"path": str((ads / "ait_ads" / f"{bed}_wazuh.json").resolve()), "sha256": pins[bed]} for bed in names},
        "local": local, "verified_previous_checksum_counts": verified_checkpoints})
    references = {}
    for role in ROLES:
        for bed in partitions[role]:
            guard = protocol["guard_seconds"]
            phase = phases[bed]
            lds, evidence = lds_evidence(public, acquisitions.get(bed))
            intervals = [(min(start for start, _ in phase) - guard, max(end for _, end in phase) + guard)]
            if lds[-1]:
                intervals.append((lds[-1][0] - guard, lds[-1][1] + guard))
            rows, counts = scan(ads / "ait_ads" / f"{bed}_wazuh.json", bed, role, pins[bed], intervals, lds, protocol)
            target = prepared / f"{bed}.jsonl.gz"
            with target.open("xb") as stream, gzip.GzipFile(fileobj=stream, mode="wb", compresslevel=3, mtime=0) as writer:
                for row in rows:
                    writer.write((json.dumps(row, separators=(",", ":"), allow_nan=False) + "\n").encode())
            references[bed] = counts | {"role": role, "source_sha256": pins[bed], "asset": target.name,
                                       "sha256": digest(target), "sampled_rows": len(rows),
                                       "guard_intervals": intervals, "lds_provenance": evidence}
            print(bed, role, counts["all_rows"].get("input_rows"), len(rows), flush=True)
    write_json(output / "dataset_manifest.json", {
        "schema": protocol["version"], "partitions": partitions, "public": references,
        "protocol_sha256": digest(protocol_path), "frozen_input_sha256": digest(output / "frozen_input_manifest.json"),
        "contract_sha256": digest(output / "feature_contracts.json"), "local_fit_rows": 0, "local_calibration_rows": 0,
        "resource": {"wall_seconds": perf_counter() - started, "peak_rss_kib": getrusage(RUSAGE_SELF).ru_maxrss},
    })


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--output", type=Path, required=True)
    parser.add_argument("--siem", type=Path, default=Path(".."))
    parser.add_argument("--protocol", type=Path, default=PROTOCOL)
    args = parser.parse_args()
    prepare(args.output, args.siem, args.protocol)
