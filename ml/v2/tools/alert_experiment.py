"""Prepare and fit a separate research protocol on Wazuh alert observations."""
import argparse
from collections import Counter, defaultdict
import csv
import gzip
import heapq
import json
from pathlib import Path
from zipfile import ZipFile

from audit_ait_lds import clock, observer_map

from siem_ml.alerts import timestamp

from siem_priority.alert_behavior import ALERT_CONTRACTS, NETWORK, ROUTES, CLOCKS, network_context
from siem_priority.alert_shadow import ExperimentalObservation, CANDIDATES, EXPERIMENT
from siem_priority.behavior import parse_eve, token, vector
from siem_priority.collection import digest, write_json
from siem_priority.domain_forest import save_model, verify
from siem_priority.if_cli import DEFAULT_CONFIG
from siem_priority.pilot import json_line, profile, stage
from siem_priority.public_reference import joined, load, resources
from siem_priority.reference import read_config

CONFIG = DEFAULT_CONFIG.with_name("alert_experiment.json")


def json_rows(path):
    opener = gzip.open if path.suffix == ".gz" else open
    with opener(path, "rb") as stream:
        for ordinal, raw in enumerate(stream, 1):
            try:
                row = json.loads(raw)
            except ValueError:
                row = None
            yield ordinal, row


def captures(data_root, evidence_root, fresh_root):
    historical = sorted(data_root.glob("R[1-4]0[1-5]_*/alerts.json"))
    fresh = sorted(evidence_root.glob("*/alerts.json")) + sorted(fresh_root.glob("BEN-01/alerts.json"))
    return historical + fresh


def local_parity(previous, capture_paths):
    by_capture = defaultdict(dict)
    for _, link in json_rows(previous / "local" / "local-exact-links.jsonl"):
        by_capture[link["capture"]][link["wazuh_line"]] = link["eve_line"]
    counts = Counter()
    for capture in capture_paths:
        witnesses = by_capture.get(capture.parent.name)
        if not witnesses:
            continue
        evens = set(witnesses.values())
        native = {number: record for number, record in json_rows(capture.with_name("eve.json")) if number in evens}
        for number, record in json_rows(capture):
            if number not in witnesses:
                continue
            source = native.get(witnesses[number])
            left = parse_eve(record)
            right = parse_eve(source, left.observer) if left and source else None
            counts["counterparts_examined"] += 1
            if left and right:
                a = network_context(left, record["data"])
                b = network_context(right, source)
                diff = [key for key in ALERT_CONTRACTS[NETWORK]["context"] if a[key] != b[key]]
                counts["experimental_context_exact"] += not diff
                counts.update("diff:" + key for key in diff)
    return dict(counts)


def parity(args):
    proof = local_parity(args.previous, captures(args.raw, args.evidence, args.fresh))
    write_json(args.output, {"contract": EXPERIMENT, "protocol_sha256": digest(args.protocol),
                             "local_exact_context": proof})


def local_support(paths, hybrid):
    result, inventory = defaultdict(Counter), Counter()
    for capture in paths:
        processor = ExperimentalObservation(capture.parent.name, hybrid)
        for _, record in json_rows(capture):
            row, event, values, quality, group = processor.features(record)
            inventory[row["event_family"]] += 1
            if event is None:
                continue
            result[event.route]["projected"] += 1
            result[event.route]["history_" + quality] += 1
            if values is not None:
                result[event.route]["supported_shape"] += 1
                result[event.route]["group:" + group] += 1
                result[event.route]["context_contract_parity"] += (
                    tuple(event.context) == ALERT_CONTRACTS[event.route]["context"])
                if quality == "warm":
                    result[event.route]["history_contract_parity"] += (
                        tuple(values) == ALERT_CONTRACTS[event.route]["context_history"])
    return {key: dict(value) for key, value in result.items()}, dict(inventory)


def ads_phases(root):
    with (root / "labels.csv").open(newline="") as stream:
        by_testbed = defaultdict(list)
        for row in csv.DictReader(stream):
            by_testbed[row["scenario"]].append((float(row["start"]), float(row["end"])))
    return by_testbed


def native_index(archive, audit):
    """Targeted auth-member join; physical label ordinals come from LDS."""
    host_map, index = observer_map(archive), defaultdict(list)
    year = int(audit["simulation_utc"][0][:4])
    for item in audit["files"]:
        if item["family"] != "auth":
            continue
        name = item["path"]
        for ordinal, raw, label in joined(archive, item):
            at = clock(raw, "auth", year)
            if at is not None:
                key = int(at), token(raw.rstrip(b"\r\n").decode(errors="replace"))
                index[key].append({"member": name, "line": ordinal, "label_row": label,
                                   "label_member": item["label_path"]})
    return index, host_map


def native_match(index, observers, payload, event):
    full = payload.get("full_log")
    if not isinstance(full, str):
        return None
    matches = index.get((int(event.event_time), token(full.rstrip("\r\n"))), ())
    if len(matches) != 1 or matches[0]["member"].split("/")[1] not in observers.get(event.observer, ()):
        return None
    return matches[0]


class BoundedSample:
    def __init__(self, limit):
        self.limit = limit
        self.data = []

    def add(self, key, ordinal, row):
        item = (-int(token(key), 16), ordinal, row)
        if len(self.data) < self.limit:
            heapq.heappush(self.data, item)
        elif item[:2] > self.data[0][:2]:
            heapq.heapreplace(self.data, item)

    def rows(self):
        return [item[2] for item in sorted(self.data, key=lambda item: item[1])]


def scan(paths, testbed, config, previous, target, retrospective=False):
    data = load(previous / "prepared" / "dataset_manifest.json")
    role = config["partitions"][testbed]
    source = data["partitions"]["evaluation" if role == "retrospective" else role]
    now = load(paths.audit / "complete" / f"{testbed}_audit.json")
    ads_relative, ads_sha = next(iter(source["ads_source_sha256"].items()))
    ads, archive = paths.ads / ads_relative, paths.archives / source["archive"]
    alignment = previous / "eve" / f"{testbed}.eve-lineage.jsonl.gz"
    checks = ((ads, ads_sha), (archive, source["sha256"]),
              (alignment, load(previous / "eve" / "eve_manifest.json")["lineage_assets"][alignment.name]),
              (paths.audit / "complete" / f"{testbed}_audit.json", source["audit_sha256"]))
    for file, sha in checks:
        if digest(file) != sha:
            raise ValueError(f"source checksum mismatch: {file}")
    with ZipFile(archive) as stream:
        native, observers = native_index(stream, now)
    links = {row["ads_line"]: row for _, row in json_rows(alignment)}
    start, end = map(timestamp, source["simulation_utc"])
    bounds = [tuple(map(timestamp, source[key])) for key in ("attack_log_record_range_utc", "ads_phase_envelope_utc")]
    guard = config["guard_seconds"]
    cap = config["sample_cap_per_partition_and_route"]
    phase_intervals = ads_phases(paths.ads)[testbed]
    rows = defaultdict(lambda: BoundedSample(cap))
    stats, support, inventory = defaultdict(Counter), defaultdict(Counter), Counter()
    processor = ExperimentalObservation(testbed, read_config(DEFAULT_CONFIG)["hybrid"])
    for ordinal, record in json_rows(ads):
        if ordinal % 100000 == 0:
            resources(target)
        row, event, values, quality, model_type = processor.features(record)
        inventory[row["event_family"]] += 1
        if event is None:
            continue
        epoch = event.event_time
        if not start <= epoch < end:
            continue
        route = event.route
        stats[route]["in_simulation"] += 1
        stats[route][quality] += 1
        proof = links.get(ordinal) if route == NETWORK else None
        if route == NETWORK:
            if proof is None or proof["match"] != "exact":
                stats[route]["network_no_exact_lineage"] += 1
                continue
            lineage = proof["lds"] | {"label_row": None}
        else:
            lineage = native_match(native, observers, record, event)
            if lineage:
                stats[route]["native_exact"] += 1
                stats[route]["native_exact_with_label_member"] += bool(lineage["label_member"])
        if values is None or model_type is None:
            stats[route]["unsupported_shape"] += 1
            continue
        in_phase = any(lo <= epoch < hi for lo, hi in phase_intervals)
        blocked_time = any(lo - guard <= epoch <= hi + guard for lo, hi in bounds)
        known = lineage is not None and bool(lineage.get("label_row"))
        cohort = "known_line_label" if known else "guarded_out" if blocked_time else "guarded_unlabeled"
        stats[route][cohort] += 1
        stats[route][cohort + "_" + quality] += 1
        if quality != "warm":
            continue
        if cohort == "guarded_unlabeled":
            support[route][model_type] += 1
        sample_group = "retrospective" if retrospective else cohort
        if sample_group == "known_line_label" or (sample_group == "guarded_out" and role != "fit"):
            continue
        info = {"ads_line": ordinal, "testbed": testbed, "route": route, "group": model_type,
                "event_epoch": epoch, "input_truth": cohort, "published_ads_phase_time": in_phase,
                "related_lds": lineage, "wazuh_level": row["wazuh_level"],
                "_entity": token(event.peer or event.observer),
                "vectors": {name: vector(values, route, name) for name in CANDIDATES}}
        rows[route, sample_group].add(f"{config['seed']}:{testbed}:{ordinal}", ordinal, info)
    return {"stats": {route: dict(value) for route, value in stats.items()}, "native_and_alert_inventory": dict(inventory),
            "guarded_warm_by_group": {route: dict(value) for route, value in support.items()},
            "assets_sha256": {str(path): sha for path, sha in checks}}, rows


def ready(route, groups, refs, local, protocol):
    reasons = []
    kind = "network" if route == NETWORK else "native"
    if not groups:
        reasons.append("no supported category in both fit and calibration")
    witnessed = local.get("supported_shape", 0)
    if witnessed < protocol["min_local_schema_witnesses_for_target_family"]:
        reasons.append("insufficient local schema witnesses for the intended alert family")
    if not witnessed or local.get("context_contract_parity", 0) / witnessed < protocol["min_context_shape_parity"]:
        reasons.append("local structural context parity unavailable")
    local_supported = sum(local.get("group:" + group, 0) for group in groups)
    if local_supported < protocol["min_local_schema_witnesses_for_target_family"]:
        reasons.append("insufficient local cases within fit/calibration category support")
    for role, raw in refs.items():
        c = profile(raw, "context")
        h = profile(raw, "context_history")
        hours = Counter(int(item["event_epoch"] // 3600) for item in raw)
        checks = (("paired rows", len(raw) >= protocol["min_paired_rows"][kind]),
                  ("entity support", len({item["_entity"] for item in raw}) >= protocol["min_peer_or_observer_entities"]),
                  ("occupied hour bins", sum(value >= protocol["min_alerts_per_reference_hour"] for value in hours.values())
                   >= protocol["min_reference_hour_bins"]),
                  ("distinct context", c["distinct_vectors"] >= protocol["min_distinct_context_vectors"]),
                  ("context variation", len(c["variable_columns"]) >= protocol["min_context_variable_columns"]),
                  ("history variation", len(h["variable_columns"]) - len(c["variable_columns"])
                   >= protocol["min_additional_history_variable_columns"]))
        reasons.extend(f"{role}: insufficient {name}" for name, ok in checks if not ok)
    return reasons


def store(path, rows):
    with gzip.open(path, "wt", encoding="utf-8", compresslevel=3) as stream:
        for row in rows:
            json_line(stream, {key: value for key, value in row.items() if key != "_entity"})
    return {"file": path.name, "sha256": digest(path), "rows": len(rows)}


def prepare(args):
    protocol = load(args.protocol)
    if protocol["version"] != EXPERIMENT or protocol["sample_cap_per_partition_and_route"] > 12000:
        raise ValueError("unsupported experimental protocol")
    config = read_config(DEFAULT_CONFIG)
    local, inventory = local_support(captures(args.raw, args.evidence, args.fresh), config["hybrid"])
    dataset, prepared = {}, {}
    with stage(args.output) as output:
        for testbed, role in protocol["partitions"].items():
            if role == "retrospective":
                continue
            dataset[role], prepared[role] = scan(args, testbed, protocol, args.previous, output)
            print(role, dataset[role]["guarded_warm_by_group"], flush=True)
        domains = {}
        for route in ROUTES:
            fit, calibration = (dataset[role]["guarded_warm_by_group"].get(route, {}) for role in ("fit", "calibration"))
            minimum = protocol["min_protocol_paired_rows_per_fit_and_calibration"] if route == NETWORK else 16
            groups = sorted(key for key in fit.keys() & calibration.keys() if min(fit[key], calibration[key]) >= minimum)
            all_guarded = {role: prepared[role].get((route, "guarded_unlabeled"), BoundedSample(1)).rows()
                           for role in ("fit", "calibration")}
            reference = {role: [row for row in result if row["group"] in groups]
                         for role, result in all_guarded.items()}
            failures = ready(route, groups, reference, local.get(route, {}), protocol)
            record = {"gate": "BLOCKED" if failures else "READY", "blockers": failures, "supported_groups": groups,
                      "local_schema": local.get(route, {}), "reference": {}}
            for role, rows in reference.items():
                record["reference"][role] = {
                    "all_sampled_before_group_gate": len(all_guarded[role]),
                    "all_sampled_context_distinct": profile(all_guarded[role], "context")["distinct_vectors"],
                    "all_sampled_family_shapes": dict(Counter(r["group"] for r in all_guarded[role])),
                    "asset": store(output / f"{route}.{role}.jsonl.gz", rows),
                    "entities": len({row["_entity"] for row in rows}),
                    "utc_hour_bins": dict(Counter(int(row["event_epoch"] // 3600) for row in rows)),
                    "features": {name: profile(rows, name) for name in CANDIDATES},
                }
            stress = prepared["fit"].get((route, "guarded_out"), BoundedSample(1)).rows()
            stress = [row for row in stress if row["group"] in groups]
            record["sensitivity"] = store(output / f"{route}.fit_timing_stress.jsonl.gz", stress)
            domains[route] = record
        write_json(output / "feature_contracts.json", {"schema": EXPERIMENT, "routes": ALERT_CONTRACTS,
                    "clocks": CLOCKS, "no_model_inputs": ["raw identifiers", "rule metadata", "attack labels",
                                                          "absolute clock", "direction/app_proto for experimental EVE"],
                    "history": "pre-insert by Wazuh alert file order; observer and source peer (EVE) or observer host (Native)"})
        write_json(output / "reference_manifest.json", {"schema": EXPERIMENT, "protocol": protocol,
                   "protocol_sha256": digest(args.protocol), "config": config, "source_partitions": dataset,
                   "lineage_input_sha256": digest(args.previous / "prepared" / "dataset_manifest.json"),
                   "ads_timing_sha256": digest(args.ads / "labels.csv"),
                   "feature_contract_sha256": digest(output / "feature_contracts.json"), "domains": domains,
                   "local_event_inventory": inventory, "local_files": len(captures(args.raw, args.evidence, args.fresh)),
                   "reference_class": "guarded unlabeled and unavailable routine truth; exact native labels excluded",
                   "network_reference": "exact aligned Wazuh-wrapped EVE only, protocol admitted separately",
                   "fit_uses_retrospective_vectors": False})


def reference_rows(prepared, entry):
    asset = prepared / entry["file"]
    if digest(asset) != entry["sha256"]:
        raise ValueError("prepared experimental reference checksum mismatch")
    rows = [row for _, row in json_rows(asset)]
    if len(rows) != entry["rows"] or any(row is None for row in rows):
        raise ValueError("experimental reference row count mismatch")
    return rows


def train(args):
    manifest_path = args.prepared / "reference_manifest.json"
    manifest = load(manifest_path)
    protocol = manifest["protocol"]
    if (manifest["schema"] != EXPERIMENT or manifest["feature_contract_sha256"] !=
            digest(args.prepared / "feature_contracts.json")):
        raise ValueError("invalid frozen reference manifest")
    with stage(args.output) as output:
        models, stability = {}, {}
        for route, domain in manifest["domains"].items():
            if domain["gate"] != "READY":
                continue
            if route == NETWORK:
                evidence_path = args.prepared.parent / "prefit_projection_parity.json"
                evidence = load(evidence_path)
                paired = evidence["local_exact_context"]
                if (evidence["contract"] != EXPERIMENT or evidence["protocol_sha256"] != manifest["protocol_sha256"]
                        or paired["experimental_context_exact"] != paired["counterparts_examined"]
                        or paired["experimental_context_exact"] < protocol["min_local_schema_witnesses_for_target_family"]):
                    raise ValueError("insufficient pre-fit local network counterpart parity")
            fit, cal = (reference_rows(args.prepared, domain["reference"][role]["asset"])
                        for role in ("fit", "calibration"))
            route_stats = {}
            for name in CANDIDATES:
                path = output / route / name
                save_model(path, route, name, manifest["config"], [r["vectors"][name] for r in fit],
                           [r["vectors"][name] for r in cal], {
                               "version": f"{EXPERIMENT}-{route}-{name}", "scope": "experimental-wazuh-shadow",
                               "reference_sha256": digest(manifest_path), "feature_contract_sha256": manifest["feature_contract_sha256"],
                               "fit_testbed": "russellmitchell", "calibration_testbed": "santos",
                               "observation_semantics": "wazuh-alert-only", "clock_policy": CLOCKS[route],
                               "supported_groups": domain["supported_groups"],
                               "calibration_semantics": protocol["calibration_semantics"]})
                _, scores = verify(path)
                distinct, tie = len(set(scores)), Counter(scores).most_common(1)[0][1] / len(scores)
                check = (distinct >= protocol["minimum_distinct_raw_scores"] and tie <= protocol["maximum_ecdf_tie_fraction"])
                route_stats[name] = {"distinct_calibration_scores": distinct, "largest_ecdf_tie_fraction": tie,
                                     "calibration_usable": check}
                if check:
                    models.setdefault(route, {})[name] = digest(path / "sha256.json")
            stability[route] = route_stats
        write_json(output / "registry.json", {"schema": EXPERIMENT, "trained": models, "training_stability": stability,
                   "reference_sha256": digest(manifest_path), "selection": protocol["main_shadow_candidate"]})


def main():
    p = argparse.ArgumentParser(description=__doc__)
    commands = p.add_subparsers(dest="command", required=True)
    a = commands.add_parser("prepare")
    for key in ("previous", "audit", "archives", "ads", "raw", "evidence", "fresh", "output"):
        a.add_argument("--" + key, type=Path, required=True)
    a.add_argument("--protocol", type=Path, default=CONFIG)
    a.set_defaults(action=prepare)
    b = commands.add_parser("train")
    for key in ("prepared", "output"):
        b.add_argument("--" + key, type=Path, required=True)
    b.set_defaults(action=train)
    verify = commands.add_parser("parity")
    for key in ("previous", "raw", "evidence", "fresh", "output"):
        verify.add_argument("--" + key, type=Path, required=True)
    verify.add_argument("--protocol", type=Path, default=CONFIG)
    verify.set_defaults(action=parity)
    args = p.parse_args()
    args.action(args)


if __name__ == "__main__":
    main()
