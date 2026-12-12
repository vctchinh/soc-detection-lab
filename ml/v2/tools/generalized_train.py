"""Train gated generalized Isolation Forests, evaluate, and verify the Manager shadow registry."""
import argparse
from collections import Counter, defaultdict
import csv
import os
from pathlib import Path
from resource import RUSAGE_SELF, getrusage
from time import perf_counter, perf_counter_ns

import numpy as np
from scipy.stats import spearmanr

from alert_experiment import json_rows
from general_native import (distribution, feature_stats, network_regression, outside_reference, ranges_for,
                            ranked_comparison, require, score_profile, verify_hybrid, write_rows)
from generalized_reference import PROTOCOL
from native_reference import BASELINE, load
from siem_priority import shadow
from siem_priority.alert_behavior import NETWORK as FROZEN_TCP
from siem_priority.alert_shadow import ExperimentalObservation, load_registry
from siem_priority.anomaly import prioritize
from siem_priority.behavior import columns, token, vector
from siem_priority.collection import digest, write_json
from siem_priority.domain_forest import load_scorer, save_model
from siem_priority.forest import matrix
from siem_priority.generalized import CLOCK, CONTRACT, GENERALIZED_CONTRACTS, HOST, NETWORK, SHADOW_SCHEMA, contract_document
from siem_priority.generalized_shadow import GeneralizedObservation, Registry, estimate_features
from siem_priority.if_cli import DEFAULT_CONFIG
from siem_priority.reference import read_config

NAMES = {HOST: {"context": "H-G1", "history": "H-G2", "context_history": "H-G3"},
         NETWORK: {"context": "N-G1", "context_history": "N-G2"}}
REFERENCE = "domain-specific ECDF midrank on stratified guarded-unlabeled calibration alerts"


def read_assets(output, protocol_path):
    manifest = load(output / "dataset_manifest.json")
    frozen = load(output / "frozen_input_manifest.json")
    require(manifest["frozen_input_sha256"] == digest(output / "frozen_input_manifest.json"), "frozen manifest mismatch")
    require(manifest["protocol_sha256"] == frozen["protocol_sha256"] == digest(protocol_path), "training protocol changed")
    require(manifest["contract_sha256"] == digest(output / "feature_contracts.json")
            and load(output / "feature_contracts.json") == contract_document(), "generalized feature contract changed")
    roles = {role: [] for role in manifest["partitions"]}
    checked = set()
    for role, testbeds in manifest["partitions"].items():
        for bed in testbeds:
            info = manifest["public"][bed]
            path = output / "prepared" / info["asset"]
            require(info["role"] == role and bed not in checked and digest(path) == info["sha256"]
                    and info["source_sha256"] == frozen["public_pins"][bed]["sha256"], "invalid prepared partition")
            checked.add(bed)
            rows = [row for _, row in json_rows(path)]
            require(len(rows) == info["sampled_rows"] and all(row["testbed"] == bed for row in rows)
                    and (role == "retrospective" or all(row["timing"] == "guarded_unlabeled" for row in rows)),
                    "corrupt or contaminated reference partition")
            roles[role].extend(rows)
    keys = {role: {row["event_key"] for row in rows} for role, rows in roles.items()}
    require(all(not keys[a] & keys[b] for a, b in (("fit", "calibration"), ("fit", "retrospective"),
                                                     ("calibration", "retrospective"))), "source-event leakage between roles")
    return manifest, frozen, roles


def project_vector(row, candidate):
    if candidate == "history":
        start = len(columns(row["route"], "context"))
        return row["context_history"][start:]
    return row[candidate]


def supported_rows(roles, route, candidate, protocol):
    config = protocol["experimental_fit_gate"]
    cap = protocol["sampling"]["maximum_rows_per_group_and_role"]
    ratio = protocol["sampling"]["largest_to_second_group_ratio"]
    domain = "host" if route == HOST else "network"
    floor = config[domain + "_group_rows_per_role"]
    sorted_buckets = {}
    observed = {}
    for role in ("fit", "calibration"):
        counts, buckets, seen = Counter(), defaultdict(list), set()
        for row in roles[role]:
            cohort = "context" if candidate == "context" else "warm"
            if row["route"] != route or cohort not in row["selected_for"]:
                continue
            if row["event_key"] not in seen:
                counts[row["group"]] += 1
                buckets[row["group"]].append(row)
                seen.add(row["event_key"])
        observed[role], sorted_buckets[role] = counts, buckets
    groups = sorted(group for group in observed["fit"].keys() & observed["calibration"].keys()
                    if min(observed[role][group] for role in observed) >= floor)
    role_report, picked = {}, {}
    for role, buckets in sorted_buckets.items():
        sizes = sorted((len(buckets[g]) for g in groups), reverse=True)
        balance = min(cap, sizes[1] * ratio) if len(sizes) > 1 else cap
        rows = [row for g in groups for row in sorted(
            buckets[g], key=lambda row: token(f"{protocol['seed']}:{role}:{row['event_key']}"))[:balance]]
        picked[role] = rows
        vectors = feature_stats([project_vector(row, candidate) for row in rows], columns(route, candidate))
        hour_bins = Counter((row["testbed"], row["hour_bin"]) for row in rows)
        counts = Counter(row["group"] for row in rows)
        role_report[role] = {"sampled_group_counts": dict(observed[role]), "selected_group_counts": dict(counts),
                             "group_cap": balance, "features": vectors,
                             "largest_group_share": max(counts.values()) / len(rows) if rows else None,
                             "testbeds": dict(Counter(row["testbed"] for row in rows)),
                             "observer_count": len({row["observer_key"] for row in rows if row["observer_key"]}),
                             "hour_bins_meeting_minimum": sum(n >= config["minimum_rows_per_reference_hour"]
                                                              for n in hour_bins.values())}
    fit = role_report["fit"]["features"]
    checks = {
        "multiple_compatible_groups": len(groups) >= 2,
        "sample_floor_per_role": all(len(rows) >= config[domain + "_rows_per_role"] for rows in picked.values()),
        "minimum_acquisitions_per_role": all(len(role_report[role]["testbeds"]) >= config[role + "_acquisitions"]
                                              for role in picked),
        "minimum_observers_per_role": all(role["observer_count"] >= config["observer_count_per_role"] for role in role_report.values()),
        "reference_hour_bins_per_role": all(role["hour_bins_meeting_minimum"] >= config["minimum_reference_hour_bins"]
                                            for role in role_report.values()),
        "fit_distinct_vectors": fit["distinct_vectors"] >= config["minimum_distinct_fit_vectors"],
        "fit_variable_columns": len(fit["variable_columns"]) >= config["minimum_variable_fit_columns"],
    }
    if candidate == "context_history":
        checks["additional_history_variation"] = len(set(fit["variable_columns"]) - set(columns(route, "context"))) >= config[
            "minimum_additional_history_columns"]
    return picked, {"supported_groups": groups, "roles": role_report, "checks": checks,
                    "blockers": [name for name, passed in checks.items() if not passed]}


def fit_candidate(output, route, candidate, picked, evidence, config, protocol, manifest):
    if evidence["blockers"]:
        return None, {"status": "blocked_before_fit", "blockers": evidence["blockers"]}
    fit, calibration = ([project_vector(row, candidate) for row in picked[role]] for role in ("fit", "calibration"))
    reference_ranges = ranges_for(*(info["features"]["ranges"] for info in evidence["roles"].values()))
    path = output / "models" / route / candidate
    metadata = {"version": protocol["version"] + "-" + NAMES[route][candidate], "contract": CONTRACT,
                "contract_sha256": manifest["contract_sha256"], "reference_sha256": digest(output / "dataset_manifest.json"),
                "strategy": "A_public_only", "scope": "experimental-wazuh-generalized-shadow",
                "observation_semantics": "wazuh-alert-only", "clock_policy": CLOCK,
                "supported_groups": evidence["supported_groups"], "reference_ranges": reference_ranges,
                "fit_testbed": sorted(evidence["roles"]["fit"]["testbeds"]),
                "calibration_testbed": sorted(evidence["roles"]["calibration"]["testbeds"]),
                "calibration_semantics": REFERENCE}
    save_model(path, route, candidate, config, fit, calibration, metadata)
    model, meta = load_scorer(path, trust=True)
    calibration_score = sorted(float(x) for x in -model.model.score_samples(matrix(calibration)))
    require(tuple(calibration_score) == model.reference, "independent raw calibration disagrees with saved ECDF")
    # Independent midrank recomputation uses two search boundaries on the frozen calibration.
    audit = calibration[:16]
    first = model.score_rows(audit)
    second = load_scorer(path, trust=True)[0].score_rows(audit)
    require(first == second == model.score_rows(audit), "non-deterministic inference or reload mismatch")
    raw = [item[0] for item in first]
    left, right = (np.searchsorted(calibration_score, raw, side=side) for side in ("left", "right"))
    expected = (left + right) / (2 * len(calibration_score))
    require(all(a == b for (_, a), b in zip(first, expected)), "ECDF recomputation mismatch")
    ties = Counter(calibration_score)
    largest_tie = max(ties.values()) / len(calibration_score)
    gate = protocol["ecdf_gate"]
    blockers = []
    if len(ties) < gate["minimum_distinct_raw_scores"]:
        blockers.append("insufficient_distinct_calibration_raw_scores")
    if largest_tie > gate["maximum_tie_fraction"]:
        blockers.append("calibration_ties_exceed_gate")
    fingerprint = digest(path / "sha256.json")
    return (model, meta, fingerprint, frozenset(evidence["supported_groups"])), {
        "status": "trained_experimental", "sha256": fingerprint, "blockers": blockers,
        "calibration_admitted": not blockers, "calibration_score_distinct": len(ties), "largest_calibration_tie": largest_tie,
        "independent_raw_ecdf_agree": True, "reload_and_repeat_identical": True,
    }


def local_inputs(frozen, config, baseline_registry):
    captures = frozen["local"]["evaluation_captures"]
    # Preserve exact checkpoint ordering. The original evaluation is ordered by capture and source line.
    frozen_rows = [row for _, row in json_rows(BASELINE / "evaluation/local_scored.context.jsonl")]
    capture_order = list(dict.fromkeys(row["partition"] for row in frozen_rows))
    capture_order.extend(name for name in captures if name not in capture_order)
    package = Registry(baseline_registry, {}, "evaluation_without_promotion")
    records, baseline_rows = [], []
    for name in capture_order:
        item = captures[name]
        path = Path(item["path"])
        require(digest(path) == item["sha256"], "local evaluation source changed")
        plain = ExperimentalObservation(name, config["hybrid"], baseline_registry)
        common = GeneralizedObservation(name, config["hybrid"], package)
        count = 0
        for line, record in json_rows(path):
            count += 1
            seq = len(records) + 1
            start = perf_counter_ns()
            prior_count = len(plain.inference_ms)
            baseline_row = plain.process(record)
            latency = (perf_counter_ns() - start) / 1e6
            inference = plain.inference_ms[-1] if len(plain.inference_ms) > prior_count else None
            baseline_rows.append(baseline_row | {"local_row": seq, "original_line": line, "processing_ms": latency,
                                                 "inference_ms": inference})
            start = perf_counter_ns()
            prior, projection, values, status = common.observe(record)
            records.append((seq, line, prior, projection, values, status, (perf_counter_ns() - start) / 1e6))
        require(count == item["rows"] and digest(path) == item["sha256"], "local replay source drift")
    require(len(records) == len(frozen_rows) == 955, "local evaluation scope changed")
    return frozen_rows, baseline_rows, records, capture_order


def profile_public(loaded, candidate, rows):
    if not loaded:
        return {"scored": 0, "by_group": {}}
    model, meta, _, groups = loaded
    shape = [row for row in rows if row["route"] == model.route and row["group"] in groups
             and (candidate == "context" or row["context_history"] is not None)]
    vectors = [project_vector(row, candidate) for row in shape]
    scored = model.score_rows(vectors) if vectors else []
    raw, ecdf = map(list, zip(*scored)) if scored else ([], [])
    result = {}
    for group in sorted(groups):
        indices = [index for index, row in enumerate(shape) if row["group"] == group]
        result[group] = {"scored": len(indices),
                         "scores": score_profile([raw[i] for i in indices], [ecdf[i] for i in indices]),
                         "reference_shift": outside_reference([vectors[i] for i in indices], meta["reference_ranges"],
                                                               columns(model.route, candidate))}
    return {"scored": len(shape), "scores": score_profile(raw, ecdf), "by_group": result}


def local_candidate(route, candidate, loaded, records, hybrid):
    result = []
    for seq, _, baseline, projected, values, status, extract_ms in records:
        row = dict(baseline[0])
        domain = NETWORK if row["event_family"] == "network_suricata" else HOST
        if domain != route:
            continue
        row.update(local_row=seq, generalized_family=projected.family, group=projected.group, history=status,
                   processing_ms=extract_ms, inference_ms=None)
        reason = projected.reason
        eligible = bool(projected.event and projected.event.route == route and values is not None
                        and (candidate == "context" or status == "warm") and projected.group is not None)
        row["shape_eligible"] = eligible
        if status == "duplicate":
            reason = "duplicate_input"
        elif not reason and not eligible:
            reason = "history_" + status
        if reason is None:
            if loaded is None:
                reason = "no_trained_bundle"
            elif projected.group not in loaded[3]:
                reason = "group_outside_fit_calibration_support"
        if reason is None:
            model, meta, _, _ = loaded
            start = perf_counter_ns()
            row = prioritize(row, (values, status == "warm", None), model, hybrid)
            row["out_of_reference_features"] = estimate_features(model, meta, values)
            elapsed = (perf_counter_ns() - start) / 1e6
            row["inference_ms"] = elapsed
            row["processing_ms"] += elapsed
        else:
            row.update(reason=reason, score_status="insufficient_evidence" if projected.event else "out_of_scope")
            prioritize(row, None, None, hybrid)
        result.append(row)
    return result


def local_summary(rows):
    scored = [row for row in rows if row["raw_anomaly_score"] is not None]
    outside = [row for row in scored if row.get("out_of_reference_features")]
    return {"rows": len(rows), "shape_eligible": sum(row.get("shape_eligible", False) for row in rows),
            "ml_scored": len(scored), "hybrid_scored": sum(row["hybrid_priority_score"] is not None for row in rows),
            "coverage": len(scored) / len(rows) if rows else None,
            "abstentions": dict(Counter(row["reason"] for row in rows if row["raw_anomaly_score"] is None)),
            "score_distribution": score_profile([row["raw_anomaly_score"] for row in scored],
                                                [row["normalized_anomaly_score"] for row in scored]),
            "outside_reference_rows": len(outside) if scored else None,
            "outside_reference_rate": len(outside) / len(scored) if scored else None,
            "outside_reference_features": dict(Counter(name for row in outside for name in row["out_of_reference_features"])),
            "latency_processing_ms": distribution([row["processing_ms"] for row in rows]),
            "latency_inference_ms": distribution([row["inference_ms"] for row in scored if row.get("inference_ms") is not None])}


def split_summary(rows, field):
    groups = defaultdict(list)
    for row in rows:
        groups[row.get(field) or "unmapped"].append(row)
    return {name: local_summary(records) for name, records in sorted(groups.items())}


def compare(left, right, fields=("normalized_anomaly_score",)):
    lmap, rmap = ({row["local_row"]: row for row in source if row["raw_anomaly_score"] is not None} for source in (left, right))
    cohort = sorted(lmap.keys() & rmap.keys())
    comparisons = {}
    for field in fields:
        paired = [key for key in cohort if lmap[key][field] is not None and rmap[key][field] is not None]
        a, b = ([source[key][field] for key in paired] for source in (lmap, rmap))
        corr = float(spearmanr(a, b).statistic) if len(set(a)) > 1 and len(set(b)) > 1 else None
        first, second = (set(sorted(paired, key=lambda key: (-source[key][field], key))[:20]) for source in (lmap, rmap))
        comparisons[field] = {"spearman": corr, "top20_overlap": len(first & second) if paired else None}
    return {"same_ml_scored_rows": len(cohort), "comparisons": comparisons}


def assess(route, training, rows, calibration, protocol, frozen_outside):
    if training["status"] == "blocked_before_fit":
        return {"shadow_groups": [], "reasons": training["blockers"]}
    gate = protocol["experimental_shadow_gate"]
    by_group = split_summary(rows, "group")
    ref = calibration["by_group"]
    medians = {group: metrics["scores"]["ecdf"]["median"] for group, metrics in ref.items() if metrics["scored"]}
    spread = max(medians.values()) - min(medians.values()) if len(medians) >= 2 else None
    global_reasons = list(training["blockers"])
    if spread is None or spread > gate["maximum_reference_group_ecdf_median_spread"]:
        global_reasons.append("reference_group_ecdf_separation_or_unmeasurable")
    eligible, declines = [], {}
    for group, median in medians.items():
        profile = by_group.get(group, {})
        reasons = []
        if profile.get("ml_scored", 0) < gate["minimum_local_group_witnesses"]:
            reasons.append("insufficient_local_model_scored_witnesses")
        else:
            ecdf = profile["score_distribution"]
            if profile["outside_reference_rate"] > gate["maximum_local_out_of_reference_fraction"]:
                reasons.append("local_outside_reference_exceeds_gate")
            if ecdf["ecdf_gte_0_99_rate"] > gate["maximum_local_saturation_fraction"]:
                reasons.append("local_ecdf_saturated")
            if abs(ecdf["ecdf"]["median"] - median) > gate["maximum_local_to_reference_group_median_gap"]:
                reasons.append("local_reference_ecdf_shift")
            if route == NETWORK and group == "tcp":
                paired = [row for row in rows if row["group"] == "tcp" and row["raw_anomaly_score"] is not None
                          and row["local_row"] in frozen_outside]
                if not paired or (sum(frozen_outside[row["local_row"]] - bool(row["out_of_reference_features"]) for row in paired)
                                  / len(paired)) < gate["minimum_network_common_tcp_shift_reduction"]:
                    reasons.append("tcp_improvement_vs_frozen_on_common_rows_not_established")
        if reasons:
            declines[group] = reasons
        elif not global_reasons:
            eligible.append(group)
    return {"shadow_groups": eligible, "reasons": global_reasons, "declined_groups": declines,
            "calibration_group_medians": medians, "calibration_median_spread": spread}


def select_default(route, bundles, evaluation):
    # Only candidates with score transfer evidence can be selected automatically.
    eligible = [name for name, doc in evaluation.items() if doc["shadow_admission"]["shadow_groups"]]
    if not eligible:
        return None
    return max(eligible, key=lambda name: (
        sum(evaluation[name]["local_by_group"][group]["ml_scored"]
            for group in evaluation[name]["shadow_admission"]["shadow_groups"]),
        -sum(evaluation[name]["local_by_group"][group]["outside_reference_rate"]
             for group in evaluation[name]["shadow_admission"]["shadow_groups"]),
        bundles[name][0].candidate == "context",
    ))


def frozen_reference_shift(rows, records):
    manifest = load(BASELINE / "prepared/reference_manifest.json")
    groups = manifest["domains"][FROZEN_TCP]["reference"]
    ranges = np.asarray(ranges_for(*(groups[role]["features"]["context"]["ranges"] for role in ("fit", "calibration"))))
    lo, hi = ranges.T
    shift = {}
    for row, record in zip(rows, records):
        if row["raw_anomaly_score"] is not None:
            observed = matrix([vector(record[2][2], FROZEN_TCP, "context")])[0]
            shift[row["local_row"]] = bool(((observed < lo) | (observed > hi)).any())
    return shift


def ranks(rows):
    common = [row for row in rows if row["raw_anomaly_score"] is not None and row["hybrid_priority_score"] is not None]
    fields = {"severity": "wazuh_level", "anomaly": "normalized_anomaly_score", "hybrid": "hybrid_priority_score"}
    order = {name: [row["local_row"] for row in sorted(common, key=lambda row: (-row[field], row["local_row"]))]
             for name, field in fields.items()}
    changes = {}
    for name in ("anomaly", "hybrid"):
        compared = order[name]
        positions = {key: i for i, key in enumerate(compared)}
        x, y = list(range(len(compared))), [positions[row_id] for row_id in order["severity"]]
        changes[name] = {"spearman_vs_severity": float(spearmanr(x, y).statistic) if len(x) > 1 else None,
                         "top20_overlap_with_severity": len(set(order["severity"][:20]) & set(compared[:20]))}
    return {"common_hybrid_scored_rows": len(common), "against_severity_only": changes,
            "analyst_labels": "unavailable", "top20_same_cohort": {name: rows[:20] for name, rows in order.items()}}


def replay_unified(records, registry, config):
    out = []
    # Reuse the same projections but restore scorer type and binding from the registry.
    obs = GeneralizedObservation("unified", config["hybrid"], registry)
    for seq, line, prior, projected, values, status, extract_ms in records:
        start = perf_counter_ns()
        before = len(obs.inference_ms)
        scored = obs.score_projected(prior, projected, values, status)
        elapsed = (perf_counter_ns() - start) / 1e6
        inference = obs.inference_ms[-1] if len(obs.inference_ms) > before else None
        out.append(scored | {"local_row": seq, "original_line": line, "processing_ms": extract_ms + elapsed,
                             "inference_ms": inference})
    return out


def rehearse(output, inputs, registry, config):
    work = output / "shadow"
    work.mkdir()
    targets = [name for name in inputs if name.startswith(("R102_scan_20261119T030144Z", "R202_brute", "BEN-NATIVE"))]
    chunks = []
    for name in targets:
        entry = inputs[name]
        file = Path(entry["path"])
        require(digest(file) == entry["sha256"], "shadow capture changed")
        chunks.append(file.read_bytes())
    require(len(chunks) == 3 and all(chunk.endswith(b"\n") for chunk in chunks), "missing mixed shadow capture")
    contents = b"".join(chunks)
    fixture = work / "mixed-manager.jsonl"
    line1 = contents.index(b"\n") + 1
    fixture.write_bytes(contents[:line1 + 1])

    def poll():
        obs = GeneralizedObservation("generalized-rehearsal", config["hybrid"], registry)
        return shadow.poll(fixture, work, "generalized-rehearsal", None, config, processor=obs,
                           bundle_fingerprint=registry.binding(), limit=29)

    require(poll()["consumed"] == 1 and poll()["consumed"] == 0, "partial input was not held")
    with fixture.open("ab") as stream:
        stream.write(contents[line1 + 1:])
    batches = 1
    while poll()["consumed"]:
        batches += 1
    journal = work / "rank-input.jsonl"
    rows = [row for _, row in json_rows(journal)]
    continuous = GeneralizedObservation("generalized-rehearsal", config["hybrid"], registry)
    require(rows == [continuous.process(record) for _, record in json_rows(fixture)],
            "checkpoint resume changed generalized inference")
    verify_hybrid(rows, config["hybrid"])
    queue = shadow.queue(journal, "hybrid_priority_score", len(rows))
    require(len(queue) == len(rows), "generalized shadow queue dropped rows")
    write_json(work / "queue.json", queue)
    fixture.write_bytes(contents[:line1])
    try:
        poll()
    except ValueError as exc:
        require("truncated or changed" in str(exc), str(exc))
    else:
        raise ValueError("checkpoint accepted a truncated source")
    fixture.write_bytes(contents)
    require(poll()["consumed"] == 0, "source recovery added duplicate output")
    return {"rows": len(rows), "resumed_batches": batches, "partial_line_held": True, "resumed_matches_continuous": True,
            "source_truncation_detected": True, "hybrid_verified": True, "all_rows_in_queue": True,
            "statuses": dict(Counter(row["score_status"] for row in rows)),
            "families": dict(Counter(row["event_family"] for row in rows)),
            "protected_lane_count": sum(row["queue_lane"] == "wazuh_high_severity" for row in queue)}


def csv_metrics(output, rows, evaluation):
    with (output / "replay_metrics.csv").open("x", newline="", encoding="utf-8") as file:
        fields = ["candidate", "row", "family", "group", "history", "reason", "level", "raw", "ecdf", "hybrid", "processing_ms"]
        writer = csv.writer(file)
        writer.writerow(fields)
        for name, group in rows.items():
            for row in group:
                writer.writerow([name, row["local_row"], row.get("generalized_family", row["event_family"]),
                                 row.get("group", row["event_type"]), row.get("history", row.get("history_status")), row["reason"],
                                 row["wazuh_level"], row["raw_anomaly_score"], row["normalized_anomaly_score"],
                                 row["hybrid_priority_score"], row["processing_ms"]])
    with (output / "public_group_score_metrics.csv").open("x", newline="", encoding="utf-8") as file:
        writer = csv.writer(file)
        writer.writerow(["candidate", "partition", "group", "scored", "raw_p50", "ecdf_p50", "saturation_0_99"])
        for name, row in evaluation.items():
            for role, profile in row["public"].items():
                for group, metrics in profile["by_group"].items():
                    scores = metrics["scores"]
                    writer.writerow([name, role, group, metrics["scored"], (scores["raw"] or {}).get("median"),
                                     (scores["ecdf"] or {}).get("median"), scores["ecdf_gte_0_99_rate"]])


def train(output, protocol_path):
    start = perf_counter()
    manifest, frozen, roles = read_assets(output, protocol_path)
    protocol, config = load(protocol_path), read_config(DEFAULT_CONFIG)
    hybrid = config["hybrid"]
    baseline_registry = load_registry(BASELINE / "models", "context", hybrid, trust=True)
    selections, evidence = {}, {}
    for route, names in NAMES.items():
        for candidate, name in names.items():
            selections[name], evidence[name] = supported_rows(roles, route, candidate, protocol)
    local = frozen["local"]
    strategy = {"A_public_only": {"status": "evaluated_by_candidate"},
                "B_public_plus_local_calibration": {"status": "blocked", "eligible_local_rows": local["independent_local_reference_rows"],
                                                   "reason": "no_independent_local_calibration_reference"},
                "C_public_plus_local_training": {"status": "blocked", "eligible_local_rows": local["independent_local_reference_rows"],
                                                "reason": "no_proven_local_training_reference_outside_evaluation_lineage"}}
    original, baseline, records, capture_order = local_inputs(frozen, config, baseline_registry)
    local_event_keys = {token(repr((projected.event.observer, projected.event.identity)))
                        for _, _, _, projected, _, _, _ in records if projected.event and projected.event.identity}
    require(not any(row["event_key"] in local_event_keys for role in ("fit", "calibration") for row in roles[role]),
            "sampled public event identity overlaps frozen evaluation")
    write_json(output / "training_support.json", {"protocol": protocol, "strategies": strategy,
                                                 "candidate_gates": evidence, "event_keys_disjoint_across_public_roles": True,
                                                 "evaluation_local_vs_public_sha256_disjoint": True,
                                                 "evaluation_vs_sampled_training_event_keys_disjoint": True,
                                                 "public_source_guard_group_counts": {bed: item["group_counts"]
                                                                                       for bed, item in manifest["public"].items()}})
    shift = frozen_reference_shift(baseline, records)
    trained, evaluation, predictions = {}, {}, {}
    for route, names in NAMES.items():
        for candidate, name in names.items():
            picked = selections[name]
            loaded, status = fit_candidate(output, route, candidate, picked, evidence[name], config, protocol, manifest)
            if loaded:
                trained[name] = loaded
            rows = local_candidate(route, candidate, loaded, records, hybrid)
            predictions[name] = rows
            public = {role: profile_public(loaded, candidate, data) for role, data in picked.items()}
            fox = roles["retrospective"]
            public.update({"fox_" + group: profile_public(loaded, candidate, [x for x in fox if x["timing"] == group])
                           for group in ("guarded_unlabeled", "guard_excluded", "known_lds_label")})
            evaluation[name] = {"training": status, "public": public, "local": local_summary(rows),
                                "local_by_group": split_summary(rows, "group"),
                                "local_by_family": split_summary(rows, "generalized_family"),
                                "local_by_history": split_summary(rows, "history"),
                                "same_cohort_ranking": ranks(rows),
                                "shadow_admission": assess(route, status, rows, public["calibration"], protocol, shift)}
            write_rows(output / f"local_{name}.jsonl", rows)
            print(name, status["status"], status["blockers"], "local scored", evaluation[name]["local"]["ml_scored"],
                  "shadow", evaluation[name]["shadow_admission"]["shadow_groups"], flush=True)
    selected, model_index = {}, {}
    for route, mapping in NAMES.items():
        choice = select_default(route, trained, {name: evaluation[name] for name in mapping.values()})
        if choice:
            selected[route] = trained[choice][0].candidate
        model_index[route] = {}
        for candidate, name in mapping.items():
            item = evaluation[name]["training"]
            if name in trained:
                model_index[route][candidate] = {"sha256": item["sha256"], "ecdf_admitted": item["calibration_admitted"],
                                                "shadow_groups": evaluation[name]["shadow_admission"]["shadow_groups"]}
    write_json(output / "registry.json", {
        "schema": SHADOW_SCHEMA, "selected": selected, "models": model_index,
        "frozen_tcp": {"registry": os.path.relpath(BASELINE / "models/registry.json", output),
                       "sha256": digest(BASELINE / "models/registry.json")},
        "contract_sha256": manifest["contract_sha256"], "dataset_sha256": digest(output / "dataset_manifest.json"),
        "support_sha256": digest(output / "training_support.json"),
        "selection_semantics": "automatic default requires ECDF gate and per-group transfer checks",
    })
    registry = load_registry(output, "context", hybrid, trust=True)
    mixed = replay_unified(records, registry, config)
    write_rows(output / "local_frozen_baseline.jsonl", baseline)
    write_rows(output / "local_unified.jsonl", mixed)
    # Verify even if an eligible future generalized model changes the operational decision for TCP.
    frozen_path = Registry(registry.frozen_tcp, {key: item for key, item in registry.selected.items() if key != NETWORK},
                           registry.fingerprint)
    frozen_test = mixed if NETWORK not in registry.selected else replay_unified(records, frozen_path, config)
    regression = network_regression(original, baseline, frozen_test)
    verify_hybrid(mixed, hybrid)
    ranking, queue = ranked_comparison(output / "local_unified.jsonl", output / "local_frozen_baseline.jsonl", mixed)
    write_json(output / "unified_ranked_queue.json", queue)
    comparators = {f"{a}_vs_{b}": compare(predictions[a], predictions[b]) for a, b in (
        ("H-G1", "H-G2"), ("H-G1", "H-G3"), ("H-G2", "H-G3"), ("N-G1", "N-G2"))}
    comparators.update({name + "_vs_frozen_TCP": compare(predictions[name], baseline, (
        "raw_anomaly_score", "normalized_anomaly_score", "hybrid_priority_score")) for name in ("N-G1", "N-G2")})
    for name in ("N-G1", "N-G2"):
        paired = [row for row in predictions[name] if row["raw_anomaly_score"] is not None and row["local_row"] in shift]
        comparators[name + "_vs_frozen_TCP"]["out_of_reference_on_common_alerts"] = {
            "generalized": sum(bool(row["out_of_reference_features"]) for row in paired),
            "frozen": sum(shift[row["local_row"]] for row in paired), "rows": len(paired),
        }
    cohort_names = ("native", "network", "overall")
    is_network = [row["event_family"] == "network_suricata" for row in baseline]
    coverage = {name: {label: local_summary([row for row, net in zip(rows, is_network)
                                                if name == "overall" or net == (name == "network")])
                       for label, rows in (("frozen", baseline), ("unified", mixed))}
                for name in cohort_names}
    write_json(output / "coverage_comparison.json", {"summary": coverage, "ranking": ranking,
                                                     "unified_same_cohort_ranking": ranks(mixed),
                                                     "frozen_network_regression": regression})
    write_json(output / "quality_evaluation.json", {
        "candidates": evaluation, "same_scored_cohort_comparisons": comparators, "selected": selected,
        "ranking_quality": "analyst truth unavailable; score distributions and rank changes are descriptive",
        "frozen_legacy_host_access": {"scored_local": 0, "H1_fit_calibration": [124, 14], "H2_fit_calibration": [92, 2]},
        "cross_domain_ecdf": "separate relative references, with no validated cross-domain risk equivalence",
        "resource": {"training_evaluation_wall_seconds": perf_counter() - start, "peak_rss_kib": getrusage(RUSAGE_SELF).ru_maxrss,
                     "preparation": manifest["resource"], "estimator_parallel_workers": config["estimator"]["n_jobs"]},
    })
    csv_metrics(output, predictions | {"frozen": baseline, "unified": mixed}, evaluation)
    check = rehearse(output, frozen["local"]["evaluation_captures"], registry, config)
    require(all(digest(Path(item["path"])) == item["sha256"] for item in frozen["local"]["evaluation_captures"].values()),
            "pinned evaluation source changed")
    write_json(output / "integration_verification.json", {
        "loaded_generalized_routes": sorted(registry.selected), "frozen_network_regression": regression,
        "shadow": check, "verified_evaluation_hashes": len(capture_order), "protected_count": ranking["protected_count"],
        "retained_alerts": ranking["queue_rows"], "hybrid_recomputed_rows": len(mixed),
        "reloaded_and_independently_recomputed_ecdf": sorted(trained),
        "public_sample_roles_disjoint": True, "public_sample_vs_evaluation_event_keys_disjoint": True,
        "local_fit_rows": 0, "local_calibration_rows": 0,
    })


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--output", type=Path, required=True)
    parser.add_argument("--protocol", type=Path, default=PROTOCOL)
    args = parser.parse_args()
    train(args.output, args.protocol)
