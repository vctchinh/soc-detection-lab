"""Train, evaluate and rehearse General Native against the frozen Wazuh Network model."""
import argparse
from collections import Counter, defaultdict
import json
from math import isfinite
from pathlib import Path
import os
from time import perf_counter_ns

import numpy as np
from scipy.stats import spearmanr

from alert_experiment import captures, json_rows
from native_reference import BASELINE, PROTOCOL, QUALITY, ROLES, load, verify_sums
from siem_priority import shadow
from siem_priority.alert_behavior import AUTH, NETWORK, PRIVILEGE
from siem_priority.alert_shadow import CANDIDATES, UNIFIED, ExperimentalObservation, UnifiedRegistry, load_registry
from siem_priority.behavior import columns, vector
from siem_priority.collection import digest, write_json
from siem_priority.domain_forest import load_scorer, save_model, verify
from siem_priority.if_cli import DEFAULT_CONFIG
from siem_priority.native_behavior import CONTRACT_VERSION, NATIVE, NATIVE_CLOCK, contract_document
from siem_priority.reference import read_config

NAMES = dict(zip(CANDIDATES, ("H1", "H2")))
REFERENCE = "held-out guarded-unlabeled host-alert reference percentile"
REGRESSION_FIELDS = ("raw_anomaly_score", "normalized_anomaly_score", "hybrid_priority_score", "severity_score",
                     "model_version", "score_status", "reason", "wazuh_level", "scoring_provenance")
TAIL = 0.99


def require(condition, message):
    if not condition:
        raise ValueError(message)


def distribution(values):
    if not values:
        return None
    low, median, p95, high = map(float, np.percentile(values, [0, 50, 95, 100]))
    return {"min": low, "median": median, "p95": p95, "max": high, "distinct": len(set(values))}


def score_profile(raw, calibrated):
    n = len(calibrated)
    return {"raw": distribution(raw), "ecdf": distribution(calibrated),
            "ecdf_equal_0": sum(value == 0 for value in calibrated),
            "ecdf_equal_1": sum(value == 1 for value in calibrated),
            "ecdf_gte_0_99": sum(value >= TAIL for value in calibrated),
            "ecdf_gte_0_99_rate": sum(value >= TAIL for value in calibrated) / n if n else None}


def group(row):
    return f"{row['family']}/{row['subtype']}"


def feature_stats(rows, names):
    if not rows:
        return {"rows": 0, "ranges": None, "variable_columns": [], "distinct_vectors": 0, "missingness_rates": {}}
    array = np.asarray(rows, dtype=np.float32)
    require(np.isfinite(array).all(), "nonfinite native feature vector")
    ranges = np.column_stack((array.min(axis=0), array.max(axis=0)))
    return {"rows": len(rows), "ranges": ranges.tolist(),
            "variable_columns": [name for name, (lo, hi) in zip(names, ranges) if lo < hi],
            "distinct_vectors": len(np.unique(array, axis=0)),
            "missingness_rates": {name: float(array[:, index].mean()) for index, name in enumerate(names)
                                  if name.endswith(("_missing", "_invalid", "_not_applicable"))}}


def ranges_for(fit, calibration):
    if fit is None or calibration is None:
        return None
    return [[min(a[0], b[0]), max(a[1], b[1])] for a, b in zip(fit, calibration)]


def outside_reference(vectors, ranges, names):
    if not vectors or ranges is None:
        return {"rows_examined": 0, "rows_outside": None, "row_fraction": None, "feature_counts": {}}
    array = np.asarray(vectors, dtype=np.float32)
    lo, hi = np.asarray(ranges).T
    outside = (array < lo) | (array > hi)
    count = int(outside.any(axis=1).sum())
    return {"rows_examined": len(array), "rows_outside": count, "row_fraction": count / len(array),
            "feature_counts": {name: int(n) for name, n in zip(names, outside.sum(axis=0)) if n}}


def read_prepared(output):
    manifest = load(output / "prepared_native_manifest.json")
    require(digest(PROTOCOL) == manifest["protocol_sha256"], "native protocol changed after preparation")
    require(digest(output / "native_feature_contract.json") == manifest["contract_sha256"], "native feature contract checksum mismatch")
    require(load(output / "native_feature_contract.json") == contract_document(), "native feature contract differs from runtime")
    parts = {role: [] for role in ROLES}
    for role in ROLES:
        for bed in manifest["partitions"][role]:
            info = manifest["testbeds"][bed]
            file = output / info["features_file"]
            require(info["role"] == role and digest(file) == info["features_sha256"],
                    f"native feature partition checksum mismatch: {bed}")
            rows = [dict(row, testbed=bed) for _, row in json_rows(file)]
            require(role == "retrospective" or all(row["timing"] == "guarded_unlabeled" for row in rows),
                    f"reference partition contains excluded rows: {bed}")
            parts[role].extend(rows)
    return parts, manifest


def public_support(candidate, partitions, protocol):
    limits = protocol["experimental_gate"]
    names = columns(NATIVE, candidate)
    roles = ("fit", "calibration")
    shape_rows = {role: [row for row in partitions[role] if row[candidate] is not None and row["family"] in protocol["pool"]]
                  for role in roles}
    family = {role: Counter(row["family"] for row in shape_rows[role]) for role in roles}
    subtypes = {role: Counter(group(row) for row in shape_rows[role]) for role in roles}
    families = [name for name in protocol["pool"] if all(family[role][name] >= limits["family_rows_per_role"] for role in roles)]
    groups = sorted(key for key in subtypes["fit"].keys() & subtypes["calibration"].keys() if key.split("/")[0] in families)
    admitted = {role: [row for row in shape_rows[role] if group(row) in groups] for role in roles}
    breakdown = {}
    for role in roles:
        rows = admitted[role]
        features = feature_stats([row[candidate] for row in rows], names)
        pool = feature_stats([row[candidate] for row in shape_rows[role]], names)
        context = feature_stats([row["context"] for row in rows], columns(NATIVE, "context"))
        hours = Counter((row["testbed"], row["hour_bin"]) for row in rows)
        breakdown[role] = {
            "guarded_shape_rows_before_admission": len(shape_rows[role]), "pooled_features_before_admission": pool,
            "family_counts_before_admission": dict(family[role]), "subtype_counts_before_admission": dict(subtypes[role]),
            "family_counts_admitted": dict(Counter(row["family"] for row in rows)),
            "subtype_counts_admitted": dict(Counter(group(row) for row in rows)),
            "features_admitted": features, "distinct_context_vectors_admitted": context["distinct_vectors"],
            "variable_context_columns_admitted": context["variable_columns"],
            "variable_history_columns_admitted": sorted(set(features["variable_columns"]) - set(columns(NATIVE, "context"))),
            "admitted_observers": len({row["observer_key"] for row in rows if row["observer_key"]}),
            "admitted_acquisitions": dict(Counter(row["testbed"] for row in rows)),
            "admitted_hour_bins": len(hours),
            "admitted_hour_bins_meeting_minimum": sum(n >= limits["minimum_rows_per_hour_bin"] for n in hours.values()),
            "reference_lineage": dict(Counter(row["lineage"] for row in rows)),
        }
    checks = {
        "supported_family_and_subtype": bool(groups),
        "pooled_rows_per_role": all(len(admitted[role]) >= limits["rows_per_role"] for role in roles),
        "fit_acquisitions": len(breakdown["fit"]["admitted_acquisitions"]) >= limits["minimum_fit_acquisitions"],
        "calibration_acquisitions": len(breakdown["calibration"]["admitted_acquisitions"]) >= limits["minimum_calibration_acquisitions"],
        "observers_per_role": all(breakdown[role]["admitted_observers"] >= limits["minimum_observers"] for role in roles),
        "qualified_hour_bins_per_role": all(breakdown[role]["admitted_hour_bins_meeting_minimum"] >= limits["minimum_hour_bins"] for role in roles),
        "distinct_context_in_fit": breakdown["fit"]["distinct_context_vectors_admitted"] >= limits["minimum_distinct_context_vectors"],
        "variable_context_in_fit": len(breakdown["fit"]["variable_context_columns_admitted"]) >= limits["minimum_variable_context_columns"],
    }
    if candidate == "context_history":
        checks["additional_variable_history_in_fit"] = len(breakdown["fit"]["variable_history_columns_admitted"]) >= limits["minimum_additional_history_columns"]
    return admitted, {"roles": breakdown, "supported_groups": groups, "supported_families": families,
                      "checks": checks, "blockers": [name for name, passed in checks.items() if not passed]}


def train_candidate(output, candidate, admitted, support, config, protocol):
    if support["blockers"]:
        return None, {"status": "blocked_before_fit", "blockers": support["blockers"]}
    path = output / NATIVE / candidate
    fit, calibration = admitted["fit"], admitted["calibration"]
    meta = {
        "version": protocol["version"] + "-" + NAMES[candidate],
        "native_contract": CONTRACT_VERSION, "observation_semantics": "wazuh-alert-only",
        "scope": "experimental-wazuh-shadow", "clock_policy": NATIVE_CLOCK,
        "fit_testbed": sorted({row["testbed"] for row in fit}),
        "calibration_testbed": sorted({row["testbed"] for row in calibration}),
        "reference_sha256": digest(output / "native_training_support.json"),
        "contract_sha256": digest(output / "native_feature_contract.json"),
        "calibration_semantics": REFERENCE, "preprocessing": load(output / "native_feature_contract.json")["preprocessing"],
        "supported_groups": support["supported_groups"], "supported_families": support["supported_families"],
        "reference_ranges": ranges_for(*(support["roles"][role]["features_admitted"]["ranges"] for role in admitted)),
        "inference_eligibility": "warm history only" if candidate == "context_history" else "context independent of history",
    }
    save_model(path, NATIVE, candidate, config, [row[candidate] for row in fit],
               [row[candidate] for row in calibration], meta)
    scorer, loaded = load_scorer(path, trust=True)
    _, second = verify(path)
    largest = max(Counter(second).values()) / len(second)
    gate = protocol["calibration_gate"]
    blockers = []
    if len(set(second)) < gate["minimum_distinct_raw_scores"]:
        blockers.append("insufficient_distinct_calibration_scores")
    if largest > gate["maximum_tie_fraction"]:
        blockers.append("excessive_calibration_ties")
    fingerprint = digest(path / "sha256.json")
    return (scorer, loaded, fingerprint), {"status": "trained_experimental", "blockers": blockers,
                                          "sha256": fingerprint, "calibration_raw": distribution(second),
                                          "largest_calibration_tie_fraction": largest}


def score_public(model, rows, candidate, groups, diagnostic_ranges):
    eligible = [row for row in rows if row[candidate] is not None]
    subset = [row for row in eligible if group(row) in groups]
    scores = model.score_rows([row[candidate] for row in subset]) if model and subset else []
    by_family = {}
    for family in sorted({row["family"] for row in eligible}):
        data = [score for row, score in zip(subset, scores) if row["family"] == family]
        by_family[family] = {"eligible_shape": sum(row["family"] == family for row in eligible), "scored": len(data),
                             "scores": score_profile([raw for raw, _ in data], [ecdf for _, ecdf in data])}
    raw, ecdf = map(list, zip(*scores)) if scores else ([], [])
    return {"total": len(rows), "eligible_shape": len(eligible), "scored": len(scores),
            "scores": score_profile(raw, ecdf), "by_family": by_family,
            "diagnostic_outside_pooled_reference": outside_reference(
                [row[candidate] for row in eligible], diagnostic_ranges, columns(NATIVE, candidate))}


def capture_paths(args):
    baseline = load(BASELINE / "evaluation/coverage_report.json")["captures"]
    paths = captures(args.raw, args.evidence, args.fresh)
    found = {path.parent.name: digest(path) for path in paths}
    require(len(found) == len(paths) and found == {name: info["sha256"] for name, info in baseline.items()},
            "local replay inputs differ from the pinned 955-alert checkpoint")
    return paths, found


def replay(paths, registry, hybrid, *, native_candidate=None):
    rows, features = [], {}
    for source in paths:
        obs = ExperimentalObservation(source.parent.name, hybrid, registry)
        for line, record in json_rows(source):
            start = perf_counter_ns()
            row, event, values, history, subgroup = obs.features(record)
            native = bool(event and event.route == NATIVE)
            eligible = values is not None and (not native or native_candidate != "context_history" or history == "warm")
            inference_start = len(obs.inference_ms)
            if native and values is not None and not eligible and NATIVE not in registry:
                row.update(score_status="insufficient_evidence", triage_route="request_evidence", reason="native_" + history)
                result = obs.score_row(row, event, None, history, subgroup)
            else:
                result = obs.score_row(row, event, values, history, subgroup)
            elapsed = (perf_counter_ns() - start) / 1e6
            latency = obs.inference_ms[-1] if len(obs.inference_ms) > inference_start else None
            if native and native_candidate and eligible:
                features[(source.parent.name, line)] = vector(values, NATIVE, native_candidate)
            rows.append(result | {"local_row": len(rows) + 1, "original_line": line,
                                  "processing_ms": elapsed, "inference_ms": latency,
                                  "candidate_eligible": eligible, "native_subgroup": subgroup if native else None})
    return rows, features


def native_rows(rows):
    return [row for row in rows if row["event_family"] != "network_suricata"]


def summary(rows, reference=None, names=(), diagnostic_vectors=None, support_groups=()):
    scored = [row for row in rows if row["score_status"] == "scored"]
    eligible = [row for row in rows if row["candidate_eligible"]]
    selected = [diagnostic_vectors[(row["partition"], row["original_line"])] for row in eligible
                if diagnostic_vectors is not None and (row["partition"], row["original_line"]) in diagnostic_vectors]
    counts = Counter(row["reason"] for row in rows if row["score_status"] != "scored")
    anomaly = score_profile([row["raw_anomaly_score"] for row in scored], [row["normalized_anomaly_score"] for row in scored])
    return {"total": len(rows), "eligible": len(eligible), "eligible_in_supported_groups": sum(
                (row["native_subgroup"] in support_groups or row["route"] == NETWORK and row["reason"] not in
                 ("group_outside_fit_calibration_support", "unsupported_schema_or_entity"))
                for row in eligible),
            "ml_scored": len(scored), "abstained": len(rows) - len(scored),
            "hybrid_scored": sum(row["hybrid_priority_score"] is not None for row in rows),
            "coverage": len(scored) / len(rows) if rows else None, "anomaly": anomaly, "abstain_reasons": dict(counts),
            "out_of_reference_scored_rate": (sum(bool(row["out_of_reference_features"]) for row in scored) / len(scored)
                                             if scored and all("out_of_reference_features" in row for row in scored) else None),
            "diagnostic_outside_pooled_reference": outside_reference(selected, reference, names),
            "missingness": feature_stats(selected, names)["missingness_rates"] if diagnostic_vectors is not None else None,
            "history_statuses": dict(Counter(row.get("history_status", "unavailable") for row in rows)),
            "latency_processing_ms": distribution([row["processing_ms"] for row in rows]),
            "latency_inference_scored_ms": distribution([row["inference_ms"] for row in scored])}


def candidate_summary(candidate, rows, features, support):
    names = columns(NATIVE, candidate)
    diag = ranges_for(*(support["roles"][role]["pooled_features_before_admission"]["ranges"] for role in ("fit", "calibration")))
    args = (diag, names, features, support["supported_groups"])
    groups, cold = defaultdict(list), defaultdict(list)
    for row in rows:
        family = row["event_family"]
        groups[family].append(row)
        groups[family + "/" + (row["event_type"] or "unmapped")].append(row)
        cold[row.get("history_status", "unavailable")].append(row)
    return summary(rows, *args) | {"by_family_and_subtype": {key: summary(items, *args) for key, items in sorted(groups.items())},
                                  "by_history_status": {key: summary(items, *args) for key, items in sorted(cold.items())}}


def compare_candidates(rows_by_candidate):
    maps = [{row["local_row"]: row for row in rows if row["candidate_eligible"]} for rows in rows_by_candidate]
    common = sorted(maps[0].keys() & maps[1].keys())
    scored = [key for key in common if all(rows[key]["score_status"] == "scored" for rows in maps)]
    a, b = ([rows[key] for key in scored] for rows in maps)
    profile = [summary(items) for items in (a, b)]
    x, y = [[row["normalized_anomaly_score"] for row in items] for items in (a, b)]
    corr = float(spearmanr(x, y).statistic) if len(set(x)) > 1 and len(set(y)) > 1 else None
    order = [set(sorted(scored, key=lambda key: -rows[key]["normalized_anomaly_score"])[:20]) for rows in maps]
    return {"common_shape_eligible": len(common), "common_ml_scored": len(scored),
            "ecdf_spearman": corr, "top20_overlap": len(order[0] & order[1]) if scored else None,
            "shared_cohort": {name: value for name, value in zip(NAMES.values(), profile)}}


def assess_shadow(local, calibration, training, protocol):
    blockers = list(training["blockers"])
    if training["status"] == "blocked_before_fit":
        return {"status": "blocked_before_fit", "blockers": blockers, "rare_family_bias": "not_estimable_without_model"}
    gate = protocol["shadow_gate"]
    family_profiles = {family: local["by_family_and_subtype"].get(family, {}) for family in calibration["by_family"]}
    medians = {family: profile["scores"]["ecdf"]["median"] for family, profile in calibration["by_family"].items()
               if profile["scores"]["ecdf"] is not None}
    needed = gate["minimum_local_family_witnesses"]
    gaps = {family: abs(local_family["anomaly"]["ecdf"]["median"] - medians[family])
            for family, local_family in family_profiles.items() if family in medians and local_family.get("ml_scored", 0) >= needed}
    local_out = local["out_of_reference_scored_rate"]
    saturation = local["anomaly"]["ecdf_gte_0_99_rate"]
    spread = max(medians.values()) - min(medians.values()) if len(medians) > 1 else None
    if len(gaps) < len(medians) or not medians:
        blockers.append("insufficient_local_scored_witnesses_in_calibrated_families")
    if len(medians) < 2:
        blockers.append("cross_family_behavior_not_established")
    if local_out is None or local_out > gate["maximum_out_of_reference_row_fraction"]:
        blockers.append("outside_reference_or_unmeasurable")
    if saturation is None or saturation > gate["maximum_saturation_fraction"]:
        blockers.append("local_ecdf_tail_saturation_or_unmeasurable")
    if any(gap > gate["maximum_calibration_to_local_family_median_gap"] for gap in gaps.values()):
        blockers.append("local_family_median_shift")
    if spread is not None and spread > gate["maximum_calibration_family_median_spread"]:
        blockers.append("calibration_family_score_separation")
    return {"status": "experimental_ready" if not blockers else "experimental_only", "blockers": blockers,
            "calibration_family_ecdf_medians": medians, "calibration_family_median_spread": spread,
            "calibration_to_local_family_median_gaps": gaps,
            "rare_family_bias": "assessed_descriptively_from_family_counts_medians_and_shift"}


def choose(evaluation, common, protocol):
    ready = [candidate for candidate in CANDIDATES if evaluation[NAMES[candidate]]["shadow_admission"]["status"] == "experimental_ready"]
    if len(ready) < 2:
        return (ready[0], "only_candidate_to_clear_shadow_gate") if ready else (None, "no_candidate_cleared_shadow_gate")
    gate = protocol["shadow_gate"]
    if common["common_ml_scored"] >= gate["minimum_shared_rows_for_history_preference"]:
        h1, h2 = (common["shared_cohort"][name] for name in ("H1", "H2"))
        if (h1["out_of_reference_scored_rate"] - h2["out_of_reference_scored_rate"] >= gate["minimum_history_shift_reduction"]
                and h2["anomaly"]["ecdf_gte_0_99_rate"] <= h1["anomaly"]["ecdf_gte_0_99_rate"]):
            return "context_history", "history_reduced_reference_shift_without_increasing_saturation_on_shared_cohort"
    return "context", "history_added_no_required_shift_reduction_on_shared_cohort"


def write_rows(path, rows):
    with path.open("x", encoding="utf-8") as stream:
        for row in rows:
            stream.write(json.dumps(row, separators=(",", ":"), allow_nan=False) + "\n")


def load_frozen_rows():
    return [row for _, row in json_rows(BASELINE / "evaluation/local_scored.context.jsonl")]


def network_regression(frozen, baseline, unified):
    identity_fields = ("partition", "original_line", "alert_ref")
    require(len(frozen) == len(baseline) == len(unified) == 955, "expected frozen 955-row replay")
    for triplet in zip(frozen, baseline, unified):
        require(all(len({row[field] for row in triplet}) == 1 for field in identity_fields),
                "local replay row order or source changed")
    rows = [(old, first, mixed) for old, first, mixed in zip(frozen, baseline, unified) if old["event_family"] == "network_suricata"]
    differences = Counter()
    for old, first, mixed in rows:
        for field in REGRESSION_FIELDS:
            if old[field] != first[field] or old[field] != mixed[field]:
                differences[field] += 1
    scored = sum(row["score_status"] == "scored" for row, _, _ in rows)
    require(len(rows) == 152 and scored == 141 and not differences, f"Network regression: {dict(differences)}")
    return {"suricata_rows": len(rows), "scored": scored, "fields_compared": list(REGRESSION_FIELDS),
            "differences": dict(differences), "identical_to_frozen_and_replayed_baseline": True}


def ranked_comparison(path, baseline_path, rows):
    k = 20
    old = shadow.queue(baseline_path, "hybrid_priority_score", k, include_abstained=True)
    new = shadow.queue(path, "hybrid_priority_score", k, include_abstained=True)
    full = shadow.queue(path, "hybrid_priority_score", len(rows), include_abstained=True)
    identity = lambda row: (row["partition"], row["original_line"])
    first, second = [[identity(row) for row in queue] for queue in (old, new)]
    protected = [row for row in full if row["queue_lane"] == "wazuh_high_severity"]
    protected_expected = sum(row["wazuh_level"] is not None and row["wazuh_level"] >= 12 for row in rows)
    require(len(full) == len(rows) and len(protected) == protected_expected
            and full[:protected_expected] == protected
            and all(a["wazuh_level"] >= b["wazuh_level"] for a, b in zip(protected, protected[1:])),
            "ranked queue lost alerts or violated protected severity")
    return {"top20_overlap": len(set(first) & set(second)), "top20_same_order": first == second,
            "protected_count": protected_expected, "queue_rows": len(full),
            "queue_lane_counts": dict(Counter(row["queue_lane"] for row in full)),
            "ranking_quality": "analyst ground truth unavailable"}, full


def verify_hybrid(rows, hybrid):
    for row in rows:
        level = row["wazuh_level"]
        severity = level / hybrid["max_wazuh_level"] if level is not None else None
        require(row["severity_score"] == severity, "original severity changed")
        raw, ecdf, priority = (row[key] for key in ("raw_anomaly_score", "normalized_anomaly_score", "hybrid_priority_score"))
        if row["score_status"] != "scored":
            require(raw is None and ecdf is None and priority is None and row["reason"] and row["alert_provenance"],
                    "abstention lost provenance or fabricated a score")
        else:
            require(isfinite(raw) and 0 <= ecdf <= 1, "invalid anomaly score")
            expected = 100 * (hybrid["anomaly_weight"] * ecdf + hybrid["severity_weight"] * severity) if severity is not None else None
            require(priority == expected, "hybrid priority formula mismatch")


def shadow_rehearsal(output, paths, actual, registry, config):
    domains, network_scores = defaultdict(Counter), Counter()
    for row in actual:
        domains[row["partition"]][row["event_family"] != "network_suricata"] += 1
        network_scores[row["partition"]] += row["event_family"] == "network_suricata" and row["score_status"] == "scored"
    mixed_source = max((path for path in paths if len(domains[path.parent.name]) == 2),
                       key=lambda path: (network_scores[path.parent.name], sum(domains[path.parent.name].values())))
    sources = [mixed_source]
    if not network_scores[mixed_source.parent.name]:
        sources.insert(0, max(paths, key=lambda path: network_scores[path.parent.name]))
    source_hashes = {source.parent.name: digest(source) for source in sources}
    parts = [source.read_bytes() for source in sources]
    require(all(part.endswith(b"\n") for part in parts), "rehearsal requires complete pinned lines")
    payload = b"".join(parts)
    partition = "general-native-shadow-rehearsal"
    work = output / "shadow"
    work.mkdir()
    fixture = work / "mixed-rehearsal.jsonl"
    split = payload.index(b"\n") + 1
    fixture.write_bytes(payload[:split + 1])
    binding = {"candidate": "context", "registry": {route: value[2] for route, value in registry.items()}}

    def poll():
        obs = ExperimentalObservation(partition, config["hybrid"], registry)
        return shadow.poll(fixture, work, partition, None, config, processor=obs, bundle_fingerprint=binding, limit=19)

    require(poll()["consumed"] == 1 and poll()["consumed"] == 0, "partial source line was committed")
    with fixture.open("ab") as stream:
        stream.write(payload[split + 1:])
    batches = 1
    while poll()["consumed"]:
        batches += 1
    journal = work / "rank-input.jsonl"
    rows = [row for _, row in json_rows(journal)]
    uninterrupted = ExperimentalObservation(partition, config["hybrid"], registry)
    require(rows == [uninterrupted.process(json.loads(line)) for line in payload.splitlines()],
            "resumed shadow and uninterrupted offline replay differ")
    verify_hybrid(rows, config["hybrid"])
    queue = shadow.queue(journal, "hybrid_priority_score", len(rows), include_abstained=True)
    require(len(queue) == len(rows), "shadow queue dropped a row")
    write_json(work / "ranked_queue.json", queue)
    # Checkpoint source integrity is exercised on the working copy.
    fixture.write_bytes(payload[:split])
    try:
        poll()
    except ValueError as exc:
        require("truncated or changed" in str(exc), str(exc))
    else:
        raise ValueError("shadow resume accepted a truncated input")
    fixture.write_bytes(payload)
    require(poll()["consumed"] == 0 and fixture.read_bytes() == payload
            and {source.parent.name: digest(source) for source in sources} == source_hashes, "source integrity recovery failed")
    scored_network = sum(row["score_status"] == "scored" for row in rows if row["event_family"] == "network_suricata")
    require(scored_network > 0 and len(native_rows(rows)) > 0, "shadow fixture requires Native rows and scored Suricata")
    return {"fixture_partition": partition, "captures_sha256": source_hashes,
            "fixture_sha256": digest(fixture), "batches_with_rows": batches,
            "partial_line_held_until_completion": True, "resume_matches_offline_replay": True,
            "truncation_detected": True, "original_capture_untouched": True,
            "rows": len(rows), "native_rows": len(native_rows(rows)), "suricata_rows": len(rows) - len(native_rows(rows)),
            "native_ml_scored": sum(row["score_status"] == "scored" for row in native_rows(rows)),
            "suricata_ml_scored": scored_network,
            "protected_rows": sum(row["queue_lane"] == "wazuh_high_severity" for row in queue),
            "outstanding_poll_rows": 0}


def support_document(prepared, candidates):
    old = load(QUALITY / "expanded_admission_gate.json")["gate"]
    return {
        "schema": "general-native-training-support-1", "protocol": load(PROTOCOL),
        "prepared_source_integrity": prepared,
        "old_exact_subtype_warm_sums": {route: {
            "subtypes": old[route]["groups"], "admitted_rows": old[route]["admitted_rows"],
        } for route in (AUTH, PRIVILEGE)},
        "applicable_pool": "explicit SSH, recognized local PAM login/session and sudo/su access records",
        "row_counts": "before admission means compatible guarded context rows, and warm subset for H2. Admitted counts apply family support and cross-role subtype presence before whole-candidate gates.",
        "partition_semantics": "separate ADS testbeds by role; fox historical retrospective; local capture hashes disjoint from ADS, descriptive transfer",
        "contamination": "ADS phase envelope plus 300s buffer, LDS attack-log span plus 300s and exact known LDS line labels where available; undocumented contamination remains possible",
        "candidates": candidates,
    }


def main(args):
    output = args.output
    partitions, prepared = read_prepared(output)
    paths, sources = capture_paths(args)
    require(set(sources.values()).isdisjoint(testbed["source_sha256"] for testbed in prepared["testbeds"].values()),
            "local replay accidentally overlaps the public source partitions")
    protocol = load(PROTOCOL)
    config = read_config(DEFAULT_CONFIG)
    hybrid = config["hybrid"]
    baseline_registry = load_registry(BASELINE / "models", "context", hybrid, trust=True)
    admitted, support = {}, {}
    for candidate in CANDIDATES:
        admitted[candidate], support[NAMES[candidate]] = public_support(candidate, partitions, protocol)
    write_json(output / "native_training_support.json", support_document(prepared, support))

    evaluation, coverage, rows_by_candidate, bundles = {}, {}, [], {}
    for candidate in CANDIDATES:
        name = NAMES[candidate]
        item = support[name]
        bundle, training = train_candidate(output, candidate, admitted[candidate], item, config, protocol)
        if bundle:
            bundles[candidate] = {"sha256": bundle[2], "calibration_admitted": not training["blockers"]}
        replay_registry = UnifiedRegistry()
        if bundle:
            replay_registry[NATIVE] = bundle
        rows, vectors = replay(paths, replay_registry, hybrid, native_candidate=candidate)
        rows = native_rows(rows)
        require(len(rows) == 803, "expected 803 Native alerts")
        rows_by_candidate.append(rows)
        local = candidate_summary(candidate, rows, vectors, item)
        coverage[name] = local
        write_rows(output / f"local_native_{name}.jsonl", rows)
        model = bundle[0] if bundle else None
        diagnostic_ranges = ranges_for(*(item["roles"][role]["pooled_features_before_admission"]["ranges"]
                                         for role in ("fit", "calibration")))
        public = {role: score_public(model, data, candidate, item["supported_groups"], diagnostic_ranges)
                  for role, data in admitted[candidate].items()}
        retrospective = {timing: score_public(model, [row for row in partitions["retrospective"] if row["timing"] == timing],
                                               candidate, item["supported_groups"], diagnostic_ranges)
                         for timing in ("guarded_unlabeled", "guard_excluded", "known_lds_label")}
        evaluation[name] = {"training": training, "public_reference": public, "fox_timing_groups": retrospective,
                            "shadow_admission": assess_shadow(local, public["calibration"], training, protocol)}
        print(name, training["status"], "local scored:", local["ml_scored"], flush=True)

    common = compare_candidates(rows_by_candidate)
    selected, selection_reason = choose(evaluation, common, protocol)
    write_json(output / "registry.json", {
        "schema": UNIFIED, "network": {"registry": os.path.relpath(BASELINE / "models/registry.json", output),
                                      "sha256": digest(BASELINE / "models/registry.json")},
        "host": {"selected": selected, "reason": selection_reason, "bundles": bundles,
                 "reference_sha256": digest(output / "native_training_support.json"),
                 "contract_sha256": digest(output / "native_feature_contract.json")},
    })

    registry = load_registry(output, "context", hybrid, trust=True)
    baseline, _ = replay(paths, baseline_registry, hybrid)
    mixed, _ = replay(paths, registry, hybrid, native_candidate=selected)
    baseline_path, unified_path = output / "local_baseline.jsonl", output / "local_unified.jsonl"
    write_rows(baseline_path, baseline)
    write_rows(unified_path, mixed)
    regression = network_regression(load_frozen_rows(), baseline, mixed)
    verify_hybrid(mixed, hybrid)
    ranking, queue = ranked_comparison(unified_path, baseline_path, mixed)
    write_json(output / "unified_ranked_queue.json", queue)
    by_domain = {"native": native_rows, "network": lambda data: [row for row in data if row["event_family"] == "network_suricata"],
                 "overall": lambda data: data}
    before_after = {name: {"baseline": summary(subset(baseline)), "unified": summary(subset(mixed))}
                    for name, subset in by_domain.items()}
    write_json(output / "native_evaluation.json", {
        "candidates": evaluation, "comparison_same_alerts": common, "selected": selected, "selection_reason": selection_reason,
        "rare_family_bias": "evaluated descriptively when a model and multiple calibrated families are available",
        "analyst_truth": "unavailable", "cold_start": "H1 context independent of history; H2 requires complete history",
        "cross_domain_ecdf": {
            "host": before_after["native"]["unified"]["anomaly"],
            "network": before_after["network"]["unified"]["anomaly"],
            "shared_risk_scale_validated": False, "meaning": "rank relative to each model's separate guarded reference",
        },
    })
    write_json(output / "native_coverage_report.json", {"total": 803, "candidates": coverage, "selected": selected,
                                                        "comparison_same_alerts": common})
    write_json(output / "unified_coverage_report.json", {
        "captures_sha256": sources, "before_after": before_after, "ranking": ranking, "network_regression": regression,
        "registry_host_selected": selected, "hybrid_formula": hybrid,
        "latency_scope": "processing includes projection, history and scoring per alert; inference is the scoring calls only; excludes disk I/O",
    })
    shadow_result = shadow_rehearsal(output, paths, mixed, registry, config)
    require({path.parent.name: digest(path) for path in paths} == sources, "local source changed during evaluation")
    write_json(output / "integration_verification.json", {
        "network_regression": regression, "shadow_result": shadow_result, "registry_loaded_routes": sorted(registry),
        "host_default": selected, "hybrid_formula_checked_rows": len(mixed), "queue_retention_verified": ranking["queue_rows"],
        "protected_lane_count": ranking["protected_count"], "local_source_integrity": True,
        "previous_checkpoints_reverified": {"alert": verify_sums(BASELINE), "quality": verify_sums(QUALITY)},
        "host_bundle_checksums_verified": bundles,
        "source_mode": "offline shadow over captured Wazuh alerts",
    })


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--output", type=Path, required=True)
    parser.add_argument("--raw", type=Path, default=Path("../datasets/raw"))
    parser.add_argument("--evidence", type=Path, default=Path("../evidence"))
    parser.add_argument("--fresh", type=Path, default=Path("../fresh-test"))
    main(parser.parse_args())
