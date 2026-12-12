"""Offline alert replay, ranking and retrospective contamination sensitivity."""
import argparse
from collections import Counter, defaultdict
import gzip
import json
from pathlib import Path

import numpy as np
from scipy.stats import spearmanr

from alert_experiment import captures, json_rows, local_parity, reference_rows, scan
from siem_priority.alert_behavior import NETWORK, model_group, project
from siem_priority.alert_shadow import CANDIDATES, ExperimentalObservation, load_registry
from siem_priority.behavior import columns, token, vector
from siem_priority.collection import digest, write_json
from siem_priority.domain_forest import DomainScorer
from siem_priority.forest import fit_estimator
from siem_priority.if_evaluation import percentiles
from siem_priority.pilot import json_line, stage
from siem_priority.public_reference import load
from siem_priority.shadow import queue

RANKS = {"severity": "wazuh_level", "anomaly": "normalized_anomaly_score", "hybrid": "hybrid_priority_score"}


def correlations(left, right):
    if len(left) < 2 or len(set(left)) < 2 or len(set(right)) < 2:
        return None
    return float(spearmanr(left, right).statistic)


def order(scores, k):
    return set(np.argsort(-np.asarray(scores), kind="stable")[:k].tolist())


def summary_scores(values):
    return {"count": len(values), "quantiles": percentiles(values), "unique": len(set(values))}


def batched(model, rows, name):
    output = []
    for i in range(0, len(rows), 512):
        output.extend(model.score_rows([row["vectors"][name] for row in rows[i:i + 512]]))
    return output


def sensitivity(prepared, domain, protocol, candidate, model, rows, original):
    fit, calibration, stress = (reference_rows(prepared, asset) for asset in (
        domain["reference"]["fit"]["asset"], domain["reference"]["calibration"]["asset"], domain["sensitivity"]))
    replacing = round(len(fit) * protocol["contamination_sensitivity_fraction"])
    if not replacing or len(stress) < replacing or not rows:
        return {"status": "insufficient_timing_stress_support", "available": len(stress), "required": replacing}
    # Deterministic replacement, with fit testbed only; neither timing group is gold truth.
    ordering = lambda item: token(f"{protocol['seed']}:{item['ads_line']}")
    variant = sorted(fit, key=ordering)[replacing:] + sorted(stress, key=ordering)[:replacing]
    new, ref = fit_estimator(model.model.get_params(), [row["vectors"][candidate] for row in variant],
                            [row["vectors"][candidate] for row in calibration])
    scorer = DomainScorer(model.route, candidate, "timing-stress-diagnostic", new, tuple(ref))
    stressed = batched(scorer, rows, candidate)
    first, after = [pair[0] for pair in original], [pair[0] for pair in stressed]
    return {"status": "computed", "fit_rows_replaced": replacing, "fraction": replacing / len(fit),
            "timing_cohort": "excluded by guarded timing; attack membership unknown",
            "retrospective_spearman_raw": correlations(first, after),
            "median_absolute_normalized_change": float(np.median([abs(a[1] - b[1]) for a, b in zip(original, stressed)])),
            "retrospective_top20_overlap": len(order(first, 20) & order(after, 20))}


def retrospective(args, manifest, registry, output):
    protocol = manifest["protocol"]
    if digest(args.ads / "labels.csv") != manifest["ads_timing_sha256"]:
        raise ValueError("ADS timing source changed since the freeze")
    testbed = next(name for name, role in protocol["partitions"].items() if role == "retrospective")
    public, samples = scan(args, testbed, protocol, args.previous, output, retrospective=True)
    evaluated = {}
    for route in sorted(set().union(*registry.values())):
        models = {name: table[route][0] for name, table in registry.items() if route in table}
        metadata = next(table[route][1] for table in registry.values() if route in table)
        sample = samples[route, "retrospective"].rows()
        sample = [row for row in sample if row["group"] in metadata["supported_groups"]]
        scored = {name: batched(model, sample, name) for name, model in models.items()}
        path = output / f"{route}.retrospective_scores.jsonl.gz"
        with gzip.open(path, "wt", encoding="utf-8", compresslevel=3) as stream:
            for i, row in enumerate(sample):
                json_line(stream, {key: value for key, value in row.items() if key not in ("vectors", "_entity")} | {
                    "scores": {name: {"raw": values[i][0], "ecdf": values[i][1]} for name, values in scored.items()}})
        metrics = {}
        for name, values in scored.items():
            subcohorts = defaultdict(list)
            for row, value in zip(sample, values):
                # Timing exposure only, independent of anomaly score and not used as event truth.
                subset = ("published_phase_time" if row["published_ads_phase_time"] else row["input_truth"])
                subcohorts[subset].append(value)
            metrics[name] = {"score_distribution": {subset: {"raw": summary_scores([v[0] for v in vals]),
                                                                             "ecdf": summary_scores([v[1] for v in vals])}
                                                                    for subset, vals in subcohorts.items()},
                             "sensitivity": sensitivity(args.prepared, manifest["domains"][route], protocol, name,
                                                        models[name], sample, values)}
        first, second = ([row[0] for row in scored.get(name, [])] for name in CANDIDATES)
        counts = public["stats"][route]
        evaluated[route] = {"paired_rows": len(sample), "all_in_simulation": counts["in_simulation"],
                            "coverage": len(sample) / counts["in_simulation"],
                            "metrics": metrics, "score_asset": path.name,
                            "candidate_spearman_raw": correlations(first, second) if first and second else None,
                            "candidate_top20_overlap": len(order(first, 20) & order(second, 20)) if first and second else None}
    write_json(output / "public_metrics.json", {"testbed": testbed, "status": "retrospective_descriptive",
               "ground_truth": "no verified alert-level negative or triage labels; timing strata only",
               "protocol": protocol["evaluation_semantics"], "all_families": public, "routes": evaluated})


def rank_data(rows, k):
    cohort = [row for row in rows if row["normalized_anomaly_score"] is not None and row["wazuh_level"] is not None]
    reference = set()
    reports = {}
    ranked = {}
    for name, field in RANKS.items():
        chosen = sorted(cohort, key=lambda row: -row[field])[:k]
        ids = {row["local_row"] for row in chosen}
        if name == "severity":
            reference = ids
        reports[name] = {"rows": len(chosen), "overlap_with_severity": len(ids & reference)}
        ranked[name] = chosen
    return {"paired_scored_rows": len(cohort), "top_k": reports}, ranked


def local(args, manifest, registry, output):
    path_list = captures(args.raw, args.evidence, args.fresh)
    rows, times = defaultdict(list), defaultdict(list)
    captures_seen = {}
    sequence = 0
    for source in path_list:
        processes = {name: ExperimentalObservation(source.parent.name, manifest["config"]["hybrid"], reg)
                     for name, reg in registry.items()}
        captures_seen[source.parent.name] = {"sha256": digest(source), "rows": 0}
        # One shared canonical and causal pass per Wazuh record. The same features reach both candidates.
        preparer = ExperimentalObservation(source.parent.name, manifest["config"]["hybrid"])
        for ordinal, record in json_rows(source):
            sequence += 1
            captures_seen[source.parent.name]["rows"] += 1
            row, *extracted = preparer.features(record)
            row.update(local_row=sequence, original_line=ordinal)
            for name, process in processes.items():
                rows[name].append(process.score_row(dict(row), *extracted))
        for name, process in processes.items():
            times[name].extend(process.inference_ms)
    results = {}
    for name, ranked_rows in rows.items():
        path = output / f"local_scored.{name}.jsonl"
        family = defaultdict(Counter)
        with path.open("x", encoding="utf-8") as stream:
            for row in ranked_rows:
                state = family[row["event_family"]]
                state["rows"] += 1
                state[f"status:{row['score_status']}"] += 1
                if row["score_status"] != "scored":
                    state[f"reason:{row['reason']}"] += 1
                state["hybrid_scored"] += row["hybrid_priority_score"] is not None
                json_line(stream, row)
        comparisons, samples = rank_data(ranked_rows, 10)
        for field, value in samples.items():
            write_json(output / f"{name}.{field}.same-cohort-top10.json", value)
        if name == manifest["protocol"]["main_shadow_candidate"]:
            operational = queue(path, "hybrid_priority_score", 20)
            write_json(output / "operational-ranked-top20.json", operational)
            # Show that model-prioritized rows exist even if the protected lane fills an operational top K.
            write_json(output / "ai-ranked-top20.json",
                       sorted((row for row in ranked_rows if row["hybrid_priority_score"] is not None),
                              key=lambda row: -row["hybrid_priority_score"])[:20])
        results[name] = {"local_rows": len(ranked_rows), "local_scored": sum(r["score_status"] == "scored" for r in ranked_rows),
                         "hybrid_scored": sum(r["hybrid_priority_score"] is not None for r in ranked_rows),
                         "families": dict(family), "latency_scored_only_ms": percentiles(times[name]),
                         "latency_rows": len(times[name]), "ranking": comparisons}
    joint = [{row["local_row"]: row["normalized_anomaly_score"] for row in rows[name] if row["score_status"] == "scored"}
             for name in CANDIDATES]
    common = sorted(joint[0].keys() & joint[1].keys())
    first, second = ([a[key] for key in common] for a in joint)
    weights = manifest["config"]["hybrid"]
    write_json(output / "coverage_report.json", {"captures": captures_seen, "candidates": results,
               "candidate_comparison_same_alerts": {"paired": len(common), "spearman_ecdf": correlations(first, second),
                                                    "top10_overlap": len(order(first, 10) & order(second, 10))},
               "actual_latency_scope": "single alert vector transform, model score_samples, ECDF and hybrid; scored rows only",
               "analyst_priority_truth": "unavailable", "network_native_wrapper_parity": local_parity(args.previous, path_list),
               "hybrid": weights})


def domain_shift(args, manifest, registry, output):
    domain = manifest["domains"][NETWORK]
    if NETWORK not in registry.get("context", {}):
        return
    supported = set(domain["supported_groups"])
    reference = {role: [row["vectors"]["context"] for row in reference_rows(args.prepared, entry["asset"])]
                 for role, entry in domain["reference"].items()}
    local_context, groups = [], Counter()
    for capture in captures(args.raw, args.evidence, args.fresh):
        for _, record in json_rows(capture):
            _, _, event = project(record)
            if event is None or event.route != NETWORK:
                continue
            group = model_group(event)
            groups[group or "unsupported"] += 1
            if group in supported:
                local_context.append(vector(event.context, NETWORK, "context"))
    results = {}
    names = columns(NETWORK, "context")
    for index, name in enumerate(names):
        if name not in {"src_port", "dest_port", "alert_flow_age", "alert_pkts_toserver", "alert_pkts_toclient",
                        "alert_bytes_toserver", "alert_bytes_toclient"}:
            continue
        local_values = [row[index] for row in local_context]
        fit_values = [row[index] for row in reference["fit"]]
        cal_values = [row[index] for row in reference["calibration"]]
        lower, upper = min(fit_values + cal_values), max(fit_values + cal_values)
        results[name] = {"local": percentiles(local_values), "fit": percentiles(fit_values),
                         "calibration": percentiles(cal_values), "local_outside_combined_range": sum(
                             not lower <= value <= upper for value in local_values)}
    write_json(output / "local_domain_shift.json", {"support_group_counts": dict(groups),
               "scored_group_shape_rows": len(local_context), "numeric_features_log1p": results,
               "scope": "descriptive feature drift, omitted app_proto/direction/SID are not model inputs"})


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    for name in ("prepared", "models", "previous", "archives", "ads", "audit", "output", "raw", "evidence", "fresh"):
        parser.add_argument("--" + name, type=Path, required=True)
    parser.add_argument("--trust-local-artifact", action="store_true")
    args = parser.parse_args()
    manifest = load(args.prepared / "reference_manifest.json")
    registry = {candidate: load_registry(args.models, candidate, manifest["config"]["hybrid"], args.trust_local_artifact)
                for candidate in CANDIDATES}
    with stage(args.output) as output:
        local(args, manifest, registry, output)
        domain_shift(args, manifest, registry, output)
        retrospective(args, manifest, registry, output)


if __name__ == "__main__":
    main()
