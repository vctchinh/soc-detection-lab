"""Descriptive replay, ranking and optional metrics for complete approved truth."""
from collections import Counter
from math import ceil
from time import perf_counter

from .anomaly import Observation, prioritize


def percentiles(values):
    if not values:
        return None
    ordered = sorted(values)
    return {f"p{p}": ordered[max(0, ceil(p * len(ordered) / 100) - 1)] for p in (5, 50, 95)}


def ranked(rows, field):
    return sorted((row for row in rows if row.get(field) is not None and row["score_status"] != "duplicate"),
                  key=lambda r: (-r[field], r["arrival_seq"]))


def summary(rows, k=10, truth=None):
    if k < 1:
        raise ValueError("K must be positive")
    fields = ("severity_score", "correlation_signal", "normalized_anomaly_score", "hybrid_priority_score")
    counts = Counter(r["score_status"] for r in rows)
    shared = [r for r in rows if r["normalized_anomaly_score"] is not None and r["severity_score"] is not None]
    base_top = {r["arrival_seq"] for r in ranked(shared, "severity_score")[:k]}
    rankings = {}
    for field in fields:
        all_rows = ranked(rows, field)
        paired = ranked(shared, field)[:k]
        top = all_rows[:k]
        stats = {"eligible": len(all_rows), "top_k": [r["arrival_seq"] for r in top],
                 "paired_top_k": [r["arrival_seq"] for r in paired],
                 "overlap_with_severity_at_k": (len(base_top & {r["arrival_seq"] for r in paired}) if shared else None)}
        if truth and shared and all(truth.get(r["alert_ref"]) in {"ROUTINE", "NEEDS_REVIEW"} for r in shared):
            target = {r["arrival_seq"] for r in shared if truth[r["alert_ref"]] == "NEEDS_REVIEW"}
            hit = len(target & {r["arrival_seq"] for r in paired})
            stats["precision_at_k"] = hit / len(paired)
            stats["recall_at_k"] = hit / len(target) if target else None
        rankings[field] = stats
    report = {"rows": len(rows), "statuses": dict(counts),
              "coverage": counts["scored"] / len(rows) if rows else None,
              "paired_coverage": len(shared), "rankings": rankings,
              "raw_anomaly": percentiles([r["raw_anomaly_score"] for r in rows if r["raw_anomaly_score"] is not None]),
              "normalized_anomaly": percentiles([r["normalized_anomaly_score"] for r in rows
                                                if r["normalized_anomaly_score"] is not None]),
              "quality_status": "insufficient_approved_truth"}
    if truth and shared and all(truth.get(r["alert_ref"]) in {"ROUTINE", "NEEDS_REVIEW"} for r in shared):
        report["quality_status"] = "approved_paired_truth"
        # Prototype threshold is applied only to caller-supplied, adjudicated benign rows.
        benign = [r for r in shared if truth[r["alert_ref"]] == "ROUTINE"]
        report["benign_fpr_at_hybrid_70"] = (
            sum(r["hybrid_priority_score"] >= 70 for r in benign) / len(benign) if benign else None
        )
    return report


def evaluate(records, partition, scorers, config, *, coverage_start=None, max_rows=20000, k=10, truth=None):
    observe = Observation(partition, coverage_start)
    output = {key: [] for key in scorers}
    timing = {key: [] for key in scorers}
    for record in records:
        row, features, _, _ = observe.accept(record)
        if observe.sequence > max_rows:
            raise ValueError("evaluation cap exceeded; replay separate bounded cohorts")
        for key, scorer in scorers.items():
            start = perf_counter()
            output[key].append(prioritize(dict(row), features, scorer, config["hybrid"]))
            timing[key].append((perf_counter() - start) * 1000)
    # Candidate rankings can also be compared on the intersection of scored rows.
    scored_ids = [{r["arrival_seq"] for r in rows if r["score_status"] == "scored"}
                  for rows in output.values()]
    shared = set.intersection(*scored_ids) if scored_ids else set()
    report = {}
    for key, rows in output.items():
        report[key] = (summary(rows, k, truth) | {"score_latency_ms": percentiles(timing[key]),
                       "comparison_cohort": summary([r for r in rows if r["arrival_seq"] in shared], k, truth)})
    return output, {"partition": partition, "candidates": report, "history": dict(observe.history.stats)}
