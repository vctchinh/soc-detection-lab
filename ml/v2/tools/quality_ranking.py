"""Paired hybrid experiment, blind review sheet, and local-calibration gate."""
import argparse
from collections import Counter, defaultdict
import csv
from pathlib import Path

import numpy as np

from alert_experiment import captures, json_rows, reference_rows
from evaluate_alert_experiment import correlations
from quality_validation import identity, local_vectors
from siem_priority.alert_behavior import NETWORK
from siem_priority.behavior import columns, token
from siem_priority.collection import digest, write_json
from siem_priority.pilot import stage
from siem_priority.public_reference import load


def score(row, weight):
    return (1 - weight) * row["wazuh_level"] / 16 + weight * row["normalized_anomaly_score"]


def locality(row):
    return (row["partition"], row["original_line"])


def rank(cohort, weight):
    return sorted(cohort, key=lambda row: -score(row, weight))


def ranks(rows):
    return {locality(row): i for i, row in enumerate(rows, 1)}


def selection(row):
    return {key: row[key] for key in ("partition", "original_line", "wazuh_level", "event_family",
                                      "normalized_anomaly_score", "hybrid_priority_score")}


def stability(cohort, indices, weight, limit, seed):
    # Paired deterministic stress: perturb empirical percentiles by at most 0.02.
    outputs = []
    for repeat in range(16):
        keys = {}
        for row in cohort:
            fingerprint = int(token(f"{seed}:{repeat}:{locality(row)}"), 16)
            noise = (fingerprint / (2**128 - 1) - 0.5) * 0.04
            a = min(1, max(0, row["normalized_anomaly_score"] + noise))
            keys[locality(row)] = (1 - weight) * row["wazuh_level"] / 16 + weight * a
        reranked = sorted(cohort, key=lambda row: -keys[locality(row)])
        outputs.append(len(indices & {locality(row) for row in reranked[:limit]}))
    return {"min_overlap": min(outputs), "median_overlap": float(np.median(outputs)), "runs": len(outputs)}


def ranking(rows, protocol, out, range_by_line):
    cohort = [row for row in rows if row["normalized_anomaly_score"] is not None and row["wazuh_level"] is not None]
    weights = protocol["rank_weights"]
    rankings = {name: rank(cohort, weight) for name, weight in weights.items()}
    indexed = {name: ranks(value) for name, value in rankings.items()}
    results = {}
    for name, ranked in rankings.items():
        positions = indexed[name]
        change = [(indexed["severity"][locality(row)] - positions[locality(row)], row) for row in ranked]
        extremes = {}
        for sign, case in ((1, "promoted"), (-1, "demoted")):
            best = sorted(change, key=lambda pair: -sign * pair[0])[:3] if sign > 0 else sorted(change, key=lambda pair: pair[0])[:3]
            extremes[case] = [selection(row) | {"rank_change_from_severity": delta} for delta, row in best if delta * sign > 0]
        result = {"spearman_value_vs_severity": correlations([score(row, weights[name]) for row in cohort],
                                                               [score(row, 0) for row in cohort]),
                  "median_absolute_rank_change": float(np.median([abs(delta) for delta, _ in change])),
                  "case_studies": extremes}
        for k in (10, 20):
            chosen = ranked[:k]
            ids = {locality(row) for row in chosen}
            result[f"top{k}"] = {"overlap_with_severity": len(ids & {locality(row) for row in rankings["severity"][:k]}),
                                  "critical": sum(row["wazuh_level"] >= 12 for row in chosen),
                                  "outside_varying_reference_range": sum(bool(range_by_line[locality(row)]) for row in chosen),
                                  "stability_under_ecdf_jitter_002": stability(cohort, ids, weights[name], k, protocol["seed"])}
            write_json(out / f"{name}.top{k}.json", [
                selection(row) | {"comparison_score_0_to_100": 100 * score(row, weights[name]),
                                  "outside_reference_fields": range_by_line[locality(row)]} for row in chosen])
        results[name] = result

    # Reweight AI only where available, with the production queue's policy for the protected lane.
    critical = [row for row in rows if (row["wazuh_level"] or 0) >= 12 and row["score_status"] != "duplicate"]
    protected = sorted(critical, key=lambda row: -row["wazuh_level"])
    operational = {}
    for name in ("hybrid_30", "hybrid_50", "hybrid_70"):
        rest = [row for row in rankings[name] if row["wazuh_level"] < 12]
        operational[name] = {f"top{k}": {"protected_retained": sum(row in protected for row in (protected + rest)[:k]),
                                          "protected_available": len(protected)}
                             for k in (10, 20)}
    anomalous = [selection(row) | {"outside_reference_fields": range_by_line[locality(row)]}
                 for row in rankings["anomaly"][:20] if range_by_line[locality(row)]]
    return {"paired_rows": len(cohort), "spearman_pairwise_values": {
        a: {b: correlations([score(row, weights[a]) for row in cohort], [score(row, weights[b]) for row in cohort])
            for b in weights} for a in weights}, "ranking": results,
        "operations_with_protected_lane": operational, "top_anomaly_with_out_of_reference_features": anomalous,
        "ground_truth": "unavailable; no weight selected"}


def blind_sheet(rows, args, protocol, output):
    with_ai = [row for row in rows if row["normalized_anomaly_score"] is not None and row["wazuh_level"] is not None]
    values = [row["normalized_anomaly_score"] for row in with_ai]
    quartiles = np.quantile(values, [0.25, 0.5, 0.75])
    bins = defaultdict(list)
    for row in with_ai:
        level = row["wazuh_level"]
        band = "critical" if level >= 12 else "high" if level >= 9 else "low"
        quarter = int(np.searchsorted(quartiles, row["normalized_anomaly_score"], side="right"))
        bins[band, quarter].append(row)
    hash_key = lambda row: token(f'{protocol["seed"]}:{locality(row)}')
    for sample in bins.values():
        sample.sort(key=hash_key)
    picked = []
    aim = protocol["blind_review_size"] - 10
    if len(with_ai) < aim:
        raise ValueError("not enough paired scored alerts to fill the blind sheet")
    while len(picked) < aim:
        for key in sorted(bins):
            if bins[key] and len(picked) < aim:
                picked.append(bins[key].pop())
    other = defaultdict(list)
    for row in rows:
        if row["normalized_anomaly_score"] is None:
            other[row["event_family"]].append(row)
    for name, count in (("network_suricata", 4), ("ssh", 3), ("privileged", 3)):
        picked.extend(sorted(other[name], key=hash_key)[:count])
    assert len(picked) == protocol["blind_review_size"]
    picked.sort(key=hash_key)
    source = {}
    captured = captures(args.raw, args.evidence, args.fresh)
    keys = {locality(row) for row in picked}
    for path in captured:
        for ln, record in json_rows(path):
            if (path.parent.name, ln) in keys:
                source[path.parent.name, ln] = record
    crosswalk = {}
    def safe_text(value):
        value = value if isinstance(value, str) else ""
        return "'" + value if value.lstrip().startswith(("=", "+", "-", "@")) else value

    with (output / "analyst_review_blind.csv").open("x", newline="", encoding="utf-8") as stream:
        writer = csv.writer(stream)
        writer.writerow(["review_id", "manager_timestamp", "asset_token", "event_family", "wazuh_rule_description",
                         "analyst_priority_0_to_4_or_unknown", "evidence_refs", "asset_impact", "urgency", "notes"])
        for i, row in enumerate(picked, 1):
            key = locality(row)
            record = source[key]
            asset = record.get("agent", {}).get("ip") or record.get("agent", {}).get("id") or "unknown"
            review = f"Q{i:02d}-{hash_key(row)[:6]}"
            writer.writerow([review, safe_text(record.get("timestamp")), token(str(asset))[:10], row["event_family"],
                             safe_text(record.get("rule", {}).get("description")), "", "", "", "", ""])
            crosswalk[review] = {"capture": key[0], "original_line": key[1], "wazuh_alert_id": row["alert_ref"]}
    write_json(output / "review_crosswalk_private.json", crosswalk)
    return {"rows": len(picked), "scored": aim, "unscored": 10, "analyst_truth": "awaiting review"}


def routine_gate(args, protocol):
    proof = load(args.truth)
    benign = next(args.fresh.glob("BEN-01/alerts.json"))
    warm = next(args.evidence.glob("BEN-EVE-WARM-01-*/alerts.json"))
    sudo = next(args.evidence.glob("BEN-NATIVE-01-*/alerts.json"))
    if digest(benign) != proof["ben01_capture_sha256"] or digest(warm) != proof["warm_capture"]["sha256"]:
        raise ValueError("routine evidence checksum mismatch")
    native_sha = proof["native_capture"]["sha256"]
    if digest(sudo) != native_sha:
        raise ValueError("routine native evidence changed")
    return {"verified_alerts": {"TCP": 0, "UDP": 0, "ICMP": len(proof["warm_source_links"]) + proof["ben01_live_eve_matches"],
                               "Native_sudo_PAM": len(proof["native_mapping"])},
            "independent_acquisitions_by_family": {"TCP": 0, "UDP": 0, "ICMP": 2, "Native_sudo_PAM": 1},
            "production_state": "BLOCKED", "gates": protocol["support_gate"],
            "decision": "no local ECDF fitted; historical attack captures excluded from routine calibration"}


def main():
    p = argparse.ArgumentParser(description=__doc__)
    for name in ("baseline", "protocol", "raw", "evidence", "fresh", "truth", "output"):
        p.add_argument("--" + name, type=Path, required=True)
    args = p.parse_args()
    protocol = load(args.protocol)
    manifest = load(args.baseline / "prepared" / "reference_manifest.json")
    vectors, _ = local_vectors(args, manifest["config"])
    fit, cal = (reference_rows(args.baseline / "prepared", manifest["domains"][NETWORK]["reference"][role]["asset"])
                for role in ("fit", "calibration"))
    reference = np.asarray([row["vectors"]["context"] for row in fit + cal])
    low, high = reference.min(0), reference.max(0)
    names = columns(NETWORK, "context")
    range_by_line = {key: [name for name, val, lo, hi in zip(names, data["context"], low, high)
                           if lo != hi and not lo <= val <= hi] for key, data in vectors.items()}
    scored = [row for _, row in json_rows(args.baseline / "evaluation" / "local_scored.context.jsonl")]
    with stage(args.output) as output:
        report = ranking(scored, protocol, output, range_by_line)
        report["review_sheet"] = blind_sheet(scored, args, protocol, output)
        write_json(output / "hybrid_comparison.json", report)
        write_json(output / "local_calibration_gate.json", routine_gate(args, protocol))


if __name__ == "__main__":
    main()
