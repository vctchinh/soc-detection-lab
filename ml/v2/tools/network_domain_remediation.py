"""Offline Network-only ablation with a locked retrospective replay."""

import argparse
from collections import Counter
from itertools import combinations
from pathlib import Path

import joblib
import numpy as np
from scipy.stats import spearmanr
from threadpoolctl import threadpool_limits

from general_native import feature_stats, outside_reference, ranges_for, score_profile
from generalized_train import BASELINE, local_inputs, read_assets, supported_rows
from local_collection_support import DEFAULT_GENERALIZED as FROZEN, DEFAULT_ROOT, PROTOCOL
from siem_priority.behavior import columns, vector
from siem_priority.domain_forest import load_scorer
from siem_priority.forest import fit_estimator, matrix, percentile
from siem_priority.generalized import NETWORK, SharedHistory, project_alert
from siem_priority import local_collection as lc

REPO = Path(__file__).resolve().parents[3]
CONFIG = REPO / "ml/v2/config/network_domain_remediation.json"
ESTIMATOR = REPO / "ml/v2/config/isolation_forest.json"
PRIOR = FROZEN.parent / "local-utilization-20261209"
PILOT = "pilot-20261209-080632-4b0e9664"
WRAPPER = {"has_decoder", "has_program", "has_source_message", "rule_group_count", "decoded_field_count"}
RULE_HISTORY = ("prior_same_rule_", "prior_rule_diversity_", "prior_rule_group_set_diversity_")


def load(path):
    return lc.decode(path.read_bytes())


def require(ok, message):
    if not ok:
        raise ValueError(message)


def verified_manifest(root):
    files = {}
    for line in (root / "SHA256SUMS").read_text().splitlines():
        checksum, name = line.split("  ", 1)
        require(lc.file_sha(root / name) == checksum, f"frozen input mismatch: {name}")
        files[name] = checksum
    return files


def classify_feature(name):
    if name in WRAPPER:
        return ["wazuh_wrapper", "ruleset_dependent" if name == "rule_group_count" else
                "missingness" if name.startswith("has_") else "decoder_version_dependent"]
    if name in columns(NETWORK, "context_history")[len(columns(NETWORK, "context")):]:
        tags = ["behavioral_history", "environment_dependent"]
        return tags + (["ruleset_dependent"] if name.startswith(RULE_HISTORY) else [])
    tags = ["transport_protocol" if name.startswith(("transport_", "src_port_", "dest_port_", "icmp_"))
            else "network_semantic"]
    if name.endswith(("_missing", "_invalid", "_not_applicable", "_present", "_unknown")):
        tags += ["missingness"]
    if name.startswith(("bytes_", "pkts_", "src_port_", "dest_port_", "eve_action_")):
        tags += ["environment_dependent"]
    if name.startswith("eve_action_"):
        tags += ["ruleset_dependent"]
    return tags


def mask(spec):
    full = columns(NETWORK, spec["mode"])
    drop = set(spec["drop"])
    require(drop <= {"wrapper", "rule_history"}, "unknown ablation")
    return tuple(name for name in full if not ("wrapper" in drop and name in WRAPPER
                or "rule_history" in drop and name.startswith(RULE_HISTORY)))


def subset(row, spec):
    full = columns(NETWORK, spec["mode"])
    data = row[spec["mode"]]
    require(data is not None and len(data) == len(full), "invalid prepared vector")
    return [data[full.index(name)] for name in mask(spec)]


def projected(key, p, values, status):
    return {"id": str(key), "group": p.group, "history": status,
            "context": vector(values, NETWORK, "context") if p.group else None,
            "context_history": vector(values, NETWORK, "context_history") if p.group and status == "warm" else None}


def replay(path, lines=None):
    hist = SharedHistory()
    output = []
    with path.open("rb") as stream:
        for line, raw in enumerate(stream, 1):
            doc, _ = lc.alert(raw)
            p = project_alert(doc)
            values, status = hist.features(p)
            if p.family == "network_suricata" and (lines is None or line in lines):
                row = projected(line, p, values, status)
                if p.group:
                    for mode in ("context", "context_history"):
                        if row[mode] is not None:
                            exact = subset(row, {"mode": mode, "drop": ["wrapper", "rule_history"]})
                            require(exact == [values[name] for name in mask({"mode": mode, "drop": ["wrapper", "rule_history"]})],
                                    "derived vector differs from live projection")
                output.append(row)
    return output


def distribution(raw, ranks):
    scores = score_profile(raw, ranks)
    for label, points in (("raw", raw), ("ecdf", ranks)):
        counts = Counter(points)
        scores[label + "_distinct"] = len(counts)
        scores[label + "_largest_tie"] = max(counts.values()) / len(points) if points else None
    return scores


def rank_comparison(left, right, k):
    keys = sorted(left.keys() & right.keys())
    x, y = ([table[key] for key in keys] for table in (left, right))
    rho = float(spearmanr(x, y).statistic) if len(set(x)) > 1 and len(set(y)) > 1 else None
    a, b = (set(sorted(keys, key=lambda key: (-table[key], key))[:k]) for table in (left, right))
    return {"common": len(keys), "spearman": rho, "top_k_overlap": len(a & b) if keys else None,
            "top_k_jaccard": len(a & b) / len(a | b) if keys else None}


def ranges(fit, cal, spec):
    names = mask(spec)
    return ranges_for(*(feature_stats([subset(r, spec) for r in pool], names)["ranges"] for pool in (fit, cal)))


def shift(rows, limits, spec):
    names = mask(spec)
    x = [subset(r, spec) for r in rows]
    if limits is None:
        return {"all_columns": outside_reference(x, limits, names), "variable_columns": None}
    indexes = [i for i, (lo, hi) in enumerate(limits) if lo < hi]
    return {"all_columns": outside_reference(x, limits, names),
            "variable_columns": outside_reference([[v[i] for i in indexes] for v in x],
                                                  [limits[i] for i in indexes], [names[i] for i in indexes])
            if indexes else None}


def cohort(rows, spec, groups):
    return [r for r in rows if r["group"] in groups and r.get(spec["mode"]) is not None
            and r["history"] != "duplicate"]


def scores(model, ref, rows, spec):
    raw = list(map(float, -model.score_samples(matrix([subset(r, spec) for r in rows])))) if rows else []
    return raw, [percentile(ref, val) for val in raw]


def evaluate(rows, model, ref, spec, groups, limits, per_proto):
    scored = cohort(rows, spec, groups)
    raw, ranks = scores(model, ref, scored, spec)
    result = {"coverage": len(scored), "total": len(rows), "scores": distribution(raw, ranks),
              "shift": shift(scored, limits, spec), "protocols": {}}
    for group in sorted({r["group"] for r in rows}, key=str):
        selected = [(r, a, b) for r, a, b in zip(scored, raw, ranks) if r["group"] == group]
        result["protocols"][str(group)] = {"total": sum(r["group"] == group for r in rows), "scored": len(selected),
            "scores": distribution([x[1] for x in selected], [x[2] for x in selected]),
            "shift_pooled_reference": shift([x[0] for x in selected], limits, spec),
            "shift_protocol_reference": shift([x[0] for x in selected], per_proto.get(group), spec)}
    return result, {r["id"]: (a, b) for r, a, b in zip(scored, raw, ranks)}


def fit_all(output, cfg, protocol, roles):
    settings = load(ESTIMATOR)["estimator"]
    support, results = {}, {}
    fox = [dict(r, id=r["event_key"]) for r in roles["retrospective"] if r["route"] == NETWORK]
    for name, spec in cfg["candidates"].items():
        names = mask(spec)
        picked, evidence = supported_rows(roles, NETWORK, spec["mode"], protocol)
        fit, cal = picked["fit"], picked["calibration"]
        x, y = ([subset(r, spec) for r in pool] for pool in (fit, cal))
        stats = feature_stats(x, names)
        gate = protocol["experimental_fit_gate"]
        checks = evidence["checks"] | {
            "fit_distinct_vectors": stats["distinct_vectors"] >= gate["minimum_distinct_fit_vectors"],
            "fit_variable_columns": len(stats["variable_columns"]) >= gate["minimum_variable_fit_columns"]}
        if spec["mode"] == "context_history":
            checks["additional_history_variation"] = len(set(stats["variable_columns"]) - set(columns(NETWORK, "context"))) >= gate["minimum_additional_history_columns"]
        groups = evidence["supported_groups"]
        report = support[name] = {"columns": names, "checks": checks, "fit_features": stats,
                                  "roles": {r: v["selected_group_counts"] for r, v in evidence["roles"].items()},
                                  "supported_protocols": groups}
        if not all(checks.values()):
            report["status"] = "blocked_before_fit"
            continue
        model, ref = fit_estimator(settings | {"random_state": cfg["seed"]}, x, y)
        raw = -model.score_samples(matrix(y))
        require(np.array_equal(np.sort(raw), ref), "calibration parity")
        stats_cal = distribution(raw.tolist(), [percentile(ref, v) for v in raw])
        limits = ranges(fit, cal, spec)
        per_proto = {g: ranges(*([r for r in rows if r["group"] == g] for rows in (fit, cal)), spec) for g in groups}
        cal_rows = [dict(r, id=r["event_key"]) for r in cal]
        cal_report, _ = evaluate(cal_rows, model, ref, spec, groups, limits, per_proto)
        e = protocol["ecdf_gate"]
        passed = stats_cal["raw_distinct"] >= e["minimum_distinct_raw_scores"] and stats_cal["raw_largest_tie"] <= e["maximum_tie_fraction"]
        report["status"] = "admitted_experimental" if passed else "blocked_ecdf"
        results[name] = {"calibration": cal_report, "calibration_gate_passed": passed}
        if not passed:
            continue
        bundle = output / "models" / name
        bundle.mkdir(parents=True)
        artifact = bundle / "forest.joblib"
        joblib.dump(model, artifact, compress=3)
        loaded = joblib.load(artifact)
        require(np.array_equal(loaded.score_samples(matrix(y)), model.score_samples(matrix(y))), "reload inference parity")
        lc.write_doc(bundle / "metadata.json", {"scope": "experimental-network-only", "candidate": name, "spec": spec,
                                               "columns": names, "groups": groups, "ranges": limits, "per_protocol_ranges": per_proto,
                                               "estimator": settings | {"random_state": cfg["seed"]},
                                               "protocol_sha256": lc.file_sha(CONFIG), "public_manifest_sha256": lc.file_sha(FROZEN / "dataset_manifest.json")})
        lc.write_doc(bundle / "calibration.json", ref)
        results[name]["reload_inference_parity"] = True
        alt, alt_ref = fit_estimator(settings | {"random_state": cfg["stability_seed"]}, x, y)
        results[name]["fox_retrospective"], first = evaluate(fox, loaded, ref, spec, groups, limits, per_proto)
        selected = cohort(fox, spec, groups)
        alt_raw, alt_rank = scores(alt, alt_ref, selected, spec)
        results[name]["fox_seed_stability"] = {g: {
            field: rank_comparison({r["id"]: first[r["id"]][idx] for r in selected if r["group"] == g},
                                   {r["id"]: value for r, value in zip(selected, alt_values) if r["group"] == g}, cfg["top_k"])
            for idx, (field, alt_values) in enumerate((("raw", alt_raw), ("ecdf", alt_rank)))} for g in groups}
    lc.write_doc(output / "training_support.json", support)
    lc.write_doc(output / "calibration_stability.json", results)


def diagnostics(output, cfg, frozen, roles, protocol):
    verified_manifest(PRIOR)
    audit = load(PRIOR / "local_reference_candidate_metrics.json")["network_source_identity"]
    inventory = load(PRIOR / "local_dataset_inventory.json")
    snap = Path(frozen["local"]["snapshot"]["largest_path"])
    require(lc.file_sha(snap) == frozen["local"]["snapshot_sha256"], "diagnostic snapshot checksum mismatch")
    matches = [link for link in audit["line_links"] if link["unique_exact_identity"] and link["context_exact"]]
    historic = replay(snap, {link["manager_snapshot_line"] for link in matches})
    require(len(historic) == 39, "diagnostic source links changed")
    pilot_base = DEFAULT_ROOT / "acquisitions" / PILOT
    _, stats, _ = lc.validate_published(pilot_base)
    pilot_metrics = DEFAULT_ROOT / "prepared" / (PILOT + ".workload")
    receipt = load(pilot_metrics / "result.json")
    for name, checksum in receipt["report_sha256"].items():
        require(lc.file_sha(pilot_metrics / name) == checksum, "pilot report changed")
    configured_run = load(DEFAULT_ROOT / "manifests" / (PILOT + ".workload") / "run.json")["configuration"]
    correspondence = load(pilot_metrics / "correspondence.json")
    pilot = replay(pilot_base / "alerts.jsonl")
    cases = {"historical_diagnostic": historic, "pilot": pilot}
    evidence = {"taxonomy": {name: classify_feature(name) for name in columns(NETWORK, "context_history")},
                "diagnostic_counts": {source: dict(Counter(str(r["group"]) for r in rows)) for source, rows in cases.items()},
                "snapshot": {"path": str(snap), "sha256": lc.file_sha(snap),
                             "provenance": inventory["provenance"], "frozen_identity_overlap": frozen["local"]["snapshot"]["overlap_with_955"],
                             "network_links": audit["per_protocol"], "reference_eligible": False,
                             "history_limit": "earlier events in cumulative unsealed stream include test/evaluation context"},
                "pilot": {"activity_outcomes": correspondence["by_activity"], "ssh_transport_observed": True,
                          "endpoints": {key: configured_run[key] for key in ("http_url", "dns_server", "udp_echo_port")},
                          "collection": {key: stats[key] for key in ("gap_count", "invalid_count", "duplicate_count")},
                          "raw_eve_matched_capture_available": False,
                          "tcp_udp_zero_stage": "not present in Manager publication; sensor vs forwarding is unresolved without paired raw EVE",
                          "icmp_projection": [{"group": r["group"], "history": r["history"]} for r in pilot]},
                "range_diagnosis": {}, "scored_diagnostics": {}}
    variants = {
        "context_control": {"mode": "context", "drop": []},
        "history_control": {"mode": "context_history", "drop": []},
    } | cfg["candidates"]
    diagnostic_scores = {}
    for name, spec in variants.items():
        picked, _ = supported_rows(roles, NETWORK, spec["mode"], protocol)
        fit, cal = picked["fit"], picked["calibration"]
        group_metrics = evidence["range_diagnosis"][name] = {}
        for group in ("tcp", "udp", "icmp"):
            a, b = ([r for r in role if r["group"] == group] for role in (fit, cal))
            group_metrics[group] = {"public_fit": feature_stats([subset(r, spec) for r in a], mask(spec)),
                                    "public_calibration": feature_stats([subset(r, spec) for r in b], mask(spec)),
                                    "diagnostics": {}}
            for source, rows in cases.items():
                known = cohort(rows, spec, [group])
                point = group_metrics[group]["diagnostics"][source] = shift(known, ranges(a, b, spec), spec)
                point["features"] = feature_stats([subset(r, spec) for r in known], mask(spec))
                if name in ("context_control", "history_control") and a and b:
                    limits = ranges(a, b, spec)
                    controls = ["has_source_message", "rule_group_count", "decoded_field_count", "has_decoder", "has_program"]
                    point["exact_single_column_range_ablation"] = {
                        name: outside_reference([[v for i, v in enumerate(subset(r, spec)) if i != idx] for r in known],
                                                [lim for i, lim in enumerate(limits) if i != idx],
                                                [v for i, v in enumerate(mask(spec)) if i != idx])
                        for name in controls for idx in [mask(spec).index(name)]}
        bundle = output / "models" / name
        if bundle.is_dir():
            meta = load(bundle / "metadata.json")
            model, ref = joblib.load(bundle / "forest.joblib"), load(bundle / "calibration.json")
            profiles = evidence["scored_diagnostics"][name] = {}
            for source, rows in cases.items():
                profiles[source], pred = evaluate(rows, model, ref, spec, meta["groups"], meta["ranges"], meta["per_protocol_ranges"])
                if source == "historical_diagnostic":
                    diagnostic_scores[name] = pred
    evidence["historical_common_cohort"] = {
        f"{a}_vs_{b}": rank_comparison({k: v[1] for k, v in diagnostic_scores[a].items()},
                                     {k: v[1] for k, v in diagnostic_scores[b].items()}, cfg["top_k"])
        for a, b in combinations(diagnostic_scores, 2)}
    lc.write_doc(output / "feature_shift_and_feasibility.json", evidence)


def lock_inventory(output):
    return {str(p.relative_to(output)): lc.file_sha(p) for p in sorted(output.rglob("*"))
            if p.is_file() and p.name not in {"candidate_lock.json", "retrospective_replay.json"}}


def implementation_pins():
    from siem_priority import generalized, behavior, forest
    import generalized_train
    return {str(Path(path).relative_to(REPO)): lc.file_sha(Path(path))
            for path in (str(CONFIG), str(ESTIMATOR), str(PROTOCOL), __file__, generalized.__file__,
                         behavior.__file__, forest.__file__, generalized_train.__file__)}


def train(output):
    output.mkdir(exist_ok=False)
    cfg, protocol = load(CONFIG), load(PROTOCOL)
    pins = verified_manifest(FROZEN)
    _, frozen, roles = read_assets(FROZEN, PROTOCOL)
    fit_all(output, cfg, protocol, roles)
    diagnostics(output, cfg, frozen, roles, protocol)
    lc.write_doc(output / "candidate_lock.json", {"implementation_sha256": implementation_pins(), "files_sha256": lock_inventory(output),
        "frozen_checkpoint_sha256": lc.file_sha(FROZEN / "SHA256SUMS"), "frozen_dataset_manifest_sha256": pins["dataset_manifest.json"],
        "comparison_policy": cfg["selection"]})


def evaluate_frozen(output):
    lock = load(output / "candidate_lock.json")
    require(lock["implementation_sha256"] == implementation_pins(), "locked code or protocol changed")
    for name, sha in lock["files_sha256"].items():
        require(lc.file_sha(output / name) == sha, f"locked artifact changed: {name}")
    require(lock["frozen_checkpoint_sha256"] == lc.file_sha(FROZEN / "SHA256SUMS"), "frozen manifest changed")
    verified_manifest(FROZEN)
    verified_manifest(BASELINE)
    from generalized_train import load_registry
    cfg = load(CONFIG)
    estimator = load(ESTIMATOR)
    registry = load_registry(BASELINE / "models", "context", estimator["hybrid"], trust=True)
    _, baseline, source, _ = local_inputs(load(FROZEN / "frozen_input_manifest.json"), estimator, registry)
    by_id = {str(seq): projected(seq, p, values, history) for seq, _, _, p, values, history, _ in source
             if p.family == "network_suricata"}
    require(len(by_id) == 152, "retrospective Network scope changed")
    rows = list(by_id.values())
    reports, predictions = {}, {}
    base = {str(r["local_row"]): (r["raw_anomaly_score"], r["normalized_anomaly_score"]) for r in baseline
            if r["event_family"] == "network_suricata" and r["raw_anomaly_score"] is not None}
    old_base = [lc.decode(line) for line in (FROZEN / "local_frozen_baseline.jsonl").read_bytes().splitlines()]
    require(base == {str(r["local_row"]): (r["raw_anomaly_score"], r["normalized_anomaly_score"]) for r in old_base
                     if r["event_family"] == "network_suricata" and r["raw_anomaly_score"] is not None},
            "frozen TCP baseline replay differs")
    predictions["frozen-TCP"] = base
    for name, mode in (("N-G1", "context"), ("N-G2", "context_history")):
        model, meta = load_scorer(FROZEN / "models" / NETWORK / mode, trust=True)
        reports[name], predictions[name] = evaluate(rows, model.model, model.reference, {"mode": mode, "drop": []},
                                                    meta["supported_groups"], meta["reference_ranges"], {})
    for name, spec in cfg["candidates"].items():
        bundle = output / "models" / name
        if f"models/{name}/metadata.json" not in lock["files_sha256"]:
            continue
        meta = load(bundle / "metadata.json")
        reports[name], predictions[name] = evaluate(rows, joblib.load(bundle / "forest.joblib"), load(bundle / "calibration.json"),
                                                    spec, meta["groups"], meta["ranges"], meta["per_protocol_ranges"])
    for control, old in (("N-A0", "N-G1"), ("N-A0H", "N-G2")):
        if control in predictions:
            require(predictions[control] == predictions[old], f"full-contract control differs: {control}")
    reports["frozen-TCP"] = {"coverage": len(base), "total": 152,
                             "scores": distribution([x[0] for x in base.values()], [x[1] for x in base.values()])}
    comparisons = {}
    for a, b in combinations(predictions, 2):
        kset = sorted(predictions[a].keys() & predictions[b].keys())
        key = f"{a}_vs_{b}"
        comparisons[key] = {
            protocol: {metric: rank_comparison(
                {k: pred[k][idx] for k in kset if protocol == "all" or by_id[k]["group"] == protocol},
                {k: predictions[b][k][idx] for k in kset if protocol == "all" or by_id[k]["group"] == protocol}, cfg["top_k"])
                for idx, metric in enumerate(("raw", "ecdf")) for pred in [predictions[a]]}
            for protocol in ("all", "tcp", "udp", "icmp")}
        for protocol, metric in comparisons[key].items():
            ids = [k for k in kset if protocol == "all" or by_id[k]["group"] == protocol]
            metric["same_cohort_distributions"] = {name: distribution(
                [predictions[name][k][0] for k in ids], [predictions[name][k][1] for k in ids]) for name in (a, b)}
    common_tcp = sorted(k for k in set.intersection(*(set(p) for p in predictions.values())) if by_id[k]["group"] == "tcp")
    common = {name: distribution([pred[k][0] for k in common_tcp], [pred[k][1] for k in common_tcp])
              for name, pred in predictions.items()}
    lc.write_doc(output / "retrospective_replay.json", {"locked_candidate_sha256": lc.file_sha(output / "candidate_lock.json"),
        "purpose": "previously observed retrospective transfer; no independent local confirmation",
        "frozen_evaluation_manager_rows": len(source), "protocols": dict(Counter(str(r["group"]) for r in rows)),
        "profiles": reports, "common_tcp_count": len(common_tcp), "common_tcp": common, "comparisons": comparisons,
        "per_row_scores": predictions, "promotion": "blocked_pending_independent_local_evaluation"})


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("command", choices=("train-lock", "evaluate-frozen"))
    parser.add_argument("--output", type=Path, required=True)
    args = parser.parse_args()
    path = args.output.resolve()
    require(not any(path.is_relative_to(root.resolve()) for root in (FROZEN, BASELINE, PRIOR, DEFAULT_ROOT)),
            "cannot write into frozen checkpoints or acquisition storage")
    with threadpool_limits(limits=1):
        if args.command == "train-lock":
            train(path)
        else:
            require(not (path / "retrospective_replay.json").exists(), "replay already exists")
            evaluate_frozen(path)


if __name__ == "__main__":
    main()
