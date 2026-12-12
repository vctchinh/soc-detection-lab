"""Fit and compare prespecified Context ablations without changing frozen registry."""
import argparse
from collections import Counter, defaultdict
import json
from pathlib import Path
from time import perf_counter_ns

import numpy as np

from alert_experiment import reference_rows, scan
from evaluate_alert_experiment import correlations, order, summary_scores
from quality_validation import local_vectors
from siem_priority.alert_behavior import NETWORK
from siem_priority.alert_shadow import load_registry
from siem_priority.behavior import columns, token
from siem_priority.collection import digest, write_json
from siem_priority.domain_forest import DomainScorer
from siem_priority.forest import fit_estimator
from siem_priority.if_evaluation import percentiles
from siem_priority.pilot import json_line, stage
from siem_priority.public_reference import load
from siem_priority.quality_model import Projection, ProjectedScorer, load_quality, save_quality


def projection(name, fit, protocol):
    full = columns(NETWORK, "context")
    if name == "C":
        names = tuple(key for key in full if not key.startswith("alert_flow_age"))
    elif name == "D":
        names = tuple(key for key in full if not key.startswith("alert_"))
    else:
        names = full
    center, scale = np.zeros(len(names)), np.zeros(len(names))
    if name == "B":
        data = np.asarray(fit)
        for i, key in enumerate(names):
            if key not in ("src_port", "dest_port", "alert_flow_age", "alert_pkts_toserver", "alert_pkts_toclient",
                           "alert_bytes_toserver", "alert_bytes_toclient"):
                continue
            p25, median, p75 = np.quantile(data[:, full.index(key)], [0.25, 0.5, 0.75])
            center[i], scale[i] = median, max(protocol["percentile_robust_iqr_floor"], p75 - p25)
    return Projection(names, tuple(center), tuple(scale))


def prefit_gate(proj, fit, calibration, protocol):
    limits = protocol["candidate_gate"]
    matrices = [np.asarray(proj.apply(rows), dtype=np.float32) for rows in (fit, calibration)]
    checks = [{"rows": len(matrix), "varying_columns": int(np.count_nonzero(matrix.min(0) != matrix.max(0))),
               "distinct_context": len(np.unique(matrix, axis=0))} for matrix in matrices]
    ready = all(report["rows"] >= limits["rows_per_role"] and report["varying_columns"] >= limits["min_variation"]
                and report["distinct_context"] >= limits["min_distinct_context"] for report in checks)
    return ready, dict(zip(("fit", "calibration"), checks))


def fit_projection(name, fit, cal, protocol, config):
    proj = projection(name, fit, protocol)
    forest, calibration = fit_estimator(config["estimator"], proj.apply(fit), proj.apply(cal))
    return ProjectedScorer(proj, DomainScorer(NETWORK, "context", f"{protocol['version']}-{name}", forest,
                                             tuple(calibration)))


def estimates(model, rows):
    return [score for start in range(0, len(rows), 512) for score in model.score_rows(rows[start:start + 512])]


def shift(proj, key, fit, cal, local):
    context = key == "context"
    names = columns(NETWORK, key) if not context else proj.names
    model_inputs = [np.asarray(block) if not context else proj.apply(block) for block in (fit, cal, local)]
    train, calibration, test = model_inputs
    ref = np.concatenate((train, calibration))
    low, high = ref.min(axis=0), ref.max(axis=0)
    active = low != high
    outside = ((test < low - 1e-12) | (test > high + 1e-12))[:, active]
    return {"rows": len(test), "rows_outside_any_varying_reference_feature": int(np.any(outside, axis=1).sum()),
            "fraction_outside_any_varying_reference_feature": float(np.mean(np.any(outside, axis=1))),
            "outside_by_varying_feature": {key: int(value) for key, value in zip(
                (name for name, var in zip(names, active) if var), outside.sum(axis=0))},
            "constant_ref_features_varying_in_local": [
                name for i, name in enumerate(names) if not active[i] and np.any(test[:, i] != low[i])]}


def describe(model, local, retrospective, labels):
    local_scores, public_scores = estimates(model, local), estimates(model, retrospective)
    timed = []
    for row in local[:5]:
        model.score_rows([row])
    for row in local:
        tick = perf_counter_ns()
        model.score_rows([row])
        timed.append((perf_counter_ns() - tick) / 1e6)
    per_label = defaultdict(list)
    for cohort, (_, probability) in zip(labels, public_scores):
        per_label[cohort].append(probability)
    report = {"local_raw": summary_scores([a for a, _ in local_scores]),
              "local_ecdf": summary_scores([b for _, b in local_scores]),
              "local_ecdf_saturation_0_or_1": sum(p in (0, 1) for _, p in local_scores),
              "local_ecdf_le_001_or_ge_099": sum(p <= 0.01 or p >= 0.99 for _, p in local_scores),
              "retrospective_ecdf_by_timing": {key: summary_scores(values) for key, values in per_label.items()},
              "retrospective_ecdf_saturation_0_or_1": sum(p in (0, 1) for _, p in public_scores),
              "inference_single_vector_ms": percentiles(timed)}
    return report, local_scores, public_scores


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    for label in ("baseline", "previous", "protocol", "verification", "archives", "ads", "audit",
                  "raw", "evidence", "fresh", "output"):
        parser.add_argument("--" + label, type=Path, required=True)
    args = parser.parse_args()
    protocol, verification = load(args.protocol), load(args.verification)
    if (verification["protocol_sha256"] != digest(args.protocol) or any(
            row["different_features"] for row in verification["public_lds_ads_snapshot_parity"].values())):
        raise ValueError("missing pre-fit snapshot parity")
    prepared = args.baseline / "prepared"
    mp = prepared / "reference_manifest.json"
    manifest = load(mp)
    config = manifest["config"]
    domain = manifest["domains"][NETWORK]
    vectors, source = local_vectors(args, config)
    inputs = {role: reference_rows(prepared, entry["asset"]) for role, entry in domain["reference"].items()}
    stress = reference_rows(prepared, domain["sensitivity"])
    fraction = protocol["contamination_timing_replacement_fraction"]
    replacing = round(fraction * len(inputs["fit"]))
    ordering = lambda row: token(f"{protocol['seed']}:{row['ads_line']}")
    injected = sorted(inputs["fit"], key=ordering)[replacing:] + sorted(stress, key=ordering)[:replacing]
    base_models = {letter: load_registry(args.baseline / "models", candidate, config["hybrid"], True)[NETWORK][0]
                   for letter, candidate in (("A", "context"), ("E", "context_history"))}
    with stage(args.output) as output:
        counts, rows = scan(args, "fox", manifest["protocol"], args.previous, output, retrospective=True)
        historical = [row for row in rows[NETWORK, "retrospective"].rows() if row["group"] == "tcp"]
        labels = [("ads_phase_time" if row["published_ads_phase_time"] else row["input_truth"]) for row in historical]
        report, local_results, public_results, stored = {}, {}, {}, {}
        for name in protocol["tcp_candidates"]:
            key = "context_history" if name == "E" else "context"
            chosen = [part for part, data in vectors.items() if key in data]
            local = [vectors[part][key] for part in chosen]
            fit, cal = ([row["vectors"][key] for row in inputs[role]] for role in ("fit", "calibration"))
            fox = [row["vectors"][key] for row in historical]
            proj = projection(name, fit, protocol)
            prefit, evidence = prefit_gate(proj, fit, cal, protocol) if key == "context" else (True, "frozen")
            if not prefit:
                report[name] = {"status": "BLOCKED_PREFIT", "support": evidence}
                continue
            model = base_models.get(name) or fit_projection(name, fit, cal, protocol, config)
            info, chosen_scores, fox_scores = describe(model, local, fox, labels)
            info.update(support=evidence, local_tcp_coverage=f"{len(local)}/141", fit_rows=len(fit),
                        calibration_rows=len(cal), local_vs_reference=shift(proj, key, fit, cal, local))
            calibrated = model.backend.reference if isinstance(model, ProjectedScorer) else model.reference
            info["distinct_calibration_scores"] = len(set(calibrated))
            info["largest_calibration_tie"] = Counter(calibrated).most_common(1)[0][1] / len(calibrated)
            local_results[name] = dict(zip(chosen, chosen_scores))
            public_results[name] = fox_scores
            if name in ("B", "C"):
                stressed = fit_projection(name, [r["vectors"][key] for r in injected], cal, protocol, config)
                stressed_scores = [raw for raw, _ in estimates(stressed, fox)]
                base_scores = [raw for raw, _ in fox_scores]
                rho = correlations(base_scores, stressed_scores)
                overlap = len(order(base_scores, 20) & order(stressed_scores, 20))
                info["timing_stress"] = {"rows_replaced": replacing, "spearman": rho, "top20_overlap": overlap,
                                         "source": "same fit testbed, timing-guarded out; no positivity inference"}
                limits = protocol["candidate_gate"]
                improvement = 100 * (report["A"]["local_vs_reference"]["fraction_outside_any_varying_reference_feature"]
                                     - info["local_vs_reference"]["fraction_outside_any_varying_reference_feature"])
                info["local_range_improvement_pp"] = improvement
                checks = {"calibration_shape": info["distinct_calibration_scores"] >= limits["min_distinct_calibration_scores"]
                          and info["largest_calibration_tie"] <= limits["max_calibration_tie_fraction"],
                          "retrospective_stress_stability": rho is not None and rho >= limits["stress_min_rank_spearman"]
                          and overlap >= limits["stress_min_top20_overlap"],
                          "development_range_improvement": improvement >= limits["regional_support_improvement_pp"]}
                info["candidate_checks"] = checks
                if all(checks.values()):
                    info["status"] = "EXPERIMENTAL_ARTIFACT"
                    path = output / "quality-models" / name
                    save_quality(path, model, {"hybrid": config["hybrid"], "fit_rows": len(fit),
                                 "reference_sha256": digest(mp), "protocol_sha256": digest(args.protocol),
                                 "fit_testbed": "russellmitchell", "calibration_testbed": "santos",
                                 "calibration_semantics": "guarded-unlabeled reference percentile"})
                    loaded, _, fingerprint = load_quality(path, hybrid=config["hybrid"], trust=True)
                    assert estimates(loaded, local[:10]) == chosen_scores[:10]
                    stored[name] = {"bundle": str(path.relative_to(output)), "sha256": fingerprint}
                else:
                    info["status"] = "MEASURED_ABLATION_NO_BUNDLE"
            else:
                info["status"] = "FROZEN_BASELINE"
                frozen = load(args.baseline / "evaluation" / "public_metrics.json")["routes"][NETWORK]["metrics"]
                info["timing_stress"] = frozen[key]["sensitivity"]
            report[name] = info

        for name, candidate in local_results.items():
            if name == "A":
                continue
            common = [key for key in local_results["A"] if key in candidate]
            a, b = ([values[key][0] for key in common] for values in (local_results["A"], candidate))
            report[name]["local_same_alerts_vs_A"] = {
                "rows": len(common), "raw_spearman": correlations(a, b),
                "top20_overlap": len(order(a, 20) & order(b, 20))}
        with (output / "local_ablation_scores.jsonl").open("x", encoding="utf-8") as stream:
            for key, data in source.items():
                scores = {name: {"raw": vals[key][0], "ecdf": vals[key][1],
                                 "hybrid_priority_score": (100 * (0.7 * vals[key][1] + 0.3 * data["wazuh_level"] / 16)
                                                           if data["wazuh_level"] is not None else None)}
                          for name, vals in local_results.items() if key in vals}
                json_line(stream, {"partition": key[0], "original_line": key[1], "wazuh_level": data["wazuh_level"],
                                   "event_family": data["family"], "route": data["route"],
                                   "protocol_group": data["group"], "history": data["quality"], "scores": scores})
        write_json(output / "ablation_results.json", {"scope": protocol["local_replay_and_fox_scope"],
                   "baseline_registry_retained": True, "new_candidate_artifacts": stored,
                   "local_wazuh_alerts": len(source), "retrospective_tcp_rows": len(historical),
                   "retrospective_coverage": len(historical) / counts["stats"][NETWORK]["in_simulation"],
                   "candidates": report})


if __name__ == "__main__":
    main()
