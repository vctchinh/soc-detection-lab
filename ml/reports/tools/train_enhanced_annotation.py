"""Freeze an episode split, train controlled Enhanced Annotation arms, and release holdout results."""

import argparse
from collections import Counter, defaultdict
import csv
from hashlib import sha256
import json
from pathlib import Path
import re
from time import perf_counter

import numpy as np
from threadpoolctl import threadpool_limits

from diagnose_interval_v1 import CACHE, OUT, PUBLIC, REPO, TRUTH, art_svg, read, require, table, write
from evaluate_local_annotation import ART, IN, OOT, BENIGN, files_lock, csv_rows, raw_rows
import evaluate_interval_v2_acquisitions as v2
from siem_ml import artifacts, enhanced
from siem_ml.alerts import History, adapt, original_clock
from siem_ml.common import digest_file as digest
from siem_ml.datasets import Cache
from siem_ml.splitting import check_overlap
from siem_ml.estimators import make_estimator
from siem_ml.features import Contract, FIELDS, extract
from siem_ml.preprocessing import Preprocessor
from siem_ml.training import resource_sample

VERSION = "annotation-enhanced-001"
DEST = OUT / VERSION
BUNDLES = REPO / "ml/artifacts/ait-base-ai-v1" / VERSION
ORIGINAL = ("dirb", "wpscan", "service_scan", "escalated_sudo_command")
TAX = (*ORIGINAL, "ssh_brute_force", "benign")
HISTORY = {"keys": 256, "per_key": 12000}
SEED = 260109
EXPERIMENT = {
    "public_only": ("full", ["public"]),
    "local_only": ("full", ["local"]),
    "public_local": ("full", ["public", "local"]),
    "public_local_ablated": ("semantic_ablation", ["public", "local"]),
    "enhanced_rule_only": ("rule_only", ["public", "local"]),
}
FRESH = "host-fit-20261209-111824-b318e8dd"
COLUMNS = tuple(enhanced.contract("full").columns)
FROZEN_COLUMNS = tuple(read(ART / "random_forest/feature_schema.json")["columns"])
ALL_COLUMNS = tuple(dict.fromkeys((*COLUMNS, *FROZEN_COLUMNS)))


def public_data(cache):
    split = read(ART / "random_forest/split_manifest.json")
    require(digest(CACHE / "manifest.json") == split["cache_manifest_sha256"]
            and cache.info["dataset"] == read(ART / "random_forest/dataset_manifest.json"), "AIT cache release mismatch")
    require(check_overlap(cache, cache.info["scenarios"]) == 0, "Public canonical overlap")
    rng = np.random.default_rng(SEED)
    vocab = {k: {v: i for i, v in enumerate(vs)} for k, vs in cache.vocab.items()}
    result, manifest = [], {}
    for role, scenarios in split["partitions"].items():
        for run in scenarios:
            cached = cache.rows(run)
            selected = {}
            for label in ORIGINAL:
                indexes = np.flatnonzero(cached["annotation"] == vocab["annotation"][label])
                take = min(600 if role == "train" else 400, len(indexes))
                selected.update({int(i): label for i in rng.choice(indexes, take, replace=False)})
            oot = [vocab["annotation"][x] for x in ("attacker_change_user", "dnsteal", "online_cracking")]
            indexes = np.flatnonzero(np.isin(cached["annotation"], oot))
            selected.update({int(i): "__oot__" for i in rng.choice(indexes, min(len(indexes), 300), replace=False)})
            # Explicit source evidence for background traffic. The annotation dash alone has no benign meaning.
            routine = vocab["rule_id"]["wazuh:52507"]
            indexes = np.flatnonzero((cached["annotation"] == vocab["annotation"]["-"]) & (cached["rule_id"] == routine))
            selected.update({int(i): "benign_candidate" for i in rng.choice(indexes, min(len(indexes), 220), replace=False)})
            ordinals = {int(cached[idx]["ordinal"]): (idx, label) for idx, label in selected.items()}
            member = f"ait_ads/{run}_wazuh.json"
            path = PUBLIC / member
            h = sha256()
            with path.open("rb") as f:
                for line_no, raw in enumerate(f, 1):
                    h.update(raw)
                    if line_no not in ordinals:
                        continue
                    idx, label = ordinals[line_no]
                    record = json.loads(raw)
                    alert = adapt(record, domain="ait", partition=run, ordinal=line_no)
                    row = cached[idx]
                    require(alert.dedup_key == row["key"].tobytes(), f"AIT identity mismatch at {run}/{line_no}")
                    original = cache.vocab["annotation"][row["annotation"]]
                    projected = dict(zip(ALL_COLUMNS, enhanced.project(record, alert, None, ALL_COLUMNS), strict=True))
                    for field in set(ALL_COLUMNS).intersection(cache.info["names"]):
                        projected[field] = cache.vocab[field][row[field]] if field in cache.vocab else float(row[field])
                    if label == "benign_candidate":
                        if projected["routine_event"] != "antivirus_update":
                            continue
                        label = "benign"
                    result.append({"domain": "public", "split": role, "run": run, "line": line_no,
                                   "label": label, "original_label": original, "label_confidence": "public_event_annotation"
                                   if label != "benign" else "conservative_observed_routine_update",
                                   "refs": f"{path}#L{line_no} | {PUBLIC / 'alerts_csv' / (run + '_alerts.txt')}#L{line_no+1}",
                                   "id": alert.alert_id, "key": alert.dedup_key.hex(), "features": projected})
            require(h.hexdigest() == cache.info["dataset"]["files"][member]["sha256"], f"Public raw digest mismatch: {run}")
            manifest[str(path)] = h.hexdigest()
    return result, {"source_raw_sha256": manifest, "split": split["partitions"],
                    "sampling": "fixed seed per split/scenario/label; at most 600 train or 400 evaluation per original class/scenario, evaluation is a stratified subset",
                    "benign": "unannotated source-confirmed freshclam database update only",
                    "ssh_public": "online_cracking tags retained as OOT proxy; inspected alerts are EVE HTTP decoder observations and cannot attest SSH brute force"}


def local_data():
    prior = OUT / "annotation-local-ground-truth-20261209"
    lock = read(prior / "ground_truth_lock.json")
    files_lock(prior, lock)
    historical = read(TRUTH / "ground_truth_lock.json")
    files_lock(TRUTH, historical)
    truth = defaultdict(dict)
    for r in csv_rows(prior / "ground_truth_annotation.csv"):
        truth[r["manager_source"]][int(r["arrival_seq"])] = r
    candidates = {(r["run_id"], int(r["arrival_seq"])): r for r in csv_rows(TRUTH / "ground_truth_interval.csv")
                  if r["ground_truth_label"] == "credential_activity" and r["label_status"] == IN}
    source_pins = read(prior / "ground_truth_evidence.json")["source_sha256"]
    fresh_directory = v2.ROOT / "acquisitions" / FRESH
    fresh_path = fresh_directory / "alerts.jsonl"
    fresh_meta, _, fresh_hashes = v2.lc.validate_published(fresh_directory)
    index, details, raw_fresh = v2.workload_evidence(fresh_directory, digest(fresh_directory / "SHA256SUMS"))
    require(index and fresh_meta["event_count"] > 0, "Fresh acquisition evidence missing")
    source_pins[str(fresh_path)] = fresh_hashes["alerts.jsonl"]
    for n, record in enumerate(raw_rows(fresh_path), 1):
        _, detail, refs = v2.classify(fresh_directory, n, record, index, details, {})
        label = BENIGN if detail in {"authorized_ssh_success", "authorized_ssh_lifecycle",
                                   "scripted_fim_operation_in_authorized_lab_directory"} else "ambiguous"
        truth[str(fresh_path)][n] = {"alert_id": record["id"], "label_status": label, "ground_truth_label": "",
                                   "evidence_reference": " | ".join(refs)}
    manifests, results = {}, []
    identities = defaultdict(set)
    repeated = []
    for path, labels in truth.items():
        path = Path(path)
        require(digest(path) == source_pins[str(path)], f"Local raw input changed: {path}")
        run = path.parent.name
        if run.startswith(("R201_", "R202_", "pilot-", "host-fit-20261209-084056")):
            role = "train"
        elif run.startswith(("R203_", "host-fit-20261209-095149")):
            role = "validation"
        else:
            role = "fresh" if run == FRESH else "test"
        manifests[run] = role
        state = History(**HISTORY)
        within = set()
        for n, line in enumerate(path.open("rb"), 1):
            record = json.loads(line)
            alert = adapt(record, domain="local", partition=run, ordinal=n)
            if alert.dedup_key in within:
                continue
            within.add(alert.dedup_key)
            key = v2.keys(record, line)
            for name, value in key.items():
                identities[(name, value)].add(role)
            projected = dict(zip(ALL_COLUMNS, enhanced.project(record, alert, state, ALL_COLUMNS), strict=True))
            if n not in labels:
                continue
            old = labels[n]
            require(old["alert_id"] == alert.alert_id, f"Source mismatch: {run}/{n}")
            status = old["label_status"]
            label = old["ground_truth_label"] if status == IN else {
                BENIGN: "benign", OOT: "__oot__"}.get(status, "__unresolved__")
            refs = old["evidence_reference"]
            if (run, n) in candidates:
                evidence = candidates[run, n]
                require(evidence["alert_id"] == alert.alert_id and projected["auth_event"] == "ssh_failure",
                        f"SSH episode requires a verified failed-auth source: {run}/{n}")
                label, refs = "ssh_brute_force", evidence["evidence_reference"]
            results.append({"domain": "local", "split": role, "run": run, "line": n, "label": label,
                            "original_label": label if label in ORIGINAL else "",
                            "label_confidence": "provisional_source_correspondence" if label != "__unresolved__" else "unresolved",
                            "refs": refs, "id": alert.alert_id, "key": alert.dedup_key.hex(), "features": projected,
                            "volatile_keys": [sha256(repr((k,v)).encode()).hexdigest() for k,v in key.items()]})
    overlaps = {sha256(repr(k).encode()).hexdigest() for k, scopes in identities.items() if len(scopes) > 1}
    for row in results:
        if overlaps.intersection(row.pop("volatile_keys")):
            repeated.append({k:row[k] for k in ("run", "line", "id", "split", "label")})
    excluded = {x["id"] for x in repeated}
    return [r for r in results if r["id"] not in excluded], {"run_splits": manifests, "inputs_sha256": source_pins,
           "excluded_cross_split_occurrences": repeated, "overlapping_identity_keys": len(overlaps),
           "annotation_source_lock": digest(prior / "ground_truth_lock.json"),
           "ssh_source_lock": digest(TRUTH / "ground_truth_lock.json"),
           "fresh": {"run": FRESH, "source_receipt": raw_fresh,
                     "role_for_v1": "fresh evaluation only; V2 role and assets unaffected"},
           "http_beaconing": "excluded from taxonomy: all verified episodes use one lab/implementation and no independent fresh positive"}


def freeze(directory):
    require(not directory.exists(), "Choose a new output directory")
    cached = Cache(CACHE)
    public, public_meta = public_data(cached)
    local, local_meta = local_data()
    rows = public + local
    # Same canonical alert cannot contribute evidence in more than one split or domain.
    multiplicity = defaultdict(set)
    for r in rows:
        multiplicity[r["key"]].add((r["domain"], r["split"]))
    sharing = {k for k, scopes in multiplicity.items() if len(scopes) > 1}
    rows = [r for r in rows if r["key"] not in sharing]
    cohort = defaultdict(Counter)
    groups = defaultdict(set)
    for r in rows:
        cohort[r["domain"] + "/" + r["split"]][r["label"]] += 1
        groups[(r["domain"], r["split"], r["label"])].add(r["run"])
    for cls in ("ssh_brute_force", "benign"):
        require(len(groups["local", "train", cls]) >= 2 and len(groups["local", "validation", cls]) >= 1
                and len(groups["local", "test", cls] | groups["local", "fresh", cls]) >= 1,
                f"{cls} has insufficient episode support")
    for role in ("train", "validation", "test"):
        require(groups["public", role, "benign"], f"Public routine evidence missing in {role}")
    directory.mkdir(parents=True)
    with (directory / "locked_features.jsonl").open("x") as out:
        for r in rows:
            out.write(json.dumps(r, allow_nan=False) + "\n")
    table(directory / "ground_truth_enhanced.csv", [{k:r[k] for k in ("domain", "split", "run", "line", "id",
                    "label", "original_label", "label_confidence", "refs")} for r in rows])
    write(directory / "split_manifest.json", {"taxonomy": TAX, "public": public_meta, "local": local_meta,
          "support": cohort, "episode_support": {"/".join(k): sorted(v) for k,v in groups.items()},
          "cross_split_canonical_hashes_excluded": len(sharing), "seed": SEED, "experiments": EXPERIMENT,
          "selection": "validation only; select enhanced full vs ablation by mean domain open-set accuracy, tie-break by common-original macro recall"})
    write(directory / "dataset_lock.json", {"files": {n: digest(directory / n) for n in
          ("split_manifest.json", "ground_truth_enhanced.csv", "locked_features.jsonl")},
          "implementation_sha256": digest(Path(__file__)), "projection_sha256": digest(Path(enhanced.__file__))})


def matrix(rows, contract):
    return contract.transform({k: [r["features"][k] for r in rows] for k in contract.columns})


def truth_ids(rows):
    return np.array([TAX.index(r["label"]) if r["label"] in TAX else -1 for r in rows])


def calibration(y, probs):
    if not len(y):
        return {}
    confidence = probs.max(axis=1)
    correct = probs.argmax(axis=1) == y
    bins = np.minimum((confidence * 10).astype(int), 9)
    one_hot = np.eye(len(TAX))[y]
    return {"nll": float(-np.log(np.maximum(probs[np.arange(len(y)), y], 1e-12)).mean()),
            "brier": float(np.square(one_hot - probs).sum(axis=1).mean()),
            "ece_10_bins": float(sum(mask.mean() * abs(confidence[mask].mean()-correct[mask].mean())
                  for i in range(10) if (mask := bins == i).any()))}


def measure(rows, probs, threshold, *, common=False):
    y = truth_ids(rows)
    predicted = probs.argmax(axis=1)
    confidence = probs.max(axis=1)
    accept = confidence >= threshold
    decision = np.where(accept, predicted, -1)
    including = np.array([r["label"] in ORIGINAL if common else r["label"] != "__unresolved__" for r in rows])
    ins = including & (y >= 0)
    oots = including & (y == -1)
    def ratio(k, n):
        return float(k/n) if n else None

    in_count = int(ins.sum())
    out_count = int(oots.sum())
    good = int(((decision == y) & ins).sum())
    rejected = int((oots & ~accept).sum())
    classes = ORIGINAL if common else TAX
    per_class = {}
    for i, label in enumerate(classes):
        actual = ins & (y == i)
        guessed = ins & (decision == i)
        tp = int((actual & guessed).sum())
        support, assigned = int(actual.sum()), int(guessed.sum())
        per_class[label] = {"support": support, "assigned": assigned, "correct": tp, "recall": ratio(tp,support),
                            "precision": ratio(tp,assigned), "f1": ratio(2 * tp,support + assigned)}
    supported = [x for x in per_class.values() if x["support"]]
    coords = (*TAX, "__abstain__")
    confusion = {k: dict.fromkeys(coords, 0) for k in (*classes, "__oot__")}
    for i, r in enumerate(rows):
        if including[i]:
            confusion[r["label"]][coords[decision[i]]] += 1
    benign = per_class.get("benign", {})
    return {"rows": len(rows), "IN_support": in_count, "OOT_support": out_count, "unresolved": int((~including).sum()),
            "IN_accuracy": ratio(good,in_count), "IN_top1": ratio(((predicted == y) & ins).sum(),in_count),
            "macro_f1_supported": ratio(sum(c["f1"] for c in supported),len(supported)),
            "balanced_accuracy_supported": ratio(sum(c["recall"] for c in supported),len(supported)),
            "accepted_coverage": float(accept.mean()) if len(rows) else None,
            "selective_accuracy_IN": ratio(good,(ins & accept).sum()),
            "benign_recall": benign.get("recall"), "OOT_rejection": ratio(rejected,out_count),
            "open_set_accuracy": ratio(good + rejected,in_count + out_count),
            "per_class": per_class, "confusion": confusion, "calibration": calibration(y[ins], probs[ins])}


def choose_validation(model, prep, contract, grouped):
    validation = grouped["validation"]
    split = {d: np.array([r["domain"] == d for r in validation]) for d in ("public","local")}
    y = truth_ids(validation)
    by_domain = {d: [r for r in validation if r["domain"] == d] for d in split}
    x = prep.transform(matrix(validation, contract))
    known = (y >= 0) & np.isin(y, model.classes_)
    candidates = (0.75, 1.0, 1.25, 1.5, 2.0, 3.0)
    def loss(probs):
        return float(np.mean([-np.log(np.maximum(probs[known & domain, y[known & domain]], 1e-12)).mean()
                              for domain in split.values() if (known & domain).any()]))
    raw = enhanced.probability(model, x, len(TAX))
    temperature = min(candidates, key=lambda t: loss(enhanced.probability(model, x, len(TAX), t)))
    p = enhanced.probability(model, x, len(TAX), temperature)
    thresholds = (0.0, 0.40, 0.50, 0.60, 0.70, 0.80, 0.90, 0.95)
    grid = []
    for t in thresholds:
        m = {d:measure(by_domain[d], p[mask], t) for d, mask in split.items()}
        closed = {d:measure(by_domain[d], p[mask], t, common=True) for d, mask in split.items()}
        open_mean = float(np.mean([m[d]["open_set_accuracy"] for d in split]))
        original_macro = closed["public"]["balanced_accuracy_supported"]
        grid.append((open_mean, original_macro, t))
    # Keep at least 90% of this arm's best public original macro recall on validation.
    floor = .90 * max(r[1] for r in grid)
    objective, original, threshold = max(r for r in grid if r[1] >= floor)
    return temperature, threshold, {"mean_open_set": objective, "public_original_macro_recall": original,
            "public_original_floor": floor, "grid": grid, "before_balanced_domain_NLL": loss(raw),
            "after_balanced_domain_NLL": loss(p), "calibration_support": int(known.sum()),
            "temperature_grid": candidates}


def fit_and_evaluate(directory, bundle_root):
    lock = read(directory / "dataset_lock.json")
    files_lock(directory, lock)
    require(lock["implementation_sha256"] == digest(Path(__file__)) and
            lock["projection_sha256"] == digest(Path(enhanced.__file__)), "Locked implementation drift")
    rows = raw_rows(directory / "locked_features.jsonl")
    train = [r for r in rows if r["split"] == "train" and r["label"] in TAX]
    grouped = defaultdict(list)
    for r in rows:
        grouped[r["split"]].append(r)
    cohorts = {f"{domain}_{role}":[r for r in grouped[role] if r["domain"] == domain]
               for domain, role in (("public","test"),("local","test"),("local","fresh"),("public","validation"),("local","validation"))}
    models, description = {}, {}
    for key, (schema, domains) in EXPERIMENT.items():
        selected = [r for r in train if r["domain"] in domains]
        contract = enhanced.contract(schema)
        data = matrix(selected, contract)
        if schema == "rule_only":
            estimator, scale = make_estimator("logistic", {"max_iter":3000, "tol":1e-3, "C":0.25}, SEED, 1)
        else:
            estimator, scale = make_estimator("random_forest", {"n_estimators":96, "min_samples_leaf":3,
                                                               "max_depth":16}, SEED, 1)
        counts = Counter((r["label"],r["domain"]) for r in selected)
        sources = Counter(k for k,_ in counts)
        weights = np.array([1 / (counts[r["label"],r["domain"]] * sources[r["label"]]) for r in selected])
        weights *= len(weights) / weights.sum()
        prep = Preprocessor(contract, scale)
        prep.fit(data)
        estimator.fit(prep.transform(data), truth_ids(selected), sample_weight=weights)
        require(schema != "rule_only" or int(estimator.n_iter_[0]) < estimator.max_iter,
                "Enhanced Rule-only did not converge")
        temp, threshold, validation = choose_validation(estimator, prep, contract, grouped)
        description[key] = {"training_support": dict(Counter(r["label"] for r in selected)),
                            "scope": domains, "threshold": threshold, "temperature": temp,
                            "validation_selection": validation, "contract": contract.snapshot()}
        models[key] = estimator, prep, contract, temp, threshold
    winner = max(("public_local","public_local_ablated"),
                 key=lambda k: (description[k]["validation_selection"]["mean_open_set"],
                                description[k]["validation_selection"]["public_original_macro_recall"]))
    # Evaluate frozen only after arm/threshold selection.
    frozen_select = read(ART / "selection.json")
    require(frozen_select["winner"] == "random_forest" and
            digest(ART / "random_forest/SHA256.json") == frozen_select["bundle_manifest_sha256"]["random_forest"],
            "Frozen winner checksum mismatch")
    frozen = artifacts.load(ART / "random_forest", trusted=True)
    models["frozen_annotation"] = (*frozen[:3], 1.0, frozen[3]["confidence_threshold"])
    metrics, summary, per_class, pred = {}, [], [], []
    for name, (est, prep, contract, tmp, threshold) in models.items():
        metrics[name] = {}
        for cohort, r in cohorts.items():
            if not r:
                continue
            start = perf_counter()
            x = prep.transform(matrix(r, contract))
            probs = enhanced.probability(est, x, len(TAX), tmp)
            elapsed = perf_counter() - start
            common = measure(r, probs, threshold, common=True)
            apples = measure(r, probs, threshold)
            if name != "frozen_annotation":
                uncalibrated = enhanced.probability(est, x, len(TAX))
                apples["uncalibrated_IN"] = measure(r, uncalibrated, threshold)["calibration"]
            # Frozen is evaluated only in the original-class comparison plus dedicated OOT abstention.
            metrics[name][cohort] = {"common_original": common,
                "enhanced_taxonomy": apples if name != "frozen_annotation" else None,
                "OOT_rejection": apples["OOT_rejection"], "matrix_inference_seconds": elapsed,
                "matrix_alerts_per_second": len(r)/elapsed}
            report = apples if name != "frozen_annotation" else common
            summary.append({"model":name, "cohort":cohort, "evaluation_taxonomy": "six" if name != "frozen_annotation" else "original_only",
                **{k:report[k] for k in ("rows","IN_support","IN_accuracy","accepted_coverage","macro_f1_supported",
                   "balanced_accuracy_supported","benign_recall","open_set_accuracy","selective_accuracy_IN")},
                "common_original_accuracy": common["IN_accuracy"], "common_original_macro_f1": common["macro_f1_supported"],
                "OOT_rejection": apples["OOT_rejection"], "matrix_alerts_per_second":len(r)/elapsed})
            per_class.extend({"model":name,"cohort":cohort,"class":k}|v for k,v in report["per_class"].items())
            table(directory / f"confusion_{cohort}_{name}.csv", [{"truth":k}|v for k,v in report["confusion"].items()])
            for row, scores in zip(r, probs, strict=True):
                i = int(scores.argmax())
                confidence = float(scores[i])
                pred.append({k:row[k] for k in ("run","line","id","label")} | {"model": name, "cohort":cohort,
                        "top1": TAX[i], "confidence":confidence, "accepted":confidence>=threshold,
                        **{f"p_{k}":float(p) for k,p in zip(TAX,scores,strict=True)}})
    table(directory / "evaluation_summary.csv", summary)
    table(directory / "per_class_metrics.csv", per_class)
    table(directory / "holdout_predictions.csv", pred)
    write(directory / "evaluation_metrics.json", {"selection": winner, "configuration": description, "metrics": metrics})
    for name in (winner, "enhanced_rule_only"):
        est, prep, spec, tmp, threshold = models[name]
        validation = cohorts["public_validation"][:30] + cohorts["local_validation"][:30]
        example = spec.transform({k:[r["features"][k] for r in validation] for k in spec.columns})
        expected = enhanced.probability(est, prep.transform(example), len(TAX), tmp)
        metadata = {"model_version":f"ait-base-ai-v1/{VERSION}/{name}", "parent_model_version":f"ait-base-ai-v1/annotation-002/random_forest",
                    "target_kind":"annotation", "taxonomy":TAX, "taxonomy_version":"enhanced-annotation-1",
                    "confidence_threshold":threshold, "temperature":tmp, "history":HISTORY, "contract_sha256":spec.digest,
                    "dataset_sha256":digest(directory/"dataset_lock.json"), "split_sha256":digest(directory/"split_manifest.json"),
                    "deployment_status":"experimental", "eligible_for_selection":False, "input_schema":"canonical-wazuh-alert-v1",
                    "scope":"out-of-band shadow scoring; preserve Manager severity and alerts"}
        bundle = bundle_root / name
        artifacts.publish(bundle, est, prep, {"metadata.json":metadata, "feature_schema.json":spec.snapshot(),
           "dataset_manifest.json":lock, "split_manifest.json":read(directory/"split_manifest.json"),
           "sampling_manifest.json":description[name], "metrics.json":metrics[name], "config.json":description[name],
           "class_mapping.json":{"taxonomy":TAX,"estimator_classes":est.classes_.tolist()},
           "dependencies.json":artifacts.dependencies(), "reload_reference.json":{"vectors":[r["features"] for r in validation],
                                                                                 "probabilities":expected.tolist()}})
        model2, prep2, contract2, meta2 = artifacts.load(bundle,trusted=True)
        again = enhanced.probability(model2,prep2.transform(matrix(validation,contract2)),len(TAX),meta2["temperature"])
        require(np.array_equal(expected,again), "Reload predictions drifted")
    return winner


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("phase", choices=("freeze", "train"))
    parser.add_argument("--output", type=Path, default=DEST)
    parser.add_argument("--bundles", type=Path, default=BUNDLES)
    args = parser.parse_args()
    with threadpool_limits(limits=1), resource_sample(1250):
        if args.phase == "freeze":
            freeze(args.output)
        else:
            print(fit_and_evaluate(args.output, args.bundles))


if __name__ == "__main__":
    main()
