"""Fit and select semantic V1 candidates using public development scenarios only."""
import argparse
from collections import Counter
import csv
from dataclasses import dataclass
import hashlib
import importlib.util
from pathlib import Path
import sys
from time import monotonic

import numpy as np
from scipy.optimize import minimize_scalar
from scipy.special import softmax
from sklearn.ensemble import ExtraTreesClassifier
from sklearn.utils.class_weight import compute_sample_weight
from threadpoolctl import threadpool_limits

import semantic as sem
from siem_ml import artifacts
from siem_ml.common import digest_file, digest_json, read_json, write_json
from siem_ml.datasets import Cache
from siem_ml.estimators import make_estimator
from siem_ml.evaluation import aligned_scores, choose_threshold, metrics
from siem_ml.preprocessing import Preprocessor
from siem_ml.splitting import Taxonomy

ROOT = Path(__file__).resolve().parents[3]
CACHE = ROOT / "ml/artifacts/work/ait-cache-v1-txt"
BASE = ROOT / "ml/artifacts/ait-base-ai-v1"
CONFIG = ROOT / "ml/configs/training.json"
SEED = 1729
FOLDS = (("fox", "wardbeck"), ("harrison", "shaw"), ("russellmitchell", "wheeler"))
DEVELOPMENT = tuple(sorted(sum(FOLDS, ())))
TEST = ("santos", "wilson")
CAP_PER_CLASS_SCENARIO = 8000
MODES = ("A", "B", "C", "D")
BASE_MODELS = ("logistic", "random_forest", "extra_trees")
BIN_EDGES = np.linspace(0, 1, 11)
ROOTS_PROTECTED = ("ml/artifacts/ait-base-ai-v1", "ml/src/siem_ml", "ml/configs", "ml/v2",
                   "ml/outputs/base-ai-v1/annotation-enhanced-001")


def write_csv(path, rows):
    rows = list(rows)
    if not rows:
        return
    with path.open("x", newline="", encoding="utf-8") as stream:
        writer = csv.DictWriter(stream, list(dict.fromkeys(key for row in rows for key in row)))
        writer.writeheader()
        writer.writerows(rows)


def code_hashes():
    return {p.name: digest_file(p) for p in (Path(__file__), Path(sem.__file__))}


def protected_hashes():
    return {str(p.relative_to(ROOT)): digest_file(p) for root in ROOTS_PROTECTED
            for p in sorted((ROOT / root).rglob("*")) if p.is_file()}


def configure_vendor(out):
    vendor = out / "vendor"
    if vendor.is_dir():
        sys.path.append(str(vendor.resolve()))
    return (*BASE_MODELS, "xgboost") if importlib.util.find_spec("xgboost") else BASE_MODELS


class Dataset:
    def __init__(self, directory, scenarios):
        self.directory = directory
        self.cache = Cache(CACHE)
        self.semantic = {s: sem.semantic_rows(directory / "features", s) for s in scenarios}
        self.rows = {s: self.cache.rows(s) for s in scenarios}
        if not all(len(self.semantic[s]) == len(self.rows[s]) for s in scenarios):
            raise ValueError("Semantic cache is misaligned with canonical cache")
        self.hash = digest_file(CACHE / "manifest.json")
        self.feature_digests = {s: read_json(directory / "features" / f"{s}.json")["sha256"] for s in scenarios}

    def columns(self, scenario, values, contract):
        original = self.rows[scenario][values]
        new = self.semantic[scenario][values]
        raw = {name: (self.cache.vocab[name][original[name]] if name in self.cache.vocab else original[name])
               for name in contract.columns if name not in sem.COLUMNS}
        raw.update(sem.text_columns(new, [k for k in contract.columns if k in sem.COLUMNS]))
        return contract.transform(raw)


@dataclass
class Target:
    kind: str
    taxonomy: Taxonomy
    original: object
    metadata: dict
    bundle: Path
    labels: dict
    eligible: dict

    @property
    def classes(self):
        return self.taxonomy.classes


def load_target(data, kind):
    frozen = BASE / f"{kind}-002"
    selection = read_json(frozen / "selection.json")
    bundle = frozen / selection["winner"]
    if digest_file(bundle / "SHA256.json") != selection["bundle_manifest_sha256"][bundle.name]:
        raise ValueError("Frozen bundle identity drift")
    meta, contract = artifacts.verify(bundle)
    spec = read_json(CONFIG)
    split = read_json(bundle / "split_manifest.json")
    if (split["cache_manifest_sha256"] != data.hash or split["partitions"] != spec["split"]
            or tuple(split["partitions"]["test"]) != TEST or spec["policies"][kind] != meta["label_policy"]):
        raise ValueError("Frozen data, split or taxonomy drift")
    taxonomy = Taxonomy(data.cache, kind, meta["label_policy"], class_order=meta["taxonomy"])
    labels = {s: taxonomy.labels(rows) for s, rows in data.rows.items()}
    return Target(kind, taxonomy, contract, meta, bundle, labels,
                  {s: np.flatnonzero(y >= 0) for s, y in labels.items()})


def spread(indices, rows, rng, cap):
    if len(indices) <= cap:
        return indices
    selected = rows[indices]
    strata = np.rec.fromarrays([selected["episode"], selected["template"], selected["time_bin"]],
                               names=("episode", "template", "time"))
    randomized = rng.permutation(len(indices))
    positions = randomized[np.argsort(strata[randomized], kind="stable")]
    ordered = strata[positions]
    starts = np.r_[0, np.flatnonzero(ordered[1:] != ordered[:-1]) + 1]
    ranks = np.arange(len(indices)) - np.repeat(starts, np.diff(np.r_[starts, len(indices)]))
    priority = np.lexsort((rng.random(len(indices)), ranks))
    return indices[positions[priority[:cap]]]


def picks(data, target, scenarios):
    rng = np.random.default_rng(SEED)
    selected = {}
    for scenario in scenarios:
        y = target.labels[scenario]
        selected[scenario] = np.sort(np.concatenate([
            spread(np.flatnonzero(y == i), data.rows[scenario], rng, CAP_PER_CLASS_SCENARIO)
            for i in range(len(target.classes))]))
    labels = np.concatenate([target.labels[s][ids] for s, ids in selected.items()])
    counts = np.bincount(labels, minlength=len(target.classes))
    if not counts.min():
        raise ValueError(f"Train misses a class for {target.kind}/{scenarios}")
    evidence = {"total": len(labels), "cap_per_scenario_class": CAP_PER_CLASS_SCENARIO, "seed": SEED,
                "scenario_class_counts": {s: np.bincount(target.labels[s][p], minlength=len(target.classes)).tolist()
                                          for s, p in selected.items()},
                "selected_index_sha256": {s: hashlib.sha256(p.astype("<i8").tobytes()).hexdigest()
                                          for s, p in selected.items()}}
    return selected, labels, evidence


def estimator(name, seed=SEED):
    if name == "logistic":
        params = {"C": .2, "solver": "lbfgs", "tol": .001, "max_iter": 2000, "class_weight": "balanced"}
        model, scale = make_estimator(name, params, seed, 1)
    elif name == "random_forest":
        params = {"n_estimators": 64, "max_depth": 10, "min_samples_leaf": 12, "class_weight": "balanced_subsample"}
        model, scale = make_estimator(name, params, seed, 1)
    elif name == "extra_trees":
        params = {"n_estimators": 64, "max_depth": 14, "min_samples_leaf": 4, "class_weight": "balanced"}
        model, scale = ExtraTreesClassifier(**params, random_state=seed, n_jobs=1), False
    else:
        from xgboost import XGBClassifier
        params = {"n_estimators": 72, "max_depth": 5, "learning_rate": .14, "min_child_weight": 3,
                  "tree_method": "hist", "eval_metric": "mlogloss", "n_jobs": 1}
        model, scale = XGBClassifier(**params, random_state=seed), False
    return model, scale, params


def train(data, selected, y, contract, algo):
    model, scale, params = estimator(algo)
    columns = [data.columns(s, idx, contract) for s, idx in selected.items()]
    table = {name: np.concatenate([block[name] for block in columns]) for name in contract.columns}
    prep = Preprocessor(contract, scale).fit(table)
    x = prep.transform(table)
    kwargs = {"sample_weight": compute_sample_weight("balanced", y)} if algo == "xgboost" else {}
    model.fit(x, y, **kwargs)
    if algo == "logistic" and int(model.n_iter_[0]) >= params["max_iter"]:
        raise ValueError("Logistic fit reached iteration limit")
    return model, prep, params


def predict(data, target, scenario, model, prep, contract):
    idx = target.eligible[scenario]
    scores = []
    for start in range(0, len(idx), 24576):
        columns = data.columns(scenario, idx[start:start + 24576], contract)
        scores.append(aligned_scores(model, prep.transform(columns), len(target.classes)))
    return target.labels[scenario][idx], np.concatenate(scores)


def combined(blocks):
    return tuple(map(np.concatenate, zip(*blocks.values(), strict=True)))


def reliability(scores, correct):
    bins = np.minimum((scores * 10).astype(int), 9)
    counts = np.bincount(bins, minlength=10)
    total = len(scores)
    result = []
    for i, n in enumerate(counts.tolist()):
        keep = bins == i
        result.append({"low": float(BIN_EDGES[i]), "high": float(BIN_EDGES[i+1]), "count": n,
                       "confidence": float(scores[keep].mean()) if n else None,
                       "accuracy": float(correct[keep].mean()) if n else None})
    ece = sum(abs(row["confidence"] - row["accuracy"]) * row["count"] / total
              for row in result if row["count"]) if total else None
    return result, ece


def public_metrics(y, p, classes, threshold):
    m = metrics(y, p, classes, threshold, average_precision=False)
    confidence, prediction = p.max(axis=1), p.argmax(axis=1)
    accept = confidence >= threshold
    good = y == prediction
    reliability_table, _ = reliability(confidence, good)
    for i, label in enumerate(classes):
        positive = y == i
        m["per_class"][label]["accepted_recall"] = float((accept & good & positive).sum() / positive.sum()) if positive.any() else None
    m["accepted_recall"] = float((accept & good).mean())
    m["reliability"] = reliability_table
    return m


def temperature_transform(p, temperature):
    return softmax(np.log(np.clip(p, 1e-12, 1)) / temperature, axis=1)


def calibrate(blocks):
    # Each group supplies equal weight to the temperature fit. AIT development
    # labels are conditional on the taxonomy, so calibration is conditional too.
    y, p = combined(blocks)
    logp = np.log(np.clip(p, 1e-12, 1))
    weights = np.concatenate([np.full(len(ys), 1 / len(ys)) for ys, _ in blocks.values()])
    def loss(log_temperature):
        pred = softmax(logp / np.exp(log_temperature), axis=1)
        return float(np.average(-np.log(pred[np.arange(len(y)), y].clip(1e-15, 1)), weights=weights))
    fitted = minimize_scalar(loss, bounds=(np.log(.15), np.log(8)), method="bounded", options={"xatol": 1e-3})
    if not fitted.success:
        raise ValueError("Temperature fit did not converge")
    return float(np.exp(fitted.x))


def validation_metrics(target, blocks, threshold):
    by_scenario = {s: public_metrics(*values, target.classes, threshold) for s, values in blocks.items()}
    pooled = public_metrics(*combined(blocks), target.classes, threshold)
    return {"mean_scenario_macro_f1": float(np.mean([m["macro_f1"] for m in by_scenario.values()])),
            "mean_scenario_balanced_accuracy": float(np.mean([m["balanced_accuracy"] for m in by_scenario.values()])),
            "by_scenario": by_scenario, "pooled": pooled}


def rank(result):
    m = result["cv"]
    return (-m["mean_scenario_macro_f1"], -m["mean_scenario_balanced_accuracy"],
            -m["pooled"]["macro_f1"], result["id"])


def feature_importance(model, prep):
    if hasattr(model, "coef_"):
        magnitudes = np.abs(model.coef_).mean(axis=0)
        measure = "mean_absolute_coefficient"
    else:
        magnitudes = model.feature_importances_
        measure = "estimator_feature_importance"
    result = {name: float(magnitudes[i]) for i, name in enumerate(prep.numeric)}
    index = len(prep.numeric)
    for name, cats, infrequent in zip(prep.categories, getattr(prep.encoder, "categories_", ()),
                                      getattr(prep.encoder, "infrequent_categories_", ()), strict=True):
        width = len(cats) if infrequent is None else len(cats) - len(infrequent) + 1
        result[name] = float(magnitudes[index:index+width].sum())
        index += width
    if index != len(magnitudes):
        raise ValueError("Importance dimensions do not match the preprocessing map")
    return {"measure": measure, "by_feature": result}


def fit_temperature_cv(target, blocks):
    threshold = target.metadata["confidence_threshold"]
    temps, calibrated = {}, {}
    for val in FOLDS:
        temp = calibrate({s: b for s, b in blocks.items() if s not in val})
        temps["|".join(val)] = temp
        for s in val:
            y, p = blocks[s]
            calibrated[s] = y, temperature_transform(p, temp)
    y, p = combined(calibrated)
    # The alternate threshold comes from cross-calibrated OOF positives only.
    return {"calibration_in_taxonomy_only": True, "cross_fit_temperatures": temps,
            "ranges": {"temperature": [.15, 8], "threshold_minimum_pooled_coverage": .8},
            "refit_temperature": calibrate(blocks), "alternate_threshold": choose_threshold(y, p),
            "cross_calibrated_at_frozen_threshold": validation_metrics(target, calibrated, threshold)}


def publish_candidate(data, target, directory, choice, sample, calibration):
    variant, algo = choice["variant"], choice["algorithm"]
    selected, labels, evidence = sample
    contract = sem.contract(variant, target.original)
    model, prep, params = train(data, selected, labels, contract, algo)
    threshold = target.metadata["confidence_threshold"]
    semantic_hash = {s: data.feature_digests[s] for s in DEVELOPMENT}
    split = {"train": list(DEVELOPMENT), "development_group_folds": [list(p) for p in FOLDS], "test": list(TEST),
             "cache_manifest_sha256": data.hash, "cache_sha256": {s + ".bin": data.cache.info["sha256"][s + ".bin"] for s in DEVELOPMENT},
             "semantic_development_sha256": semantic_hash}
    scenario = DEVELOPMENT[0]
    idx = target.eligible[scenario][:96]
    reference = aligned_scores(model, prep.transform(data.columns(scenario, idx, contract)), len(target.classes))
    version = f"{sem.VERSION}/{target.kind}/{choice['id']}"
    dependencies = artifacts.dependencies()
    artifact_runtime = dict(dependencies)
    if algo == "xgboost":
        import xgboost
        artifact_runtime["xgboost"] = xgboost.__version__
    docs = {"metadata.json": {"model_version": version, "target_kind": target.kind, "taxonomy": target.classes,
                              "label_policy": target.taxonomy.policy, "contract_sha256": contract.digest,
                              "taxonomy_version": target.taxonomy.policy["version"], "deployment_status": "experimental",
                              "confidence_threshold": threshold, "split_sha256": digest_json(split),
                              "dataset_sha256": digest_json(data.cache.info["dataset"]), "implementation": code_hashes(),
                              "history": sem.HISTORY_LIMITS if variant != "A" else target.metadata["history"],
                              "alternate_confidence": ({k: calibration[k] for k in ("refit_temperature", "alternate_threshold")}
                                                       if calibration else None)},
            "feature_schema.json": contract.snapshot(),
            "class_mapping.json": {"taxonomy": target.classes, "estimator_classes": model.classes_.tolist()},
            "split_manifest.json": split, "dataset_manifest.json": data.cache.info["dataset"],
            "sampling_manifest.json": evidence, "metrics.json": choice,
            "config.json": {"variant": variant, "algorithm": algo, "parameters": params,
                            "runtime": artifact_runtime, "calibration": calibration,
                            "projector_receipts": semantic_hash, "code_sha256": code_hashes()},
            "dependencies.json": dependencies, "reload_reference.json": {"scenario": scenario, "positions": idx.tolist(),
                                                                         "probabilities": reference.tolist()}}
    bundle = directory / choice["id"]
    artifacts.publish(bundle, model, prep, docs)
    return bundle, feature_importance(model, prep)


def development(out, kind, models):
    if set(DEVELOPMENT).intersection(TEST):
        raise ValueError("Development and regression test overlap")
    data = Dataset(out, DEVELOPMENT)
    target = load_target(data, kind)
    root = out / kind
    root.mkdir(exist_ok=True)
    if (root / "selection_lock.json").exists():
        raise FileExistsError("Selection already locked")
    folds = {val: picks(data, target, tuple(s for s in DEVELOPMENT if s not in val)) for val in FOLDS}
    threshold = target.metadata["confidence_threshold"]
    results = []
    best_semantic, best_blocks = None, None
    for variant in MODES:
        contract = sem.contract(variant, target.original)
        for algo in models:
            name = f"{variant}_{algo}"
            # The trial is complete only after all held-out scenarios are scored.
            path = root / f"{name}.json"
            arrays = root / f"{name}.oof.npz"
            start = monotonic()
            if path.exists() and arrays.exists():
                result = read_json(path)
                if result["code_sha256"] != code_hashes() or result["oof_sha256"] != digest_file(arrays):
                    raise ValueError(f"Checkpoint changed for {name}")
                with np.load(arrays, allow_pickle=False) as table:
                    blocks = {s: (target.labels[s][target.eligible[s]], table[s]) for s in DEVELOPMENT}
            else:
                blocks = {}
                for validation, (indices, y, _) in folds.items():
                    model, prep, _ = train(data, indices, y, contract, algo)
                    for scenario in validation:
                        blocks[scenario] = predict(data, target, scenario, model, prep, contract)
                blocks = {s: blocks[s] for s in DEVELOPMENT}
                np.savez(arrays, **{s: p.astype(np.float32) for s, (_, p) in blocks.items()})
                # Use the exact stored OOF values for fresh and resumed trials.
                blocks = {s: (y, p.astype(np.float32).astype(np.float64)) for s, (y, p) in blocks.items()}
                result = {"id": name, "variant": variant, "algorithm": algo, "target": kind,
                          "threshold": threshold, "cv": validation_metrics(target, blocks, threshold),
                          "oof_sha256": digest_file(arrays), "code_sha256": code_hashes(),
                          "seconds": monotonic() - start}
                artifacts._atomic_json(path, result)
            results.append(result)
            if variant != "A" and (best_semantic is None or rank(result) < rank(best_semantic)):
                best_semantic, best_blocks = result, blocks
            print(f"{kind} {name}: mean scenario F1={result['cv']['mean_scenario_macro_f1']:.5f} "
                  f"pooled={result['cv']['pooled']['macro_f1']:.5f}", flush=True)
    best_original = min((r for r in results if r["variant"] == "A"), key=rank)
    matched_original = next(r for r in results if r["variant"] == "A" and r["algorithm"] == best_semantic["algorithm"])
    jobs = {r["id"]: r for r in (best_original, matched_original, best_semantic)}
    final_picks = picks(data, target, DEVELOPMENT)
    calibration = fit_temperature_cv(target, best_blocks)
    bundles, importance = {}, {}
    for name, result in jobs.items():
        bundle, importance[name] = publish_candidate(data, target, root / "bundles", result, final_picks,
                                                     calibration if name == best_semantic["id"] else None)
        bundles[name] = digest_file(bundle / "SHA256.json")
    summary = {"trials": results, "calibration": calibration, "importance": importance,
               "fold_sampling": {"|".join(val): s[2] for val, s in folds.items()}, "final_sampling": final_picks[2]}
    write_json(root / "development.json", summary)
    lock = {"target": kind, "best_semantic": best_semantic["id"], "best_original": best_original["id"],
            "matched_original": matched_original["id"], "best_overall_on_development": min(results, key=rank)["id"],
            "selection": "scenario-mean Macro-F1, scenario-mean Balanced Accuracy, pooled Macro-F1, ID",
            "development_folds": [list(v) for v in FOLDS], "test": list(TEST), "bundle_manifests": bundles,
            "frozen_manifest": digest_file(target.bundle / "SHA256.json"), "code_sha256": code_hashes(),
            "development_sha256": digest_file(root / "development.json"), "cache_manifest_sha256": data.hash}
    write_json(root / "selection_lock.json", lock)
    print(f"{kind} selected {best_semantic['id']} at CV {best_semantic['cv']['mean_scenario_macro_f1']:.5f}", flush=True)


def lock_for(out, data, target):
    root = out / target.kind
    lock = read_json(root / "selection_lock.json")
    if (lock["target"] != target.kind or lock["test"] != list(TEST) or lock["code_sha256"] != code_hashes()
            or lock["development_sha256"] != digest_file(root / "development.json")
            or lock["cache_manifest_sha256"] != data.hash
            or lock["frozen_manifest"] != digest_file(target.bundle / "SHA256.json")):
        raise ValueError("Regression release input changed")
    for name, sha in lock["bundle_manifests"].items():
        if digest_file(root / "bundles" / name / "SHA256.json") != sha:
            raise ValueError("Locked bundle changed")
    return lock


def verify_reload(data, target, path, model, prep, contract):
    ref = read_json(path / "reload_reference.json")
    p = np.asarray(ref["probabilities"])
    q = aligned_scores(model, prep.transform(data.columns(ref["scenario"], ref["positions"], contract)), len(target.classes))
    diff = float(np.max(np.abs(p-q)))
    if diff > 1e-10 or not np.array_equal(p.argmax(axis=1), q.argmax(axis=1)):
        raise ValueError(f"Bundle reload mismatch: {path}")
    return {"rows": len(p), "maximum_probability_delta": diff}


def regression(out):
    data = Dataset(out, (*DEVELOPMENT, *TEST))
    targets = {k: load_target(data, k) for k in ("annotation", "interval")}
    locks = {k: lock_for(out, data, t) for k, t in targets.items()}
    for kind, target in targets.items():
        root = out / kind
        lock = locks[kind]
        modes = {}
        parity = {}
        threshold = target.metadata["confidence_threshold"]
        bundles = {"frozen": target.bundle} | {name: root / "bundles" / name for name in lock["bundle_manifests"]}
        for name, path in bundles.items():
            model, prep, contract, _ = artifacts.load(path, trusted=True)
            if name != "frozen":
                parity[name] = verify_reload(data, target, path, model, prep, contract)
            blocks = {s: predict(data, target, s, model, prep, contract) for s in TEST}
            modes[name] = validation_metrics(target, blocks, threshold)
            if name == "frozen":
                historical = read_json(path.parent / "test.json")["test"]["full"]
                if historical["confusion_matrix"] != modes[name]["pooled"]["confusion_matrix"]:
                    raise ValueError("Frozen regression confusion matrix failed parity")
            if name == lock["best_semantic"]:
                cfg = read_json(path / "config.json")["calibration"]
                calibrated = {s: (y, temperature_transform(p, cfg["refit_temperature"])) for s, (y, p) in blocks.items()}
                modes[name + "_calibrated_fixed"] = validation_metrics(target, calibrated, threshold)
                modes[name + "_calibrated_alternate"] = validation_metrics(target, calibrated, cfg["alternate_threshold"])
        write_json(root / "regression.json", {"selection_lock": digest_file(root / "selection_lock.json"),
                                              "metrics": modes, "reload_parity": parity,
                                              "classes": target.classes, "semantic_test_sha256": {s: data.feature_digests[s] for s in TEST}})
        print(f"Released {kind} test for {', '.join(modes)}", flush=True)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("phase", choices=("development", "regression"))
    parser.add_argument("--out", type=Path, required=True)
    parser.add_argument("--target", choices=("annotation", "interval"))
    args = parser.parse_args()
    models = configure_vendor(args.out)
    with threadpool_limits(limits=1):
        if args.phase == "development":
            if not args.target:
                parser.error("development requires --target")
            development(args.out, args.target, models)
        else:
            regression(args.out)


if __name__ == "__main__":
    main()
