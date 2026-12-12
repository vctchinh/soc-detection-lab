"""Offline split and sampling study against the frozen V1 winners."""
import argparse
from dataclasses import dataclass
import hashlib
from pathlib import Path
from time import monotonic

import joblib
import numpy as np
from sklearn.utils.class_weight import compute_class_weight
from threadpoolctl import threadpool_limits

from audit import inventory, raw_counts, split_search, write_csv
from siem_ml import artifacts
from siem_ml.common import digest_file, read_json, write_json
from siem_ml.datasets import Cache
from siem_ml.estimators import make_estimator
from siem_ml.evaluation import aligned_scores, choose_threshold, metrics
from siem_ml.preprocessing import Preprocessor
from siem_ml.splitting import Taxonomy, sample
from siem_ml.training import candidate_fit, prepare, settings

ROOT = Path(__file__).resolve().parents[3]
CONFIG = ROOT / "ml/configs/training.json"
CACHE = ROOT / "ml/artifacts/work/ait-cache-v1-txt"
BASE = ROOT / "ml/artifacts/ait-base-ai-v1"
METHODS = ("full_weighted", "full_unweighted", "undersampling", "limited_oversampling", "hybrid")
BALANCED_SEEDS = (1729, 1730, 1731, 1732, 1733)


@dataclass
class Target:
    cache: Cache
    run: dict
    taxonomy: Taxonomy
    candidate: dict
    contract: object
    frozen_bundle: Path
    frozen_metadata: dict

    @property
    def classes(self):
        return self.taxonomy.classes

    @property
    def kind(self):
        return self.taxonomy.kind


def targets():
    cache = Cache(CACHE)
    run, _, contracts = settings(CONFIG)
    cache_hash = digest_file(CACHE / "manifest.json")
    result = {}
    for kind, policy in run["policies"].items():
        directory = BASE / f"{kind}-002"
        selection = read_json(directory / "selection.json")
        winner = selection["winner"]
        bundle = directory / winner
        if digest_file(bundle / "SHA256.json") != selection["bundle_manifest_sha256"][winner]:
            raise ValueError(f"Frozen {kind} artifact manifest differs")
        metadata, contract = artifacts.verify(bundle)
        candidate = read_json(bundle / "metrics.json")["candidate"]
        provenance = read_json(bundle / "split_manifest.json")
        if (metadata["label_policy"] != policy or provenance["cache_manifest_sha256"] != cache_hash
                or provenance["partitions"] != run["split"]
                or contract.digest != contracts[candidate["features"]].digest):
            raise ValueError(f"Frozen {kind} provenance differs from input contracts")
        result[kind] = Target(cache, run, Taxonomy(cache, kind, policy, class_order=metadata["taxonomy"]),
                              candidate, contract, bundle, metadata)
    return result


def code_hashes():
    return {path.name: digest_file(path) for path in sorted(Path(__file__).parent.glob("*.py"))}


def protected_hashes():
    paths = [p for directory in (BASE, ROOT / "ml/v2") for p in directory.rglob("*") if p.is_file()]
    paths += list(CONFIG.parent.glob("*.json")) + list((ROOT / "ml/src/siem_ml").glob("*.py"))
    return {str(path.relative_to(ROOT)): digest_file(path) for path in sorted(paths)}


def audit(out, root):
    out.mkdir(parents=True, exist_ok=False)
    write_json(out / "protected_before.json", protected_hashes())
    write_json(out / "preparation.json", prepare(CONFIG, root, CACHE))
    by_kind = targets()
    example = next(iter(by_kind.values()))
    taxonomies = {kind: target.taxonomy for kind, target in by_kind.items()}
    split_search(example.cache, taxonomies, example.run["split"], out)
    inventory(example.cache, taxonomies, raw_counts(root, example.cache), out)


def spread_sample(indices, strata, size, rng):
    """Draw distinct rows, giving each nonempty stratum a turn before reusing it."""
    if size == len(indices):
        return indices.copy()
    order = rng.permutation(len(indices))
    order = order[np.argsort(strata[indices[order]], kind="stable")]
    group = strata[indices[order]]
    start = np.r_[0, np.flatnonzero(group[1:] != group[:-1]) + 1]
    within = np.arange(len(order)) - np.repeat(start, np.diff(np.r_[start, len(order)]))
    priority = np.lexsort((rng.random(len(within)), within))
    return indices[order[priority[:size]]]


def collect(target, scenarios):
    rows, groups = [], []
    for i, scenario in enumerate(scenarios):
        table = target.cache.rows(scenario)
        selected = table[target.taxonomy.labels(table) >= 0]
        rows.append(selected)
        groups.append(np.full(len(selected), i, dtype=np.uint8))
    return np.concatenate(rows), np.concatenate(groups)


def count_by_class(names, labels):
    return dict(zip(names, np.bincount(labels, minlength=len(names)).tolist(), strict=True))


def train_rows(target, scenarios, method):
    seed = target.run["seed"]
    rows, groups = collect(target, scenarios)
    y = target.taxonomy.labels(rows)
    counts = np.bincount(y, minlength=len(target.classes))
    if (counts == 0).any():
        raise ValueError(f"Missing Train class: {count_by_class(target.classes, y)}")
    details = {}
    if method == "legacy_32k":
        positions, _ = sample(target.cache, target.taxonomy, scenarios, seed, target.run["train_rows"])
        selected = np.concatenate([target.cache.rows(s)[positions[s]] for s in scenarios])
        selected_groups = np.repeat(np.arange(len(scenarios)), [len(positions[s]) for s in scenarios])
        unique = len(selected)
    elif method in ("full_weighted", "full_unweighted"):
        selected, selected_groups, unique = rows, groups, len(rows)
    else:
        pivot = float(np.median(counts))
        cap, floor = int(np.ceil(4 * pivot)), int(np.ceil(pivot / 2))
        rng = np.random.default_rng(seed)
        strata = np.rec.fromarrays([groups, rows["episode"], rows["template"], rows["time_bin"]],
                                   names="scenario,episode,template,time_bin")
        chosen = []
        unique = 0
        for i, n in enumerate(counts.tolist()):
            indices = np.flatnonzero(y == i)
            keep = min(n, cap) if method in ("undersampling", "hybrid") else n
            goal = max(keep, min(floor, 5 * keep)) if method in ("limited_oversampling", "hybrid") else keep
            drawn = spread_sample(indices, strata, keep, rng)
            extra = np.resize(rng.permutation(drawn), goal - keep) if goal > keep else np.empty(0, dtype=int)
            chosen.extend((drawn, extra))
            unique += keep
        order = np.sort(np.concatenate(chosen))
        selected, selected_groups = rows[order], groups[order]
        details = {"pivot_median_class_count": pivot, "cap_if_under": cap, "floor_if_over": floor,
                   "maximum_multiplicity": 5, "undersampling_strata": list(strata.dtype.names)}
    selected_y = target.taxonomy.labels(selected)
    selected_counts = {s: count_by_class(target.classes, selected_y[selected_groups == i])
                       for i, s in enumerate(scenarios)}
    return selected, {"method": method, "scenarios": scenarios, "rows": len(selected), "unique_rows": unique,
                      "duplicates": len(selected) - unique,
                      "original_per_class": count_by_class(target.classes, y),
                      "per_class": count_by_class(target.classes, selected_y),
                      "per_scenario_class": selected_counts, "details": details}


def candidate_for(target, method):
    item = target.candidate
    if method not in ("legacy_32k", "full_weighted"):
        item = item | {"params": item["params"] | {"class_weight": None}}
    return item


def fit(target, scenarios, method, path=None, *, resume=False):
    started = monotonic()
    rows, recorded = train_rows(target, scenarios, method)
    item = candidate_for(target, method)
    if resume and path is not None and path.is_file():
        model, prep = joblib.load(path)
        if (prep.contract.digest != target.contract.digest or model.classes_.tolist() != list(range(len(target.classes)))
                or any(model.get_params().get(k) != v for k, v in item["params"].items())):
            raise ValueError(f"Checkpoint contract differs for {path}")
        recorded.update(candidate=item, fit_seconds=None, checkpoint_reused=True)
        return model, prep, recorded
    if item["model"] == "logistic" and method != "legacy_32k":
        model, prep, patterns = fit_logistic(target, item, rows)
        recorded["logistic_feature_label_patterns"] = patterns
    else:
        model, prep = candidate_fit(item, target.cache, rows, target.taxonomy, target.contract, target.run)
    if path is not None:
        # Rename after serialization so an interrupted fit cannot publish a truncated model.
        temporary = path.with_suffix(".tmp")
        joblib.dump((model, prep), temporary, compress=3)
        temporary.replace(path)
    recorded.update(candidate=item, fit_seconds=monotonic() - started)
    return model, prep, recorded


def fit_logistic(target, item, rows):
    """Preserve the weighted logistic objective while coalescing identical terms."""
    contract = target.contract
    params = item["params"]
    model, scale = make_estimator(item["model"], params, target.run["seed"], target.run["threads"])
    prep = Preprocessor(contract, scale).fit(target.cache.columns(rows, contract))
    truth = target.taxonomy.labels(rows)
    # Cache category IDs uniquely identify their frozen value. This keeps the
    # full feature order and pairs different labels with different loss terms.
    keys = np.empty(len(rows), dtype=[(k, rows.dtype[k]) for k in contract.columns] + [("label", truth.dtype)])
    for name in contract.columns:
        keys[name] = rows[name]
    keys["label"] = truth
    _, positions, counts = np.unique(keys, return_index=True, return_counts=True)
    labels = truth[positions]
    weights = counts.astype(float)
    if params["class_weight"] == "balanced":
        ids = np.arange(len(target.classes))
        original_weights = compute_class_weight("balanced", classes=ids, y=truth)
        unique_weights = compute_class_weight("balanced", classes=ids, y=labels)
        weights *= original_weights[labels] / unique_weights[labels]
    matrix = prep.transform(target.cache.columns(rows[positions], contract))
    model.fit(matrix, labels, sample_weight=weights)
    if model.n_iter_[0] >= params["max_iter"]:
        raise ValueError("Logistic fit reached max_iter")
    return model, prep, len(positions)


def predict(target, model, prep, scenarios):
    truth, scores, groups, episodes, sources = [], [], [], [], []
    for group, scenario in enumerate(scenarios):
        table = target.cache.rows(scenario)
        for start in range(0, len(table), 8192):
            rows = table[start:start + 8192]
            labels = target.taxonomy.labels(rows)
            eligible = labels >= 0
            if not eligible.any():
                continue
            rows = rows[eligible]
            truth.append(labels[eligible])
            scores.append(aligned_scores(model, prep.transform(target.cache.columns(rows, target.contract)),
                                         len(target.classes)))
            groups.append(np.full(len(rows), group, dtype=np.uint8))
            episodes.append(rows["episode"].copy())
            sources.append(rows["source"].copy())
    return tuple(map(np.concatenate, (truth, scores, groups, episodes, sources)))


def evaluation(target, scored, scenarios, threshold, *, slices=True):
    truth, scores, groups, episodes, sources = scored
    names = target.classes
    support = count_by_class(names, truth)
    result = {"natural": metrics(truth, scores, names, threshold, average_precision=False)}
    result["natural"]["missing_classes"] = [name for name, n in support.items() if n == 0]
    if slices:
        result["natural_by_scenario"] = {
            name: metrics(truth[groups == i], scores[groups == i], names, threshold, average_precision=False)
            for i, name in enumerate(scenarios)}
    minimum = min(support.values())
    if not minimum:
        result["balanced"] = {"status": "insufficient_support", "support_per_class": 0,
                              "missing_classes": result["natural"]["missing_classes"]}
        return result
    strata = np.rec.fromarrays([groups, episodes, sources], names="scenario,episode,source")
    results = []
    for seed in BALANCED_SEEDS:
        rng = np.random.default_rng(seed)
        positions = np.sort(np.concatenate([spread_sample(np.flatnonzero(truth == i), strata, minimum, rng)
                                            for i in range(len(names))]))
        rescored = metrics(truth[positions], scores[positions], names, threshold, average_precision=False)
        rescored.update(seed=seed, sample_sha256=hashlib.sha256(
            positions.astype("<i8").tobytes()).hexdigest(),
            support_scenarios={name: np.unique(groups[positions][truth[positions] == i]).size
                               for i, name in enumerate(names)})
        results.append(rescored)
    result["balanced"] = {"status": "ready", "support_per_class": minimum, "primary": results[0],
                          "repeats": results[1:]}
    return result


def selection_rank(report, method):
    metric = report["natural"]
    return -metric["macro_f1"], -metric["balanced_accuracy"], metric["log_loss"], method


def test_jobs(selected):
    return sorted({("original", "legacy_32k"), ("original", "full_weighted"),
                   ("revised", "legacy_32k"), ("revised", "full_weighted"), ("revised", selected)})


def development(out, target, *, resume=False):
    split_file = out / "split_search.json"
    design = read_json(split_file)
    protocols = design["representatives"]
    study = out / target.kind
    study.mkdir(exist_ok=resume)
    validation_file = study / "validation.json"
    if validation_file.exists() or (study / "selection_lock.json").exists():
        raise FileExistsError(f"Development output already exists for {target.kind}")
    reports = {}
    checkpoints = {}
    fitted_groups = {}
    for name in ("original", "revised", "best_1", "best_2", "best_3"):
        roles = protocols[name]["split"]
        reports[name] = {}
        methods = (("legacy_32k",) + METHODS if name == "revised" else
                   ("legacy_32k", "full_weighted") if name == "original" else ("full_weighted",))
        for method in methods:
            key = (tuple(roles["train"]), method)
            if key in fitted_groups:
                previous, _ = fitted_groups[key]
                reports[name][method] = reports[previous][method]
                if name in ("original", "revised"):
                    checkpoints[name, method] = checkpoints[previous, method]
                continue
            path = study / f"{name}-{method}.joblib"
            model, prep, sampling = fit(target, roles["train"], method, path, resume=resume)
            scored = predict(target, model, prep, roles["validation"])
            threshold = choose_threshold(*scored[:2])
            report = evaluation(target, scored, roles["validation"], threshold)
            reports[name][method] = {"sampling": sampling, "evaluation": report}
            fitted_groups[key] = (name, scored[:2] if method == "full_weighted" else None)
            if name in ("original", "revised"):
                checkpoints[name, method] = path
            print(f"{target.kind} {name} {method} train={sampling['rows']:,} "
                  f"val macro-F1={report['natural']['macro_f1']:.6f}", flush=True)
    # Group cross-validation uses the unchanged weighted strategy. Each
    # development scenario is held out in full exactly once.
    folds, oof = {}, []
    for validation in design["development"]:
        train = [name for name in design["development"] if name != validation]
        key = (tuple(train), "full_weighted")
        if key in fitted_groups:
            _, scored = fitted_groups[key]
        else:
            model, prep, _ = fit(target, train, "full_weighted", study / f"cv-{validation}.joblib", resume=resume)
            scored = predict(target, model, prep, [validation])[:2]
        report = metrics(*scored, target.classes, 0, average_precision=False)
        oof.append(scored)
        folds[validation] = {"train": train, "validation": [validation], "metrics": report}
        print(f"{target.kind} CV {validation} macro-F1={report['macro_f1']:.6f}", flush=True)
    oof_truth, oof_scores = map(np.concatenate, zip(*oof, strict=True))
    cv = {"method": "leave_one_scenario_out", "sampling": "full_weighted", "threshold": 0,
          "folds": folds, "fold_mean": {metric: float(np.mean([v["metrics"][metric] for v in folds.values()]))
                                      for metric in ("macro_f1", "balanced_accuracy")},
          "pooled_oof": metrics(oof_truth, oof_scores, target.classes, 0, average_precision=False)}
    artifacts._atomic_json(validation_file, {"class_order": target.classes, "experiments": reports, "group_cv": cv})
    ranking = sorted(METHODS, key=lambda m: selection_rank(reports["revised"][m]["evaluation"], m))
    jobs = []
    for name, method in test_jobs(ranking[0]):
        path = checkpoints[name, method]
        jobs.append({"split": name, "method": method, "model": path.name, "sha256": digest_file(path),
                     "threshold": reports[name][method]["evaluation"]["natural"]["confidence_threshold"]})
    write_json(study / "selection_lock.json", {
        "ranking": ranking, "selected_sampling": ranking[0], "selected_split": protocols["revised"]["split"],
        "ranking_basis": "revised natural validation macro-F1, balanced accuracy, log loss, method",
        "revised_split_basis": "development support and target-share ranking",
        "test_scenarios": design["fixed_test"], "test_jobs": jobs, "balanced_seeds": BALANCED_SEEDS,
        "code_sha256": code_hashes(), "validation_sha256": digest_file(validation_file),
        "split_search_sha256": digest_file(split_file), "dependencies": artifacts.dependencies(),
        "frozen_bundle_sha256": digest_file(target.frozen_bundle / "SHA256.json"),
        "cache_sha256": digest_file(CACHE / "manifest.json")})


def test(out, by_kind):
    # Verify both locks before reading any benchmark outcomes or predicting Test.
    locked = {}
    for kind, target in by_kind.items():
        study = out / kind
        lock = read_json(study / "selection_lock.json")
        if ((study / "test.json").exists() or
            lock["code_sha256"] != code_hashes() or
            lock["dependencies"] != artifacts.dependencies() or
            lock["cache_sha256"] != digest_file(CACHE / "manifest.json") or
            lock["frozen_bundle_sha256"] != digest_file(target.frozen_bundle / "SHA256.json") or
            lock["validation_sha256"] != digest_file(study / "validation.json") or
            lock["split_search_sha256"] != digest_file(out / "split_search.json") or
            lock["test_scenarios"] != target.run["split"]["test"] or
            any(digest_file(study / job["model"]) != job["sha256"] for job in lock["test_jobs"])):
            raise ValueError(f"Test output exists or {kind} selection lock is inconsistent")
        locked[kind] = lock
    for kind, target in by_kind.items():
        study = out / kind
        lock = locked[kind]
        scenarios = lock["test_scenarios"]
        results = {}
        model, prep, _, metadata = artifacts.load(target.frozen_bundle, trusted=True)
        scored = predict(target, model, prep, scenarios)
        results["frozen_v1"] = evaluation(target, scored, scenarios, metadata["confidence_threshold"])
        released = read_json(target.frozen_bundle.parent / "test.json")["test"]["full"]
        frozen = results["frozen_v1"]["natural"]
        for key in ("rows", "confusion_matrix", "macro_f1", "balanced_accuracy", "coverage"):
            if frozen[key] != released[key]:
                raise ValueError(f"Frozen {kind} Test replay differs for {key}")
        for job in lock["test_jobs"]:
            model, prep = joblib.load(study / job["model"])
            scored = predict(target, model, prep, scenarios)
            results[f"{job['split']}/{job['method']}"] = evaluation(target, scored, scenarios, job["threshold"])
        write_json(study / "test.json", {"class_order": target.classes, "scenarios": scenarios,
                                       "selection_lock_sha256": digest_file(study / "selection_lock.json"),
                                       "frozen_test_replay_matches": True, "experiments": results})
        print(f"{kind} regression replay matched the published frozen Test and released {len(results)} results",
              flush=True)
    values = protected_hashes()
    before = read_json(out / "protected_before.json")
    if values != before:
        raise ValueError("Protected V1/V2 file set or digests changed")
    write_json(out / "protected_after.json", {"all_equal": True, "files": values})


def export_metrics(out):
    entries = []
    class_order = {}
    for study in (out / "interval", out / "annotation"):
        val, tst = (read_json(study / name) for name in ("validation.json", "test.json"))
        class_order[study.name] = val["class_order"]
        def add(partition, job, eval_report):
            entries.append((study.name, partition, job, "natural", eval_report["natural"]))
            if eval_report["balanced"]["status"] == "ready":
                entries.append((study.name, partition, job, "balanced", eval_report["balanced"]["primary"]))
        for name, jobs in val["experiments"].items():
            for method, report in jobs.items():
                add("validation", f"{name}/{method}", report["evaluation"])
        for name, report in tst["experiments"].items():
            add("regression_test", name, report)
        for group, report in val["group_cv"]["folds"].items():
            entries.append((study.name, "cv", group, "natural", report["metrics"]))
        entries.append((study.name, "cv", "pooled_oof", "natural", val["group_cv"]["pooled_oof"]))
    prefix = ("target", "partition", "configuration", "distribution")
    overall = ("rows", "macro_f1", "balanced_accuracy", "coverage", "confidence_threshold")
    write_csv(out / "metrics.csv", prefix + overall, ((*key, *(m[k] for k in overall)) for *key, m in entries))
    columns = ("support", "precision", "recall", "f1")
    write_csv(out / "per_class.csv", prefix + ("class",) + columns,
              ((*key, name, *(v[k] for k in columns)) for *key, m in entries for name, v in m["per_class"].items()))
    write_csv(out / "confusion_matrices.csv", prefix + ("true_class", "predicted_class", "rows"),
              ((*key, actual, pred, m["confusion_matrix"][i][j]) for *key, m in entries
               for i, actual in enumerate(class_order[key[0]]) for j, pred in enumerate(class_order[key[0]])))


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("phase", choices=("audit", "development", "test"))
    parser.add_argument("--out", required=True, type=Path)
    parser.add_argument("--data-root", type=Path, default=ROOT.parent / "datasets/public/AIT-ADS")
    parser.add_argument("--target", choices=("interval", "annotation"))
    parser.add_argument("--resume", action="store_true", help="Reuse this study's local model checkpoints")
    args = parser.parse_args()
    if args.phase == "audit":
        audit(args.out, args.data_root)
    elif args.phase == "development":
        if not args.target:
            parser.error("Development requires --target")
        with threadpool_limits(limits=1):
            development(args.out, targets()[args.target], resume=args.resume)
    else:
        with threadpool_limits(limits=1):
            test(args.out, targets())
        export_metrics(args.out)


if __name__ == "__main__":
    main()
