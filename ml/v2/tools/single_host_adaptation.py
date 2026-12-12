"""Admission and offline Agent 001 ranking for the preregistered V2 Host experiment."""

import argparse
from collections import Counter, defaultdict
from itertools import combinations
from math import log2
from pathlib import Path
import re
from statistics import median
from tempfile import TemporaryDirectory

import joblib
from scipy.stats import spearmanr
from sklearn.ensemble import IsolationForest

from generalized_train import read_assets, project_vector
from lab_workload_evidence import timeline_rows
from local_collection_support import DEFAULT_ROOT, DEFAULT_GENERALIZED, PROTOCOL, evaluation_index, source_key
from siem_priority.domain_forest import load_scorer
from siem_priority.forest import percentile
from siem_priority.generalized import HOST, SharedHistory, agent_key, project_alert
from siem_priority.behavior import vector, token
from siem_priority import local_collection as lc

REPO = Path(__file__).resolve().parents[3]
CONFIG = REPO / "ml/v2/config/single_host_adaptation.json"
SPLITS = ("fit", "calibration", "evaluation")
MODES = {"H-G2": "history", "H-G3": "context_history"}


def read(path):
    return lc.decode(path.read_bytes())


def require(condition, message):
    if not condition:
        raise ValueError(message)


def verify_frozen():
    checkpoint = DEFAULT_GENERALIZED
    pins = dict(line.split("  ", 1)[::-1] for line in (checkpoint / "SHA256SUMS").read_text().splitlines())
    names = ["dataset_manifest.json", "frozen_input_manifest.json", "feature_contracts.json"]
    for mode in MODES.values():
        names.extend(f"models/{HOST}/{mode}/{file}" for file in
                     ("forest.joblib", "calibration.json", "metadata.json", "sha256.json"))
    for name in names:
        require(lc.file_sha(checkpoint / name) == pins[name], f"frozen artifact mismatch: {name}")
    frozen = read(checkpoint / "frozen_input_manifest.json")
    require(frozen["protocol_sha256"] == lc.file_sha(PROTOCOL), "generalized protocol changed")
    return evaluation_index(frozen)


def verify_review(root, acq, review, cfg, config_sha):
    require(acq not in cfg["excluded_acquisitions"] and not acq.startswith(("pilot-", "smoke-test-")),
            "diagnostic acquisition excluded")
    path = root / "acquisitions" / lc.name_token(acq)
    require(not path.is_symlink(), "symlinked acquisition")
    meta, stats, _ = lc.validate_published(path)
    require(all(stats.get(k) == 0 for k in ("gap_count", "invalid_count", "duplicate_count", "identity_conflict_count"))
            and not any(n["continuity_reset"] for n in stats["notices"]), "collection integrity failed")
    band = meta["declaration"]
    split = band["intended_split"]
    require(split in SPLITS and review["split"] == split and band["role"] ==
            ("evaluation" if split == "evaluation" else "routine-reference-candidate"), "invalid role or split")
    for key in ("reviewer", "evidence", "agent_hash_evidence"):
        require(isinstance(review[key], str) and review[key].strip(), f"missing review {key}")
    require(review["protocol_sha256"] == config_sha
            and review["acquisition_manifest_sha256"] == lc.file_sha(path / "SHA256SUMS")
            and review["independence_group"] == band["independence_group"]
            and review["independence_verified"] is True and review["contamination_reviewed"] is True
            and (review["held_out_verified"] is True if split == "evaluation" else review["routine_reference_verified"] is True)
            and lc.clock(review["reviewed_at_utc"]) >= lc.clock(meta["finalized_at_utc"]), "incomplete or stale review")
    agent_hash = review["agent_config_sha256"]
    require(lc.HASH.fullmatch(agent_hash) and re.search(rf"(?:^|\s)SHA256={agent_hash}(?:\s|$)", band["fim_configuration_identity"])
            and "/opt/soc-lab/fim" in band["fim_configuration_identity"], "Agent configuration hash mismatch")
    expected = cfg["ruleset_sha256"]
    require(dict((name, sha) for sha, name in (part.strip().split(None, 1) for part in band["ruleset_identity"].split(";")))
            == expected, "ruleset checksum mismatch")
    evidence = root / "manifests" / f"{acq}.workload"
    run, status, receipt = (read(evidence / name) for name in ("run.json", "run_status.json", "receipt.json"))
    timeline = (evidence / "activity.jsonl").read_bytes().decode("utf-8")
    frame_sha = lc.checksum(lc.json_bytes({"run": run, "summary": status, "timeline": timeline}))
    plan = run["configuration"]
    config_hash = lc.checksum(lc.json_bytes(plan))
    require(run["acquisition_id"] == receipt["acquisition_id"] == acq
            and receipt["acquisition_manifest_sha256"] == review["acquisition_manifest_sha256"]
            and receipt["frame_sha256"] == review["workload_frame_sha256"] == frame_sha
            and receipt["activity_timeline_sha256"] == lc.checksum(timeline.encode())
            and run["configuration_sha256"] == config_hash and config_hash in band["scenario"]
            and run["independence_group"] == band["independence_group"]
            and plan["role"] == band["role"] and plan["split"] == split and plan["profile"] == cfg["profiles"][split]
            and plan["prelude_seconds"] >= 300 and status["status"] == "completed"
            and run["ubuntu_facts"]["ruleset_sha256"] == expected
            and run["ubuntu_facts"].get("fim_config_sha256") in (None, agent_hash),
            "workload evidence not bound to the declared acquisition")
    pairs = timeline_rows(run, timeline)
    require(len(pairs) == len(run["plan"]["activities"]) and bool(pairs) and all(end for _, end in pairs),
            "incomplete workload timeline")
    start, end = lc.clock(meta["start_utc"]), lc.clock(meta["end_utc"])
    require(start <= lc.clock(pairs[0][0]["utc"]) <= lc.clock(pairs[-1][1]["utc"]) <= end, "timeline outside acquisition")
    require((end - start).total_seconds() >= plan["duration_seconds"], "acquisition shorter than declared workload")
    signature = (agent_hash, band["manager_version"], band["agent_version"], band["suricata_version"])
    require(all(v.strip() and v.strip().lower() not in ("unknown", "unrecorded", "pending") for v in signature),
            "software version provenance is incomplete")
    return path, meta, (start, end), signature, plan["seed"]


def scan(path, meta, observer, families, frozen):
    frozen_ids, frozen_sources, windows = frozen
    history = SharedHistory()
    ids, sources, keys, rows = set(), set(), set(), []
    summary = Counter()
    lo, hi = lc.clock(meta["start_utc"]), lc.clock(meta["end_utc"])
    require(all(hi < a or lo > b for a, b in windows.get(observer, [])), "frozen observer window overlap")
    with (path / "alerts.jsonl").open("rb") as stream:
        for line_number, raw in enumerate(stream, 1):
            row, at = lc.alert(raw)
            iid, _ = lc.alert_identity(row, at)
            projected = project_alert(row)
            source = source_key(row, at, projected)
            require(iid not in ids and iid not in frozen_ids and source not in frozen_sources, "duplicate or frozen overlap")
            ids.add(iid)
            if source:
                sources.add(source)
            if agent_key(row) != observer:
                require(lc.object_value(row.get("agent")).get("id") == "000", "unexpected observer")
                continue
            values, quality = history.features(projected)
            if not projected.event or projected.event.route != HOST or projected.group not in families:
                continue
            summary[quality] += 1
            event = projected.event
            event_key = token(repr((event.observer, event.identity))) if event.identity else token(raw.hex())
            keys.add(event_key)
            level = row["rule"].get("level")
            require(type(level) is int and 0 <= level <= 16, "missing or invalid severity")
            rows.append({"id": iid, "line": line_number, "acq": path.name, "family": projected.group, "severity": level,
                         "status": quality, "key": event_key, "heuristic": (
                             values["prior_same_rule_60s"] + values["prior_agent_count_60s"] / 2
                             if quality == "warm" else None),
                         "vectors": {name: vector(values, HOST, mode) for name, mode in MODES.items()}
                         if quality == "warm" else {}})
    require(len(ids) == meta["event_count"], "acquisition count mismatch")
    return rows, ids, sources, keys, dict(summary)


def independence(admitted, cfg):
    issues = []
    for a, b in combinations(admitted, 2):
        same = (a["group"] == b["group"] or a["seed"] == b["seed"] or bool(a["ids"] & b["ids"])
                or bool(a["sources"] & b["sources"]) or bool(a["keys"] & b["keys"]))
        overlap = a["window"][0] <= b["window"][1] and b["window"][0] <= a["window"][1]
        if same or overlap:
            issues.append(f"shared lineage or overlapping window: {a['id']}, {b['id']}")
    for left, right in zip(SPLITS, SPLITS[1:]):
        older = [a["window"][1] for a in admitted if a["split"] == left]
        newer = [a["window"][0] for a in admitted if a["split"] == right]
        if older and newer and (min(newer) - max(older)).total_seconds() < cfg["split_guard_seconds"]:
            issues.append(f"split chronology/guard failed: {left}, {right}")
    if len({a["signature"] for a in admitted}) > 1:
        issues.append("environment signatures differ")
    return issues


def deterministic(rows, cap, seed):
    return sorted(rows, key=lambda row: token(f"{seed}:{row['id']}"))[:cap]


def fit_sample(rows, cfg):
    pools = defaultdict(list)
    for row in rows:
        if row["vectors"]:
            pools[row["family"], row["acq"]].append(row)
    families = defaultdict(list)
    for (family, _), items in pools.items():
        families[family].extend(deterministic(items, cfg["max_fit_per_family_acquisition"], cfg["seed"]))
    if not families:
        return []
    cap = min(map(len, families.values())) * cfg["max_fit_family_ratio"]
    return [row for family in cfg["families"] for row in deterministic(families[family], cap, cfg["seed"])]


def support(sets, cfg):
    results, blockers = {}, []
    for split, rows in sets.items():
        warm = fit_sample(rows, cfg) if split == "fit" else [r for r in rows if r["vectors"]]
        actual_warm = sum(bool(r["vectors"]) for r in rows)
        results[split] = {"target": len(rows), "warm": actual_warm, "selected_warm": len(warm), "families": {}}
        if len(warm) < cfg["minimum_warm_rows"][split]:
            blockers.append(f"{split}: total warm floor")
        for family in cfg["families"]:
            total = sum(r["family"] == family for r in rows)
            pool = [r for r in warm if r["family"] == family]
            count = sum(r["family"] == family and bool(r["vectors"]) for r in rows)
            distinct = {name: len({tuple(r["vectors"][name]) for r in pool}) for name in MODES}
            results[split]["families"][family] = {"rows": total, "warm": count, "selected": len(pool), "distinct": distinct}
            if (len(pool) < cfg["minimum_warm_per_family"][split] or count / max(1, total) < cfg["minimum_warm_fraction"]
                    or len({r["acq"] for r in pool}) < cfg["acquisitions_per_role"]
                    or min(distinct.values()) < cfg["minimum_distinct_per_family"][split]):
                blockers.append(f"{split}/{family}: family support floor")
        if split == "fit":
            for mode in MODES:
                found = {tuple(r["vectors"][mode]) for r in warm}
                columns = sum(len(set(col)) > 1 for col in zip(*found))
                if len(found) < cfg["minimum_distinct_fit"] or columns < cfg["minimum_variable_fit_columns"]:
                    blockers.append(f"fit/{mode}: total variety floor")
    return results, blockers


def preflight(root, reviews, cfg, sha, frozen):
    admitted, rejected = [], {}
    sets = {split: [] for split in SPLITS}
    for acq, review in reviews.items():
        try:
            path, meta, window, signature, seed = verify_review(root, acq, review, cfg, sha)
            rows, ids, sources, keys, counts = scan(path, meta, cfg["observer"], cfg["families"], frozen)
            band = meta["declaration"]
            admitted.append({"id": acq, "split": band["intended_split"], "group": band["independence_group"],
                             "seed": seed, "window": window, "signature": signature, "ids": ids, "sources": sources,
                             "keys": keys, "counts": counts, "manifest": review["acquisition_manifest_sha256"]})
            sets[band["intended_split"]].extend(rows)
        except (OSError, KeyError, TypeError, ValueError) as error:
            rejected[acq] = str(error)
    evidence, blockers = support(sets, cfg)
    blockers.extend(independence(admitted, cfg))
    if rejected:
        blockers.append("resolve rejected acquisitions before experiment")
    listed = [{k: a[k] for k in ("id", "split", "seed", "counts", "manifest")} for a in admitted]
    unreviewed = sorted(p.name for p in (root / "acquisitions").glob("*") if p.is_dir() and p.name not in reviews)
    return {"status": "BLOCKED" if blockers else "READY", "blockers": blockers, "protocol_sha256": sha,
            "observer": cfg["observer"], "reviewed_acquisitions": listed, "unreviewed_excluded": unreviewed,
            "rejected": rejected, "support": evidence}, sets


def raw_scores(model, rows, mode):
    return dict(zip((r["id"] for r in rows), map(float, -model.score_samples([r["vectors"][mode] for r in rows])))) if rows else {}


def calibration(raw, rows, family_aware, cfg):
    pools = defaultdict(list)
    for row in rows:
        pools[row["family"] if family_aware else "pooled"].append(raw[row["id"]])
    table, checks = {}, {}
    for key, values in pools.items():
        counts = Counter(values)
        largest = max(counts.values()) / len(values)
        minimum = cfg["minimum_distinct_raw_scores"]["family" if family_aware else "pooled"]
        checks[key] = {"distinct": len(counts), "max_tie": largest,
                       "passed": len(counts) >= minimum and largest <= cfg["maximum_tie_fraction"]}
        table[key] = sorted(values)
    return table, checks


def ecdf(raw, rows, table, family_aware):
    return {r["id"]: percentile(table[r["family"] if family_aware else "pooled"], raw[r["id"]]) for r in rows}


def order(scores, ids=None):
    def sort_key(key):
        value = scores[key]
        parts = value if isinstance(value, tuple) else (value,)
        return tuple(-part for part in parts), key
    return sorted(scores if ids is None else ids, key=sort_key)


def stability(primary, secondary, rows, cfg):
    buckets = defaultdict(list)
    for row in rows:
        buckets[row["acq"]].append(row["id"])
    results = {}
    for acq, ids in buckets.items():
        x, y = ([scores[key] for key in ids] for scores in (primary, secondary))
        rho = float(spearmanr(x, y).statistic) if len(set(x)) > 1 and len(set(y)) > 1 else None
        a, b = (set(order(scores, ids)[:cfg["top_k"]]) for scores in (primary, secondary))
        overlap = len(a & b) / len(a | b)
        results[acq] = {"spearman": rho, "top_k_jaccard": overlap,
                        "passed": rho is not None and rho >= cfg["minimum_stability_spearman"]
                        and overlap >= cfg["minimum_stability_top10_jaccard"]}
    return results


def family_bias(scores, rows, cfg, families=None):
    families = cfg["families"] if families is None else families
    pools = {f: [scores[r["id"]] for r in rows if r["family"] == f and r["id"] in scores] for f in families}
    report = {f: {"count": len(vals), "median": median(vals) if vals else None,
                  "saturation": sum(x >= cfg["saturation_cutoff"] for x in vals) / len(vals) if vals else None}
              for f, vals in pools.items()}
    md = [v["median"] for v in report.values() if v["median"] is not None]
    gap = max(md) - min(md) if len(md) == len(families) and len(md) > 1 else None
    return {"families": report, "median_gap": gap,
            "passed": len(md) == len(families) and (gap is None or gap <= cfg["maximum_family_median_gap"]) and all(
                r["saturation"] <= cfg["maximum_saturation_fraction"] for r in report.values())}


def experiment(sets, cfg, dest, report):
    _, _, public = read_assets(DEFAULT_GENERALIZED, PROTOCOL)
    public_keys = {r["event_key"] for pool in public.values() for r in pool}
    require(not any(r["key"] in public_keys for pool in sets.values() for r in pool), "overlap with public preparation")
    fit = fit_sample(sets["fit"], cfg)
    cal = [r for r in sets["calibration"] if r["vectors"]]
    evaluation = sets["evaluation"]
    warm = [r for r in evaluation if r["vectors"]]
    ids = {r["id"]: {k: r[k] for k in ("acq", "line", "family", "status", "severity")} for r in evaluation}
    scores = {"severity": {r["id"]: r["severity"] for r in evaluation},
              "heuristic": {r["id"]: r["heuristic"] for r in warm}}
    diagnostics = {}
    dest.mkdir(parents=True, exist_ok=False)
    for name, mode in MODES.items():
        scorer, meta = load_scorer(DEFAULT_GENERALIZED / "models" / HOST / mode, trust=True)
        cohort = [r for r in warm if r["family"] in meta["supported_groups"]]
        scores[f"public-{name}"] = dict(zip((r["id"] for r in cohort),
                                            (pct for _, pct in scorer.score_rows([r["vectors"][name] for r in cohort])))) if cohort else {}
        diagnostics[f"public-{name}"] = {"supported_groups": meta["supported_groups"],
                                         "coverage": len(cohort), "bias": family_bias(scores[f"public-{name}"], warm, cfg)}
        pub_fit = [r for r in public["fit"] if r["route"] == HOST and "warm" in r["selected_for"]]
        pub_cal = [r for r in public["calibration"] if r["route"] == HOST and "warm" in r["selected_for"]]
        eligible = [f for f in cfg["families"] if min(sum(r["group"] == f for r in pool)
                    for pool in (pub_fit, pub_cal)) >= cfg["public_minimum_warm_per_family_role"]]
        diagnostics[f"public-local-{name}"] = {"eligible_families": eligible, "status": "BLOCKED_NO_COMMON_FAMILY"}
        for fit_type in ("local", "public-local"):
            families = cfg["families"] if fit_type == "local" else eligible
            if not families:
                continue
            if fit_type == "public-local":
                diagnostics[f"public-local-{name}"]["status"] = "SCORED_ON_SUPPORTED_FAMILIES"
            local_fit = [r for r in fit if r["family"] in families]
            training = [r["vectors"][name] for r in local_fit]
            if fit_type == "public-local":
                for family in families:
                    available = [r for r in pub_fit if r["group"] == family]
                    limit = sum(r["family"] == family for r in local_fit) * cfg["public_local_max_public_to_local_fit"]
                    training.extend(project_vector(r, mode) for r in sorted(available, key=lambda r: r["event_key"])[:limit])
            local_cal = [r for r in cal if r["family"] in families]
            target = [r for r in warm if r["family"] in families]
            tag = f"{fit_type}-{name}"
            models = [IsolationForest(random_state=cfg[key], **cfg["estimator"]).fit(training)
                      for key in ("seed", "stability_seed")]
            joblib.dump(models[0], dest / f"{tag}.joblib", compress=3)
            cal_ids = sorted({r["acq"] for r in local_cal})
            halves = [[r for r in local_cal if r["acq"] in cal_ids[parity::2]] for parity in (0, 1)]
            for aware in (False, True) if len(families) > 1 else (False,):
                candidate = tag + ("-family-ecdf" if aware else "-pooled")
                ref, checks = calibration(raw_scores(models[0], local_cal, name), local_cal, aware, cfg)
                primary_raw = raw_scores(models[0], target, name)
                main = ecdf(primary_raw, target, ref, aware)
                scores[candidate] = main
                # Compare seed variation with the same calibration data, then vary reference acquisitions only.
                alt_ref, _ = calibration(raw_scores(models[1], local_cal, name), local_cal, aware, cfg)
                alt = ecdf(raw_scores(models[1], target, name), target, alt_ref, aware)
                half_refs = [calibration(raw_scores(models[0], h, name), h, aware, cfg)[0] for h in halves]
                by_seed = stability(main, alt, target, cfg)
                complete_halves = all(reference.keys() == ref.keys() for reference in half_refs)
                by_cal = stability(*(ecdf(primary_raw, target, h, aware) for h in half_refs), target, cfg) if complete_halves else {}
                bias = family_bias(main, target, cfg, families)
                diagnostics[candidate] = {"families": families, "fit_rows": len(training), "calibration": checks,
                                          "seed_stability": by_seed, "calibration_stability": by_cal, "bias": bias,
                                          "calibration_halves_cover_reference": complete_halves,
                                          "score_checks_passed": all(r["passed"] for r in checks.values())
                                          and all(r["passed"] for g in (by_seed, by_cal) for r in g.values())
                                          and complete_halves and bias["passed"]}
                lc.write_doc(dest / f"{candidate}-calibration.json", ref)
    fingerprint = lc.checksum(lc.json_bytes({"protocol": report["protocol_sha256"],
                                             "acquisitions": report["reviewed_acquisitions"], "eval": ids}))
    lc.write_doc(dest / "rankings.json", {"scope": cfg["observer"], "evaluation_sha256": fingerprint,
                                         "protocol_sha256": report["protocol_sha256"], "alerts": ids,
                                         "scores": scores, "diagnostics": diagnostics})
    lc.write_doc(dest / "review-cohort.json", {"evaluation_sha256": fingerprint, "alerts": {
        key: {field: value[field] for field in ("acq", "line", "family")} for key, value in ids.items()}})
    lc.write_doc(dest / "admission.json", report)
    lc.write_doc(dest / "inventory.json", {p.name: lc.file_sha(p) for p in sorted(dest.iterdir())})


def metrics(scores, grades, k):
    top = order(scores)[:k]
    gains = [grades[key] for key in top]
    ideal = sorted((grades[key] for key in scores), reverse=True)[:k]
    dcg = lambda values: sum((2**grade - 1) / log2(i + 2) for i, grade in enumerate(values))
    return {"n": len(scores), "k": len(top), "precision_at_k": sum(g > 0 for g in gains) / len(top) if top else None,
            "ndcg_at_k": dcg(gains) / dcg(ideal) if dcg(ideal) else None}


def evaluate(rank, review, cfg):
    ids = rank["alerts"]
    require(review["evaluation_sha256"] == rank["evaluation_sha256"] and review["blind_review"] is True
            and isinstance(review["rubric"], str) and review["rubric"].strip(), "review must pin the blinded cohort")
    require(set(review["labels"]) == set(ids), "review must cover all evaluation target alerts")
    grades = {}
    for key, value in review["labels"].items():
        require(type(value["grade"]) is int and value["grade"] in (0, 1, 2)
                and all(isinstance(value[x], str) and value[x].strip() for x in ("reviewer", "evidence")),
                "missing independent review evidence or grade")
        grades[key] = value["grade"]
    require(sum(g > 0 for g in grades.values()) >= cfg["minimum_review_relevant"], "too few analyst-relevant alerts")
    for family in cfg["families"]:
        found = [grades[k] for k in grades if ids[k]["family"] == family]
        require(sum(g > 0 for g in found) >= cfg["minimum_review_relevant_per_family"]
                and found.count(0) >= cfg["minimum_review_nonrelevant_per_family"], "insufficient review outcome diversity by family")
    scores, k = rank["scores"], cfg["top_k"]
    results = {}
    for name, scoring in scores.items():
        matched = {}
        for baseline in ("severity", "heuristic"):
            common = scoring.keys() & scores[baseline].keys()
            matched[baseline] = {candidate: metrics({key: scores[candidate][key] for key in common}, grades, k)
                                 for candidate in (name, baseline)}
        full = {key: (1, scoring[key]) if key in scoring else (0, ids[key]["severity"]) for key in ids}
        results[name] = {"coverage": len(scoring), "total": len(ids), "matched": matched,
                         "scored_first_severity_fallback": metrics(full, grades, k),
                         "by_family": {f: metrics({key: v for key, v in scoring.items() if ids[key]["family"] == f}, grades, k)
                                       for f in cfg["families"]},
                         "by_acquisition": {acq: metrics({key: v for key, v in scoring.items() if ids[key]["acq"] == acq}, grades, k)
                                            for acq in sorted({r["acq"] for r in ids.values()})}}
        quality = rank.get("diagnostics", {}).get(name, {}).get("score_checks_passed", False)
        wins = []
        for baseline, pair in matched.items():
            a, b = pair[name], pair[baseline]
            wins.append(a["n"] >= k and a["ndcg_at_k"] is not None and b["ndcg_at_k"] is not None
                        and a["ndcg_at_k"] - b["ndcg_at_k"] >= cfg["minimum_ndcg_improvement"]
                        and a["precision_at_k"] >= b["precision_at_k"])
        results[name]["experimental_review_gate_passed"] = bool(quality and all(wins))
    return {"evaluation_sha256": rank["evaluation_sha256"], "comparison": results}


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("action", choices=("preflight", "experiment", "evaluate"))
    parser.add_argument("--root", type=Path, default=DEFAULT_ROOT)
    parser.add_argument("--reviews", type=Path)
    parser.add_argument("--rankings", type=Path)
    parser.add_argument("--analyst-review", type=Path)
    parser.add_argument("--output", type=Path, required=True)
    args = parser.parse_args()
    cfg, sha = read(CONFIG), lc.file_sha(CONFIG)
    try:
        require(not args.output.exists(), "output already exists")
        require(not args.output.resolve().is_relative_to(DEFAULT_GENERALIZED.resolve()), "frozen output path")
        if args.action == "evaluate":
            require(args.rankings and args.analyst_review, "provide rankings and analyst review")
            inventory = read(args.rankings.parent / "inventory.json")
            require(args.rankings.name == "rankings.json" and lc.file_sha(args.rankings) == inventory["rankings.json"],
                    "rankings checksum mismatch")
            rank = read(args.rankings)
            require(rank["protocol_sha256"] == sha, "rankings protocol changed")
            lc.write_doc(args.output, evaluate(rank, read(args.analyst_review), cfg))
            return
        report, sets = preflight(args.root, read(args.reviews) if args.reviews else {}, cfg, sha, verify_frozen())
        if args.action == "preflight":
            lc.write_doc(args.output, report)
        else:
            require(report["status"] == "READY", "admission blocked: " + "; ".join(report["blockers"]))
            with lc.lock(args.output.parent / f".{args.output.name}.lock"):
                require(not args.output.exists(), "output already exists")
                with TemporaryDirectory(dir=args.output.parent) as tmp:
                    stage = Path(tmp) / "experiment"
                    experiment(sets, cfg, stage, report)
                    stage.rename(args.output)
        print(report["status"])
    except (ValueError, OSError, KeyError, TypeError) as error:
        parser.exit(1, f"{error}\n")


if __name__ == "__main__":
    main()
