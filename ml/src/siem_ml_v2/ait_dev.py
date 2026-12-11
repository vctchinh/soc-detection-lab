"""AIT-only development experiment. No action on import; no production promotion.

Train reservoirs are bounded by entity; validation/test use complete distributions
in batches. SQLite holds dedup identities and episode aggregates on disk. Test scores
are generated only after selection.json is written exclusively and hashed.
"""
from collections import Counter
from contextlib import closing, contextmanager
import heapq
import json
import os
from pathlib import Path
import platform
import random
import shutil
import signal
import sqlite3
import subprocess
import tempfile
import time

from siem_ml.common import digest_file, digest_json, read_json, write_json
from siem_ml.alerts import object_or_empty
from .episodes_ait import Episodes
from .features_v2 import COLUMNS, Extractor
from .load_ait import load_ait, verify_inputs
from .priority import prioritize, rank_key
from .score import PercentileScale, raw_scores, score
from .train import AIT_DEV_APPROVAL, GATES, fit, validate_dev_plan

KS = (10, 20, 50, 100)
BATCH = 256
TRAIN_CAP = 64000
ENTITY_CAP = 128
PER_ENTITY = 2000  # dev-004: was TRAIN_CAP // ENTITY_CAP (250) -> only 8848 train rows
SEED = 1729
STATUS = "dev_diagnostic_not_validated"


def _max_opt(a, b):
    return b if a is None else a if b is None else max(a, b)


def peak_rss_mib():
    import resource
    return resource.getrusage(resource.RUSAGE_SELF).ru_maxrss / 1024


def guard():
    if peak_rss_mib() > 4096:
        raise MemoryError("RSS exceeded 4 GiB; experiment aborted")


@contextmanager
def monitor():
    """Single process/thread; Linux timer checks peak RSS even during fit."""
    previous = signal.signal(signal.SIGALRM, lambda *_: guard())
    signal.setitimer(signal.ITIMER_REAL, .5, .5)
    try:
        yield
        guard()
    finally:
        signal.setitimer(signal.ITIMER_REAL, 0)
        signal.signal(signal.SIGALRM, previous)


def batches(rows):
    batch = []
    for row in rows:
        batch.append(row)
        if len(batch) == BATCH:
            guard()
            yield batch
            batch = []
    if batch:
        yield batch


def iter_split(path, split):
    with path.open(encoding="utf-8") as stream:
        for line in stream:
            row = json.loads(line)
            if row["split"] == split:
                yield row


def prepare(root, out, manifest, split, episodes, *, scratch=None):
    prepared = out / "prepared"
    prepared.mkdir()
    path = prepared / "rows.jsonl"
    db = sqlite3.connect((scratch or out) / "dedup.sqlite")
    db.execute("PRAGMA cache_size=-8192")
    db.execute("PRAGMA journal_mode=WAL")
    db.execute("PRAGMA synchronous=NORMAL")
    db.execute("CREATE TABLE seen(scenario TEXT, identity TEXT, PRIMARY KEY(scenario,identity))")
    counts, intervals, reservoirs, eligible, rngs = {}, {}, {}, Counter(), {}
    prepared_counts = {part: Counter() for part in ("train", "validation", "test")}
    try:
        with path.open("x", encoding="utf-8") as stream:
            for scenario, part in split.items():
                print(f"Preparing {scenario} ({part})", flush=True)
                stats, features = Counter(), Counter()
                extractor = Extractor()
                first, last = float("inf"), float("-inf")
                for status, _, value in load_ait(root, scenario, manifest, stats=stats):
                    if status != "ok":
                        continue
                    if db.execute("SELECT 1 FROM seen WHERE scenario=? AND identity=?",
                                  (scenario, value.dedup_key.hex())).fetchone():
                        stats["canonical_duplicate"] += 1
                        continue
                    db.execute("INSERT INTO seen VALUES (?,?)", (scenario, value.dedup_key.hex()))
                    row = extractor.extract(value, scenario)
                    phase = episodes.at(scenario, value.available_at)
                    row.update(split=part, evaluation=dict(phase=phase),
                               audit=dict(rule_id=value.rule.get("id"),
                                          signature_id=object_or_empty(value.data.get("alert")).get("signature_id")))
                    first, last = min(first, value.available_at), max(last, value.available_at)
                    features["all_canonical"] += 1
                    features["mature"] += int(row["features"]["baseline_mature"] == 1)
                    features["window:" + phase] += 1
                    if features["all_canonical"] % 50000 == 0:
                        print(f"{scenario}: {features['all_canonical']} canonical, peak RSS {peak_rss_mib():.1f} MiB", flush=True)
                    if part == "train":
                        if phase != "outside_window":
                            continue
                        entity = (row["keys"]["observer"], row["keys"]["source"])
                        if entity not in reservoirs:
                            if len(reservoirs) >= ENTITY_CAP:
                                raise ValueError("train entities exceed bounded reservoir design")
                            reservoirs[entity] = []
                            rngs[entity] = random.Random(digest_json([SEED, *entity]))
                        eligible[entity] += 1
                        pool = reservoirs[entity]
                        if len(pool) < PER_ENTITY:
                            pool.append(row)
                        else:
                            index = rngs[entity].randrange(eligible[entity])
                            if index < PER_ENTITY:
                                pool[index] = row
                    else:
                        stream.write(json.dumps(row, separators=(",", ":")) + "\n")
                        prepared_counts[part]["rows"] += 1
                        prepared_counts[part]["mature"] += int(row["features"]["baseline_mature"] == 1)
                    if features["all_canonical"] % 4096 == 0:
                        db.commit()
                        guard()
                        if shutil.disk_usage(out).free < 512 * 1024**2:
                            raise OSError("less than 512 MiB free disk; stop without truncating held-out data")
                if not features["all_canonical"]:
                    raise ValueError("empty canonical scenario: " + scenario)
                intervals[scenario] = [first, last]
                counts[scenario] = dict(load=dict(stats), features=dict(features),
                                        v1_history=dict(extractor.history.stats), v2_history=dict(extractor.stats))
                db.commit()
                print(f"Prepared {scenario}: {features['all_canonical']} canonical", flush=True)
            selected = sorted((row for pool in reservoirs.values() for row in pool),
                              key=lambda r: (r["keys"]["run_id"], r["keys"]["arrival_seq"]))
            if not selected:
                raise ValueError("no train outside_window alerts")
            if len(selected) > TRAIN_CAP:
                selected = sorted(random.Random(SEED).sample(selected, TRAIN_CAP),
                                  key=lambda r: (r["keys"]["run_id"], r["keys"]["arrival_seq"]))
            for row in selected:
                stream.write(json.dumps(row, separators=(",", ":")) + "\n")
                prepared_counts["train"]["rows"] += 1
                prepared_counts["train"]["mature"] += int(row["features"]["baseline_mature"] == 1)
        overlap = db.execute("SELECT COUNT(*) FROM (SELECT identity FROM seen GROUP BY identity HAVING COUNT(*)>1)").fetchone()[0]
    finally:
        db.close()
    sampling = [dict(entity_hash=digest_json(entity), eligible=eligible[entity], retained=len(pool))
                for entity, pool in sorted(reservoirs.items())]
    plan = dict(mode="dev-diagnostic", dataset="ait_ads_v1", status=STATUS,
                approval_reference=AIT_DEV_APPROVAL, rows_sha256=digest_file(path), split=split,
                group_intervals=intervals, counts=counts, sampling=sampling,
                prepared_split_counts={part: dict(value) for part, value in prepared_counts.items()},
                sampling_policy=f"seed {SEED}; uniform reservoir <= {PER_ENTITY} per entity; <= {ENTITY_CAP} entities; no val/test sampling",
                cross_scenario_identical_keys=overlap,
                caveats=["outside_window unannotated, not benign", "attack-window arrivals remain in causal history before sampling",
                         "scenario split is group-only, not asserted globally temporal", "baseline maturity cap/eviction retained"])
    plan.update({gate: False for gate in GATES})
    plan.update(split_frozen=True, test_frozen=True, dedup_audited=overlap == 0)
    plan["gate_reasons"] = {gate: "not independently reviewed; dev diagnostic exception only"
                             for gate in GATES if not plan[gate]}
    write_json(prepared / "readiness.json", plan)
    return path, plan


def keep_top(heap, row, key, size=100):
    """Bounded raw alert top-K; deterministic ties, no raw text/payload."""
    item = (key, row["keys"]["run_id"], row["keys"]["arrival_seq"], row)
    if len(heap) < size:
        heapq.heappush(heap, item)
    elif item[:3] > heap[0][:3]:
        heapq.heapreplace(heap, item)


def scored_episodes(path, part, bundle, db_path):
    """One scoring pass per split; aggregate to bounded-memory SQLite store."""
    db = sqlite3.connect(db_path)
    db.execute("PRAGMA cache_size=-8192")
    db.execute("PRAGMA journal_mode=WAL")
    db.execute("PRAGMA synchronous=NORMAL")
    db.execute("CREATE TABLE episodes(id TEXT PRIMARY KEY, scenario TEXT, level INTEGER, anomaly REAL, frequency REAL, cold INTEGER, mature INTEGER, phases TEXT, members INTEGER)")
    db.execute("CREATE TABLE alerts(scenario TEXT, ordinal INTEGER, identity TEXT, phase TEXT, level INTEGER, anomaly REAL, frequency REAL, cold INTEGER, mature INTEGER)")
    outside = []
    total, started = 0, time.perf_counter()
    try:
        for batch in batches(iter_split(path, part)):
            anomalies = score(bundle, batch)
            for row, anomaly in zip(batch, anomalies, strict=True):
                keys, features = row["keys"], row["features"]
                frequency = bundle["frequency"].score(row)
                scenario, phase = keys["run_id"], row["evaluation"]["phase"]
                episode_id = repr((scenario, keys["observer"], keys["src"], keys["family"], int(keys["available_at"] // 300)))
                current = db.execute("SELECT level,anomaly,frequency,cold,mature,phases,members FROM episodes WHERE id=?", (episode_id,)).fetchone()
                phases = set() if phase == "outside_window" else {phase}
                level, cold, mature = features["rule_level"], features["cold"], features["baseline_mature"]
                members = 1
                # dev-004: only warm (non-cold, mature) alerts contribute ML evidence to an episode;
                # an episode is insufficient_evidence only when *no* member is warm.
                warm = not cold and bool(mature)
                anomaly_ep = anomaly if warm else None
                frequency_ep = frequency if warm else None
                if current:
                    old_level, old_anomaly, old_frequency, old_cold, old_mature, old_phases, old_members = current
                    level = max(level, old_level)
                    anomaly_ep = _max_opt(anomaly_ep, old_anomaly)
                    frequency_ep = _max_opt(frequency_ep, old_frequency)
                    cold, mature, members = min(cold, old_cold), max(mature, old_mature), old_members + 1
                    phases.update(json.loads(old_phases))
                db.execute("INSERT OR REPLACE INTO episodes VALUES (?,?,?,?,?,?,?,?,?)",
                           (episode_id, scenario, level, anomaly_ep, frequency_ep, cold, mature, json.dumps(sorted(phases)), members))
                db.execute("INSERT INTO alerts VALUES (?,?,?,?,?,?,?,?,?)",
                           (scenario, keys["arrival_seq"], keys["dedup_key"], phase, features["rule_level"],
                            anomaly, frequency, features["cold"], features["baseline_mature"]))
                safe_row = dict(keys={k: keys[k] for k in ("run_id", "arrival_seq", "dedup_key")},
                                phase=phase, rule_level=features["rule_level"], anomaly=anomaly,
                                family=keys["family"], source=keys["source"],
                                cold=features["cold"], baseline_mature=features["baseline_mature"],
                                frequency=frequency)
                safe_row["rule_metadata"] = row.get("audit", {})
                if phase == "outside_window":
                    keep_top(outside, safe_row, anomaly, size=20)
                total += 1
            db.commit()
        elapsed = time.perf_counter() - started
    finally:
        db.close()
    return dict(alerts=total, scoring_seconds=elapsed, throughput_alerts_per_second=total / elapsed if elapsed else None,
                outside_top20=[item[-1] for item in sorted(outside, key=lambda item: item[:3], reverse=True)])


def episode_metrics(db_path, scenarios, gt, *, weights=(.7, .3), threshold=50, include_alerts=False):
    """GT recall is coverage of (scenario,phase), never recall of aggregation IDs."""
    results = {}
    with closing(sqlite3.connect(db_path)) as db:
        for model in range(3):
            top, totals, reviewed_gt = [], Counter(), set()
            for identity, scenario, level, anomaly, frequency, cold, mature, phases_json, members in db.execute("SELECT * FROM episodes"):
                if scenario not in scenarios:
                    continue
                phases = json.loads(phases_json)
                if model == 0 and level >= 0:
                    policy = dict(priority=level * 100 / 16, route="review", must_review=True)
                else:
                    policy = prioritize(level, frequency if model == 1 else anomaly,
                                        cold=bool(cold), mature=bool(mature), w1=weights[0], w2=weights[1])
                    if policy["route"] not in {"unmapped_event", "insufficient_evidence"}:
                        policy["must_review"] = level >= 12 or policy["priority"] >= threshold
                item = dict(episode_id=identity, scenario=scenario, rule_level=level, phases=phases, **policy)
                totals["alerts"] += members
                totals["episodes"] += 1
                totals["review_items"] += int(policy["must_review"])
                totals[scenario + ":alerts"] += members
                if policy["must_review"]:
                    reviewed_gt.update((scenario, phase) for phase in phases)
                top.append(item)
                if len(top) >= 200:
                    top.sort(key=rank_key)
                    del top[100:]
            top.sort(key=rank_key)
            top = top[:100]
            recalls, proxy, per_phase = {}, {}, {}
            for k in KS:
                hit = {(r["scenario"], phase) for r in top[:k] for phase in r["phases"]}
                recalls[str(k)] = len(hit & gt) / len(gt) if gt else None
                proxy[str(k)] = sum(bool(r["phases"]) for r in top[:k]) / min(k, len(top)) if top else None
                per_phase[str(k)] = {repr(key): key in hit for key in sorted(gt)}
            n = totals["alerts"]
            results[f"Model {model}"] = dict(Recall_at_K=recalls, episode_attack_window_precision_proxy_at_K=proxy,
                GT_episode_count=len(gt), per_GT_episode_hit_at_K=per_phase,
                aggregation_reduction=1 - totals["episodes"] / n if n else None,
                total_review_reduction=1 - totals["review_items"] / n if n else None,
                additional_ranking_reduction_of_raw_alerts=(totals["episodes"] - totals["review_items"]) / n if n else None,
                reviewed_GT_recall=len(reviewed_gt & gt) / len(gt) if gt else None,
                counts=dict(totals), precision="N/A", recall="N/A", FPR="N/A",
                top100=top, proxy_caveat="window membership; outside_window not verified benign")
            if include_alerts:
                alert_top = []
                for scenario, ordinal, identity, phase, level, anomaly, frequency, cold, mature in db.execute("SELECT * FROM alerts"):
                    if scenario not in scenarios:
                        continue
                    policy = (dict(priority=level * 100 / 16, route="review", must_review=True)
                              if model == 0 and level >= 0 else prioritize(
                                  level, frequency if model == 1 else anomaly, cold=bool(cold), mature=bool(mature),
                                  w1=weights[0], w2=weights[1]))
                    alert_top.append(dict(episode_id=f"{scenario}:{ordinal}:{identity}", scenario=scenario,
                                          phase=phase, rule_level=level, **policy))
                    if len(alert_top) >= 200:
                        alert_top.sort(key=rank_key)
                        del alert_top[100:]
                alert_top.sort(key=rank_key)
                alert_top = alert_top[:100]
                results[f"Model {model}"]["alert_attack_window_precision_proxy_at_K"] = {
                    str(k): sum(r["phase"] != "outside_window" for r in alert_top[:k]) / min(k, len(alert_top))
                    if alert_top else None for k in KS}
                results[f"Model {model}"]["top100_alerts"] = alert_top
    return results


def select_policy(validation_db, scenarios, gt):
    candidates = []
    for weights in ((.7, .3), (.5, .5), (.3, .7)):
        for threshold in (25, 50, 75):
            metrics = episode_metrics(validation_db, scenarios, gt, weights=weights, threshold=threshold)["Model 2"]
            objective = (sum(v or 0 for v in metrics["Recall_at_K"].values()),
                         metrics["reviewed_GT_recall"] or 0, metrics["total_review_reduction"] or 0, weights[0], threshold)
            candidates.append(dict(weights=weights, threshold=threshold, objective=objective, metrics=metrics))
    winner = max(candidates, key=lambda candidate: candidate["objective"])
    recalls = winner["metrics"]["Recall_at_K"]
    best = max(v or 0 for v in recalls.values())
    recommended_k = next(k for k in KS if (recalls[str(k)] or 0) >= .9 * best)
    return dict(weights=winner["weights"], review_threshold=winner["threshold"], recommended_K=recommended_k,
                selection_rule="maximize sum Recall@10/20/50/100, reviewed GT recall, reduction; then severity weight and threshold",
                candidates=candidates, status=STATUS)


def render_report(readiness, selection, metrics):
    lines = ["# Base AI V2 — AIT development diagnostic", "", "Status: **dev_diagnostic_not_validated**.",
             "VERIFIED below means measurements from this completed run, not verified attack truth.", "",
             "Dataset: Max Landauer, Florian Skopik, Markus Wurzenberger, AIT Alert Data Set v1, CC BY 4.0; [Zenodo DOI 10.5281/zenodo.8263181](https://zenodo.org/records/8263181).",
             "Annotation archive: [AIT upstream pinned commit ce927dd](https://github.com/ait-aecid/alert-data-set/blob/ce927ddaeaa674f6909e1de676fa7dc293e393bd/alerts_csv/alerts_csv.zip).", "",
             "## Data and sampling", "", readiness["sampling_policy"], "",
             "| Scenario | Split | Accepted before dedup | Canonical | Mature % before sampling |",
             "|---|---|---:|---:|---:|"]
    for scenario, counts in readiness["counts"].items():
        features = counts["features"]
        lines.append(f"| {scenario} | {readiness['split'][scenario]} | {counts['load'].get('ok', 0)} | {features['all_canonical']} | {100 * features.get('mature', 0) / features['all_canonical']:.3f} |")
    lines += ["", "Prepared split counts (train sampled; validation/test complete):", "",
              "```json", json.dumps(readiness["prepared_split_counts"], indent=2), "```", "",
              "History uses the full canonical arrivals before sampling, including attack windows.",
              "Low maturity may reflect 2048-event cap, sparse history, eviction or missing observer; see readiness counters.", "",
              "## Validation selection", "", f"Weights: {selection['weights']}; review threshold: {selection['review_threshold']}; recommended K: {selection['recommended_K']}.",
              selection["selection_rule"], "All candidate objectives are saved in selection.json, frozen before test scoring.", "",
              "## Test comparison", "", "| Model | Recall@10 | @20 | @50 | @100 | Aggregation reduction | Total review reduction |",
              "|---|---:|---:|---:|---:|---:|---:|"]
    for model, result in metrics["test"].items():
        values = [result["Recall_at_K"][str(k)] for k in KS] + [result["aggregation_reduction"], result["total_review_reduction"]]
        lines.append("| " + model + " | " + " | ".join("N/A" if v is None else f"{v:.4f}" for v in values) + " |")
    lines += ["", "Raw-alert and aggregated-episode window precision@K proxies, scenario breakdown, phase hits and workload counts are in metrics.json.",
              "Precision/Recall/FPR of independently verified alert attacks: N/A.", "",
              "## Phase misses", "", "| GT scenario/phase | Model 0 hit@100 | Model 1 hit@100 | Model 2 hit@100 |", "|---|---|---|---|"]
    keys = metrics["test"]["Model 0"]["per_GT_episode_hit_at_K"]["100"]
    for key in keys:
        lines.append("| " + key + " | " + " | ".join(str(metrics["test"][f"Model {model}"]["per_GT_episode_hit_at_K"]["100"][key]) for model in range(3)) + " |")
    model2 = metrics["test"]["Model 2"]["Recall_at_K"]
    lines += ["", "## Comparison interpretation", ""]
    for baseline in ("Model 0", "Model 1"):
        other = metrics["test"][baseline]["Recall_at_K"]
        delta = {str(k): model2[str(k)] - other[str(k)] if model2[str(k)] is not None and other[str(k)] is not None else None for k in KS}
        lines.append(f"Observed Model 2 minus {baseline} Recall@K: {json.dumps(delta)}. This is descriptive, not a significance/generalization claim.")
    lines += ["", "## Highest anomaly outside-window alerts", "", "```json", json.dumps(metrics["test_scoring"]["outside_top20"], indent=2), "```", "",
              "## Resources", "", f"Fit: {metrics['fit_seconds']:.3f}s; peak process RSS: {metrics['peak_RSS_MiB']:.2f} MiB.",
              f"Test scoring+aggregation: {metrics['test_scoring']['scoring_seconds']:.3f}s; throughput: {metrics['test_scoring']['throughput_alerts_per_second']} alerts/s (offline, includes SQLite).", "",
              "## Limitations", "", "1. Outside-window is unannotated, not verified benign; baseline is approximate.",
              "2. AIT development results do not establish SIEM local or production performance.",
              "3. Anomaly is not attack probability. Reordering alerts does not establish false-positive reduction.",
              "4. Rerun the same pipeline on reviewed local data when available.",
              "5. Ground truth is weak temporal membership. A mixed aggregated episode is hit by any member in the window.",
              "6. No promotion/deployment. Release gates remain unverified as recorded in readiness.json.", ""]
    return "\n".join(lines)


def run(root, out, *, approval_reference):
    plan = dict(mode="dev-diagnostic", dataset="ait_ads_v1", status=STATUS, approval_reference=approval_reference)
    validate_dev_plan(plan, execute_training=True)
    # All preflight errors happen before creating an output directory.
    manifest = verify_inputs(root)
    if platform.system() != "Linux" or platform.python_version() != "3.12.3":
        raise RuntimeError("AIT execution requires target Linux Python 3.12.3")
    from importlib.metadata import version
    expected = {"numpy": "2.2.6", "scipy": "1.15.3", "scikit-learn": "1.6.1", "joblib": "1.4.2", "threadpoolctl": "3.6.0"}
    actual = {name: version(name) for name in expected}
    if actual != expected:
        raise RuntimeError("target dependency versions differ from ml/requirements.txt")
    import sys
    subprocess.run([sys.executable, "-m", "pip", "check"], check=True)
    config = read_json(Path("ml/configs/training.json"))
    split = {scenario: part for part in ("train", "validation", "test") for scenario in config["split"][part]}
    episodes = Episodes(Path(root) / "labels.csv")
    out = Path(out)
    if out.exists():
        raise FileExistsError("immutable output exists: " + str(out))
    from threadpoolctl import threadpool_limits
    started = time.perf_counter()
    out.mkdir(parents=True, exist_ok=False)
    scratch = Path(tempfile.mkdtemp(prefix="ait-v2-diagnostic-"))
    write_json(out / "execution.json", dict(scratch=str(scratch), status="running", approval_reference=approval_reference))
    with monitor(), threadpool_limits(limits=1):
        write_json(out / "dataset_manifest.json", manifest)
        path, readiness = prepare(Path(root), out, manifest, split, episodes, scratch=scratch)
        print("Preparation complete; fitting train-only models", flush=True)
        validate_dev_plan(readiness, execute_training=True)
        train_rows = list(iter_split(path, "train"))
        fit_started = time.perf_counter()
        bundle = fit(train_rows, execute_training=True)
        fit_seconds = time.perf_counter() - fit_started
        del train_rows
        # All validation raw scores fit in a float64 array, not a full feature table.
        from array import array
        raw = array("d")
        for batch in batches(iter_split(path, "validation")):
            raw.extend(raw_scores(bundle, batch))
        bundle["scale"] = PercentileScale.fit(raw, split="validation", execute_training=True)
        print("Validation calibration complete; selecting priority policy", flush=True)
        del raw
        validation_stats = scored_episodes(path, "validation", bundle, scratch / "validation.sqlite")
        validation_scenarios = set(config["split"]["validation"])
        selection = select_policy(scratch / "validation.sqlite", validation_scenarios, episodes.ids(validation_scenarios))
        write_json(out / "selection.json", selection)
        selection_sha = digest_file(out / "selection.json")
        import joblib
        joblib.dump(bundle, out / "model.joblib")
        # Exclusive marker is consumed BEFORE touching test scores: no retry after partial scoring.
        write_json(out / "test_release.json", dict(selection_sha256=selection_sha, status="released_once"))
        print("Validation selection frozen; releasing one test scoring pass", flush=True)
        test_stats = scored_episodes(path, "test", bundle, scratch / "test.sqlite")
        test_scenarios = set(config["split"]["test"])
        kwargs = dict(weights=selection["weights"], threshold=selection["review_threshold"], include_alerts=True)
        metrics = dict(test=episode_metrics(scratch / "test.sqlite", test_scenarios, episodes.ids(test_scenarios), **kwargs),
                       by_scenario={s: episode_metrics(scratch / "test.sqlite", {s}, episodes.ids({s}), **kwargs) for s in sorted(test_scenarios)},
                       validation_scoring=validation_stats, test_scoring=test_stats,
                       fit_seconds=fit_seconds, total_seconds=time.perf_counter() - started, peak_RSS_MiB=peak_rss_mib())
        write_json(out / "metrics.json", metrics)
        with (out / "report.md").open("x", encoding="utf-8") as stream:
            stream.write(render_report(readiness, selection, metrics))
        with (out / "split_v2.csv").open("x", encoding="utf-8") as stream:
            stream.write("run_id,split\n" + "".join(f"{s},{p}\n" for s, p in split.items()))
        write_json(out / "manifest.json", dict(status=STATUS, approval_reference=approval_reference,
            model_sha256=digest_file(out / "model.joblib"), rows_sha256=digest_file(path), selection_sha256=selection_sha,
            split_sha256=digest_file(out / "split_v2.csv"), readiness_sha256=digest_file(out / "prepared/readiness.json"),
            feature_columns=COLUMNS, source_sha256={p.name: digest_file(p) for p in Path(__file__).parent.glob("*.py")},
            git_commit=subprocess.run(["git", "rev-parse", "HEAD"], capture_output=True, text=True, check=True).stdout.strip(),
            python=platform.python_version(), dependencies=actual, resource_metrics=metrics | {"test": None, "by_scenario": None}))
        with (out / "model_card.md").open("x", encoding="utf-8") as stream:
            stream.write("# AIT development diagnostic\nStatus: dev_diagnostic_not_validated.\n"
                         "Outside-window is unannotated, not verified benign. Attack windows are weak episode GT.\n"
                         "Anomaly scores are not attack probabilities. Ranking does not prove false-positive reduction.\n"
                         "AIT results do not establish SIEM local/production performance. Rerun on reviewed local data.\n")
        for name in ("dedup.sqlite", "validation.sqlite", "test.sqlite"):
            with (scratch / name).open("rb") as source, (out / name).open("xb") as target:
                shutil.copyfileobj(source, target, length=1024**2)
    return metrics
