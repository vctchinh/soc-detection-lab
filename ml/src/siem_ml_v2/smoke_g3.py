"""Train-only smoke run for the Behavioral Engine and campaign ranking."""
import argparse
from collections import Counter, defaultdict
from contextlib import closing
from dataclasses import dataclass
from hashlib import sha256
from importlib.metadata import version
import json
from pathlib import Path
import platform
import sqlite3
import time

import joblib
import numpy as np
from threadpoolctl import threadpool_limits

from siem_ml.common import read_json
from siem_ml.datasets import verify_file
from .audit_features import markdown_table, rss_mib
from .behavior.baseline import Z_CLIP
from .behavior.calibration import AnomalyScale
from .behavior.correlate import OnlineCampaignizer
from .behavior.engine import BehaviorEngine
from .behavior.features import FEATURE_SETS, vectorize
from .behavior.fusion import FUSIONS, rank_fusion
from .behavior.model import SingleAlertScorer, fit_behavior, raw_anomaly
from .behavior.sampling import FAMILY_CAP, StratifiedReservoir
from .episodes_ait import Episodes
from .load_ait import load_ait
from .train import sha256 as file_sha256
from .service.pipeline import (LANE, FULL_FEATURE_SET, alert_policy, behavioral_features, point_priority,
                               project, score_vector)
from .service.storage import export_database, work_database

FIT_SCENARIOS = ("russellmitchell", "shaw")
SMOKE_SCENARIO = "wardbeck"
RUNTIME = {"numpy": "2.2.6", "scipy": "1.15.3", "scikit-learn": "1.6.1",
           "joblib": "1.4.2", "threadpoolctl": "3.6.0"}
DESCRIPTIVE = "descriptive only; không dùng để chọn tham số; đánh giá chính thức ở ait-dev-005 (dev) và run lab (holdout)"


@dataclass(slots=True)
class ReplayRow:
    seq: int
    timestamp: float
    clock: float
    family: str
    vector: dict
    clipped: bool
    elapsed_ns: int
    campaign_id: int | None
    severity: float
    critical: bool
    behavior: float
    reasons: list
    n_signals: int


def guard():
    if rss_mib() >= 4096:
        raise MemoryError("G3 exceeded the 4 GiB RSS guard")


def replay(root, scenario, manifest, *, score=False):
    engine, seen = BehaviorEngine(), set()
    campaignizer = OnlineCampaignizer() if score else None
    load_stats = Counter()
    rows = []
    started = time.perf_counter()
    for status, _, alert in load_ait(root, scenario, manifest, stats=load_stats, scopes=("wazuh",)):
        if status != "ok":
            continue
        if alert.dedup_key in seen:
            load_stats["canonical_duplicate"] += 1
            continue
        seen.add(alert.dedup_key)
        start_ns = time.perf_counter_ns()
        ent, raw, flags = behavioral_features(alert, engine)
        vector = vectorize(raw, FULL_FEATURE_SET)
        clock = flags["clock"]
        elapsed_ns = time.perf_counter_ns() - start_ns
        campaign, severity, critical, behavior, reasons, signals = None, 0.0, False, 0.0, [], 0
        if campaignizer is not None:
            started_policy = time.perf_counter_ns()
            campaign = campaignizer.assign(ent, clock)
            severity, critical, behavior, reasons, signals = alert_policy(alert, raw)
            elapsed_ns += time.perf_counter_ns() - started_policy
        rows.append(ReplayRow(alert.arrival_seq, alert.available_at, clock, ent.family, vector,
                              raw["host_zc5"] in (-Z_CLIP, Z_CLIP), elapsed_ns,
                              campaign, severity, critical, behavior, reasons, signals))
        if len(rows) % 1024 == 0:
            guard()
    if not rows:
        raise ValueError(f"no canonical alerts for {scenario}")
    elapsed = time.perf_counter() - started
    return rows, dict(alerts=len(rows), seconds=elapsed, alerts_per_s=len(rows) / elapsed,
                      load=dict(load_stats), engine_memory=engine.memory_stats(),
                      late=engine.stats["late"])


def sample_rows(populations, sampler, *, include=None):
    for scenario, rows in populations.items():
        for row in rows:
            if include is None or include(scenario, row):
                sampler.offer(row, scenario=scenario, host_status=row.vector["host_status"],
                              direction=row.vector["direction"], family=row.family, clock=row.clock)
    sample = sampler.sample()
    guard()
    return [row for _, row in sample], sampler.statistics(sample)


def json_digest(rows):
    digest = sha256()
    for row in rows:
        digest.update(json.dumps(row, sort_keys=True, separators=(",", ":"), allow_nan=False).encode())
        digest.update(b"\n")
    return digest.hexdigest()


def calibrate(bundle, sample, out, name):
    scorer = SingleAlertScorer(bundle)
    feature_set = bundle["feature_set"]
    vectors = [project(row.vector, feature_set) for row in sample]
    raw = [scorer(vector) for vector in vectors]
    # Verify the low-latency traversal against the fitted sklearn model.
    reference = raw_anomaly(bundle, vectors)
    max_error = float(np.max(np.abs(np.asarray(raw) - reference)))
    if max_error > 1e-12:
        raise RuntimeError(f"single-alert score diverges from sklearn for {name}")
    scale = AnomalyScale.fit(raw, split="train", population="wardbeck_stratified_sample", smoke_only=True)
    bundle["scale"] = scale
    target = out / name / "model.joblib"
    target.parent.mkdir()
    joblib.dump(bundle, target)
    guard()
    return (scorer, scale), dict(path=str(target.relative_to(out)), sha256=file_sha256(target),
                                 population=scale.population, split=scale.split, smoke_only=scale.smoke_only,
                                 calibration_alerts=len(vectors), calibration_vectors_sha256=json_digest(vectors),
                                 parity_max_abs_error=max_error, columns=bundle["columns"])


SCHEMA = """
PRAGMA foreign_keys=ON;
CREATE TABLE campaigns (
    campaign_id INTEGER PRIMARY KEY, members INTEGER NOT NULL, first_clock REAL NOT NULL,
    last_clock REAL NOT NULL, must_review INTEGER NOT NULL CHECK(must_review IN (0,1))
);
CREATE TABLE alerts (
    arrival_seq INTEGER PRIMARY KEY, campaign_id INTEGER NOT NULL REFERENCES campaigns,
    rule_severity REAL NOT NULL CHECK(rule_severity BETWEEN 0 AND 100),
    behavior_score REAL NOT NULL CHECK(behavior_score BETWEEN 0 AND 100),
    must_review INTEGER NOT NULL CHECK(must_review IN (0,1)), reasons TEXT NOT NULL,
    n_signals INTEGER NOT NULL
);
CREATE TABLE anomaly_scores (
    arrival_seq INTEGER NOT NULL REFERENCES alerts, variant TEXT NOT NULL,
    anomaly_score REAL NOT NULL CHECK(anomaly_score BETWEEN 0 AND 100),
    raw_anomaly REAL NOT NULL CHECK(raw_anomaly BETWEEN 0 AND 1),
    PRIMARY KEY (arrival_seq, variant)
);
CREATE TABLE priorities (
    arrival_seq INTEGER NOT NULL REFERENCES alerts, configuration TEXT NOT NULL,
    fusion TEXT NOT NULL, variant TEXT NOT NULL,
    investigation_priority REAL NOT NULL CHECK(investigation_priority BETWEEN 0 AND 100),
    PRIMARY KEY (arrival_seq, configuration, fusion, variant)
);
CREATE TABLE campaign_priorities (
    campaign_id INTEGER NOT NULL REFERENCES campaigns, configuration TEXT NOT NULL,
    fusion TEXT NOT NULL, variant TEXT NOT NULL,
    investigation_priority REAL NOT NULL CHECK(investigation_priority BETWEEN 0 AND 100),
    PRIMARY KEY (campaign_id, configuration, fusion, variant)
);
"""


def seed_database(db, rows):
    db.executescript(SCHEMA)
    campaigns = {}
    for row in rows:
        item = campaigns.setdefault(row.campaign_id, [0, row.clock, row.clock, False])
        item[0] += 1
        item[2] = row.clock
        item[3] |= row.critical
    db.executemany("INSERT INTO campaigns VALUES (?,?,?,?,?)", ((key, *v) for key, v in campaigns.items()))
    db.executemany("INSERT INTO alerts VALUES (?,?,?,?,?,?,?)",
                   ((r.seq, r.campaign_id, r.severity, r.behavior, r.critical, json.dumps(r.reasons), r.n_signals)
                    for r in rows))


def score_rows(db, rows, scorers, *, main):
    latency = []
    anomalies, priorities = [], []
    for row in rows:
        start = time.perf_counter_ns()
        base = []
        if main:
            base = [("A", fusion, "", row.severity) for fusion in FUSIONS]
            base.append(("B", "noisy_or", "", point_priority("B", row.severity, row.behavior, 0)))
        for name, (scorer, scale) in scorers.items():
            output, anomaly = score_vector(row.vector, scorer, scale)
            anomalies.append((row.seq, name, anomaly, output))
            base.extend(("C", fusion, name, anomaly) for fusion in FUSIONS)
            base.append(("D", "noisy_or", name, point_priority("D", row.severity, row.behavior, anomaly)))
        priorities.extend((row.seq, *item) for item in base)
        latency.append(row.elapsed_ns + time.perf_counter_ns() - start)
        if len(latency) % 512 == 0:
            write_scores(db, anomalies, priorities)
            guard()
    write_scores(db, anomalies, priorities)
    return {f"p{q}": float(v) / 1e6 for q, v in zip((50, 95, 99), np.percentile(latency, (50, 95, 99)))}


def write_scores(db, anomalies, priorities):
    db.executemany("INSERT INTO anomaly_scores VALUES (?,?,?,?)", anomalies)
    db.executemany("INSERT INTO priorities VALUES (?,?,?,?,?)", priorities)
    anomalies.clear()
    priorities.clear()


def campaign_scores(db, variants, *, main):
    severity = dict(db.execute("SELECT campaign_id, MAX(rule_severity) FROM alerts GROUP BY campaign_id"))
    inputs = {}
    if main:
        inputs["B", ""] = dict(db.execute("SELECT campaign_id, MAX(behavior_score) FROM alerts GROUP BY campaign_id"))
    for name in variants:
        inputs["D", name] = dict(db.execute(
            "SELECT campaign_id, MAX(anomaly_score) FROM anomaly_scores JOIN alerts USING(arrival_seq) "
            "WHERE variant=? GROUP BY campaign_id", (name,)))
    ids = (*variants, "") if main else tuple(variants)
    for variant in ids:
        db.execute(
            "INSERT INTO campaign_priorities "
            "SELECT campaign_id, configuration, fusion, variant, MAX(investigation_priority) "
            "FROM priorities JOIN alerts USING(arrival_seq) WHERE variant=? "
            "GROUP BY campaign_id, configuration, fusion, variant", (variant,))
    for (configuration, variant), evidence in inputs.items():
        scores = rank_fusion(severity, evidence)
        db.executemany("INSERT INTO campaign_priorities VALUES (?,?,?,?,?)",
                       ((key, configuration, "rank_fusion", variant, score) for key, score in scores.items()))
        db.execute(
            "INSERT INTO priorities "
            "SELECT arrival_seq, configuration, fusion, variant, investigation_priority "
            "FROM alerts JOIN campaign_priorities USING(campaign_id) "
            "WHERE configuration=? AND fusion='rank_fusion' AND variant=?", (configuration, variant))
    db.commit()


def describe(db, episodes, rows, shaw_rows):
    gt = {phase for _, phase in episodes.ids({SMOKE_SCENARIO})}
    phase_by_campaign = defaultdict(set)
    phase_counts = Counter()
    phase_rows = []
    for row in rows:
        phase = episodes.at(SMOKE_SCENARIO, row.timestamp)
        phase_counts[phase] += 1
        phase_rows.append((row.seq, phase))
        if phase != "outside_window":
            phase_by_campaign[row.campaign_id].add(phase)
    db.execute("CREATE TABLE alert_phases (arrival_seq INTEGER PRIMARY KEY REFERENCES alerts, phase TEXT NOT NULL)")
    db.executemany("INSERT INTO alert_phases VALUES (?,?)", phase_rows)
    observable = set(phase_counts) - {"outside_window"}
    critical = {key for key, in db.execute("SELECT campaign_id FROM campaigns WHERE must_review=1")}
    metadata = {key: dict(first_seen=clock, n_signals=signals, rule_severity=severity)
                for key, clock, signals, severity in db.execute(
                    "SELECT campaign_id, first_clock, MAX(n_signals), MAX(rule_severity) "
                    "FROM campaigns JOIN alerts USING(campaign_id) GROUP BY campaign_id")}
    raw = defaultdict(dict)
    for variant, key, score in db.execute(
            "SELECT variant,campaign_id,MAX(raw_anomaly) FROM anomaly_scores JOIN alerts USING(arrival_seq) "
            "GROUP BY variant,campaign_id"):
        raw[variant][key] = score
    metrics = defaultdict(dict)
    for key, cfg, fusion, variant, score in db.execute("SELECT * FROM campaign_priorities"):
        metrics[cfg, fusion, variant][key] = score
    results = [
        dict(configuration=cfg, fusion=fusion, variant=variant or None,
             **LANE.workload(scores, critical, phase_by_campaign, observable, metadata,
                             raw[variant] if cfg in ("C", "D") else None))
        for (cfg, fusion, variant), scores in sorted(metrics.items())
    ]
    g2 = defaultdict(lambda: dict(alerts=0, clipped=0))
    for row in shaw_rows:
        phase = episodes.at("shaw", row.timestamp)
        g2[phase]["alerts"] += 1
        g2[phase]["clipped"] += row.clipped
    outside = g2["outside_window"]
    db.commit()
    return dict(label=DESCRIPTIVE, phases=sorted(gt), observable_phases=sorted(observable),
                uncovered_phases=sorted(gt - observable), siem_coverage=len(observable) / len(gt) if gt else None,
                phase_alert_counts=dict(phase_counts), results=results,
                g2_shaw=dict(z_clip=Z_CLIP, outside_clip_rate=outside["clipped"] / outside["alerts"],
                             by_phase=dict(g2)))


def score_digest(db):
    tables = ("alerts", "campaigns", "anomaly_scores", "priorities", "campaign_priorities")
    def ordered_rows():
        for table in tables:
            query = f"SELECT * FROM {table}"
            columns = len(db.execute(query + " LIMIT 0").description)
            ordering = ", ".join(map(str, range(1, columns + 1)))
            yield (table,)
            yield from db.execute(query + " ORDER BY " + ordering)
    return json_digest(ordered_rows())


def render_summary(report):
    sample = report["sampling"]["fit"]
    before, after = sample["before"], sample["after"]
    metrics = report["descriptive"]["results"]

    def recall(value):
        return "—" if value is None else f"{value:.1%}"

    return "\n\n".join([
        "# Smoke training Behavioral AI — G3",
        f"Fit trên `russellmitchell` và `shaw`. Calibration phân tầng và chấm smoke trên `wardbeck` "
        f"({report['replay']['wardbeck']['alerts']:,} cảnh báo).",
        "## Lấy mẫu train",
        markdown_table(("Family", "Trước", "Tỷ trọng trước", "Sau", "Tỷ trọng sau"),
                       [(key, count, f"{before['family_share'][key]:.2%}",
                         after["family"].get(key, 0), f"{after['family_share'].get(key, 0):.2%}")
                        for key, count in sorted(before["family"].items())]),
        "## Chi phí chạy",
        markdown_table(("Chỉ số", "Kết quả"), [
            ("RSS đỉnh (MiB)", f"{report['peak_rss_mib']:.2f}"),
            ("Thời gian toàn bộ (s)", f"{report['total_seconds']:.2f}"),
            *((f"Latency {q} (ms)", f"{v:.4f}") for q, v in report["alert_latency_ms"].items()),
            *((stage + " (s)", f"{seconds:.3f}") for stage, seconds in report["stage_seconds"].items()),
        ]),
        "## Kết quả mô tả trên wardbeck",
        DESCRIPTIVE + ".",
        f"SIEM có cảnh báo cho {len(report['descriptive']['observable_phases'])}/{len(report['descriptive']['phases'])} phase. "
        "K là ngân sách tổng. Nếu làn bắt buộc vượt K thì số review thực tế tăng đến đủ làn.",
        markdown_table(("Cấu hình", "Fusion", "Biến thể", "Campaign / critical",
                        "Review thực K10/20/50/100", "Recall K10/20/50/100", "Workload @50/80/100%"),
                       [(r["configuration"], r["fusion"], r["variant"] or "—",
                         f"{r['campaigns']} / {r['critical']}",
                         " / ".join(str(r["reviewed_at_budget"][k]) for k in (10, 20, 50, 100)),
                         " / ".join(recall(r["recall"][k]) for k in (10, 20, 50, 100)),
                         " / ".join(str(r["workload_at_coverage"][p] or "—") for p in (50, 80, 100)))
                        for r in metrics]),
    ]) + "\n"


def run(root, out):
    started = time.perf_counter()
    if out.exists():
        raise ValueError("output exists; choose a new artifact directory")
    scenarios = (*FIT_SCENARIOS, SMOKE_SCENARIO)
    train = read_json(Path("ml/configs/training.json"))["split"]["train"]
    if any(scenario not in train for scenario in scenarios):
        raise ValueError("G3 accepts train scenarios only")
    runtime = {name: version(name) for name in RUNTIME}
    python = platform.python_version()
    if python != "3.12.3" or runtime != RUNTIME:
        raise ValueError(f"G3 requires the pinned runtime, actual versions: {python}, {runtime}")
    files = read_json(Path("ml/configs/datasets.json"))["ait_ads_v1"]["files"]
    members = [f"ait_ads/{scenario}_wazuh.json" for scenario in scenarios]
    manifest = {"files": {name: verify_file(root, name, files[name]) for name in members}}
    out.mkdir(parents=True, exist_ok=False)
    stage = {"verify_wazuh": time.perf_counter() - started}
    replay_stats, fit_rows, assets, hashes = {}, {}, {}, {}
    sampler = StratifiedReservoir(family_cap=FAMILY_CAP)
    for scenario in FIT_SCENARIOS:
        fit_rows[scenario], replay_stats[scenario] = replay(root, scenario, manifest)
        stage[f"replay_{scenario}"] = replay_stats[scenario]["seconds"]
    tick = time.perf_counter()
    fit_sample, fit_stats = sample_rows(fit_rows, sampler)
    stage["sample_fit"] = time.perf_counter() - tick
    bundles = {}
    for feature_set in FEATURE_SETS:
        tick = time.perf_counter()
        vectors = [project(row.vector, feature_set) for row in fit_sample]
        hashes[feature_set] = json_digest(vectors)
        bundles[feature_set] = fit_behavior(vectors, feature_set=feature_set, sampler_config=sampler.config)
        guard()
        stage[f"fit_{feature_set}"] = time.perf_counter() - tick
    rows, replay_stats[SMOKE_SCENARIO] = replay(root, SMOKE_SCENARIO, manifest, score=True)
    stage["replay_wardbeck"] = replay_stats[SMOKE_SCENARIO]["seconds"]
    tick = time.perf_counter()
    cal_sample, cal_stats = sample_rows({SMOKE_SCENARIO: rows}, StratifiedReservoir(**sampler.config))
    stage["sample_calibration"] = time.perf_counter() - tick
    scorers = {}
    for name, bundle in bundles.items():
        tick = time.perf_counter()
        scorers[name], assets[name] = calibrate(bundle, cal_sample, out, name)
        stage[f"calibrate_{name}"] = time.perf_counter() - tick
    db_path = out / "scores.sqlite"
    with work_database(out.name) as working, closing(sqlite3.connect(working)) as db:
        tick = time.perf_counter()
        seed_database(db, rows)
        point_started = time.perf_counter()
        latency = score_rows(db, rows, scorers, main=True)
        scoring_throughput = len(rows) / (time.perf_counter() - point_started)
        campaign_scores(db, scorers, main=True)
        main_hash = score_digest(db)
        stage["score_and_rank_main"] = time.perf_counter() - tick
        print(f"Primary scores committed for {len(rows)} wardbeck alerts", flush=True)

        tick = time.perf_counter()
        labels_entry = verify_file(root, "labels.csv", files["labels.csv"])
        episodes = Episodes(root / "labels.csv")
        descriptive = describe(db, episodes, rows, fit_rows["shaw"])
        if main_hash != score_digest(db):
            raise RuntimeError("descriptive phase changed frozen primary scores")
        if db.execute("PRAGMA foreign_key_check").fetchone() is not None:
            raise RuntimeError("invalid score database")
        duplicates = {name: dict(rows=n, repeated_anomaly_fraction=1 - unique / n,
                                 repeated_raw_fraction=1 - distinct_raw / n)
                      for name, n, unique, distinct_raw in db.execute(
                          "SELECT variant,count(*),count(DISTINCT anomaly_score),count(DISTINCT raw_anomaly) "
                          "FROM anomaly_scores GROUP BY variant")}
        stage["describe_and_verify"] = time.perf_counter() - tick
        tick = time.perf_counter()
        export_database(db, db_path)
        sqlite_hash = file_sha256(db_path)
        stage["integrity_export_hash"] = time.perf_counter() - tick

    guard()
    report = dict(runtime={"python": python, **runtime}, seed=sampler.config["seed"], threads=1,
                  input_wazuh=manifest["files"], descriptive_labels=labels_entry,
                  fit_scenarios=FIT_SCENARIOS, smoke_scenario=SMOKE_SCENARIO, replay=replay_stats,
                  sampling=dict(fit=fit_stats, calibration=cal_stats), score_duplicates=duplicates,
                  sample_vector_sha256=hashes, main_score_sha256=main_hash, score_sha256=main_hash,
                  models=assets, sqlite=dict(sha256=sqlite_hash, integrity="ok", working_filesystem="linux_scratch"),
                  stage_seconds=stage, alert_latency_ms=latency, scoring_alerts_per_s=scoring_throughput,
                  peak_rss_mib=rss_mib(), total_seconds=time.perf_counter() - started, descriptive=descriptive)
    (out / "g3_smoke.json").write_text(json.dumps(report, indent=2, ensure_ascii=False, allow_nan=False), encoding="utf-8")
    (out / "g3_smoke.md").write_text(render_summary(report), encoding="utf-8")
    print(json.dumps({key: report[key] for key in ("total_seconds", "peak_rss_mib", "alert_latency_ms", "score_sha256")},
                     indent=2), flush=True)
    return report


def main(argv=None):
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--data-root", type=Path, required=True)
    parser.add_argument("--out", type=Path, required=True)
    args = parser.parse_args(argv)
    with threadpool_limits(limits=1):
        run(args.data_root, args.out)


if __name__ == "__main__":
    main()
