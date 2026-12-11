"""Two-phase AIT development evaluation. See the frozen ait-dev-005 protocol."""
import argparse
from collections import Counter, defaultdict
from contextlib import closing, contextmanager
import hashlib
from importlib.metadata import version
import json
from pathlib import Path
import platform
import sqlite3
import subprocess
import time

import joblib
from threadpoolctl import threadpool_limits

from siem_ml.common import read_json
from . import ait_behavior_metrics as metrics
from .audit_features import markdown_table, rss_mib
from .behavior.calibration import AnomalyScale
from .behavior.correlate import OnlineCampaignizer
from .behavior.engine import BehaviorEngine
from .behavior.entities import DEFAULT_INTERNAL_NETWORKS
from .behavior.features import FEATURE_SETS, vectorize
from .behavior.fusion import FUSIONS, rank_key, rank_fusion
from .behavior.model import ISOLATION_FOREST, SingleAlertScorer, fit_behavior
from .behavior.sampling import FAMILY_CAP, StratifiedReservoir
from .load_ait import load_ait, verify_inputs
from .service.pipeline import (FULL_FEATURE_SET, LANE, alert_policy, behavioral_features, point_priority,
                               project, score_vector)
from .service.storage import atomic_write, export_database, fsync_directory, work_database
from .train import sha256

REPO = Path(__file__).resolve().parents[3]
PROTOCOL_SHA256 = "bb6b8eed518b713bce5c2ea51b2dddc8f5193729c9025dc3f421c28a20f5fc0a"
RUNTIME = dict(numpy="2.2.6", scipy="1.15.3", joblib="1.4.2", threadpoolctl="3.6.0",
               **{"scikit-learn": "1.6.1"})
SCOPES = ("wazuh",)
SAMPLER = StratifiedReservoir(family_cap=FAMILY_CAP).config
TOLERANCE = .02
DEPLOYABLE = "noisy_or"
FIT_SETS = tuple(FEATURE_SETS)
CALIBRATION_POPULATION = "StratifiedReservoir sample of harrison, per_stratum 20, family_cap 0.35, label-free"
RSS_LIMIT_MIB = 4096


def protocol_constants(protocol):
    data = protocol["data"]
    expected = {
        "protocol_id": ("ait-dev-005", protocol["protocol_id"]),
        "dataset": ("ait_ads_v1", data["dataset"]),
        "scopes": (list(SCOPES), data["scopes"]),
        "split": (read_json(REPO / "ml/configs/training.json")["split"], data["split"]),
        "engine_per_scenario": (True, data["engine_per_scenario"]),
        "dedup": ("dedup_key within scenario", data["dedup"]),
        "engine.module": (f"{BehaviorEngine.__module__}.{BehaviorEngine.__name__}", protocol["engine"]["module"]),
        "engine.internal_networks": (list(map(str, DEFAULT_INTERNAL_NETWORKS)), protocol["engine"]["internal_networks"]),
        "engine.time_policy": ("arrival order, monotone clock, reorder buffer 0 s", protocol["engine"]["time_policy"]),
        "fit.labels_used": (False, protocol["fit"]["labels_used"]),
        "fit.sampler": (SAMPLER | {"class": StratifiedReservoir.__name__, "family_quota": "sqrt",
                                   "strata": ["scenario", "host_status", "direction", "family", "hour_bucket"]},
                        protocol["fit"]["sampler"]),
        "fit.model": (ISOLATION_FOREST | {"type": "IsolationForest"}, protocol["fit"]["model"]),
        "fit.feature_sets": (list(FIT_SETS), protocol["fit"]["feature_sets"]),
        "calibration": (dict(split="validation", scenario="harrison", population=CALIBRATION_POPULATION,
                             refit_on_test=False), protocol["calibration"]),
        "campaigns": (dict(gap_s=OnlineCampaignizer().gap, shared_by_all_configs=True,
                           key=["src_or_none", "host_or_none", "family"], **{"class": "OnlineCampaignizer"}),
                      protocol["campaigns"]),
        "configs.critical_lane": (f"rule level >= {LANE.minimum_level} reviewed first and counted in workload",
                                  protocol["configs"]["critical_lane"]),
        "selection.candidates": (dict(feature_set=list(FIT_SETS), fusion_deployable=[DEPLOYABLE],
                                      fusion_reported_only=[value for value in FUSIONS if value != DEPLOYABLE]),
                                 protocol["selection"]["candidates"]),
        "metrics.recall_at_K": (list(metrics.RECALL_K), protocol["metrics"]["recall_at_K"]),
        "metrics.recall_at_budget_fraction": (list(metrics.FRACTIONS), protocol["metrics"]["recall_at_budget_fraction"]),
        "metrics.workload_at_coverage": (list(metrics.COVERAGE), protocol["metrics"]["workload_at_coverage"]),
        "resources.rss_guard_gib": (RSS_LIMIT_MIB // 1024, protocol["resources"]["rss_guard_gib"]),
        "resources.single_thread": (True, protocol["resources"]["single_thread"]),
    }
    errors = [f"{key}: code={code!r}, protocol={actual!r}" for key, (code, actual) in expected.items()
              if code != actual]
    if errors:
        raise ValueError("protocol constants mismatch\n" + "\n".join(errors))


def runtime_check():
    actual = {name: version(name) for name in RUNTIME}
    python = platform.python_version()
    if platform.system() != "Linux" or python != "3.12.3" or actual != RUNTIME:
        raise ValueError(f"expected Linux Python 3.12.3 and {RUNTIME}; got {platform.system()} {python} {actual}")
    return {"python": python, **actual}


def code_manifest():
    def git(*args):
        return subprocess.check_output(["git", *args], cwd=REPO, text=True).rstrip("\n")

    files = [*sorted((REPO / "ml/src/siem_ml_v2").rglob("*.py")),
             *sorted((REPO / "ml/src/siem_ml").rglob("*.py")),
             REPO / "ml/configs/training.json", REPO / "ml/configs/datasets.json"]
    return dict(head=git("rev-parse", "HEAD"), status_porcelain=git("status", "--porcelain"),
                files={path.relative_to(REPO).as_posix(): sha256(path) for path in files})


def preflight(args):
    frozen = args.protocol.read_bytes()
    digest = hashlib.sha256(frozen).hexdigest()
    if digest != args.protocol_sha256 or digest != PROTOCOL_SHA256:
        raise ValueError(f"protocol SHA-256 mismatch: actual {digest}, requested {args.protocol_sha256}")
    protocol = json.loads(frozen)
    protocol_constants(protocol)
    return frozen, protocol, runtime_check()


def guard():
    if rss_mib() >= RSS_LIMIT_MIB:
        raise MemoryError("RSS guard reached 4 GiB")


@contextmanager
def timed(stages, name):
    guard()
    started = time.perf_counter()
    yield
    stages[name] = time.perf_counter() - started
    guard()


def write_json(path, value, *, exclusive=False):
    data = (json.dumps(value, ensure_ascii=False, indent=2, allow_nan=False) + "\n").encode()
    if exclusive:
        import os
        with path.open("xb") as stream:
            stream.write(data)
            stream.flush()
            os.fsync(stream.fileno())
        fsync_directory(path.parent)
    else:
        atomic_write(path, data)
    return hashlib.sha256(data).hexdigest()


def scoped_manifest(root, scenarios):
    return verify_inputs(root, registry=REPO / "ml/configs/datasets.json",
                         members=[f"ait_ads/{name}_wazuh.json" for name in scenarios])


def canonical(root, scenario, manifest, *, allowed):
    if scenario not in allowed:
        raise ValueError(f"scenario {scenario} is locked in this phase")
    member = f"ait_ads/{scenario}_wazuh.json"
    if member not in manifest["files"]:
        raise ValueError(f"missing verified member for {scenario}")
    seen = set()
    for status, _, alert in load_ait(root, scenario, manifest, scopes=SCOPES):
        if status != "ok" or alert.dedup_key in seen:
            continue
        seen.add(alert.dedup_key)
        if len(seen) % 2048 == 0:
            guard()
        if len(seen) % 50000 == 0:
            print(f"{scenario}: {len(seen):,} canonical", flush=True)
        yield alert
    if not seen:
        raise ValueError(f"no canonical alerts in {scenario}")


def sample(root, scenarios, manifest, allowed):
    sampler = StratifiedReservoir(**SAMPLER)
    for scenario in scenarios:
        engine = BehaviorEngine()
        for alert in canonical(root, scenario, manifest, allowed=allowed):
            ent, raw, flags = behavioral_features(alert, engine)
            vector = vectorize(raw, FULL_FEATURE_SET)
            sampler.offer(vector, scenario=scenario, family=ent.family, direction=ent.direction,
                          host_status=raw["host_status"], clock=flags["clock"])
    selected = sampler.sample()
    if not selected:
        raise ValueError("family quota yielded no feasible sample")
    return [vector for _, vector in selected], sampler.statistics(selected)


def candidate_id(configuration, fusion=None, feature_set=None):
    return "/".join(value for value in (configuration, fusion, feature_set) if value)


def selection_rule(candidates):
    shortlist = [candidate_id("D", DEPLOYABLE, feature_set) for feature_set in FIT_SETS]
    workloads = {key: candidates[key]["workload_at_coverage"]["0.8"] for key in shortlist}
    measurable = {key: n for key, n in workloads.items() if n is not None}
    if not measurable:
        raise ValueError("selection undefined: validation has no measurable Workload@80%")
    best = min(measurable.values())
    tolerance_percent = round(100 * TOLERANCE)
    eligible = [key for key in shortlist if key in measurable
                and measurable[key] * 100 <= best * (100 + tolerance_percent)]
    means = {}
    for key in eligible:
        recall = [candidates[key]["budgets"][f"K{k}"]["recall"]["value"] for k in metrics.RECALL_K]
        if any(value is None for value in recall):
            raise ValueError("selection undefined: missing Recall@K")
        means[key] = sum(recall) / len(recall)
    winner = max(eligible, key=means.get)  # insertion order is the frozen simplicity order
    feature = winner.rsplit("/", 1)[1]
    return dict(feature_set=feature, fusion=DEPLOYABLE,
                selected=dict(A="A", B=candidate_id("B", DEPLOYABLE),
                              C=candidate_id("C", DEPLOYABLE, feature), D=winner),
                rationale=dict(best_workload_at_80=best, relative_tolerance=TOLERANCE, eligible=eligible,
                               mean_recall=means, simplicity_order=list(FIT_SETS)))


def save_models(out, root, train, val, manifest, stages):
    allowed = (*train, *val)
    with timed(stages, "sample_train"):
        train_vectors, train_stats = sample(root, train, manifest, allowed)
    fitted = {}
    for feature in FIT_SETS:
        with timed(stages, f"fit_{feature}"):
            fitted[feature] = fit_behavior((project(v, feature) for v in train_vectors), feature_set=feature,
                                           seed=SAMPLER["seed"], sampler_config=SAMPLER)
    del train_vectors
    with timed(stages, "sample_validation"):
        calibration, validation_stats = sample(root, val, manifest, allowed)
    bundles, assets = {}, {}
    for feature, bundle in fitted.items():
        with timed(stages, f"calibrate_{feature}"):
            scorer = SingleAlertScorer(bundle)
            raw = (score_vector(vector, scorer, IDENTITY_SCALE)[0] for vector in calibration)
            scale = AnomalyScale.fit(raw, split="validation", population=CALIBRATION_POPULATION)
            bundle["scale"] = scale
            asset = Path("models") / feature
            path = out / asset
            path.mkdir(parents=True)
            joblib.dump(bundle, path / "model.joblib")
            joblib.dump(scale, path / "scale.joblib")
            assets[feature] = {
                name: dict(path=(asset / f"{name}.joblib").as_posix(), sha256=sha256(path / f"{name}.joblib"))
                for name in ("model", "scale")}
            bundles[feature] = scorer, scale
    return bundles, assets, dict(train=train_stats, calibration=validation_stats)


class _IdentityScale:
    @staticmethod
    def continuous_score(value):
        return value


IDENTITY_SCALE = _IdentityScale()


def check_assets(out, assets):
    if set(assets) != set(FIT_SETS):
        raise ValueError("selection model set mismatch")
    for feature, asset in assets.items():
        for name in ("model", "scale"):
            path = Path("models") / feature / f"{name}.joblib"
            if asset[name]["path"] != path.as_posix() or sha256(out / path) != asset[name]["sha256"]:
                raise ValueError(f"{feature} {name} SHA-256 mismatch")


def load_models(out, assets):
    bundles = {}
    for feature, asset in assets.items():
        bundle = joblib.load(out / asset["model"]["path"])
        scale = joblib.load(out / asset["scale"]["path"])
        if (bundle["feature_set"] != feature or bundle["engine_version"] != BehaviorEngine.VERSION
                or scale != bundle["scale"] or scale.split != "validation"
                or scale.population != CALIBRATION_POPULATION or scale.smoke_only):
            raise ValueError(f"bundle metadata mismatch for {feature}")
        bundles[feature] = SingleAlertScorer(bundle), scale
    return bundles


SCHEMA = """
CREATE TABLE alerts (
    scenario TEXT NOT NULL, arrival_seq INTEGER NOT NULL, campaign_id INTEGER NOT NULL,
    event_time REAL NOT NULL, clock REAL NOT NULL, host_key INTEGER, latency_ns INTEGER NOT NULL,
    severity REAL NOT NULL, behavior REAL NOT NULL, b_priority REAL NOT NULL,
    critical INTEGER NOT NULL, n_signals INTEGER NOT NULL,
    PRIMARY KEY (scenario, arrival_seq)
);
CREATE TABLE model_scores (
    scenario TEXT NOT NULL, arrival_seq INTEGER NOT NULL, feature_set TEXT NOT NULL,
    raw REAL NOT NULL CHECK(raw BETWEEN 0 AND 1),
    anomaly REAL NOT NULL CHECK(anomaly BETWEEN 0 AND 100),
    d_priority REAL NOT NULL CHECK(d_priority BETWEEN 0 AND 100),
    PRIMARY KEY (scenario, arrival_seq, feature_set)
);
CREATE TABLE campaigns (
    campaign_id INTEGER PRIMARY KEY, scenario TEXT NOT NULL, members INTEGER NOT NULL,
    first_seen REAL NOT NULL, last_seen REAL NOT NULL, critical INTEGER NOT NULL,
    n_signals INTEGER NOT NULL, severity REAL NOT NULL, behavior REAL NOT NULL, b_priority REAL NOT NULL
);
CREATE TABLE campaign_models (
    campaign_id INTEGER NOT NULL, feature_set TEXT NOT NULL, raw REAL NOT NULL,
    anomaly REAL NOT NULL, d_priority REAL NOT NULL, PRIMARY KEY (campaign_id, feature_set)
);
CREATE TABLE rankings (
    scope TEXT NOT NULL, candidate TEXT NOT NULL, rank INTEGER NOT NULL,
    campaign_id INTEGER NOT NULL, priority REAL NOT NULL, PRIMARY KEY (scope, candidate, rank)
);
"""


def score_scenario(db, args, scenario, manifest, allowed, bundles, offset):
    engine, campaignizer = BehaviorEngine(), OnlineCampaignizer()
    hosts, alerts, scores = {}, [], []
    for alert in canonical(args.data_root, scenario, manifest, allowed=allowed):
        start = time.perf_counter_ns()
        ent, raw, flags = behavioral_features(alert, engine)
        vector = vectorize(raw, FULL_FEATURE_SET)
        severity, critical, behavior, _, signals = alert_policy(alert, raw)
        seq = alert.arrival_seq
        b_priority = point_priority("B", severity, behavior, 0)
        for name, (scorer, scale) in bundles.items():
            value, anomaly = score_vector(vector, scorer, scale)
            scores.append((scenario, seq, name, value, anomaly, point_priority("D", severity, behavior, anomaly)))
        latency = time.perf_counter_ns() - start
        campaign = offset + campaignizer.assign(ent, flags["clock"])
        host = hosts.setdefault(ent.host, len(hosts)) if ent.host is not None else None
        alerts.append((scenario, seq, campaign, alert.available_at, flags["clock"], host, latency,
                       severity, behavior, b_priority, critical, signals))
        if len(alerts) == 2048:
            flush_scores(db, alerts, scores)
    flush_scores(db, alerts, scores)
    return offset + campaignizer.next_id - 1


def flush_scores(db, alerts, scores):
    db.executemany("INSERT INTO alerts VALUES (?,?,?,?,?,?,?,?,?,?,?,?)", alerts)
    db.executemany("INSERT INTO model_scores VALUES (?,?,?,?,?,?)", scores)
    alerts.clear()
    scores.clear()


def rank_campaigns(db, scopes):
    db.executescript("""
        INSERT INTO campaigns SELECT campaign_id,scenario,count(*),min(clock),max(clock),max(critical),
            max(n_signals),max(severity),max(behavior),max(b_priority) FROM alerts GROUP BY campaign_id;
        INSERT INTO campaign_models SELECT campaign_id,feature_set,max(raw),max(anomaly),max(d_priority)
            FROM model_scores JOIN alerts USING (scenario,arrival_seq) GROUP BY campaign_id,feature_set;
    """)
    for scope in scopes:
        guard()
        where = (" WHERE scenario=?", (scope,)) if scope != "pooled" else ("", ())
        rows = db.execute(
            "SELECT campaign_id, first_seen, critical, n_signals, severity, behavior, b_priority FROM campaigns"
            + where[0], where[1])
        metadata, severity, behavior, b_priority = {}, {}, {}, {}
        for key, first, critical, signals, level, beh, b in rows:
            metadata[key] = dict(campaign_id=key, critical=critical, n_signals=signals,
                                 rule_severity=level, first_seen=first)
            severity[key], behavior[key], b_priority[key] = level, beh, b
        pools = {"A": (severity, {}), candidate_id("B", DEPLOYABLE): (b_priority, {}),
                 candidate_id("B", "rank_fusion"): (rank_fusion(severity, behavior), {})}
        model_rows = defaultdict(dict)
        for key, feature, raw, anomaly, d in db.execute(
                "SELECT campaign_id,feature_set,raw,anomaly,d_priority FROM campaign_models JOIN campaigns USING(campaign_id)"
                + where[0], where[1]):
            model_rows[feature][key] = raw, anomaly, d
        for feature, rows in model_rows.items():
            raw, anomaly, d = ({key: values[i] for key, values in rows.items()} for i in range(3))
            for fusion in FUSIONS:
                pools[candidate_id("C", fusion, feature)] = anomaly, raw
                pools[candidate_id("D", fusion, feature)] = (
                    d if fusion == DEPLOYABLE else rank_fusion(severity, anomaly)), raw
        for candidate, (priority, raw) in pools.items():
            ordered = sorted(priority, key=lambda key: rank_key(
                metadata[key] | dict(priority=priority[key], raw=raw.get(key, 0))))
            db.executemany("INSERT INTO rankings VALUES (?,?,?,?,?)",
                           ((scope, candidate, i, key, priority[key]) for i, key in enumerate(ordered, 1)))
    db.commit()


def score_phase(db, args, scenarios, manifest, bundles, stages):
    db.executescript(SCHEMA)
    offset = 0
    for scenario in scenarios:
        with timed(stages, f"score_{scenario}"):
            offset = score_scenario(db, args, scenario, manifest, scenarios, bundles, offset)
    with timed(stages, "rank_campaigns"):
        rank_campaigns(db, list(scenarios) + (["pooled"] if len(scenarios) > 1 else []))


def label_metrics(db, root, scenarios):
    verify_inputs(root, registry=REPO / "ml/configs/datasets.json", members=("labels.csv",))
    phases = metrics.read_phases(root / "labels.csv", scenarios)
    scopes = list(scenarios)
    if len(scopes) > 1:
        scopes.append("pooled")
    report = {}
    for scope in scopes:
        scope_phases = phases if scope == "pooled" else {scope: phases[scope]}
        where = (" WHERE scenario=?", (scope,)) if scope != "pooled" else ("", ())
        evaluation = metrics.Evaluation(scope_phases, db.execute(
            "SELECT scenario,campaign_id,event_time,host_key,latency_ns FROM alerts" + where[0], where[1]))
        critical = db.execute("SELECT count(*) FROM campaigns" + where[0]
                              + (" AND" if where[0] else " WHERE") + " critical=1", where[1]).fetchone()[0]
        candidates = {}
        names = db.execute("SELECT DISTINCT candidate FROM rankings WHERE scope=?", (scope,)).fetchall()
        for name, in names:
            guard()
            order = [key for key, in db.execute(
                "SELECT campaign_id FROM rankings WHERE scope=? AND candidate=? ORDER BY rank", (scope, name))]
            candidates[name] = evaluation.metrics(order, critical)
        report[scope] = evaluation.summary() | {"candidates": candidates}
    return report


def render(title, report, selected):
    def fmt(rate):
        value = rate["value"]
        return f"{rate['numerator']}/{rate['denominator']} ({value:.2%})" if value is not None else "0/0 (—)"

    lines = [f"# {title}",
             "Đánh giá phát triển trên AIT-ADS. Holdout cuối dùng các run lab mới.",
             f"Bộ đặc trưng C/D là `{selected['feature_set']}`. B/D dùng `{selected['fusion']}`. "
             "Các ứng viên còn lại được ghi là `non_selected`.",
             "Recall và DR lấy mẫu số là phase có cảnh báo Wazuh. Phase thiếu cảnh báo là giới hạn đầu vào SIEM. "
             "FPR là xấp xỉ trên ô host × 60 giây có cảnh báo và nằm hoàn toàn ngoài cửa sổ gắn nhãn. "
             "Các ô này chưa được xác minh là lành tính."]
    for scope, result in report.items():
        lines.append(f"## {scope}\n\nCoverage SIEM {fmt(result['siem_coverage'])}. Có {result['alerts']:,} cảnh báo. "
                     f"Latency p50/p95/p99 (ms) {result['processing_latency_ms']}. "
                     f"Số cảnh báo ngoài cửa sổ thiếu host là {result['outside_missing_host_alerts']:,}.")
        rows, workload, times = [], [], []
        for name, candidate in result["candidates"].items():
            status = candidate["status"]
            workload.append((name, status, candidate["campaigns"], candidate["critical"],
                             *(candidate["workload_at_coverage"][str(f)] for f in metrics.COVERAGE),
                             candidate["workload_phase_denominator"]))
            for budget, entry in candidate["budgets"].items():
                rows.append((name, status, budget, entry["requested_campaigns"], entry["reviewed_campaigns"],
                             fmt(entry["recall"]), fmt(entry["fpr"]), fmt(entry["alert_reduction"])))
                if status == "selected":
                    times.append((name, budget, *("—" if v is None else f"{v:.3f}"
                                                  for v in entry["time_to_review_s"])))
        lines.append(markdown_table(("Ứng viên", "Vai trò", "Campaign", "Critical", "Workload 50%", "80%", "100%",
                                     "Phase có alert"), workload))
        lines.append(markdown_table(("Ứng viên", "Vai trò", "Ngân sách", "Dự kiến", "Đã xem", "Recall / DR",
                                     "FPR", "Giảm alert"), rows))
        if times:
            lines.append("### Time-to-review (giây, offline)\n\n" +
                         markdown_table(("Ứng viên", "Ngân sách",
                                         *(f"{p['scenario']}/{p['name']} #{i+1}"
                                           for i, p in enumerate(result["phases"]))), times))
        if "comparisons" in result:
            rows = []
            for pair, budgets in result["comparisons"].items():
                for budget, delta in budgets.items():
                    rows.append((pair, budget, delta["phases"],
                                 *("—" if delta[key] is None else f"{delta[key]:+.2%}"
                                   for key in ("mean", "low", "high")), delta["claim"]))
            lines.append("### Hiệu số tỷ lệ phát hiện trên các phase GT\n\n"
                         "Bootstrap ghép cặp 2.000 lần, seed 1729, khoảng percentile 95%. "
                         "Các phase thiếu alert đóng góp 0 cho cả hai cấu hình. Khoảng chỉ dùng để mô tả.\n\n" +
                         markdown_table(("So sánh", "Ngân sách", "Phase GT", "Hiệu số", "Cận dưới", "Cận trên",
                                         "Kết luận"), rows))
    return "\n\n".join(lines) + "\n"


def annotate(report, choice, *, compare=False):
    selected = choice["selected"]
    for result in report.values():
        candidates = result["candidates"]
        for key, candidate in candidates.items():
            candidate["status"] = "selected" if key in selected.values() else "non_selected"
        if compare:
            result["comparisons"] = metrics.comparisons(candidates, selected)


def select(args, frozen, protocol, runtime):
    out = args.out
    if out.exists():
        raise ValueError("selection output already exists")
    stages = {}
    split = protocol["data"]["split"]
    train, val = split["train"], split["validation"]
    code = code_manifest()
    with timed(stages, "verify_train_validation"):
        manifest = scoped_manifest(args.data_root, (*train, *val))
    out.mkdir(parents=True, exist_ok=False)
    execution = dict(status="running", phase="select", runtime=runtime, protocol_sha256=PROTOCOL_SHA256,
                     source=str(args.data_root.resolve()), stages=stages, input=manifest["files"])
    write_json(out / "execution.json", execution)
    atomic_write(out / "protocol.json", frozen)
    manifest_hash = write_json(out / "code_manifest.json", code)
    bundles, assets, sampling = save_models(out, args.data_root, train, val, manifest, stages)
    with work_database("ait-dev-005-select") as path, closing(sqlite3.connect(path)) as db:
        score_phase(db, args, val, manifest, bundles, stages)
        with timed(stages, "export_validation"):
            database = out / "validation.sqlite"
            export_database(db, database)
            validation_sha256 = sha256(database)
        with timed(stages, "validation_metrics"):
            report = label_metrics(db, args.data_root, val)
    choice = selection_rule(report[val[0]]["candidates"])
    annotate(report, choice)
    choice.update(protocol_sha256=PROTOCOL_SHA256, code_manifest_sha256=manifest_hash, models=assets,
                  validation_sha256=validation_sha256, sampling=sampling, validation=report)
    atomic_write(out / "validation_report.md", render("Chọn cấu hình trên Harrison", report, choice).encode())
    guard()
    digest = write_json(out / "selection.json", choice, exclusive=True)
    atomic_write(out / "selection.sha256", (digest + "\n").encode())
    write_json(out / "execution.json", execution | dict(status="awaiting_test_release", selection_sha256=digest,
                                                       peak_rss_mib=rss_mib()))
    print(f"selection SHA-256: {digest}", flush=True)
    return choice


def release_test(args, _frozen, protocol, runtime):
    out = args.out
    marker = out / "test_release.json"
    if marker.exists():
        raise ValueError("test release already used")
    if not args.selection_sha256 or not (out / "selection.json").is_file():
        raise ValueError("release requires a sealed selection hash and file")
    selection_data = (out / "selection.json").read_bytes()
    digest = hashlib.sha256(selection_data).hexdigest()
    if digest != args.selection_sha256:
        raise ValueError("selection SHA-256 mismatch")
    execution = read_json(out / "execution.json")
    if execution["status"] != "awaiting_test_release" or execution["selection_sha256"] != digest:
        raise ValueError("execution is not awaiting release of this selection")
    if execution["source"] != str(args.data_root.resolve()):
        raise ValueError("data root differs from selection phase")
    choice = json.loads(selection_data)
    if choice["protocol_sha256"] != PROTOCOL_SHA256 or sha256(out / "protocol.json") != PROTOCOL_SHA256:
        raise ValueError("sealed protocol mismatch")
    manifest_path = out / "code_manifest.json"
    if sha256(manifest_path) != choice["code_manifest_sha256"]:
        raise ValueError("sealed code manifest mismatch")
    current, original = code_manifest(), read_json(manifest_path)
    if current["files"] != original["files"]:
        raise ValueError("code or registry changed since selection")
    expected = selection_rule(choice["validation"]["harrison"]["candidates"])
    if any(choice[key] != value for key, value in expected.items()):
        raise ValueError("sealed selection differs from protocol decision")
    check_assets(out, choice["models"])
    if any((out / name).exists() for name in ("test.sqlite", "test_scores.sha256", "metrics.json")):
        raise ValueError("unexpected existing test artifacts")
    stages = {}
    # Consuming the release precedes any test-member checksum or label read.
    write_json(marker, dict(selection_sha256=digest, state="consumed", runtime=runtime), exclusive=True)
    scenarios = protocol["data"]["split"]["test"]
    with timed(stages, "verify_test"):
        manifest = scoped_manifest(args.data_root, scenarios)
    with timed(stages, "load_frozen_models"):
        bundles = load_models(out, choice["models"])
    with work_database("ait-dev-005-test") as path, closing(sqlite3.connect(path)) as db:
        score_phase(db, args, scenarios, manifest, bundles, stages)
        with timed(stages, "seal_test_scores"):
            target = out / "test.sqlite"
            export_database(db, target)
            score_hash = sha256(target)
            atomic_write(out / "test_scores.sha256", (score_hash + "\n").encode())
            db.execute("PRAGMA query_only=ON")
        with timed(stages, "test_metrics"):
            report = label_metrics(db, args.data_root, scenarios)
            annotate(report, choice, compare=True)
    result = dict(selection_sha256=digest, test_scores_sha256=score_hash, input=manifest["files"],
                  stages=stages, peak_rss_mib=rss_mib(), scopes=report)
    write_json(out / "metrics.json", result)
    atomic_write(out / "report.md", render("Kết quả phát triển ait-dev-005", report, choice).encode())
    card = (
        "# Thẻ mô hình ait-dev-005\n\n"
        "Isolation Forest không giám sát, dùng đặc trưng hành vi từ log Wazuh và lịch sử riêng từng scenario. "
        f"Bộ được chọn là `{choice['feature_set']}`, fusion `{DEPLOYABLE}`. "
        "Level Wazuh dùng ở policy bên ngoài model. Calibration lấy mẫu phân tầng từ Harrison. "
        "Điểm anomaly dùng để xếp ưu tiên. AIT-ADS là đánh giá phát triển với test đã từng được quan sát. "
        "Cần run lab mới để đánh giá holdout.\n\n"
        f"- Protocol SHA-256 `{PROTOCOL_SHA256}`\n"
        f"- Selection SHA-256 `{digest}`\n"
        f"- Test SQLite SHA-256 `{score_hash}`\n"
    )
    atomic_write(out / "model_card.md", card.encode())
    guard()
    write_json(out / "execution.json", execution | dict(status="completed", phase="release-test",
                                                       test_stages=stages, test_peak_rss_mib=rss_mib(),
                                                       test_scores_sha256=score_hash))
    print(f"completed; test scores SHA-256: {score_hash}", flush=True)
    return result


def main(argv=None):
    parser = argparse.ArgumentParser(description=__doc__)
    phases = parser.add_subparsers(dest="phase", required=True)
    for phase in ("select", "release-test"):
        command = phases.add_parser(phase)
        command.add_argument("--protocol", type=Path, required=True)
        command.add_argument("--protocol-sha256", required=True)
        command.add_argument("--data-root", type=Path, required=True)
        command.add_argument("--out", type=Path, required=True)
        if phase == "release-test":
            command.add_argument("--selection-sha256", required=True)
    args = parser.parse_args(argv)
    try:
        frozen, protocol, runtime = preflight(args)
        with threadpool_limits(limits=1):
            return (select if args.phase == "select" else release_test)(args, frozen, protocol, runtime)
    except (ValueError, OSError, MemoryError, sqlite3.Error) as exc:
        parser.exit(1, f"ait-dev-005 stopped: {exc}\n")


if __name__ == "__main__":
    main()
