"""Run the frozen ait-dev-006 actor-session experiment in two phases."""
import argparse
from bisect import bisect_right
from contextlib import closing
import hashlib
import json
from pathlib import Path
import sqlite3
import time

import joblib
import numpy as np
from scipy.stats import rankdata
from sklearn.ensemble import IsolationForest
from threadpoolctl import threadpool_limits

from . import ait_behavior_dev as prior
from . import ait_behavior_metrics as metrics
from .audit_features import markdown_table, rss_mib
from .behavior.calibration import AnomalyScale
from .behavior.correlate import OnlineCampaignizer
from .behavior.engine import BehaviorEngine
from .behavior.entities import DEFAULT_INTERNAL_NETWORKS
from .behavior.features import vectorize
from .behavior.fusion import noisy_or
from .behavior.model import ISOLATION_FOREST
from .behavior.session import (EXECUTION_FAMILIES, EXECUTION_GROUPS, GAP_S, MAX_KEYS, SET_CAP, STAGE_MAP,
                               TTL_S, ActorSessionizer)
from .behavior.session_features import SESSION_FEATURES, session_vector
from .behavior.session_sampling import SETTINGS, STRATA, SessionPrefixes, SessionSampler
from .service.pipeline import LANE, alert_policy, behavioral_features, point_priority, score_vector
from .service.storage import atomic_write, export_database, work_database
from .train import sha256

PROTOCOL_SHA256 = "514271842c07f7aa64d1357ed09e369bf2f79eaaf45aa3937ffd5909d5cfd513"
TIE_ORDER = ("G", "H", "F")
TOLERANCE_PERCENT = 2
CLAIM_K = (50, 100)
REUSED_TEST = "reused-test, optimistic"
POPULATION = "label-free stratified actor-session prefixes of harrison"
BASELINE = prior.REPO / "ml/artifacts/v2/ait-dev-005"
CONFIGS = ("A", "B", "D", "E", "F", "G", "H")


def protocol_constants(protocol):
    checks = {
        "id": (protocol["protocol_id"], "ait-dev-006"),
        "dataset": (protocol["data"]["dataset"], "ait_ads_v1"),
        "scopes": (protocol["data"]["scopes"], list(prior.SCOPES)),
        "split": (protocol["data"]["split"], prior.read_json(prior.REPO / "ml/configs/training.json")["split"]),
        "session bounds": ([protocol["session"][key] for key in ("gap_s", "ttl_s", "max_keys", "set_cap")],
                           [GAP_S, TTL_S, MAX_KEYS, SET_CAP]),
        "actor key": (protocol["session"]["key"], ["original_src", "fallback_resolved_host"]),
        "internal_networks": (protocol["session"]["internal_networks"], list(map(str, DEFAULT_INTERNAL_NETWORKS))),
        "stage_map": (protocol["session"]["stage_map"], STAGE_MAP),
        "execution stage": (protocol["session"]["execution"],
                            dict(stage=3, families=sorted(EXECUTION_FAMILIES), groups=sorted(EXECUTION_GROUPS))),
        "fit labels": (protocol["fit"]["labels_used"], False),
        "features": (protocol["fit"]["features"], list(SESSION_FEATURES)),
        "sampler": (protocol["fit"]["sampler"], SETTINGS | dict(
            strata=list(STRATA), quota="sqrt by retained family-count bucket population", snapshots_per_session=1,
            snapshot="uniform among causal prefixes; offer when session closes")),
        "model": (protocol["fit"]["model"], ISOLATION_FOREST | {"type": "IsolationForest"}),
        "calibration": (protocol["calibration"], dict(scenario="harrison", split="validation",
                                                       population=POPULATION, refit_on_test=False)),
        "campaign": (protocol["campaigns"], dict(key=["src_or_none", "host_or_none", "family"],
                          gap_s=OnlineCampaignizer().gap, critical_min_level=LANE.minimum_level,
                          session_aggregation="max member session_anomaly", **{"class": OnlineCampaignizer.__name__})),
        "configs": (tuple(protocol["configs"]), CONFIGS),
        "selection": (protocol["selection"], dict(scenario="harrison", candidates=["F", "G", "H"],
                      workload_coverage=.8, relative_tolerance=TOLERANCE_PERCENT / 100,
                      recall_at_k=list(metrics.RECALL_K), tie_order=list(TIE_ORDER),
                      rule="minimum Workload@80%; within 2% relative maximize mean Recall@K; remaining ties follow tie_order")),
        "recall at K": (protocol["metrics"]["recall_at_k"], list(metrics.RECALL_K)),
        "budget": (protocol["metrics"]["budget_fraction"], list(metrics.FRACTIONS)),
        "coverage": (protocol["metrics"]["workload_coverage"], list(metrics.COVERAGE)),
        "bootstrap": (protocol["comparisons"]["bootstrap"], dict(
                      resamples=metrics.BOOTSTRAP_REPEATS, seed=metrics.SEED, interval=.95, unit="GT phase")),
        "claims": (protocol["comparisons"]["claims_policy"], dict(tag=REUSED_TEST, improvement_requires_positive_lower_bounds_against=["A", "B"],
                                                   at_each_k=list(CLAIM_K), final_holdout="new lab runs")),
        "RSS": (protocol["resources"]["rss_guard_gib"], prior.RSS_LIMIT_MIB // 1024),
        "threads": (protocol["resources"]["single_thread"], True),
    }
    differences = [f"{key}: file={a!r}, code={b!r}" for key, (a, b) in checks.items() if a != b]
    if differences:
        raise ValueError("protocol constants mismatch: " + "; ".join(differences))


def preflight(args):
    frozen = args.protocol.read_bytes()
    digest = hashlib.sha256(frozen).hexdigest()
    if digest != args.protocol_sha256 or digest != PROTOCOL_SHA256:
        raise ValueError(f"protocol SHA-256 mismatch: actual {digest}, requested {args.protocol_sha256}")
    protocol = json.loads(frozen)
    protocol_constants(protocol)
    return frozen, protocol, prior.runtime_check()


def choose(candidates):
    workloads = {key: candidates[key]["workload_at_coverage"]["0.8"] for key in TIE_ORDER}
    available = [value for value in workloads.values() if value is not None]
    if not available:
        raise ValueError("selection undefined: no measurable validation Workload@80%")
    best = min(available)
    means = {}
    for key, workload in workloads.items():
        if workload is not None and 100 * workload <= (100 + TOLERANCE_PERCENT) * best:
            values = [candidates[key]["budgets"][f"K{k}"]["recall"]["value"] for k in metrics.RECALL_K]
            if any(value is None for value in values):
                raise ValueError("selection undefined: missing validation Recall@K")
            means[key] = sum(values) / len(values)
    return dict(selected=max(means, key=means.get), best_workload_at_80=best, mean_recall=means,
                workloads=workloads, tie_order=list(TIE_ORDER))


def baseline_metadata():
    selection_path = BASELINE / "selection.json"
    raw = selection_path.read_bytes()
    digest = hashlib.sha256(raw).hexdigest()
    if (BASELINE / "selection.sha256").read_text().strip() != digest:
        raise ValueError("baseline selection SHA-256 mismatch")
    selection = json.loads(raw)
    if selection["protocol_sha256"] != prior.PROTOCOL_SHA256:
        raise ValueError("baseline is not ait-dev-005")
    assets = selection["models"]["basic"]
    for kind in ("model", "scale"):
        relative = f"models/basic/{kind}.joblib"
        if assets[kind]["path"] != relative or sha256(BASELINE / relative) != assets[kind]["sha256"]:
            raise ValueError(f"ait-dev-005 basic {kind} SHA-256 mismatch")
    return dict(selection_sha256=digest, assets=assets)


class SessionModel:
    def __init__(self, forest):
        self.forest = forest

    def raw(self, vectors):
        matrix = np.asarray([[vector[key] for key in SESSION_FEATURES] for vector in vectors], dtype=np.float32)
        if not np.isfinite(matrix).all() or any(set(vector) != set(SESSION_FEATURES) for vector in vectors):
            raise ValueError("invalid session model input")
        return -self.forest.score_samples(matrix)


def sample(root, scenarios, manifest, allowed):
    sampler = SessionSampler()
    for scenario in scenarios:
        engine = BehaviorEngine()
        prefixes = SessionPrefixes(scenario, sampler)
        sessions = ActorSessionizer(on_close=prefixes.close)
        for alert in prior.canonical(root, scenario, manifest, allowed=allowed):
            ent, raw, flags = behavioral_features(alert, engine)
            # Severity aggregates are retained as state only; they never enter session_vector.
            severity, _, _, _, _ = alert_policy(alert, raw)
            prefixes.observe(sessions.update(alert, ent, raw, now=flags["clock"], severity=severity))
        sessions.finish()
    chosen = sampler.sample()
    if not chosen:
        raise ValueError("no feasible session sample under the frozen 35% family-count quota")
    return [vector for _, vector in chosen], sampler.statistics(chosen)


def fit(vectors):
    matrix = np.asarray([[v[key] for key in SESSION_FEATURES] for v in vectors], dtype=np.float32)
    if not np.isfinite(matrix).all():
        raise ValueError("nonfinite session features")
    forest = IsolationForest(**(ISOLATION_FOREST | {"max_samples": min(len(vectors), ISOLATION_FOREST["max_samples"])}))
    return SessionModel(forest.fit(matrix))


def score_sessions(model, scale, vectors):
    """Score causal prefixes in order. An absent actor contributes no evidence."""
    active = [vector for vector in vectors if vector is not None]
    values = iter(model.raw(active) if active else ())
    for vector in vectors:
        if vector is None:
            yield 0.0, 0.0
        else:
            raw = float(next(values))
            yield raw, scale.continuous_score(raw)


def g_rank_key(critical, severity, anomaly, first_seen, campaign_id):
    return not critical, -severity, -anomaly, first_seen, campaign_id


SESSION_SCHEMA = """
CREATE TABLE session_scores (
    scenario TEXT NOT NULL, arrival_seq INTEGER NOT NULL, session_id INTEGER,
    raw REAL NOT NULL CHECK(raw BETWEEN 0 AND 1),
    session_anomaly REAL NOT NULL CHECK(session_anomaly BETWEEN 0 AND 100),
    PRIMARY KEY (scenario, arrival_seq)
);
CREATE TABLE validation_session_features (
    session_id INTEGER PRIMARY KEY, vector TEXT NOT NULL
);
"""


def score_scenario(db, root, scenario, manifest, allowed, baseline, model, scale, offset, diagnostic, *, arrivals=None):
    engine, campaigns = BehaviorEngine(), OnlineCampaignizer()
    host_keys, alerts, alert_scores, pending, ended = {}, [], [], [], []

    def retain(state):
        ended.append((state.session_id, json.dumps(session_vector(state, state.last), allow_nan=False)))

    sessions = ActorSessionizer(on_close=retain if diagnostic else None)

    def flush():
        started = time.perf_counter_ns()
        scored = score_sessions(model, scale, [vector for _, _, vector, _ in pending])
        results = [(scenario, seq, session_id, raw, anomaly)
                   for (seq, session_id, _, _), (raw, anomaly) in zip(pending, scored)]
        mean_batch_latency = (time.perf_counter_ns() - started) // max(1, len(pending))
        db.executemany("INSERT INTO alerts VALUES (?,?,?,?,?,?,?,?,?,?,?,?)",
                       (row[:6] + (elapsed + mean_batch_latency,) + row[6:]
                        for row, (_, _, _, elapsed) in zip(alerts, pending)))
        db.executemany("INSERT INTO model_scores VALUES (?,?,?,?,?,?)", alert_scores)
        db.executemany("INSERT INTO session_scores VALUES (?,?,?,?,?)", results)
        db.executemany("INSERT INTO validation_session_features VALUES (?,?)", ended)
        alerts.clear()
        alert_scores.clear()
        pending.clear()
        ended.clear()

    if arrivals is None:
        arrivals = prior.canonical(root, scenario, manifest, allowed=allowed)
    for alert in arrivals:
        started = time.perf_counter_ns()
        ent, raw, flags = behavioral_features(alert, engine)
        severity, critical, behavior, _, signals = alert_policy(alert, raw)
        if baseline is not None:
            vector = vectorize(raw, "basic")
            alert_raw, anomaly = score_vector(vector, *baseline)
            alert_scores.append((scenario, alert.arrival_seq, "basic", alert_raw, anomaly,
                                 point_priority("D", severity, behavior, anomaly)))
        now = flags["clock"]
        campaign = offset + campaigns.assign(ent, now)
        state = sessions.update(alert, ent, raw, now=now, severity=severity)
        session = session_vector(state, now) if state is not None else None
        host = host_keys.setdefault(ent.host, len(host_keys)) if ent.host is not None else None
        alerts.append((scenario, alert.arrival_seq, campaign, alert.available_at, now, host,
                       severity, behavior, point_priority("B", severity, behavior, 0), critical, signals))
        pending.append((alert.arrival_seq, state.session_id if state else None, session,
                        time.perf_counter_ns() - started))
        if len(pending) == 256:
            flush()
    flush()
    sessions.finish()
    flush()
    return offset + campaigns.next_id - 1


def rank(db, scopes):
    # Reuse the original campaign aggregation and exact A/B/D ordering.
    prior.rank_campaigns(db, scopes)
    db.execute("DELETE FROM rankings WHERE candidate NOT IN ('A','B/noisy_or','D/noisy_or/basic')")
    db.execute("UPDATE rankings SET candidate='B' WHERE candidate='B/noisy_or'")
    db.execute("UPDATE rankings SET candidate='D' WHERE candidate='D/noisy_or/basic'")
    db.execute("""CREATE TABLE campaign_sessions AS
        SELECT campaign_id, MAX(session_anomaly) AS anomaly
        FROM alerts JOIN session_scores USING(scenario, arrival_seq) GROUP BY campaign_id""")
    for scope in scopes:
        where = " WHERE scenario=?" if scope != "pooled" else ""
        rows = list(db.execute(
            "SELECT campaign_id, critical, severity, behavior, first_seen, anomaly "
            "FROM campaigns JOIN campaign_sessions USING(campaign_id)" + where, (scope,) if where else ()))
        for config in ("E", "F", "G", "H"):
            def priority(row):
                _, _, severity, _, _, anomaly = row
                return anomaly if config == "E" else noisy_or(severity, anomaly) if config == "F" else severity

            def ranking(row):
                key, critical, _, behavior, first, anomaly = row
                secondary = anomaly if config == "G" else max(anomaly, behavior) if config == "H" else 0
                return g_rank_key(critical, priority(row), secondary, first, key)

            ordered = sorted(rows, key=ranking)
            db.executemany("INSERT INTO rankings VALUES (?,?,?,?,?)",
                           ((scope, config, i, row[0], priority(row)) for i, row in enumerate(ordered, 1)))
    db.commit()


def score_phase(db, root, scenarios, manifest, baseline, model, scale, stages, *, diagnostic=False):
    db.executescript(prior.SCHEMA + SESSION_SCHEMA)
    offset = 0
    for scenario in scenarios:
        with prior.timed(stages, f"score_{scenario}"):
            offset = score_scenario(db, root, scenario, manifest, scenarios, baseline, model, scale, offset, diagnostic)
    with prior.timed(stages, "rank_campaigns"):
        rank(db, list(scenarios) + (["pooled"] if len(scenarios) > 1 else []))


def validation_auc(db, root, scenario):
    phases = metrics.read_phases(root / "labels.csv", (scenario,))[scenario]
    starts = [phase.start for phase in phases]
    positive = set()
    for session_id, timestamp in db.execute(
            "SELECT session_id,event_time FROM session_scores JOIN alerts USING(scenario,arrival_seq) "
            "WHERE session_id IS NOT NULL"):
        pos = bisect_right(starts, timestamp) - 1
        if pos >= 0 and timestamp < phases[pos].end:
            positive.add(session_id)
    observations = list(db.execute("SELECT session_id,vector FROM validation_session_features ORDER BY session_id"))
    mask = np.array([key in positive for key, _ in observations], dtype=bool)
    values = [json.loads(vector) for _, vector in observations]
    n = int(mask.sum())
    m = len(observations) - n
    auc = {}
    for feature in SESSION_FEATURES:
        ranks = rankdata([vector[feature] for vector in values])
        auc[feature] = float((ranks[mask].sum() - n * (n + 1) / 2) / (n * m)) if n and m else None
    return dict(label="descriptive only", positive=n, outside=m, auc=auc)


def test_comparisons(result, winner):
    candidates = result["candidates"]
    comparisons = {}
    for left, right in ((winner, "A"), (winner, "B"), ("E", "D")):
        a, b = (candidates[key]["budgets"] for key in (left, right))
        comparisons[f"{left} vs {right}"] = {
            budget: {k: v for k, v in metrics.bootstrap(
                [int(x is not None) - int(y is not None)
                 for x, y in zip(entry["time_to_review_s"], b[budget]["time_to_review_s"])]).items() if k != "claim"}
            for budget, entry in a.items()
        }
    checks = [comparisons[f"{winner} vs {base}"][f"K{k}"]["low"] for base in ("A", "B") for k in CLAIM_K]
    claim = "cải thiện" if all(value is not None and value > 0 for value in checks) else "chưa chứng minh cải thiện"
    return dict(tag=REUSED_TEST, claim=claim, comparisons=comparisons)


def render(report, choice, *, released=False, diagnostic=None):
    lines = ["# ait-dev-006 — phiên tác nhân",
             f"Cấu hình đã chọn **{choice['selected']}**. "
             + (f"Kết quả {REUSED_TEST} (lạc quan). Holdout cuối là run lab mới." if released else
                "Quyết định dựa trên Workload@80%, Recall@K và thứ tự G, H, F trên Harrison."),
             "Recall và DR dùng phase có cảnh báo. FPR là xấp xỉ trên cửa sổ host × 60 giây ngoài nhãn. "
             "Ngân sách thực tế gồm toàn bộ làn critical. Latency gồm đường xử lý từng alert và phần chi phí "
             "chấm model phiên phân bổ đều từ lô, không gồm thời gian chờ đầy lô hay ghi SQLite."]

    def rate(item):
        value = item["value"]
        return f"{item['numerator']}/{item['denominator']} ({value:.2%})" if value is not None else "—"

    for scope, result in report.items():
        lines.append(f"## {scope}" + (f" — {REUSED_TEST}" if released else ""))
        lines.append(f"Coverage SIEM {rate(result['siem_coverage'])}. Có {result['alerts']:,} cảnh báo. "
                     f"Latency p50/p95/p99 (ms) {result['processing_latency_ms']}.")
        workload, budgets, times = [], [], []
        for name, candidate in result["candidates"].items():
            label = "selected" if name == choice["selected"] else "baseline" if name in ("A", "B", "D") else "non_selected"
            workload.append((name, label, candidate["campaigns"], candidate["critical"],
                             *(candidate["workload_at_coverage"][str(f)] for f in metrics.COVERAGE),
                             candidate["workload_phase_denominator"]))
            for key, budget in candidate["budgets"].items():
                budgets.append((name, key, budget["requested_campaigns"], budget["reviewed_campaigns"],
                                rate(budget["recall"]), rate(budget["fpr"]), rate(budget["alert_reduction"])))
                if name in ("A", "B", "D", choice["selected"]):
                    times.append((name, key, *("—" if delay is None else f"{delay:.2f}"
                                               for delay in budget["time_to_review_s"])))
        lines.extend([
            markdown_table(("Cấu hình", "Vai trò", "Campaign", "Critical", "W50%", "W80%", "W100%", "Phase có alert"),
                           workload),
            markdown_table(("Cấu hình", "Ngân sách", "Dự kiến", "Đã xem", "Recall / DR", "FPR", "Giảm alert"), budgets),
            "### Time-to-review (giây)\n\n" + markdown_table(
                ("Cấu hình", "Ngân sách", *(f"{p['scenario']}/{p['name']} #{i+1}"
                                            for i, p in enumerate(result["phases"]))), times),
        ])
        if released:
            conclusion = result["inference"]
            lines.append(f"Kết luận **{conclusion['tag']}: {conclusion['claim']}**.")
            rows = []
            for pair, values in conclusion["comparisons"].items():
                for key, effect in values.items():
                    rows.append((pair, key, effect["phases"], *("—" if effect[field] is None else f"{effect[field]:+.2%}"
                                                               for field in ("mean", "low", "high"))))
            lines.append(markdown_table(("So sánh", "Ngân sách", "Phase GT", "Hiệu số", "Cận dưới", "Cận trên"), rows))
    if diagnostic is not None:
        lines.extend(["## AUC phiên · descriptive only",
                      f"{diagnostic['positive']} phiên giao cửa sổ, {diagnostic['outside']} phiên ngoài.",
                      markdown_table(("Đặc trưng", "AUC"), diagnostic["auc"].items())])
    return "\n\n".join(lines) + "\n"


def status_candidates(report, choice):
    for scope in report.values():
        for name, candidate in scope["candidates"].items():
            candidate["status"] = ("selected" if name == choice["selected"] else
                                   "baseline" if name in ("A", "B", "D") else "non_selected")


def select(args, frozen, protocol, runtime):
    out = args.out
    if out.exists():
        raise ValueError("selection output already exists")
    split = protocol["data"]["split"]
    train, validation = split["train"], split["validation"]
    allowed = (*train, *validation)
    stages = {}
    with prior.timed(stages, "verify_inputs"):
        manifest = prior.scoped_manifest(args.data_root, allowed)
        provenance = baseline_metadata()
        baseline = prior.load_models(BASELINE, {"basic": provenance["assets"]})["basic"]
        code = prior.code_manifest()
    out.mkdir(parents=True, exist_ok=False)
    execution = dict(status="running", phase="select", source=str(args.data_root.resolve()),
                     protocol_sha256=PROTOCOL_SHA256, input=manifest["files"], stages=stages, runtime=runtime)
    prior.write_json(out / "execution.json", execution)
    atomic_write(out / "protocol.json", frozen)
    code_hash = prior.write_json(out / "code_manifest.json", code)
    with prior.timed(stages, "train_sample"):
        vectors, train_stats = sample(args.data_root, train, manifest, allowed)
    with prior.timed(stages, "fit"):
        model = fit(vectors)
    del vectors
    with prior.timed(stages, "calibrate"):
        calibration, calibration_stats = sample(args.data_root, validation, manifest, allowed)
        scale = AnomalyScale.fit(model.raw(calibration), split="validation", population=POPULATION)
        del calibration
    model_dir = out / "models/session"
    model_dir.mkdir(parents=True)
    joblib.dump({"forest": model.forest, "features": SESSION_FEATURES, "engine": BehaviorEngine.VERSION,
                 "scale": scale}, model_dir / "model.joblib")
    joblib.dump(scale, model_dir / "scale.joblib")
    assets = {kind: sha256(model_dir / f"{kind}.joblib") for kind in ("model", "scale")}
    with work_database("ait-dev-006-select") as path, closing(sqlite3.connect(path)) as db:
        score_phase(db, args.data_root, validation, manifest, baseline, model, scale, stages, diagnostic=True)
        with prior.timed(stages, "export_validation"):
            export_database(db, out / "validation.sqlite")
            database_hash = sha256(out / "validation.sqlite")
        with prior.timed(stages, "validation_metrics"):
            report = prior.label_metrics(db, args.data_root, validation)
            choice = choose(report[validation[0]]["candidates"])
            status_candidates(report, choice)
            diagnostic = validation_auc(db, args.data_root, validation[0])
    choice.update(protocol_sha256=PROTOCOL_SHA256, code_manifest_sha256=code_hash, baseline=provenance,
                  assets=assets, validation_sha256=database_hash, validation=report, descriptive_auc=diagnostic,
                  sampling=dict(train=train_stats, calibration=calibration_stats))
    atomic_write(out / "validation_report.md", render(report, choice, diagnostic=diagnostic).encode())
    digest = prior.write_json(out / "selection.json", choice, exclusive=True)
    atomic_write(out / "selection.sha256", (digest + "\n").encode())
    prior.write_json(out / "execution.json", execution | dict(status="awaiting_test_release",
                                                             selection_sha256=digest, peak_rss_mib=rss_mib()))
    print(f"selection SHA-256: {digest}", flush=True)
    return choice


def release_test(args, _frozen, protocol, runtime):
    out = args.out
    marker = out / "test_release.json"
    if marker.exists():
        raise ValueError("test release already used")
    if not args.selection_sha256 or not (out / "selection.json").is_file():
        raise ValueError("release requires a sealed selection hash and file")
    raw = (out / "selection.json").read_bytes()
    digest = hashlib.sha256(raw).hexdigest()
    if digest != args.selection_sha256:
        raise ValueError("selection SHA-256 mismatch")
    execution, choice = prior.read_json(out / "execution.json"), json.loads(raw)
    if (execution["status"] != "awaiting_test_release" or execution["selection_sha256"] != digest
            or execution["source"] != str(args.data_root.resolve())):
        raise ValueError("execution is not awaiting release of this selection and data root")
    if choice["protocol_sha256"] != PROTOCOL_SHA256 or sha256(out / "protocol.json") != PROTOCOL_SHA256:
        raise ValueError("sealed protocol mismatch")
    path = out / "code_manifest.json"
    if sha256(path) != choice["code_manifest_sha256"] or prior.code_manifest()["files"] != prior.read_json(path)["files"]:
        raise ValueError("code or registry changed since selection")
    expected = choose(choice["validation"]["harrison"]["candidates"])
    if any(choice[key] != value for key, value in expected.items()):
        raise ValueError("sealed selection differs from protocol rule")
    if baseline_metadata() != choice["baseline"]:
        raise ValueError("ait-dev-005 baseline changed since selection")
    model_dir = out / "models/session"
    if set(choice["assets"]) != {"model", "scale"}:
        raise ValueError("missing sealed model or scale")
    for kind, checksum in choice["assets"].items():
        if sha256(model_dir / f"{kind}.joblib") != checksum:
            raise ValueError(f"session {kind} SHA-256 mismatch")
    bundle = joblib.load(model_dir / "model.joblib")
    scale = joblib.load(model_dir / "scale.joblib")
    if (bundle["scale"] != scale or bundle["features"] != SESSION_FEATURES
            or bundle["engine"] != BehaviorEngine.VERSION or scale.split != "validation"
            or scale.population != POPULATION or scale.smoke_only):
        raise ValueError("invalid sealed session model metadata")
    baseline = prior.load_models(BASELINE, {"basic": choice["baseline"]["assets"]})["basic"]
    if any((out / name).exists() for name in ("test.sqlite", "test_scores.sha256", "metrics.json")):
        raise ValueError("unexpected existing test artifacts")
    prior.write_json(marker, dict(state="consumed", selection_sha256=digest, runtime=runtime), exclusive=True)
    tests = protocol["data"]["split"]["test"]
    stages = {}
    with prior.timed(stages, "verify_test"):
        manifest = prior.scoped_manifest(args.data_root, tests)
    with work_database("ait-dev-006-test") as path, closing(sqlite3.connect(path)) as db:
        score_phase(db, args.data_root, tests, manifest, baseline, SessionModel(bundle["forest"]), scale, stages)
        with prior.timed(stages, "seal_test_scores"):
            target = out / "test.sqlite"
            export_database(db, target)
            scores_hash = sha256(target)
            atomic_write(out / "test_scores.sha256", (scores_hash + "\n").encode())
            db.execute("PRAGMA query_only=ON")
        with prior.timed(stages, "test_metrics"):
            report = prior.label_metrics(db, args.data_root, tests)
            status_candidates(report, choice)
            for result in report.values():
                result["inference"] = test_comparisons(result, choice["selected"])
    result = dict(tag=REUSED_TEST, scopes=report, selection_sha256=digest, test_scores_sha256=scores_hash,
                  input=manifest["files"], stages=stages, peak_rss_mib=rss_mib())
    prior.write_json(out / "metrics.json", result)
    atomic_write(out / "report.md", render(report, choice, released=True).encode())
    atomic_write(out / "model_card.md", (
        f"# Actor-session IF — {REUSED_TEST}\n\n"
        f"Cấu hình chọn {choice['selected']}. Fit không dùng nhãn, calibration lấy mẫu Harrison. "
        "Vector tiền tố, bậc giai đoạn là heuristic miền. Baseline D giữ nguyên model và scale của ait-dev-005. "
        "Kiểm chứng cuối dùng run lab mới.\n").encode())
    prior.write_json(out / "execution.json", execution | dict(status="completed", phase="release-test",
                     test_stages=stages, test_scores_sha256=scores_hash, test_peak_rss_mib=rss_mib()))
    print(f"completed; test scores SHA-256: {scores_hash}", flush=True)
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
        parser.exit(1, f"ait-dev-006 stopped: {exc}\n")


if __name__ == "__main__":
    main()
