"""Actor session and frozen runner checks, using synthetic Wazuh alerts only."""
from dataclasses import replace
from datetime import datetime, timezone
import json
import math
from pathlib import Path
import sqlite3
from tempfile import TemporaryDirectory
from types import SimpleNamespace
import unittest
from unittest.mock import patch

from siem_ml.alerts import adapt
from siem_ml_v2 import ait_behavior_dev as old
from siem_ml_v2 import ait_behavior_metrics as metrics
from siem_ml_v2 import ait_session_dev as dev
from siem_ml_v2.behavior.entities import resolve
from siem_ml_v2.behavior.session import ActorSessionizer, SET_CAP, stage_for
from siem_ml_v2.behavior.session_features import SESSION_FEATURES, session_vector
from siem_ml_v2.behavior.session_sampling import SessionPrefixes, SessionSampler
from siem_ml_v2.load_ait import verify_inputs
from test_behavior import eve, native

RAW = dict(host_rule_novel=None, host_rank5=.5, host_count_60s=3)
PROTOCOL = old.REPO / "ml/protocols/ait_dev_006_protocol.json"
FROZEN = PROTOCOL.read_bytes()
SPLIT = json.loads(FROZEN)["data"]["split"]


def update(sessions, alert, family, clock=None):
    ent = replace(resolve(alert), family=family)
    return sessions.update(alert, ent, RAW, now=alert.available_at if clock is None else clock, severity=50)


def dataset(root):
    data = root / "data"
    (data / "ait_ads").mkdir(parents=True)
    files = {}
    labels = ["scenario,attack,start,end"]
    base = 1642000000
    for scenario in (*SPLIT["train"], *SPLIT["validation"], *SPLIT["test"]):
        member = f"ait_ads/{scenario}_wazuh.json"
        path = data / member
        records = []
        for actor in range(24):
            src = f"192.0.2.{actor+1}"
            for step in range(4):
                tick = base + actor * 2400 + step * 10
                stamp = datetime.fromtimestamp(tick, timezone.utc).isoformat()
                for repeat in range(3):
                    rule = dict(id=("86601", "86601", "5710", "5402")[step], level=12 if actor == 1 else 5,
                                groups=["authentication_failed"] if step == 2 else [])
                    record = dict(id=f"{actor}:{step}:{repeat}", rule=rule,
                                  agent=dict(ip=f"10.0.0.{actor%5+1}"),
                                  timestamp=stamp, location="journal", full_log=f"fixture {actor}/{step}/{repeat}",
                                  data=dict(timestamp=stamp, srcip=src), decoder=dict(name="sshd"))
                    if step < 2:
                        record["data"].update(event_type="alert", alert={"signature_id": "1"}, src_ip=src,
                                              dest_ip=f"10.0.0.{actor%5+1}", proto="TCP", fixture=repeat)
                        if step == 1:
                            record["data"]["http"] = {}
                    records.append(record)
        with path.open("w", encoding="utf-8") as stream:
            for record in records:
                stream.write(json.dumps(record) + "\n")
        files[member] = dict(sha256=old.sha256(path), rows=len(records))
        labels.extend((f"{scenario},multistage,{base+2400},{base+2431}",
                       f"{scenario},later,{base+7200},{base+7231}"))
    path = data / "labels.csv"
    path.write_text("\n".join(labels) + "\n", encoding="utf-8")
    files["labels.csv"] = dict(sha256=old.sha256(path), rows=None)
    registry = root / "datasets.json"
    registry.write_text(json.dumps({"ait_ads_v1": {"files": files}}))
    return data, registry


class SessionTests(unittest.TestCase):
    def test_session_family_gap_and_neutral(self):
        sessions = ActorSessionizer()
        a = update(sessions, native(0, 0), "auth")
        b = update(sessions, native(1799, 1), "web")
        c = update(sessions, native(3599, 2), "tcp")
        self.assertEqual(a.session_id, b.session_id)
        self.assertEqual(b.families, {"auth", "web"})
        self.assertNotEqual(c.session_id, a.session_id)
        unknown = replace(native(3600, 3, src=None), observer="<observer_missing>")
        self.assertEqual(set(session_vector(update(sessions, unknown, "auth"), 3600).values()), {0.0})

    def test_causal_prefix_and_snapshot(self):
        sessions = ActorSessionizer()
        alerts = [native(i, i) for i in range(6)]
        vectors = [session_vector(update(sessions, a, "auth"), a.available_at) for a in alerts[:3]]
        restored = ActorSessionizer.restore(sessions.snapshot())
        for a in alerts[3:]:
            self.assertEqual(session_vector(update(sessions, a, "sudo"), a.available_at),
                             session_vector(update(restored, a, "sudo"), a.available_at))
        other = ActorSessionizer()
        self.assertEqual(vectors, [session_vector(update(other, a, "auth"), a.available_at) for a in alerts[:3]])

    def test_bounded_under_floods(self):
        sessions = ActorSessionizer(max_keys=32)
        alert = native(0, 0)
        ent = resolve(alert)
        for i in range(100000):
            state = sessions.update(alert, replace(ent, family=str(i), rule_key=str(i), dst_port=i), RAW,
                                    now=i / 100, severity=20)
        self.assertEqual(state.alerts, 100000)
        self.assertEqual(len(state.rules), SET_CAP)
        self.assertEqual(len(state.family_counts), SET_CAP + 1)
        for i in range(50000):
            sessions.update(replace(alert, src=f"198.18.{i//256}.{i%256}"), ent, RAW,
                            now=1001 + i / 100, severity=20)
        self.assertEqual(len(sessions.active), 32)

    def test_ip_generalization(self):
        a, b = ActorSessionizer(), ActorSessionizer()
        for i in range(8):
            original = eve(i, i, src="192.0.2.10", dst=f"10.0.0.{i+1}")
            moved = replace(original, src="198.51.100.10", dst=f"172.16.0.{i+1}")
            self.assertEqual(session_vector(update(a, original, "web"), i),
                             session_vector(update(b, moved, "web"), i))

    def test_feature_contract(self):
        state = update(ActorSessionizer(), native(0, 0), "auth")
        vector = session_vector(state, 0)
        self.assertEqual(tuple(vector), SESSION_FEATURES)
        forbidden = ("ip", "id", "severity", "signature", "timestamp", "phase", "level", "label")
        self.assertFalse(set(forbidden).intersection(part for key in vector for part in key.split("_")))
        self.assertTrue(all(isinstance(v, (int, float)) and math.isfinite(v) for v in vector.values()))
        state.severity_max = state.severity_mean = 100
        self.assertEqual(vector, session_vector(state, 0))

    def test_stage_map(self):
        sessions = ActorSessionizer()
        for i, family in enumerate(("tcp", "web", "auth", "sudo")):
            state = update(sessions, native(i, i), family)
        self.assertEqual(state.stage_ups, 3)
        self.assertEqual(session_vector(state, 3)["s_stage_ups"], math.log1p(3))
        self.assertEqual(session_vector(state, 3)["s_stage_span"], 4)
        repeats = ActorSessionizer()
        for i in range(5):
            state = update(repeats, native(i, i), "auth")
        self.assertEqual(state.stage_ups, 0)
        self.assertIsNone(stage_for("audit", ["unrelated"]))
        self.assertEqual(stage_for("audit", ["execve"]), 3)

    def test_sampler_one_prefix_quota_and_seed(self):
        def run(extra):
            sampler = SessionSampler()
            prefixes = SessionPrefixes("shaw", sampler)
            sessions = ActorSessionizer(on_close=prefixes.close)
            for actor in range(200):
                for i in range(16):
                    alert = native(actor * 2000 + i, i, src=f"192.0.2.{actor+1}")
                    update_alert = replace(alert, data=alert.data | {"phase": extra})
                    prefixes.observe(update(sessions, update_alert, str(i % (actor % 4 + 1))))
            sessions.finish()
            sample = sampler.sample()
            stats = sampler.statistics(sample)
            self.assertEqual(stats["sessions"], 200)
            self.assertFalse(prefixes.pending)
            self.assertGreater(len(sample), 0)
            self.assertLessEqual(max(stats["family_bucket_after"].values()) / len(sample), .35)
            return sample
        self.assertEqual(run("one"), run("two"))

    def test_exact_selection(self):
        def row(n, recall):
            return dict(workload_at_coverage={"0.8": n},
                        budgets={f"K{k}": {"recall": {"value": recall}} for k in metrics.RECALL_K})
        rows = dict(F=row(100, .5), H=row(102, .75), G=row(103, 1))
        self.assertEqual(dev.choose(rows)["selected"], "H")
        rows["G"] = row(102, .75)
        self.assertEqual(dev.choose(rows)["selected"], "G")
        rows["G"] = row(None, 1)
        rows["H"] = row(100, .5)
        self.assertEqual(dev.choose(rows)["selected"], "H")


class RunnerTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.temp = TemporaryDirectory()
        cls.addClassCleanup(cls.temp.cleanup)
        cls.root = Path(cls.temp.name)
        cls.data, registry = dataset(cls.root)
        parent, cls.out = cls.root / "synthetic-005", cls.root / "synthetic-006"
        cls.args = SimpleNamespace(protocol=PROTOCOL, protocol_sha256=dev.PROTOCOL_SHA256,
                                   data_root=cls.data, out=cls.out, selection_sha256=None)
        cls.preflight = dev.preflight(cls.args)
        access = []

        def verify(root, *, registry=None, members):
            access.append(tuple(members))
            return verify_inputs(root, fixture_registry, members=members)

        fixture_registry = registry
        parent_protocol = old.REPO / "ml/protocols/ait_dev_005_protocol.json"
        parent_args = SimpleNamespace(data_root=cls.data, out=parent, protocol=parent_protocol,
                                      protocol_sha256=old.PROTOCOL_SHA256)
        with patch.object(old, "verify_inputs", side_effect=verify), old.threadpool_limits(limits=1):
            old.select(parent_args, *old.preflight(parent_args))
            access.clear()
            with patch.object(dev, "BASELINE", parent):
                dev.select(cls.args, *cls.preflight)
                cls.select_access = list(access)
                cls.awaiting = old.read_json(cls.out / "execution.json")
                cls.release_args = replace_namespace(cls.args, selection_sha256=old.sha256(cls.out / "selection.json"))
                original = metrics.read_phases

                def labels(path, scenarios):
                    if scenarios == SPLIT["test"]:
                        cls.seal_at_labels = (cls.out / "test_scores.sha256").read_text().strip()
                        if cls.seal_at_labels != old.sha256(cls.out / "test.sqlite"):
                            raise AssertionError("test labels opened before score seal")
                    return original(path, scenarios)

                with patch.object(metrics, "read_phases", side_effect=labels), \
                        patch.object(dev, "fit", side_effect=AssertionError("fit during release")):
                    cls.released = dev.release_test(cls.release_args, *cls.preflight)
        cls.parent = parent

    def test_two_phase_gates(self):
        bad = self.root / "bad"
        with self.assertRaises(SystemExit):
            dev.main(["select", "--protocol", str(PROTOCOL), "--protocol-sha256", "0" * 64,
                      "--data-root", str(self.data), "--out", str(bad)])
        self.assertFalse(bad.exists())
        changed = json.loads(FROZEN)
        changed["session"]["gap_s"] += 1
        with self.assertRaisesRegex(ValueError, "session bounds"):
            dev.protocol_constants(changed)
        for opened in self.select_access:
            self.assertFalse(any(name in member for name in SPLIT["test"] for member in opened))
        with self.assertRaisesRegex(ValueError, "locked"):
            list(old.canonical(self.data, "wilson", {}, allowed=("harrison",)))
        with self.assertRaisesRegex(ValueError, "already used"):
            dev.release_test(self.release_args, *self.preflight)
        self.assertEqual(self.seal_at_labels, old.sha256(self.out / "test.sqlite"))

    def test_005_parity(self):
        with sqlite3.connect(self.out / "validation.sqlite") as new, sqlite3.connect(self.parent / "validation.sqlite") as old_db:
            for query in ("SELECT scenario,arrival_seq,campaign_id,host_key,severity,behavior,b_priority,critical,n_signals "
                          "FROM alerts ORDER BY scenario,arrival_seq",
                          "SELECT * FROM model_scores WHERE feature_set='basic' ORDER BY scenario,arrival_seq"):
                self.assertEqual(new.execute(query).fetchall(), old_db.execute(query).fetchall())
            for name, original in (("A", "A"), ("B", "B/noisy_or"), ("D", "D/noisy_or/basic")):
                query = "SELECT scope,rank,campaign_id,priority FROM rankings WHERE candidate=? ORDER BY scope,rank"
                self.assertEqual(new.execute(query, (name,)).fetchall(), old_db.execute(query, (original,)).fetchall())

    def test_end_to_end_and_claim_gate(self):
        required = ("protocol.json", "code_manifest.json", "execution.json", "selection.json", "selection.sha256",
                    "validation.sqlite", "validation_report.md", "models/session/model.joblib",
                    "models/session/scale.joblib", "test_release.json", "test.sqlite", "test_scores.sha256",
                    "metrics.json", "report.md", "model_card.md")
        self.assertTrue(all((self.out / name).is_file() for name in required))
        self.assertEqual(self.awaiting["status"], "awaiting_test_release")
        self.assertEqual(old.read_json(self.out / "execution.json")["status"], "completed")
        self.assertEqual(set(self.released["scopes"]), {"santos", "wilson", "pooled"})
        for scope in self.released["scopes"].values():
            self.assertEqual(set(scope["candidates"]), set(dev.CONFIGS))
        report = old.read_json(self.out / "selection.json")
        self.assertGreater(report["descriptive_auc"]["positive"], 0)
        self.assertGreater(report["descriptive_auc"]["outside"], 0)
        with sqlite3.connect(self.out / "test.sqlite") as db:
            self.assertGreater(db.execute("SELECT count(*) FROM session_scores WHERE session_anomaly>0").fetchone()[0], 0)
            self.assertEqual(db.execute("SELECT count(*) FROM validation_session_features").fetchone()[0], 0)
        positive = {f"K{k}": {"time_to_review_s": [1, 2, 3]} for k in dev.CLAIM_K}
        negative = {f"K{k}": {"time_to_review_s": [None, None, None]} for k in dev.CLAIM_K}
        mock = {"candidates": {key: {"budgets": positive if key in ("G", "E") else negative}
                               for key in dev.CONFIGS}}
        self.assertEqual(dev.test_comparisons(mock, "G")["claim"], "cải thiện")
        mock["candidates"]["B"]["budgets"] = positive
        self.assertNotEqual(dev.test_comparisons(mock, "G")["claim"], "cải thiện")


def replace_namespace(args, **overrides):
    return SimpleNamespace(**(vars(args) | overrides))
