"""Causal scoring, crash durability, and loopback delivery contracts."""
import json
from pathlib import Path
import os
import subprocess
import sys
from tempfile import TemporaryDirectory
import unittest
from unittest.mock import patch

import joblib

from siem_ml.alerts import adapt
from siem_ml_v2.behavior.calibration import AnomalyScale
from siem_ml_v2.behavior.engine import BehaviorEngine
from siem_ml_v2.behavior.features import vectorize
from siem_ml_v2.behavior.fusion import rank_key
from siem_ml_v2.behavior.heuristic import behavior_heuristic
from siem_ml_v2.behavior.model import SingleAlertScorer, fit_behavior, raw_anomaly
from siem_ml_v2.behavior.sampling import StratifiedReservoir
from siem_ml_v2.service.checkpoint import encode
from siem_ml_v2.service.dedup import Deduplicator
from siem_ml_v2.service.indexer import IndexerWriter
from siem_ml_v2.service.outbox import Document, Outbox
from siem_ml_v2.service.pipeline import (alert_policy, behavioral_features, point_priority, timestamp)
from siem_ml_v2.service.reorder import ReorderBuffer
from siem_ml_v2.service.replay import BulkMock, Input, _digest, drive, read_files, reorder_diagnostic
from siem_ml_v2.service.tailer import AlertTailer


def records(n):
    for i in range(1, n + 1):
        clock = 1600000000 + i % 180 + i // 180 * 180
        ts = timestamp(clock)
        record = dict(id=f"test-{i}", timestamp=ts, location="journal",
                      rule=dict(id="5710", level=i % 16, groups=["authentication_failed"]),
                      agent=dict(ip="10.0.0.1"), data=dict(timestamp=ts, srcip="192.0.2.1"),
                      full_log=f"test fixture {i}")
        yield Input(i, record["id"], clock, json.dumps(record).encode() + b"\n")


class ServiceTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.temp = TemporaryDirectory()
        cls.root = Path(cls.temp.name)
        cls.model = cls.root / "fixture.joblib"
        engine = BehaviorEngine()
        vectors = [vectorize(behavioral_features(adapt(json.loads(row.line), domain="ait", partition="shaw",
                                                      ordinal=row.ordinal), engine)[1])
                   for row in records(32)]
        cls.bundle = fit_behavior(vectors, feature_set="basic+ext")
        cls.bundle["scale"] = AnomalyScale.fit(raw_anomaly(cls.bundle, vectors), split="train",
                                                population="synthetic", smoke_only=True)
        joblib.dump(cls.bundle, cls.model)

    @classmethod
    def tearDownClass(cls):
        cls.temp.cleanup()

    def test_heuristic_not_saturated_and_ties_broken(self):
        base = dict(host_rank5=1, host_rank60=1, host_rule_novel=1, env_rule_novel=1)
        scores = [behavior_heuristic(base | dict(src_fanout_hosts_10m=n))[0] for n in (0, 3, 4)]
        self.assertEqual(scores, sorted(set(scores)))
        self.assertLess(scores[-1], 100)
        first = dict(campaign_id=2, critical=False, priority=88, n_signals=3, rule_severity=25, first_seen=5)
        tied = first | dict(campaign_id=1)
        self.assertLess(rank_key(first), rank_key(tied | dict(n_signals=2)))
        self.assertLess(rank_key(tied), rank_key(first))
        self.assertLess(rank_key(first | dict(critical=True, priority=0)), rank_key(tied))

    def test_family_quota_sqrt_and_cap(self):
        def sample(phase):
            sampler = StratifiedReservoir(per_stratum=100, cap=300, family_cap=.35)
            for family, size in (("tcp", 360), ("http", 160), ("dns", 64), ("other", 60), ("auth", 9)):
                for i in range(size):
                    sampler.offer((i, phase), scenario="shaw", family=family, clock=i * 3600,
                                  direction="internal", host_status="known")
            selected = sampler.sample()
            stats = sampler.statistics(selected)
            return [(key, i) for key, (i, _) in selected], stats
        selected, stats = sample("first")
        self.assertEqual(selected, sample("unrelated")[0])
        self.assertEqual(stats["after"]["total"], 300)
        self.assertLessEqual(max(stats["after"]["family_share"].values()), .35)
        self.assertEqual(stats["after"]["family"]["auth"], 9)
        self.assertGreater(stats["strata_cut"], 0)

    def test_tailer_rotation_truncation_partial_line(self):
        with TemporaryDirectory() as tmp:
            path = Path(tmp) / "alerts.json"
            path.write_bytes(b'{"n":1}\n{"n":')
            tailer = AlertTailer(path, max_line_bytes=64)
            self.assertEqual([r["n"] for r, _ in tailer.read(20)], [1])
            path.rename(path.with_suffix(".json.1"))
            with path.with_suffix(".json.1").open("ab") as stream:
                stream.write(b'2}\n{"n":3}\n')
            path.write_bytes(b'{"n":4}\n{bad}\n' + b"x" * 128 + b"\n")
            self.assertEqual([r["n"] for r, _ in tailer.read(20)], [2, 3, 4])
            self.assertEqual(tailer.stats["rotation"], 1)
            self.assertEqual(tailer.stats["invalid_json"], 1)
            self.assertEqual(tailer.stats["too_long"], 1)
            pos = tailer.position
            tailer.close()
            path.write_bytes(b'{"n":5}\n')
            tailer = AlertTailer(path, pos)
            self.assertEqual([r["n"] for r, _ in tailer.read(20)], [5])
            self.assertEqual(tailer.stats["truncation"], 1)
            tailer.close()

    def test_dedup_restart_persistent(self):
        row = next(records(1))
        alert = adapt(json.loads(row.line), domain="ait", partition="shaw", ordinal=1)
        dedup = Deduplicator()
        self.assertTrue(dedup.admit(alert, 0))
        dedup = Deduplicator.restore(dedup.snapshot())
        self.assertFalse(dedup.admit(alert, 1))
        self.assertTrue(dedup.admit(alert, 86402))

    def test_reorder_buffer_policy(self):
        for delay, expected in ((0, [3, 1, 6]), (2, [1, 3, 6]), (5, [1, 3, 6])):
            state = ReorderBuffer(delay)
            output = []
            for wall, clock in enumerate((3, 1, 6)):
                output.extend(state.push(clock, clock, wall))
            if delay:
                self.assertEqual(output, [1, 3] if delay == 2 else [1])
            output.extend(state.ready(30))
            output.extend(state.flush())
            self.assertEqual(output, expected)
        fixture = list(records(2))
        record = json.loads(fixture[1].line)
        clock = fixture[0].clock + 30
        record["data"]["timestamp"] = timestamp(clock)
        fixture[1] = Input(2, fixture[1].doc_id, clock, json.dumps(record).encode() + b"\n")
        _, metrics = reorder_diagnostic(fixture, "shaw", 2)
        self.assertEqual(metrics["added_latency_ms"]["p99"], 2000)

    def test_outbox_transactional_with_checkpoint(self):
        with TemporaryDirectory() as tmp:
            outbox = Outbox(tmp)
            first = Document("alert:1", "index", "1", "index", {"value": 1})
            outbox.commit(1, "one", encode({"position": 1}), [first])
            code = ("import os,sqlite3,sys;"
                    "c=sqlite3.connect(sys.argv[1]);c.execute('BEGIN IMMEDIATE');"
                    "c.execute('INSERT INTO batches VALUES (?,?,?)',(2,'two',bytes(1)));"
                    "c.execute('DELETE FROM outbox');os.kill(os.getpid(),9)")
            proc = subprocess.run([sys.executable, "-B", "-c", code, str(outbox.path)], check=False)
            self.assertEqual(proc.returncode, -9)
            outbox.close()
            outbox = Outbox(tmp)
            self.assertEqual(outbox.latest(), {"position": 1})
            outbox.commit(2, "two", encode({"position": 2}), [first])
            self.assertEqual(outbox.latest(), {"position": 2})
            self.assertEqual(outbox.counts(), {"pending": 1})
            outbox.close()

    def test_bulk_partial_failure(self):
        with TemporaryDirectory() as tmp, BulkMock() as mock:
            attempts = {}
            def apply(_op, key, _body):
                attempts[key] = attempts.get(key, 0) + 1
                return {"ok": 200, "limit": 429, "error": 500, "bad": 400}[key] if attempts[key] == 1 else 200
            mock.apply = apply
            outbox = Outbox(tmp)
            docs = [Document(key, "index", key, "index", {}) for key in ("ok", "limit", "error", "bad")]
            outbox.commit(1, "one", encode({"position": 1}), docs)
            writer = IndexerWriter(mock.url, auth_from_env=False)
            self.assertEqual(outbox.deliver(writer, 10, now=0), 4)
            self.assertEqual(outbox.counts(), {"pending": 2, "sent": 1, "dead_letter": 1})
            self.assertEqual(outbox.deliver(writer, 10, now=60), 2)
            self.assertEqual(attempts, {"ok": 1, "limit": 2, "error": 2, "bad": 1})
            outbox.close()

    def test_crash_recovery_parity(self):
        rows = list(records(200))
        with TemporaryDirectory() as tmp:
            base = Path(tmp)
            drive(rows, self.model, "shaw", base / "normal", base / "normal_sink", batch_size=10)
            fault = drive(rows, self.model, "shaw", base / "fault", base / "fault_sink",
                          faults=True, rotate_every=60, crash_count=2, batch_size=10)
            self.assertEqual(fault["injected"]["sigkill"], 2)
            self.assertEqual(fault["tail"]["rotation"], 2)
            self.assertEqual(fault["tail"]["truncation"], 1)
            self.assertEqual(fault["counters"]["dedup"], fault["injected"]["duplicate"])
            self.assertEqual(_digest(*read_files(base / "normal_sink")), _digest(*read_files(base / "fault_sink")))

    def test_offline_realtime_parity(self):
        rows = list(records(28))
        engine = BehaviorEngine()
        with TemporaryDirectory() as tmp:
            base = Path(tmp)
            drive(rows, self.model, "shaw", base / "service", base / "sink")
            accept, incidents = read_files(base / "sink")
            self.assertEqual(len(incidents), 1)
            scorer = SingleAlertScorer(self.bundle)
            for row in rows:
                alert = adapt(json.loads(row.line), domain="ait", partition="shaw", ordinal=row.ordinal)
                _, raw, _ = behavioral_features(alert, engine)
                severity, _, behavior, _, _ = alert_policy(alert, raw)
                anomaly = self.bundle["scale"].continuous_score(scorer(vectorize(raw)))
                doc = accept[row.doc_id]
                self.assertEqual((doc["rule_severity"], doc["behavior_score"], doc["anomaly_score"],
                                  doc["investigation_priority"]),
                                 (severity, behavior, anomaly, point_priority("D", severity, behavior, anomaly)))

    def test_no_secrets_logged(self):
        secret = "fixture-credential-do-not-store"
        with TemporaryDirectory() as tmp, BulkMock() as mock, patch.dict(os.environ, {"WAZUH_INDEXER_TOKEN": secret}):
            mock.apply = lambda *_args: 400
            writer = IndexerWriter(mock.url)
            outbox = Outbox(tmp)
            outbox.commit(1, "one", encode({"position": 1}), [Document("key", "index", "key", "index", {})])
            outbox.deliver(writer, 10)
            outbox.close()
            for artifact in Path(tmp).iterdir():
                self.assertNotIn(secret.encode(), artifact.read_bytes())
