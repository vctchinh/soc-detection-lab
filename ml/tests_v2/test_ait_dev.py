"""Tiny AIT-shaped fixtures and mocks; never train a model on synthetic data."""
from collections import Counter
from contextlib import closing
from dataclasses import replace
import json
from pathlib import Path
import sqlite3
from types import SimpleNamespace
import tempfile
import unittest
from unittest.mock import patch

from siem_ml.common import digest_file
from siem_ml_v2.ait_dev import episode_metrics, select_policy, run, prepare, scored_episodes
from siem_ml_v2.episodes_ait import Episodes
from siem_ml_v2.load_ait import load_ait, verify_inputs
from siem_ml_v2.train import AIT_DEV_APPROVAL, GATES, main, validate_dev_plan
from test_scaffold import record, alert


class AITDevTests(unittest.TestCase):
    def test_loader_clock_sources_counts_and_hashes(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            (root / "ait_ads").mkdir()
            native = record() | {"predecoder": {"timestamp": "Jan 01 00:00:00"}}
            eve = record() | {"data": {"event_type": "alert", "alert": {}, "timestamp": "2022-01-01T00:00:01Z"}}
            fast = native | {"location": "/var/log/suricata/fast.log"}
            aminer = {"AMiner": {}, "LogData": {}}
            files = {}
            for scope, records in (("wazuh", [native, eve, fast]), ("aminer", [aminer])):
                name = f"ait_ads/fixture_{scope}.json"
                path = root / name
                path.write_text("\n".join(json.dumps(r) for r in records) + "\n", encoding="utf-8")
                files[name] = dict(sha256=digest_file(path), rows=len(records))
            stats = Counter()
            rows = list(load_ait(root, "fixture", dict(files=files), stats=stats))
            self.assertEqual([r[0] for r in rows], ["ok", "ok", "reject", "reject"])
            self.assertEqual(rows[0][2].clock_origin, "predecoder.timestamp")
            self.assertNotEqual(rows[0][2].available_at, rows[0][2].observed_at)
            self.assertEqual(rows[1][2].available_at - rows[0][2].available_at, 1)
            self.assertEqual(stats["source:native"], 1)
            self.assertEqual(stats["source:suricata_eve"], 1)
            self.assertEqual(stats["reason:unsupported_suricata_fast"], 1)
            self.assertEqual(stats["reason:unsupported_aminer"], 1)
            (root / "ait_ads/fixture_wazuh.json").write_text("{}\n", encoding="utf-8")
            with self.assertRaisesRegex(ValueError, "changed"):
                list(load_ait(root, "fixture", dict(files=files)))

    def test_verification_reuses_v1_verifier(self):
        with tempfile.TemporaryDirectory() as tmp:
            registry = Path(tmp) / "registry.json"
            registry.write_text('{"ait_ads_v1": {"fixture": true}}', encoding="utf-8")
            with patch("siem_ml_v2.load_ait.verify", return_value={"verified": True}) as verifier:
                self.assertEqual(verify_inputs(tmp, registry), {"verified": True})
                verifier.assert_called_once_with(Path(tmp), {"fixture": True})

    def test_intervals_half_open_and_gt_without_alerts(self):
        with tempfile.TemporaryDirectory() as tmp:
            path = Path(tmp) / "labels.csv"
            path.write_text("scenario,attack,start,end\ns,scan,10,20\ns,ssh,20,30\ns,ssh,40,50\ns,empty,60,70\n", encoding="utf-8")
            episodes = Episodes(path)
            self.assertEqual(episodes.at("s", 9), "outside_window")
            self.assertEqual(episodes.at("s", 10), "scan")
            self.assertEqual(episodes.at("s", 20), "ssh")
            self.assertEqual(episodes.at("s", 30), "outside_window")
            self.assertEqual(episodes.ids({"s"}), {("s", "scan"), ("s", "ssh"), ("s", "empty")})
            with self.assertRaises(ValueError):
                episodes.at("unknown", 1)

    def test_dev_gate_does_not_require_false_release_gates(self):
        plan = dict(mode="dev-diagnostic", dataset="ait_ads_v1", status="dev_diagnostic_not_validated",
                    approval_reference=AIT_DEV_APPROVAL, **{g: False for g in GATES})
        self.assertTrue(validate_dev_plan(plan, execute_training=True))
        self.assertFalse(any(plan[g] for g in GATES))
        with self.assertRaises(PermissionError):
            validate_dev_plan(plan)
        for change in (dict(dataset="local"), dict(approval_reference="wrong"), dict(status="validated")):
            with self.assertRaises(ValueError):
                validate_dev_plan(plan | change, execute_training=True)

    def test_missing_dataset_creates_no_output_or_model(self):
        with tempfile.TemporaryDirectory() as tmp:
            output = Path(tmp) / "must-not-exist"
            with patch("siem_ml_v2.ait_dev.fit", side_effect=AssertionError("fit forbidden")):
                with self.assertRaises(FileNotFoundError):
                    run(Path(tmp) / "missing", output, approval_reference=AIT_DEV_APPROVAL)
            self.assertFalse(output.exists())

    def test_prepare_outside_only_train_full_heldout_and_mocks(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            labels = root / "labels.csv"
            labels.write_text("scenario,attack,start,end\ntr,scan,10,20\nva,scan,10,20\nte,scan,10,20\n", encoding="utf-8")
            episodes = Episodes(labels)
            output = root / "new-output"
            output.mkdir()

            def loader(_root, scenario, _manifest, *, stats):
                for ordinal, clock in enumerate((0, 10, 20), 1):
                    stats["ok"] += 1
                    yield "ok", scenario, replace(alert(clock, ordinal), dedup_key=bytes([ordinal]) * 16)

            with patch("siem_ml_v2.ait_dev.load_ait", side_effect=loader), \
                 patch("siem_ml_v2.ait_dev.guard"):
                path, plan = prepare(root, output, {}, dict(tr="train", va="validation", te="test"), episodes)
            rows = [json.loads(line) for line in path.read_text(encoding="utf-8").splitlines()]
            train = [r for r in rows if r["split"] == "train"]
            self.assertEqual(len(train), 2)
            self.assertTrue(all(r["evaluation"]["phase"] == "outside_window" for r in train))
            self.assertEqual(plan["prepared_split_counts"]["validation"]["rows"], 3)
            self.assertEqual(plan["prepared_split_counts"]["test"]["rows"], 3)
            # Last outside train alert sees the earlier attack-window arrival in history.
            self.assertEqual(train[1]["features"]["prior_300s"], 2)
            self.assertFalse(plan["routine_reviewed"])
            self.assertEqual(plan["rows_sha256"], digest_file(path))
            bundle = {"frequency": SimpleNamespace(score=lambda row: 25)}
            with patch("siem_ml_v2.ait_dev.score", side_effect=lambda _b, batch: [50] * len(batch)) as scorer, \
                 patch("siem_ml_v2.ait_dev.guard"):
                stats = scored_episodes(path, "test", bundle, output / "scores.sqlite")
            self.assertEqual(stats["alerts"], 3)
            scorer.assert_called_once()
            with closing(sqlite3.connect(output / "scores.sqlite")) as db:
                self.assertEqual(db.execute("SELECT COUNT(*) FROM alerts").fetchone()[0], 3)

    def test_cli_routes_to_diagnostic_without_fitting(self):
        with patch("siem_ml_v2.ait_dev.run") as runner:
            main(["--mode", "dev-diagnostic", "--execute-training", "--out", "fixture-unused",
                  "--approval-reference", AIT_DEV_APPROVAL])
            runner.assert_called_once()

    def test_gt_recall_and_precision_proxy_use_distinct_units(self):
        with tempfile.TemporaryDirectory() as tmp:
            path = Path(tmp) / "scores.sqlite"
            with closing(sqlite3.connect(path)) as db:
                db.execute("CREATE TABLE episodes(id TEXT, scenario TEXT, level INTEGER, anomaly REAL, frequency REAL, cold INTEGER, mature INTEGER, phases TEXT, members INTEGER)")
                db.execute("CREATE TABLE alerts(scenario TEXT, ordinal INTEGER, identity TEXT, phase TEXT, level INTEGER, anomaly REAL, frequency REAL, cold INTEGER, mature INTEGER)")
                db.execute("INSERT INTO episodes VALUES ('one','s',12,20,30,0,1,'[\"scan\"]',3)")
                db.execute("INSERT INTO episodes VALUES ('two','s',5,80,90,0,1,'[]',1)")
                db.execute("INSERT INTO alerts VALUES ('s',1,'a','scan',12,20,30,0,1)")
                db.execute("INSERT INTO alerts VALUES ('s',2,'b','outside_window',5,80,90,0,1)")
                db.commit()
            gt = {("s", "scan"), ("s", "no_alert")}
            results = episode_metrics(path, {"s"}, gt, include_alerts=True)
            for result in results.values():
                self.assertEqual(result["Recall_at_K"]["10"], .5)
                self.assertFalse(result["per_GT_episode_hit_at_K"]["10"][repr(("s", "no_alert"))])
                self.assertEqual(result["aggregation_reduction"], .5)
                self.assertEqual(result["alert_attack_window_precision_proxy_at_K"]["10"], .5)
                self.assertEqual(result["FPR"], "N/A")
            first = select_policy(path, {"s"}, gt)
            self.assertEqual(first, select_policy(path, {"s"}, gt))


if __name__ == "__main__":
    unittest.main()
