"""Synthetic unit fixtures only; no datasets, fitted encoders or model scoring."""
from dataclasses import replace
import json
from pathlib import Path
import subprocess
import sys
import tempfile
import unittest
from unittest.mock import patch

from siem_ml.alerts import adapt
from siem_ml_v2.aggregate import aggregate
from siem_ml_v2.evaluate import alert_reduction_rate, compare_models, recall_at_k
from siem_ml_v2.features_v2 import Extractor, COLUMNS, replay
from siem_ml_v2.load import LoadStats, load_local
from siem_ml_v2.priority import prioritize, rank_key
from siem_ml_v2.score import PercentileScale
from siem_ml_v2.splitting import temporal_split, validate_split
from siem_ml_v2.train import FrequencyBaseline, fit, matrix, read_prepared, sha256


def record():
    return dict(timestamp="2026-01-01T00:00:00Z", location="journald", id="fixture",
                rule=dict(id="5710", level=5, groups=["authentication_failed"]),
                agent=dict(id="fixture-host"), decoder=dict(name="sshd"),
                data=dict(srcip="192.0.2.1", srcuser="fixture-user"))


def alert(t=0, seq=1, **changes):
    return replace(adapt(record(), domain="local", partition="fixture", ordinal=seq),
                   available_at=float(t), **changes)


class ScaffoldTests(unittest.TestCase):
    def test_load_rejects_and_empty_runs(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            (root / "empty").mkdir()
            (root / "empty" / "alerts.json").touch()
            (root / "missing").mkdir()
            (root / "run").mkdir()
            bad_clock = record() | {"timestamp": "invalid"}
            fast = record() | {"location": "/var/log/suricata/fast.log"}
            other = record() | {"location": "/var/log/suricata/eve.json"}
            aminer = {"AMiner": {}, "LogData": {}}
            values = [record(), [], {}, bad_clock, fast, other, aminer]
            payload = "\n".join(json.dumps(v) for v in values).encode() + b"\n{\n\xff\n\n"
            (root / "run" / "alerts.json").write_bytes(payload)
            stats = LoadStats()
            rows = list(load_local(root, stats=stats))
            self.assertEqual(stats.counts["ok"], 1)
            self.assertEqual(stats.counts["reject"], 8)
            for reason in ("expected_json_object", "invalid_wazuh_envelope", "missing_or_invalid_clock",
                           "unsupported_suricata_fast", "unsupported_suricata_other", "unsupported_aminer",
                           "invalid_json", "invalid_utf8"):
                self.assertEqual(stats.counts["reason:" + reason], 1)
            self.assertIn("empty", stats.runs)
            self.assertEqual(stats.runs["empty"], {})
            self.assertEqual(stats.counts["missing_file"], 1)
            self.assertEqual(rows[0][1], "run")

    def test_missing_root_and_line_cap(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            with self.assertRaises(FileNotFoundError):
                list(load_local(root / "absent"))
            (root / "run").mkdir()
            (root / "run" / "alerts.json").write_bytes(b"x" * 40 + b"\n{}\n")
            self.assertEqual([r[2] for r in load_local(root, max_line_bytes=16)],
                             ["line_too_long", "invalid_wazuh_envelope"])

    def test_causal_prefix_and_equal_time(self):
        rows = [("a", alert(10, 1)), ("a", alert(10, 2)), ("a", alert(20, 3))]
        prefix = list(replay(rows[:2]))
        complete = list(replay(rows))
        self.assertEqual(prefix, complete[:2])
        first, second = [r["features"] for r in prefix]
        self.assertEqual((first["prior_60s"], first["historical_frequency"], first["first_seen"]), (0, 0, 1))
        self.assertEqual((second["prior_60s"], second["historical_frequency"], second["failed_login_count"]), (1, 1, 1))
        self.assertEqual(first["cold"], 1)
        self.assertFalse(set(prefix[0]["keys"]) & set(COLUMNS) - {"source"})

    def test_late_does_not_update_either_history(self):
        ext = Extractor()
        ext.extract(alert(10, 1), "a")
        late = ext.extract(alert(5, 2), "a")["features"]
        after = ext.extract(alert(20, 3), "a")["features"]
        self.assertEqual((late["cold"], late["historical_frequency"], late["baseline_mature"]), (1, 0, 0))
        self.assertEqual((after["prior_300s"], after["historical_frequency"]), (1, 1))

    def test_reset_isolation_and_bounds(self):
        rows = list(replay([("a", alert()), ("b", alert())]))
        self.assertTrue(all(r["features"]["first_seen"] == 1 for r in rows))
        with self.assertRaises(ValueError):
            list(replay([("a", alert()), ("b", alert()), ("a", alert())]))
        ext = Extractor(keys=1, per_key=2)
        for seq in range(4):
            ext.extract(alert(seq, seq + 1), "a")
        self.assertEqual(len(next(iter(ext.states.values()))["events"]), 2)
        self.assertGreater(ext.stats["history_capped"], 0)
        ext.extract(alert(5, 5, observer="different"), "a")
        self.assertEqual(len(ext.states), 1)
        with self.assertRaisesRegex(ValueError, "reset extractor"):
            ext.extract(alert(6, 6), "b")

    def test_deviation_uses_completed_past_bins(self):
        ext = Extractor(min_windows=2)
        for t in (0, 300, 600, 900):
            ext.extract(alert(t, int(t + 1)), "a")
        row = ext.extract(alert(1200, 1201), "a")["features"]
        self.assertEqual(row["baseline_mature"], 1)
        self.assertEqual(row["behavior_deviation"], 0)
        # Current-bin burst cannot contaminate baseline or completed-bin deviation.
        row2 = ext.extract(alert(1201, 1202), "a")["features"]
        self.assertEqual(row2["behavior_deviation"], row["behavior_deviation"])
        self.assertEqual(row2["historical_frequency"], row["historical_frequency"] + 1)

    def test_auth_icmp_missing_invalid(self):
        ext = Extractor()
        success = alert(1, 1, rule=dict(id="1", level=3, groups=["authentication_success"]))
        self.assertEqual(ext.extract(success, "a")["features"]["auth_outcome"], "success")
        contradictory = replace(success, rule=dict(groups=["authentication_success", "authentication_failed"]))
        self.assertEqual(Extractor().extract(contradictory, "a")["features"]["auth_outcome"], "invalid")
        eve = alert(2, 2, source="suricata_eve", data=dict(proto="ICMP", icmp_type=8, icmp_code=0))
        self.assertEqual(ext.extract(eve, "a")["features"]["icmp_type_code"], "8:0")
        bad = replace(eve, data=dict(proto="ICMP", icmp_type="oops", icmp_code=0))
        self.assertEqual(Extractor().extract(bad, "a")["features"]["icmp_type_code"], "invalid")

    def test_severity_monotonic_floor_and_cold(self):
        for anomaly in (0, 25, 100):
            priorities = [prioritize(level, anomaly)["priority"] for level in range(17)]
            self.assertEqual(priorities, sorted(priorities))
            for level, priority in enumerate(priorities):
                self.assertGreaterEqual(priority, level * 100 / 16)
        for level in range(12, 17):
            result = prioritize(level, 0, cold=True)
            self.assertGreaterEqual(result["priority"], 75)
            self.assertTrue(result["must_review"])
            self.assertEqual(result["route"], "insufficient_evidence")
        self.assertEqual(prioritize(2, 100, mature=False)["priority"], 12.5)
        # Negative severity now routes explicitly; malformed types/ranges still reject.
        for invalid in (17, True, "12", float("nan")):
            with self.assertRaises(ValueError):
                prioritize(invalid, 1)

    def test_missing_severity_routes_without_fabricated_score(self):
        for level in (-1, -2, None):
            result = prioritize(level, 100)
            self.assertEqual(result["route"], "unmapped_event")
            self.assertIsNone(result["severity"])
            self.assertIsNone(result["priority"])
            self.assertTrue(result["must_review"])
        episodes = [dict(episode_id="negative", rule_level=-1), dict(episode_id="absent"),
                    dict(episode_id="null", rule_level=None), dict(episode_id="high", rule_level=12)]
        for result in compare_models(episodes, raw_alerts=4).values():
            self.assertEqual(result["ranked_episode_ids"][0], "high")
            self.assertEqual(result["Alert Reduction Rate"], 0)
            for name in ("negative", "absent", "null"):
                self.assertEqual(result["routes"][name], "unmapped_event")

    def test_aggregate_missing_severity_and_maturity_fail_closed(self):
        row = list(replay([("a", alert())]))[0]
        row["features"] = {}
        episode = aggregate([row])[0]
        self.assertEqual(episode["rule_level"], -1)
        self.assertTrue(episode["cold"])
        self.assertFalse(episode["baseline_mature"])
        self.assertEqual(prioritize(episode["rule_level"])["route"], "unmapped_event")
        row["features"]["rule_level"] = "unknown"
        with self.assertRaises(ValueError):
            aggregate([row])

    def test_missing_features_reject_before_matrix_use(self):
        row = list(replay([("a", alert())]))[0]
        for value in (None, float("nan"), True, -2, -0.5):
            bad = dict(features=row["features"] | {"failed_login_count": value})
            with self.assertRaisesRegex(ValueError, "numeric"):
                matrix([bad])
        with self.assertRaisesRegex(ValueError, "contract"):
            matrix([dict(features={})])

    def test_unknown_auth_does_not_imply_zero_failed_logins(self):
        for groups in ([], ["syslog"], ["authentication_success", "authentication_failed"]):
            current = alert(rule=dict(level=3, groups=groups))
            features = Extractor().extract(current, "a")["features"]
            self.assertEqual(features["failed_login_count"], -1)

    def test_high_severity_queue_precedes_anomaly(self):
        rows = [dict(episode_id="low", rule_level=11, priority=100),
                dict(episode_id="high", rule_level=12, priority=75)]
        self.assertEqual(sorted(rows, key=rank_key)[0]["episode_id"], "high")

    def test_group_temporal_determinism_and_overlap(self):
        groups = {f"g{i}": (i * 1000., i * 1000. + 100) for i in range(10)}
        first = temporal_split(groups)
        self.assertEqual(first, temporal_split(dict(reversed(list(groups.items())))))
        self.assertEqual(list(first.values()).count("train"), 6)
        validate_split(first, groups)
        overlapping = groups | {"g0": (0, 99999)}
        with self.assertRaises(ValueError):
            validate_split(first, overlapping)

    def test_determinism_and_no_identifiers_in_matrix(self):
        rows = [("a", alert(i, i + 1)) for i in range(4)]
        self.assertEqual(list(replay(rows)), list(replay(rows)))
        extracted = list(replay(rows))
        data = matrix(extracted)
        self.assertEqual(set(data[0]), set(COLUMNS))
        for banned in ("src", "dst", "observer", "user", "rule_id", "signature_id", "run_id", "event_time", "available_at"):
            self.assertNotIn(banned, data[0])
        with self.assertRaises(ValueError):
            matrix([dict(features=extracted[0]["features"] | {"run_id": "x"})])

    def test_fit_and_calibration_tripwires(self):
        with patch("sklearn.ensemble.IsolationForest.fit", side_effect=AssertionError("fit forbidden")), \
             patch("sklearn.feature_extraction.DictVectorizer.fit_transform", side_effect=AssertionError("encoder fit forbidden")):
            for function in (fit, FrequencyBaseline().fit):
                with self.assertRaises(PermissionError):
                    function([])
                with self.assertRaises(ValueError):
                    function([dict(split="validation")], execute_training=True)
            with self.assertRaises(PermissionError):
                PercentileScale.fit([1, 2], split="validation")
            with self.assertRaises(ValueError):
                PercentileScale.fit([1, 2], split="test", execute_training=True)

    def test_cli_default_blocked(self):
        result = subprocess.run([sys.executable, "-B", "-m", "siem_ml_v2.train"], capture_output=True, text=True)
        self.assertEqual(result.returncode, 2)
        self.assertIn("training blocked", result.stderr)

    def test_normalization_without_fit(self):
        self.assertEqual(PercentileScale(1, 3).transform([0, 1, 2, 3, 4]), [0, 0, 50, 100, 100])
        with self.assertRaises(ValueError):
            PercentileScale(1, 1)
        with self.assertRaises(ValueError):
            PercentileScale(1, 3).transform([float("nan")])

    def test_aggregation_max_and_isolation(self):
        a, b = list(replay([("a", alert(1, 1)), ("a", alert(2, 2))]))
        episodes = aggregate([a | {"anomaly": 80}, b | {"anomaly": 10}])
        self.assertEqual((len(episodes), episodes[0]["anomaly"], len(episodes[0]["members"])), (1, 80, 2))
        other = dict(b, keys=b["keys"] | {"run_id": "b"})
        self.assertEqual(len(aggregate([a, other])), 2)

    def test_metrics_missing_gt_and_models(self):
        self.assertEqual(recall_at_k(["a", "b"], {"a", "missing"}, 1), .5)
        self.assertEqual(recall_at_k(["a"], None, 1), "N/A")
        self.assertEqual(alert_reduction_rate(10, 2), .8)
        self.assertEqual(alert_reduction_rate(0, 0), "N/A")
        episodes = [dict(episode_id="a", rule_level=12, cold=True, baseline_mature=False,
                         anomaly=0, frequency_anomaly=0)]
        report = compare_models(episodes, raw_alerts=10, positives={"a"}, k=1)
        self.assertEqual(set(report), {"Model 0", "Model 1", "Model 2"})
        for result in report.values():
            self.assertEqual(result["Recall@K"], 1)
            self.assertEqual(result["FPR"], "N/A")

    def test_prepared_split_and_duplicate_reject(self):
        groups = {f"g{i}": (i * 1000, i * 1000 + 100) for i in range(5)}
        split = temporal_split(groups)
        rows = []
        for i, run in enumerate(groups):
            rows.append(dict(split=split[run], keys=dict(run_id=run, available_at=i * 1000,
                                                        arrival_seq=i, dedup_key=str(i))))
        with tempfile.TemporaryDirectory() as tmp:
            path = Path(tmp) / "rows.jsonl"
            path.write_text("\n".join(json.dumps(r) for r in rows), encoding="utf-8")
            plan = dict(rows_sha256=sha256(path), group_intervals=groups, split=split)
            self.assertEqual(len(read_prepared(path, plan)), 4)
            rows[-1]["keys"]["dedup_key"] = "0"
            path.write_text("\n".join(json.dumps(r) for r in rows), encoding="utf-8")
            plan["rows_sha256"] = sha256(path)
            with self.assertRaisesRegex(ValueError, "duplicate"):
                read_prepared(path, plan)


if __name__ == "__main__":
    unittest.main()
