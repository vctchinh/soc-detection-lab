"""Frozen-runner tests using only constructed Wazuh JSONL and labels."""
from collections import Counter
from datetime import datetime, timezone
import json
from pathlib import Path
import sqlite3
from tempfile import TemporaryDirectory
from types import SimpleNamespace
import unittest
from unittest.mock import patch

import joblib
from siem_ml.alerts import adapt
from siem_ml_v2 import ait_behavior_dev as dev
from siem_ml_v2 import ait_behavior_metrics as m
from siem_ml_v2.load_ait import verify_inputs
from siem_ml_v2.service.pipeline import PipelineState, score_one


PROTOCOL = dev.REPO / "ml/protocols/ait_dev_005_protocol.json"
FROZEN = PROTOCOL.read_bytes()
DATA = json.loads(FROZEN)


def fixture(root):
    data = root / "dataset"
    (data / "ait_ads").mkdir(parents=True)
    files = {}
    labels = ["scenario,attack,start,end"]
    for group in DATA["data"]["split"].values():
        for scenario in group:
            member = f"ait_ads/{scenario}_wazuh.json"
            path = data / member
            records = []
            for i in range(40):
                clock = 1642000000 + 120 * i
                stamp = datetime.fromtimestamp(clock, timezone.utc).isoformat()
                rule_id, decoder, groups = [
                    ("5710", "sshd", ["authentication_failed"]),
                    ("5402", "sudo", []), ("8000", "auditd", []), ("5501", "pam", []),
                ][i % 4]
                records.append(dict(id=f"{scenario}-{i}", timestamp=stamp, location="journal",
                                    full_log=f"fixture {i}", data=dict(timestamp=stamp, srcip="192.0.2.1"),
                                    rule=dict(id=rule_id, groups=groups, level=12 if i == 5 else 5),
                                    agent=dict(ip=f"10.0.0.{1+i%3}"), decoder=dict(name=decoder)))
            with path.open("w", encoding="utf-8") as stream:
                for record in [*records, records[-1]]:
                    stream.write(json.dumps(record) + "\n")
            files[member] = dict(sha256=dev.sha256(path), rows=41)
            labels.extend([f"{scenario},one,1642000000,1642000370",
                           f"{scenario},two,1642001200,1642001510",
                           f"{scenario},silent,1642010000,1642010010"])
    path = data / "labels.csv"
    path.write_text("\n".join(labels) + "\n", encoding="utf-8")
    files["labels.csv"] = dict(sha256=dev.sha256(path), rows=None)
    registry = root / "registry.json"
    registry.write_text(json.dumps({"ait_ads_v1": {"files": files}}), encoding="utf-8")
    return data, registry


class RunnerTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.temp = TemporaryDirectory()
        cls.root = Path(cls.temp.name)
        cls.data, cls.registry = fixture(cls.root)
        cls.out = cls.root / "evaluation"
        preflight = dev.preflight(SimpleNamespace(protocol=PROTOCOL, protocol_sha256=dev.PROTOCOL_SHA256))
        cls.access = []

        def verified(root, *, registry, members):
            members = tuple(members)
            if any("santos_wazuh" in name or "wilson_wazuh" in name for name in members):
                if not (cls.out / "test_release.json").is_file():
                    raise AssertionError("opened test checksums before consuming approval")
            cls.access.append(("verify", members))
            return verify_inputs(root, cls.registry, members=members)

        def loader(root, scenario, manifest, *, scopes):
            cls.access.append(("loader", scenario))
            return original_loader(root, scenario, manifest, scopes=scopes)

        def labels(path, scenarios):
            cls.access.append(("labels", tuple(scenarios)))
            if any(name in DATA["data"]["split"]["test"] for name in scenarios):
                score_hash = (cls.out / "test_scores.sha256").read_text().strip()
                if score_hash != dev.sha256(cls.out / "test.sqlite"):
                    raise AssertionError("labels read before actual score hash was sealed")
            return original_labels(path, scenarios)

        original_loader, original_labels = dev.load_ait, m.read_phases
        args = SimpleNamespace(data_root=cls.data, out=cls.out, selection_sha256=None)
        with patch.object(dev, "verify_inputs", side_effect=verified), patch.object(dev, "load_ait", side_effect=loader), \
                patch.object(m, "read_phases", side_effect=labels), dev.threadpool_limits(limits=1):
            dev.select(args, *preflight)
            cls.select_events = list(cls.access)
            cls.awaiting = json.loads((cls.out / "execution.json").read_text())
            for bad in (None, "0" * 64):
                args.selection_sha256 = bad
                try:
                    dev.release_test(args, *preflight)
                except ValueError as exc:
                    if "selection" not in str(exc):
                        raise
                else:
                    raise AssertionError("release accepted a missing or invalid hash")
                if (cls.out / "test_release.json").exists():
                    raise AssertionError("invalid approval consumed test release")
            args.selection_sha256 = dev.sha256(cls.out / "selection.json")
            with patch.object(dev, "fit_behavior", side_effect=AssertionError("refit forbidden")), \
                    patch.object(dev.AnomalyScale, "fit", side_effect=AssertionError("recalibration forbidden")):
                dev.release_test(args, *preflight)
            cls.args, cls.preflight = args, preflight

    @classmethod
    def tearDownClass(cls):
        cls.temp.cleanup()

    def test_protocol_hash_mismatch_stops_before_output(self):
        output = self.root / "no_output"
        with patch.object(dev, "verify_inputs", side_effect=AssertionError("preflight opened data")):
            with self.assertRaises(SystemExit):
                dev.main(["select", "--protocol", str(PROTOCOL), "--protocol-sha256", "0" * 64,
                          "--data-root", str(self.data), "--out", str(output)])
        self.assertFalse(output.exists())

    def test_protocol_constants_match_code(self):
        dev.protocol_constants(json.loads(FROZEN))
        changed = json.loads(FROZEN)
        changed["fit"]["sampler"]["cap"] += 1
        changed["campaigns"]["gap_s"] += 1
        changed["selection"]["candidates"]["fusion_deployable"] = ["rank_fusion"]
        with self.assertRaisesRegex(ValueError, r"fit.sampler[\s\S]*campaigns[\s\S]*selection.candidates"):
            dev.protocol_constants(changed)

    def test_select_never_opens_test_files(self):
        self.assertEqual([name for action, name in self.select_events if action == "labels"], [("harrison",)])
        for action, value in self.select_events:
            if action != "labels":
                self.assertNotIn("santos", str(value))
                self.assertNotIn("wilson", str(value))
        with self.assertRaisesRegex(ValueError, "locked"):
            list(dev.canonical(self.data, "santos", {}, allowed=("harrison",)))

    def test_selection_rule_exact(self):
        def row(workload, recall):
            return dict(workload_at_coverage={"0.8": workload},
                        budgets={f"K{k}": {"recall": {"value": recall}} for k in m.RECALL_K})
        candidates = {f"D/noisy_or/{f}": row(w, r) for f, w, r in
                      zip(dev.FIT_SETS, (100, 102, 103), (.4, .8, 1))}
        candidates["D/rank_fusion/basic"] = row(1, 1)
        winner = dev.selection_rule(candidates)
        self.assertEqual(winner["selected"], dict(A="A", B="B/noisy_or", C="C/noisy_or/basic+ext",
                                                D="D/noisy_or/basic+ext"))
        candidates["D/noisy_or/basic"] = row(100, .8)
        self.assertEqual(dev.selection_rule(candidates)["feature_set"], "basic")
        candidates["D/noisy_or/basic"] = row(99, .1)
        self.assertEqual(dev.selection_rule(candidates)["feature_set"], "basic")

    def test_release_requires_selection_hash_and_runs_once(self):
        self.assertEqual(self.awaiting["status"], "awaiting_test_release")
        marker = (self.out / "test_release.json").read_bytes()
        with patch.object(dev, "verify_inputs", side_effect=AssertionError("opened test again")):
            with self.assertRaisesRegex(ValueError, "already used"):
                dev.release_test(self.args, *self.preflight)
        self.assertEqual(marker, (self.out / "test_release.json").read_bytes())

    def test_test_scores_hashed_before_labels(self):
        test_label_position = self.access.index(("labels", ("santos", "wilson")))
        for name in ("santos", "wilson"):
            self.assertLess(self.access.index(("loader", name)), test_label_position)
        self.assertEqual((self.out / "test_scores.sha256").read_text().strip(),
                         dev.sha256(self.out / "test.sqlite"))

    def test_metrics_definitions(self):
        phases = {"s": [m.Phase("s", "alpha", 120, 180), m.Phase("s", "beta", 240, 260),
                        m.Phase("s", "silent", 360, 390)]}
        alerts = [("s", 1, 10, 1, 1_000_000), ("s", 2, 20, 1, 2_000_000),
                  ("s", 3, 65, 1, 1_000_000), ("s", 2, 130, 1, 2_000_000),
                  ("s", 4, 140, 2, 1_000_000), ("s", 12, 245, 2, 1_000_000),
                  ("s", 4, 270, 2, 1_000_000), ("s", 4, 75, None, 1_000_000)]
        evaluation = m.Evaluation(phases, alerts)
        stats = evaluation.metrics(list(range(1, 13)), critical=2)
        self.assertEqual(evaluation.summary()["siem_coverage"], m.ratio(2, 3))
        self.assertEqual(evaluation.summary()["outside_host_windows"], 2)
        self.assertEqual(evaluation.summary()["outside_missing_host_alerts"], 1)
        self.assertEqual(stats["workload_at_coverage"], {"0.5": 2, "0.8": 12, "1.0": 12})
        p = stats["budgets"]["P1"]
        self.assertEqual((p["requested_campaigns"], p["reviewed_campaigns"]), (1, 2))
        self.assertEqual(p["detection_rate"], m.ratio(1, 2))
        self.assertEqual(p["fpr"], m.ratio(1, 2))
        self.assertEqual(p["alert_reduction"], m.ratio(6, 8))
        self.assertEqual(p["time_to_review_s"], [10, None, None])
        self.assertEqual(stats["budgets"]["K10"]["recall"], m.ratio(1, 2))
        self.assertEqual(stats["budgets"]["K20"]["time_to_review_s"], [10, 5, None])

    def test_bootstrap_deterministic_and_claims_policy(self):
        effects = [-1, 0, 1, 1]
        result = m.bootstrap(effects)
        self.assertEqual(result, m.bootstrap(effects))
        self.assertLessEqual(result["low"], 0)
        self.assertGreaterEqual(result["high"], 0)
        self.assertEqual(result["claim"], "không chứng minh được khác biệt")
        self.assertEqual(m.bootstrap([1] * 4)["claim"], "cải thiện")
        self.assertEqual(m.bootstrap([-1] * 4)["claim"], "thấp hơn")

    def test_end_to_end_synthetic(self):
        required = ("execution.json", "protocol.json", "code_manifest.json", "selection.json", "selection.sha256",
                    "validation.sqlite", "validation_report.md", "test_release.json", "test.sqlite",
                    "test_scores.sha256", "metrics.json", "report.md", "model_card.md")
        self.assertTrue(all((self.out / name).is_file() for name in required))
        self.assertEqual(json.loads((self.out / "execution.json").read_text())["status"], "completed")
        with sqlite3.connect(self.out / "test.sqlite") as db:
            self.assertEqual(dict(db.execute("SELECT scenario,count(*) FROM alerts GROUP BY scenario")),
                             {"santos": 40, "wilson": 40})
            self.assertEqual(db.execute("SELECT count(*) FROM model_scores").fetchone()[0], 240)
            bundle = joblib.load(self.out / "models/basic/model.joblib")
            state = PipelineState(dev.SingleAlertScorer(bundle), bundle["scale"], "fixture", namespace="santos")
            with (self.data / "ait_ads/santos_wazuh.json").open() as stream:
                for seq, line in enumerate(stream, 1):
                    if seq == 41:
                        break
                    alert = adapt(json.loads(line), domain="ait", partition="santos", ordinal=seq)
                    expected = score_one(alert, state)
                    actual = db.execute("""
                        SELECT campaign_id,severity,behavior,raw,anomaly,d_priority
                        FROM alerts JOIN model_scores USING(scenario,arrival_seq)
                        WHERE scenario='santos' AND arrival_seq=? AND feature_set='basic'
                    """, (seq,)).fetchone()
                    self.assertEqual(actual, (
                        int(expected.alert["campaign_id"].rsplit(":", 1)[1]), expected.alert["rule_severity"],
                        expected.alert["behavior_score"], expected.raw_anomaly, expected.alert["anomaly_score"],
                        expected.alert["investigation_priority"]))
        result = json.loads((self.out / "metrics.json").read_text(encoding="utf-8"))
        self.assertEqual(set(result["scopes"]), {"santos", "wilson", "pooled"})
        for scope in result["scopes"].values():
            self.assertEqual(Counter(c["status"] for c in scope["candidates"].values()),
                             {"selected": 4, "non_selected": 11})
            self.assertEqual(scope["siem_coverage"]["value"], 2 / 3)
