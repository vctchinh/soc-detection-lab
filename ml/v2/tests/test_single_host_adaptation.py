"""Agent 001 admission and offline ranking tests. No estimator is fitted here."""

from pathlib import Path
import sys
from tempfile import TemporaryDirectory
import unittest
from unittest.mock import patch

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "tools"))
import single_host_adaptation as sh


class SingleHostTest(unittest.TestCase):
    def setUp(self):
        self.cfg = sh.read(sh.CONFIG)
        self.sha = sh.lc.file_sha(sh.CONFIG)

    def test_actual_pilot_excluded_even_if_submitted_for_review(self):
        pilot = self.cfg["excluded_acquisitions"][0]
        with self.assertRaisesRegex(ValueError, "diagnostic"):
            sh.verify_review(sh.DEFAULT_ROOT, pilot, {}, self.cfg, self.sha)

    def test_actual_pilot_replay_is_history_only_for_warm_target_alerts(self):
        path = sh.DEFAULT_ROOT / "acquisitions" / self.cfg["excluded_acquisitions"][0]
        if not path.exists():
            self.skipTest("actual pilot not present")
        meta, _, _ = sh.lc.validate_published(path)
        rows, ids, _, _, counts = sh.scan(path, meta, self.cfg["observer"], self.cfg["families"], (set(), set(), {}))
        self.assertEqual(len(ids), 74)
        self.assertEqual(len(rows), 72)
        self.assertEqual(counts["warm"], 49)
        self.assertEqual(sum(bool(row["vectors"]) for row in rows), 49)
        for family, expected in (("host_access", 37), ("file_integrity", 12)):
            for mode in sh.MODES:
                self.assertEqual(len({tuple(row["vectors"][mode]) for row in rows
                                      if row["family"] == family and row["vectors"]}), expected)

    def test_same_seed_and_time_guard_block_acquisitions(self):
        a = {"id": "a", "group": "a", "seed": 10, "window": tuple(map(sh.lc.clock, (
            "2026-12-09T01:00:00Z", "2026-12-09T02:00:00Z"))), "ids": set(), "sources": set(), "keys": set(),
            "signature": ("one",), "split": "fit"}
        b = a | {"id": "b", "group": "b", "window": tuple(map(sh.lc.clock, (
            "2026-12-09T02:15:00Z", "2026-12-09T03:00:00Z"))), "split": "calibration"}
        self.assertEqual(len(sh.independence([a, b], self.cfg)), 2)
        self.assertFalse(sh.independence([a, b | {"seed": 11, "window": (sh.lc.clock("2026-12-09T02:31:00Z"),
                                                                         b["window"][1])}], self.cfg))

    def test_no_experiment_without_admission(self):
        with TemporaryDirectory() as tmp, patch.object(sh, "verify_frozen", return_value=(set(), set(), {})):
            output = str(Path(tmp) / "models")
            with (patch.object(sys, "argv", ["single_host_adaptation", "experiment", "--output", output]),
                  patch.object(sh, "experiment") as fit, self.assertRaises(SystemExit)):
                sh.main()
            fit.assert_not_called()
            self.assertFalse(Path(output).exists())

    def test_family_ecdf_and_pooled_tie_gate(self):
        rows = [{"id": str(i), "family": "host_access" if i < 30 else "file_integrity"} for i in range(60)]
        raw = {r["id"]: float(i) for i, r in enumerate(rows)}
        family, quality = sh.calibration(raw, rows, True, self.cfg)
        self.assertTrue(all(x["passed"] for x in quality.values()))
        self.assertEqual(sh.ecdf(raw, rows, family, True)["0"], sh.ecdf(raw, rows, family, True)["30"])
        _, tied = sh.calibration(dict.fromkeys(raw, 1.0), rows, False, self.cfg)
        self.assertFalse(tied["pooled"]["passed"])

    def test_evaluation_requires_pinned_complete_blind_review(self):
        rank = {"alerts": {"first": {}}, "evaluation_sha256": "pin"}
        with self.assertRaisesRegex(ValueError, "blinded"):
            sh.evaluate(rank, {"evaluation_sha256": "other"}, self.cfg)
        with self.assertRaisesRegex(ValueError, "all evaluation"):
            sh.evaluate(rank, {"evaluation_sha256": "pin", "blind_review": True, "rubric": "documented",
                               "labels": {}}, self.cfg)
        self.assertEqual(sh.order({"cold": (0, 16), "z": (1, 0.3), "a": (1, 0.3)}), ["a", "z", "cold"])

    def test_rank_metrics_for_partial_coverage_and_unavailable_public_candidate(self):
        # Ordinal values for arithmetic only, with no alert records or persisted labels.
        self.assertEqual(sh.metrics({"b": 1, "c": 0}, {"b": 2, "c": 0}, 10),
                         {"n": 2, "k": 2, "precision_at_k": 0.5, "ndcg_at_k": 1.0})
        self.assertIsNone(sh.metrics({}, {}, 10)["ndcg_at_k"])
        fallback = sh.metrics({"scored": (1, 0.1), "fallback": (0, 16)}, {"scored": 0, "fallback": 2}, 1)
        self.assertEqual(fallback["precision_at_k"], 0.0)
        self.assertEqual(fallback["ndcg_at_k"], 0.0)


if __name__ == "__main__":
    unittest.main()
