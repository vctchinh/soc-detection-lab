"""Network ablation regressions using pinned feature layouts and saved Manager alerts."""

from pathlib import Path
import sys
from tempfile import TemporaryDirectory
import unittest
from unittest.mock import patch

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "tools"))
import network_domain_remediation as nr


class NetworkRemediationTest(unittest.TestCase):
    def setUp(self):
        self.cfg = nr.load(nr.CONFIG)["candidates"]

    def test_explicit_masks_keep_eve_missingness_and_remove_rule_history_only_in_a3(self):
        a0, a1, a2, a3 = (set(nr.mask(self.cfg[name])) for name in ("N-A0", "N-A1", "N-A2", "N-A3"))
        self.assertEqual(a0 - a1, nr.WRAPPER)
        self.assertEqual(len(a2 - a3), 8)
        self.assertIn("prior_entity_diversity_300s", a3)
        for col in ("transport_tcp", "bytes_toclient_missing", "pkts_toserver",
                    "icmp_code_not_applicable", "src_port_invalid"):
            self.assertIn(col, a1)
        self.assertFalse(any("severity" in name or "level" in name for name in a2))

    def test_actual_manager_replay_preserves_semantic_projection_and_history(self):
        root = nr.DEFAULT_ROOT / "acquisitions" / nr.PILOT
        if not root.is_dir():
            self.skipTest("pilot unavailable")
        nr.lc.validate_published(root)
        rows = nr.replay(root / "alerts.jsonl")
        self.assertEqual([r["group"] for r in rows], ["icmp", "icmp"])
        self.assertEqual(sum(r["history"] == "warm" for r in rows), 1)
        spec = self.cfg["N-A1"]
        encoded = dict(zip(nr.mask(spec), nr.subset(rows[0], spec)))
        self.assertEqual(encoded["pkts_toserver_not_applicable"], 1)
        self.assertEqual(encoded["pkts_toserver_missing"], 0)

    def test_ranges_include_constant_drift_and_report_variable_only_separately(self):
        spec = self.cfg["N-A0"]
        names = nr.mask(spec)
        limits = [[0, 0] for _ in names]
        limits[names.index("pkts_toserver")] = [0, 3]
        point = [0] * len(names)
        point[names.index("has_source_message")] = 1
        report = nr.shift([{"context": point}], limits, spec)
        self.assertEqual(report["all_columns"]["feature_counts"], {"has_source_message": 1})
        self.assertEqual(report["variable_columns"]["rows_outside"], 0)

    def test_replay_rejects_changed_locked_artifact_before_opening_evaluation(self):
        with TemporaryDirectory() as tmp:
            path = Path(tmp)
            (path / "model").write_bytes(b"changed")
            nr.lc.write_doc(path / "candidate_lock.json",
                            {"implementation_sha256": {}, "files_sha256": {"model": "different"}})
            with patch.object(nr, "implementation_pins", return_value={}), patch.object(nr, "local_inputs") as replay:
                with self.assertRaisesRegex(ValueError, "locked artifact changed"):
                    nr.evaluate_frozen(path)
                replay.assert_not_called()

    def test_common_cohort_metrics_ignore_unshared_keys(self):
        result = nr.rank_comparison({"a": 1, "b": 0, "x": 20}, {"a": 0, "b": 1, "y": 99}, 1)
        self.assertEqual(result, {"common": 2, "spearman": -0.9999999999999999, "top_k_overlap": 0,
                                  "top_k_jaccard": 0.0})


if __name__ == "__main__":
    unittest.main()
