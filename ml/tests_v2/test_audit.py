"""Read-only audit tests with tiny fixtures; no model fit or score."""
import json
from pathlib import Path
import tempfile
import unittest
from unittest.mock import patch

from siem_ml_v2.audit import ait_inventory, checksums, local_audit, sha256
from test_scaffold import record


class AuditTests(unittest.TestCase):
    def test_absent_roots_are_unknown_not_zero(self):
        with tempfile.TemporaryDirectory() as tmp:
            missing = Path(tmp) / "missing"
            result = local_audit(missing)
            self.assertFalse(result["exists"])
            self.assertIsNone(result["metrics"])
            self.assertEqual(result["status"], "UNKNOWN_missing_root")
            self.assertIsNone(ait_inventory(missing, "not-read.json")["files"])

    def test_fixture_inventory_counts_and_no_scoring(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            run = root / "run"
            run.mkdir()
            (root / "empty").mkdir()
            (root / "empty" / "alerts.json").touch()
            payload = [record(), record(), record() | {"timestamp": "2026-01-01T00:05:00Z"}, {}]
            (run / "alerts.json").write_text("\n".join(json.dumps(r) for r in payload), encoding="utf-8")
            (run / "ground_truth.csv").write_text("kind,scenario\nbenign,fixture\n", encoding="utf-8")
            before = sha256(run / "alerts.json")
            with patch("sklearn.ensemble.IsolationForest.fit", side_effect=AssertionError("fit forbidden")), \
                 patch("sklearn.ensemble.IsolationForest.score_samples", side_effect=AssertionError("scoring forbidden")):
                result = local_audit(root)
            metrics = result["metrics"]
            self.assertEqual(metrics["accepted_alerts"], 3)
            self.assertEqual(metrics["load_counts"]["reject"], 1)
            self.assertEqual(metrics["sources"], {"native": 3})
            self.assertEqual(metrics["run_count"], 2)
            self.assertEqual(metrics["empty_file_runs"], ["empty"])
            self.assertEqual(metrics["entity_count"], 1)
            self.assertEqual(metrics["entities"][0]["duration_seconds"], 300)
            self.assertEqual(metrics["entities"][0]["populated_300s_bins"], 2)
            self.assertEqual(metrics["dedup"]["within_run_extra_occurrences"], 1)
            self.assertEqual(metrics["near_template"]["extra_occurrences"], 2)
            self.assertEqual(metrics["baseline_mature"]["count"], 0)
            self.assertEqual(metrics["feature_coverage"]["icmp_type_code"]["not_applicable"]["count"], 3)
            gt = result["runs"]["run"]["ground_truth"]
            self.assertEqual(gt["benign_routine_assertions"], 1)
            self.assertEqual(gt["verified_benign"], "UNKNOWN")
            self.assertEqual(gt["linkage_status"], "BLOCKED")
            self.assertEqual(sha256(run / "alerts.json"), before)
            self.assertEqual(set(p.name for p in run.iterdir()), {"alerts.json", "ground_truth.csv"})
            with self.assertRaisesRegex(ValueError, "cap"):
                local_audit(root, max_alerts=1)

    def test_manifest_hashes_mismatch_and_traversal(self):
        with tempfile.TemporaryDirectory() as tmp:
            run = Path(tmp)
            (run / "alerts.json").write_bytes(b"")
            (run / "SHA256SUMS").write_text(
                f"{sha256(run / 'alerts.json')}  alerts.json\n" +
                "0" * 64 + "  alerts.json\n" + "0" * 64 + "  ../outside\n" + "malformed\n", encoding="utf-8")
            result = checksums(run)
            self.assertEqual([row["status"] for row in result["entries"]],
                             ["match", "mismatch", "unsafe_path", "invalid_manifest_line"])

    def test_ait_small_registry_inventory_only(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            (root / "one.jsonl").write_bytes(b"{}\n")
            registry = root / "registry.json"
            registry.write_text(json.dumps(dict(ait_ads_v1=dict(
                files={"one.jsonl": {"sha256": sha256(root / "one.jsonl")}},
                annotations={"files": {"s": {"path": "missing.txt", "sha256": "0" * 64}}}))), encoding="utf-8")
            result = ait_inventory(root, registry)
            self.assertEqual(result["status"], "VERIFIED_file_inventory_only")
            self.assertEqual({r["member"]: r["status"] for r in result["files"]},
                             {"one.jsonl": "match", "missing.txt": "missing"})


if __name__ == "__main__":
    unittest.main()
