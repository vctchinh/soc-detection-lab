from copy import deepcopy
import json
from pathlib import Path
import tempfile
import unittest
from unittest.mock import Mock, patch

from siem_priority.anomaly import COLUMNS, Observation, prioritize, vector
from siem_priority.collection import digest
from siem_priority.forest import Scorer, fit, load, percentile, verify
from siem_priority.if_cli import DEFAULT_CONFIG
from siem_priority.if_evaluation import evaluate, summary
from siem_priority.reference import MANIFEST, Reference, gate, inspect, read_config
from siem_priority.shadow import poll, queue
from test_ssh_priority import EPOCH, row

CONFIG = read_config(DEFAULT_CONFIG)


def dump_line(rec):
    return json.dumps(rec) + "\n"


class FeaturesAndOutput(unittest.TestCase):
    def test_history_ratios_boundary_and_session_proxy(self):
        stream = Observation("offline", EPOCH - 300)
        _, sample, _, _ = stream.accept(row(identifier="1"))
        self.assertEqual(sample[0]["failure_ratio_60s"], 0)
        scored, sample, _, _ = stream.accept(row(1, identifier="2", status="Accepted"))
        self.assertTrue(sample[1])
        self.assertEqual(sample[0]["prior_failures_60s"], 1)
        self.assertEqual(sample[0]["prior_successes_60s"], 0)
        self.assertEqual(sample[0]["prior_same_process_60s"], 1)
        self.assertEqual(sample[0]["failure_ratio_60s"], 1)
        self.assertIsNone(scored["ai_priority"])
        _, sample, _, _ = stream.accept(row(60, identifier="3"))
        self.assertEqual(sample[0]["prior_failures_60s"], 0)
        self.assertEqual(sample[0]["failure_ratio_300s"], 0.5)
        self.assertEqual(len(vector(sample[0], "context")), len(COLUMNS["context"]))

    def test_cross_channel_and_repeated_occurrences(self):
        stream = Observation("offline")
        input_row = row()
        first = stream.accept(input_row)[0]
        clone = deepcopy(input_row)
        clone["location"] = "journald"
        clone["id"] = "alternate"
        self.assertEqual(stream.accept(clone)[0]["score_status"], "duplicate")
        second = row(identifier="legitimate-repeat")
        self.assertIsNotNone(stream.accept(second)[1])
        clone["id"] = "second-representation"
        self.assertEqual(stream.accept(clone)[0]["score_status"], "duplicate")
        self.assertEqual(stream.accept(input_row)[0]["score_status"], "duplicate")
        self.assertEqual(first["evidence"]["prior_events_300s"], 0)
        _, sample, _, _ = stream.accept(row(10, identifier="3"))
        self.assertEqual(sample[0]["prior_events_300s"], 2)

    def test_wazuh_level_only_changes_hybrid(self):
        scorer = Mock(candidate="context", version="fixture-unfitted")
        scorer.score.return_value = (0.5, 0.8)
        a, sample_a, _, _ = Observation("fixture").accept(row())
        input_b = row()
        input_b["rule"] = {"id": "100111", "level": 16}
        b, sample_b, _, _ = Observation("fixture").accept(input_b)
        self.assertEqual(sample_a[0], sample_b[0])
        result_a = prioritize(a, sample_a, scorer, CONFIG["hybrid"])
        result_b = prioritize(b, sample_b, scorer, CONFIG["hybrid"])
        self.assertEqual(result_a["score"], result_b["score"])
        self.assertAlmostEqual(result_b["hybrid_priority_score"], 86.0)
        self.assertEqual(result_b["priority_source"], "hybrid")
        self.assertIsNone(result_b["ai_priority"])

    def test_missing_and_late_history_abstains(self):
        score = Mock(candidate="context_history")
        stream = Observation("fixture")
        output, sample, _, _ = stream.accept(row(10))
        self.assertEqual(prioritize(output, sample, score, CONFIG["hybrid"])["reason"], "history_warming_or_truncated")
        output, sample, _, _ = stream.accept(row(9, identifier="2"))
        self.assertIsNone(sample)
        self.assertEqual(output["reason"], "late_or_before_coverage")
        score.score.assert_not_called()


class DatasetAndEstimator(unittest.TestCase):
    def test_reference_ecdf_and_score_direction(self):
        self.assertEqual(percentile((0.2, 0.5, 0.5, 0.8), 0.5), 0.5)
        self.assertEqual(percentile((0.2, 0.5), 0.1), 0)
        self.assertEqual(percentile((0.2, 0.5), 0.6), 1)
        model = Mock()
        model.score_samples.return_value = [-0.49]
        scorer = Scorer(model, "context", "mock", (0.2, 0.4, 0.6))
        _, sample, _, _ = Observation("fixture").accept(row())
        self.assertEqual(scorer.score(sample[0]), (0.49, 2 / 3))

    def test_gate_forbids_fit_and_never_reads_holdout(self):
        with tempfile.TemporaryDirectory() as tmp:
            p = Path(tmp)
            manifest = p / "manifest.json"
            manifest.write_text(json.dumps({"schema": MANIFEST, "groups": [{
                "id": "held", "acquisition": "unique", "role": "holdout", "lineage": ["holdout"],
                "sha256": "a" * 64, "path": "intentionally-absent",
                "start_utc": "2026-01-01T00:00:00Z", "end_utc": "2026-01-01T01:00:00Z",
            }]}))
            with patch("siem_priority.forest.IsolationForest.fit", side_effect=AssertionError("fit attempted")):
                self.assertEqual(fit(Reference(manifest), CONFIG, p / "bundle", "fixture")["status"],
                                 "READY FOR DATA COLLECTION")
            self.assertFalse((p / "bundle").exists())

    def test_gate_checks_occurrence_leakage_between_unequal_files(self):
        with tempfile.TemporaryDirectory() as tmp:
            p = Path(tmp)
            a, b = p / "a.json", p / "b.json"
            source = row()
            a.write_text(dump_line(source))
            copied = row()
            copied["id"] = "same-source-other-id"
            b.write_text(dump_line(copied))
            groups = [{"id": key, "acquisition": key, "role": role, "lineage": [key],
                       "sha256": digest(path), "path": path.name,
                       "start_utc": "2025-10-09T00:00:00+00:00", "end_utc": "2025-10-10T00:00:00+00:00"}
                      for path, key, role in ((a, "a", "fit"), (b, "b", "development"))]
            manifest = p / "manifest.json"
            manifest.write_text(json.dumps({"schema": MANIFEST, "groups": groups}))
            ref = Reference(manifest)
            seen = inspect(ref, CONFIG)
            self.assertEqual(seen.leakage["development"], 1)
            self.assertEqual(gate(ref, seen, CONFIG, p)["status"], "BLOCKED")

    def test_artifact_digest_and_trust_guards(self):
        with tempfile.TemporaryDirectory() as tmp:
            p = Path(tmp)
            with patch("siem_priority.forest.joblib.load") as deserializer:
                with self.assertRaisesRegex(ValueError, "approval"):
                    load(p)
                for name in ("metadata.json", "forest.joblib", "calibration.json"):
                    (p / name).write_bytes(b"not a valid artifact")
                (p / "sha256.json").write_text(json.dumps(
                    {name: "a" * 64 for name in ("metadata.json", "forest.joblib", "calibration.json")}))
                with self.assertRaisesRegex(ValueError, "checksum"):
                    verify(p)
                deserializer.assert_not_called()


class ShadowAndEvaluation(unittest.TestCase):
    def test_append_partial_resume_rollback_and_rename_rotation(self):
        with tempfile.TemporaryDirectory() as tmp:
            p = Path(tmp)
            source, work = p / "alerts.json", p / "output"
            record_b = dump_line(row(1, identifier="2"))
            source.write_text(dump_line(row()) + record_b[:10])
            self.assertEqual(poll(source, work, "fixture", None, CONFIG)["consumed"], 1)
            output = work / "rank-input.jsonl"
            with output.open("ab") as f:
                f.write(b"uncommitted crash tail")
            with source.open("a") as f:
                f.write(record_b[10:])
                f.write(dump_line(row(2, identifier="3")))
            self.assertEqual(poll(source, work, "fixture", None, CONFIG, limit=1)["consumed"], 1)
            source.rename(p / "alerts.1")
            source.write_text(dump_line(row(3, identifier="4")))
            self.assertEqual(poll(source, work, "fixture", None, CONFIG)["consumed"], 2)
            rows = [json.loads(line) for line in output.read_text().splitlines()]
            self.assertEqual([r["alert_ref"] for r in rows], ["1", "2", "3", "4"])
            self.assertEqual([r["evidence"]["prior_events_60s"] for r in rows], [0, 1, 2, 3])
            self.assertEqual(len(queue(output, "severity_score", 2)), 2)
            self.assertEqual(queue(output, "hybrid_priority_score", 5), [])

    def test_queue_preserves_high_severity_without_fabricating_score(self):
        with tempfile.TemporaryDirectory() as tmp:
            p = Path(tmp)
            source, work = p / "alerts.json", p / "output"
            fixture = row()
            fixture["rule"]["level"] = 14
            source.write_text(dump_line(fixture))
            poll(source, work, "fixture", None, CONFIG)
            result = queue(work / "rank-input.jsonl", "hybrid_priority_score", 1)
            self.assertEqual(result[0]["queue_lane"], "wazuh_high_severity")
            self.assertIsNone(result[0]["hybrid_priority_score"])

    def test_truncation_preserves_committed_cursor(self):
        with tempfile.TemporaryDirectory() as tmp:
            p = Path(tmp)
            source, work = p / "alerts.json", p / "output"
            source.write_text(dump_line(row()))
            poll(source, work, "fixture", None, CONFIG)
            checkpoint = (work / "checkpoint.json").read_bytes()
            source.write_text("")
            with self.assertRaisesRegex(ValueError, "truncated"):
                poll(source, work, "fixture", None, CONFIG)
            self.assertEqual((work / "checkpoint.json").read_bytes(), checkpoint)

    def test_evaluation_requires_complete_truth_and_pairs_rankings(self):
        mock = Mock(candidate="context", version="mock")
        mock.score.return_value = (0.6, 0.9)
        history = Mock(candidate="context_history", version="history-mock")
        history.score.return_value = (0.55, 0.6)
        rows, report = evaluate([row()], "fixture", {"context": mock, "history": history}, CONFIG)
        self.assertEqual(report["candidates"]["context"]["comparison_cohort"]["rows"], 0)
        self.assertEqual(summary(rows["context"])["quality_status"], "insufficient_approved_truth")
        measured = summary(rows["context"], truth={"1": "ROUTINE"})
        self.assertEqual(measured["quality_status"], "approved_paired_truth")
        self.assertIsNotNone(measured["benign_fpr_at_hybrid_70"])
