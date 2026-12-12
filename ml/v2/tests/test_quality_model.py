"""Guard the finite model boundary and portable research projection."""
from pathlib import Path
from tempfile import TemporaryDirectory
from unittest import TestCase

import numpy as np

from siem_priority.alert_behavior import NETWORK
from siem_priority.behavior import columns
from siem_priority.domain_forest import DomainScorer
from siem_priority.forest import fit_estimator
from siem_priority.quality_model import ProjectedScorer, Projection, load_quality, save_quality


class QualityModelTest(TestCase):
    def setUp(self):
        self.names = columns(NETWORK, "context")
        self.data = np.asarray([[i + j for j in range(len(self.names))] for i in range(12)], dtype=float)
        self.hybrid = {"max_wazuh_level": 16, "anomaly_weight": 0.7, "severity_weight": 0.3}
        self.config = {"n_estimators": 7, "max_samples": "auto", "random_state": 42, "n_jobs": 1}
        self.projection = Projection((self.names[0], self.names[2]), (3.0, 0.0), (2.0, 0.0))

    def test_projected_tail_is_unbounded_and_persists(self):
        fitted, ref = fit_estimator(self.config, self.projection.apply(self.data), self.projection.apply(self.data))
        scorer = ProjectedScorer(self.projection, DomainScorer(NETWORK, "context", "unit-quality", fitted, tuple(ref)))
        outside = self.data[[-1]].copy()
        outside[0, 0] = 100000
        self.assertGreater(self.projection.apply(outside)[0, 0], self.projection.apply(self.data)[-1, 0])
        with TemporaryDirectory() as folder:
            path = Path(folder) / "bundle"
            save_quality(path, scorer, {"hybrid": self.hybrid, "reference_sha256": "baseline",
                         "fit_testbed": "f", "calibration_testbed": "c", "calibration_semantics": "percentile"})
            restored, _, _ = load_quality(path, hybrid=self.hybrid, trust=True)
            self.assertEqual(restored.score_rows(self.data), scorer.score_rows(self.data))
            with self.assertRaisesRegex(ValueError, "trusted"):
                load_quality(path, hybrid=self.hybrid)
            (path / "calibration.json").write_text("[]")
            with self.assertRaisesRegex(ValueError, "checksum"):
                load_quality(path, hybrid=self.hybrid, trust=True)

    def test_domain_batch_rejects_nan_and_infinity(self):
        selected = self.projection.apply(self.data)
        fitted, ref = fit_estimator(self.config, selected, selected)
        scorer = DomainScorer(NETWORK, "context", "unit-finite", fitted, tuple(ref))
        for bad in (float("nan"), float("inf"), float("-inf")):
            with self.subTest(value=bad):
                values = selected[:1].copy()
                values[0, 0] = bad
                with self.assertRaisesRegex(ValueError, "nonfinite"):
                    scorer.score_rows(values)
        self.assertEqual(len(scorer.score_rows(selected[:1])), 1)
