"""No test fits a model, writes a model bundle, or emits evaluation metrics."""
from contextlib import redirect_stderr
import csv
import io
from pathlib import Path
import tempfile
from types import SimpleNamespace
import unittest
from unittest.mock import patch

import numpy as np
from scipy.sparse import csr_matrix

from siem_ml import artifacts, benchmark, datasets, features, training
from siem_ml.cli import main
from siem_ml.common import CLASSES, digest_file, read_json, write_json
from siem_ml.evaluation import aligned_scores
from siem_ml.prediction import predict_records
from siem_ml.preprocessing import Preprocessor
from siem_ml.splitting import conflicts, grouped_split, matrix_keys, overlap, row_keys, support

ROOT = Path(__file__).resolve().parents[1]
CONFIG = ROOT / "configs/training.json"


class ContractTests(unittest.TestCase):
    def setUp(self):
        _, _, self.contracts = training.settings(CONFIG)
        self.contract = self.contracts["pkt4"]
        self.row = {"proto": "TCP", "dur": 0, "spkts": 1, "dpkts": 0}

    def test_contract_order_and_targets(self):
        full = self.contracts["full42"]
        self.assertEqual(len(full.columns), 42)
        self.assertFalse({"id", "attack_cat", "label"} & set(full.inputs))
        self.assertEqual(full.digest, features.Contract.from_snapshot(full.snapshot()).digest)
        with self.assertRaisesRegex(ValueError, "schema"):
            self.contract.parse(self.row | {"label": 1})
        with self.assertRaisesRegex(ValueError, "order"):
            Preprocessor(self.contract, False).transform({"dur": []})

    def test_missing_and_domain_and_category(self):
        for value in (None, float("nan"), float("inf"), -1, True):
            with self.subTest(value=value), self.assertRaises(ValueError):
                self.contract.parse(self.row | {"dur": value})
        for value in (1.25, "1.25", False, -1):
            with self.assertRaises(ValueError):
                self.contract.parse(self.row | {"spkts": value})
        parsed = self.contract.parse(self.row | {"proto": " special "})
        table = {k: np.array([v]) for k, v in parsed.items()}
        result = self.contract.transform(table)
        self.assertEqual(result["proto"].item(), "other")
        self.assertEqual(result["dur"].item(), 0)
        self.assertEqual(result["spkts"].dtype, np.float32)
        self.assertEqual(row_keys(result), row_keys(self.contract.transform(table)))

    def test_derived_feature_extension(self):
        snapshot = self.contract.snapshot()
        field = snapshot["fields"]["spkts"] | {"definition": "Total packets", "derived": "sum_pair_v1",
                                                "inputs": ["spkts", "dpkts"], "compatibility": "DERIVABLE"}
        next_contract = features.Contract.from_snapshot(snapshot | {"version": "unsw-flow-v2",
            "columns": [*snapshot["columns"], "total_pkts"],
            "fields": snapshot["fields"] | {"total_pkts": field}})
        row = self.contract.parse(self.row | {"dpkts": 2})
        table = {k: np.array([v]) for k, v in row.items()}
        self.assertAlmostEqual(next_contract.transform(table)["total_pkts"].item(), np.log1p(3), places=6)
        self.assertNotEqual(next_contract.digest, self.contract.digest)
        self.assertNotIn("total_pkts", features.Contract.from_snapshot(snapshot).transform(table))

    def test_offline_eve_projection(self):
        event = {"event_type": "flow", "proto": "TCP", "flow": {
            "start": "2026-11-19T03:00:00+00:00", "end": "2026-11-19T03:00:00.123456+00:00",
            "age": 0, "pkts_toserver": 1, "pkts_toclient": 0}}
        self.assertAlmostEqual(features.project_eve_flow(event, self.contract)["dur"], .123456)
        with self.assertRaisesRegex(ValueError, "unsupported"):
            features.project_eve_flow(event | {"event_type": "alert"}, self.contract)
        with self.assertRaises(ValueError):
            features.project_eve_flow(event, self.contracts["full42"])

    def test_score_alignment_without_fit(self):
        estimator = SimpleNamespace(classes_=np.arange(9, -1, -1),
                                    predict_proba=lambda x: np.eye(10)[[9]])
        score = aligned_scores(estimator, csr_matrix([[1]]))
        self.assertEqual(score.argmax(), 0)
        with self.assertRaises(ValueError):
            aligned_scores(SimpleNamespace(classes_=[0, 1]), csr_matrix([[1]]))
        result = predict_records([self.row | {"spkts": None}], None, None, self.contract,
                                 {"model_version": "contract-test"})[0]
        self.assertEqual(result["score_status"], "unsupported")
        self.assertIsNone(result["per_class_scores"])


class SplitAndLifecycleTests(unittest.TestCase):
    def test_disjoint_groups_and_matrix_hash(self):
        y = np.repeat(np.arange(10, dtype=np.int8), 12)
        keys = [int(i // 2).to_bytes(16, "big") for i in range(len(y))]
        a, b = grouped_split(keys, y, 42, 5)
        again = grouped_split(keys, y, 42, 5)
        np.testing.assert_array_equal(b, again[1])
        self.assertFalse({keys[i] for i in a} & {keys[i] for i in b})
        self.assertTrue(all(support(y[b]).values()))
        self.assertEqual(conflicts([b"x", b"x"], np.array([0, 1]))["rows_in_conflict"], 2)
        values = csr_matrix([[0,1,2],[0,1,2],[1,0,2]],dtype=np.float32)
        hashes = matrix_keys(values)
        self.assertEqual(overlap(hashes[:1], hashes[1:])[0].tolist(), [True, False])

    def test_command_guards_before_any_training_or_deserialization(self):
        missing = Path("/missing-bundle")
        with self.assertRaisesRegex(ValueError, "Training requires"):
            training.train(missing, missing, missing, "unused")
        with self.assertRaisesRegex(ValueError, "requires"):
            benchmark.evaluate(missing, missing, missing)
        with patch.object(artifacts.joblib, "load", side_effect=AssertionError("deserialize")):
            with self.assertRaisesRegex(ValueError, "trust"):
                artifacts.load(missing)
        with redirect_stderr(io.StringIO()):
            self.assertEqual(main(["train", "--run-id", "guard"]), 2)

    def test_benchmark_pointer_guard_and_rollback(self):
        with tempfile.TemporaryDirectory() as folder:
            root = Path(folder)
            with self.assertRaisesRegex(ValueError, "approval"):
                artifacts.update_pointer(root, "v1/a/model")
            with self.assertRaises(ValueError):
                artifacts.update_pointer(root, "../escape/x", approve=True)
            # Exercise the pointer file only. No model or score artifact is fabricated.
            with patch.object(artifacts, "_qualified", side_effect=lambda root, value: value):
                artifacts.update_pointer(root, "v1/a/model", approve=True)
                artifacts.update_pointer(root, "v1/b/model", approve=True)
                pointer = artifacts.update_pointer(root, approve=True, rollback=True)
            self.assertEqual(pointer["active"], "v1/a/model")
            self.assertEqual(pointer["previous"], "v1/b/model")
            self.assertEqual(pointer["scope"], "benchmark_only")

    def test_dry_run_with_fit_tripwire(self):
        run, dataset, contracts = training.settings(CONFIG)
        with tempfile.TemporaryDirectory() as folder:
            root = Path(folder)
            count = 80
            for role in ("train", "test"):
                dest = root / (role + ".csv")
                with dest.open("w", newline="") as stream:
                    writer = csv.writer(stream)
                    writer.writerow(dataset["header"])
                    for i in range(count):
                        cls = CLASSES[i % 10]
                        row = {key: ("tcp" if spec["dtype"] == "category" else 0)
                               for key, spec in contracts["pkt4"].fields.items()}
                        row.update(id=i+1, dur=(i+1)/1000, spkts=1, dpkts=1, attack_cat=cls,
                                   label=0 if cls == "Normal" else 1)
                        writer.writerow([row[k] for k in dataset["header"]])
                dataset[role] = {"file": dest.name, "sha256": digest_file(dest), "rows": count}
            write_json(root/"datasets.json", {run["dataset"]: dataset})
            write_json(root/"features.json", read_json(CONFIG.parent/"features.json"))
            write_json(root/"training.json", run)
            calls = []
            normal_loader, verifier = datasets.LOADERS[dataset["loader"]]

            def train_only(*args):
                calls.append(args[2])
                self.assertEqual(args[2], "train")
                return normal_loader(*args)

            with patch.dict(datasets.LOADERS, {dataset["loader"]: (train_only, verifier)}), (
                    patch.object(Preprocessor, "fit", side_effect=AssertionError("preprocessing fit"))), (
                    patch("sklearn.linear_model.LogisticRegression.fit", side_effect=AssertionError("model fit"))), (
                    patch("sklearn.ensemble.RandomForestClassifier.fit", side_effect=AssertionError("model fit"))), (
                    patch("sklearn.dummy.DummyClassifier.fit", side_effect=AssertionError("model fit"))):
                training.dry_run(root/"training.json", root, root/"dry")
            self.assertEqual(calls, ["train"])
            self.assertEqual(set(x.name for x in (root/"dry").iterdir()), {"dry_run.json", "split_manifest.json"})
            self.assertEqual(read_json(root/"dry"/"dry_run.json")["status"], "dry_run_no_fit")
            self.assertFalse((root/"artifacts").exists())
            (root/"test.csv").write_text("changed")
            with self.assertRaisesRegex(ValueError, "SHA-256"):
                verifier(root, dataset)
