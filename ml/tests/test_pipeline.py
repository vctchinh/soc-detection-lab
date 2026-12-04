"""Unit tests for the AIT pipeline without fitting any model."""
import hashlib
import io
import json
from pathlib import Path
import tempfile
import unittest
from unittest.mock import patch

import numpy as np

from siem_ml import artifacts, datasets, features, training
from siem_ml.alerts import History, adapt, original_clock
from siem_ml.common import read_json, write_json
from siem_ml.evaluation import aligned_scores, choose_threshold, metrics
from siem_ml.estimators import FACTORIES, make_estimator, register_estimator
from siem_ml.splitting import Taxonomy, gate_support, sample, validate_split
from siem_ml.preprocessing import Preprocessor

ROOT = Path(__file__).resolve().parents[2]


def alert(time="2026-01-01T00:00:00Z", **extra):
    return {"timestamp": time, "rule": {"id": "7", "level": 0, "description": "Unit fixture"},
            "agent": {"id": "test", "ip": "192.0.2.1"}, "id": "alert-id",
            "location": "/var/log/auth.log", **extra}


def canonical(record, ordinal=1):
    return adapt(record, domain="local", partition="fixture", ordinal=ordinal)


class AlertsTests(unittest.TestCase):
    def test_source_wrapper_and_fast_exclusion(self):
        eve = alert(location="/var/log/suricata/eve.json", data={"event_type": "alert", "alert": {}})
        row = canonical({"_source": eve, "_index": "test", "_id": "test"})
        self.assertEqual(row.source, "suricata_eve")
        with self.assertRaisesRegex(ValueError, "search_hit"):
            canonical({"_source": eve})
        with self.assertRaisesRegex(ValueError, "suricata_fast"):
            canonical(alert(location="/var/log/suricata/fast.log"))

    def test_clocks_offset_and_missing_domain(self):
        row = alert(predecoder={"timestamp": "Jan 15 12:20:00"}, **{"@timestamp": "2026-12-04T00:00:00Z"})
        self.assertEqual(original_clock(row, {})[1], "predecoder.timestamp")
        ait = adapt(row, domain="ait", partition="test", ordinal=1)
        self.assertEqual(ait.event_time, 1642249200)
        self.assertIsNone(ait.observed_at)
        local = canonical(alert("2026-01-01T07:00:00+07:00"))
        self.assertEqual(local.available_at, 1767225600)
        self.assertIsNone(local.event_time)
        with self.assertRaisesRegex(ValueError, "clock"):
            canonical(alert(None))

    def test_dedup_distinguishes_time_and_ignores_gauge(self):
        a = canonical(alert(full_log="first"))
        changed = canonical(alert(full_log="first", rule={"id": "7", "firedtimes": 8}))
        self.assertEqual(a.dedup_key, changed.dedup_key)
        self.assertNotEqual(a.dedup_key, canonical(alert(full_log="second")).dedup_key)

    def test_ties_late_reset_and_window_boundaries(self):
        state = History()
        a = canonical(alert())
        b = canonical(alert("2026-01-01T00:01:00Z"), 2)
        self.assertEqual(state.observe(a, "native")[:2], (0, 0))
        self.assertEqual(state.observe(a, "native")[:2], (1, 1))
        self.assertEqual(state.observe(b, "native")[:2], (0, 2))
        self.assertEqual(state.observe(a, "native")[:2], (0, 0))
        self.assertEqual(state.stats["late"], 1)
        self.assertEqual(History().observe(b, "native")[:2], (0, 0))

    def test_history_eviction(self):
        state = History(keys=1, per_key=2)
        a = canonical(alert())
        for _ in range(4):
            state.observe(a, "native")
        self.assertEqual(state.stats["history_capped"], 2)
        other = canonical(alert(agent={"ip": "192.0.2.2"}))
        self.assertEqual(state.observe(other, "native")[1], 0)
        self.assertEqual(state.stats["key_evicted"], 1)

    def test_feature_allowlist_zero_missing_and_context(self):
        row = canonical(alert(location="/var/log/suricata/eve.json", data={
            "event_type": "alert", "alert": {"signature_id": 123}, "dest_port": "0",
            "proto": "TCP", "src_ip": "192.0.2.2", "dest_ip": "192.0.2.1"}))
        values = features.extract(row, History(), ("protocol", "dst_port_bucket", "rule_level", "signature_id"))
        self.assertEqual(values, ("tcp", "zero", 0, "suricata:123"))
        with self.assertRaises(KeyError):
            features.contracts({"version": "v2", "sets": {"bad": ["episode"]}})


class DatasetTests(unittest.TestCase):
    def test_interval_bounds_and_ambiguity_gate(self):
        with tempfile.TemporaryDirectory() as tmp:
            path = Path(tmp) / "labels.csv"
            path.write_text("scenario,attack,start,end\ns,a,10,20\ns,b,20,30\n")
            labels = datasets.Intervals(path)
            self.assertEqual([labels.at("s", x) for x in (9.99, 10, 19.99, 20, 30)], [0, 1, 1, 2, 0])
            path.write_text("scenario,attack,start,end\ns,a,10,21\ns,b,20,30\n")
            with self.assertRaisesRegex(ValueError, "overlap"):
                datasets.Intervals(path)

    def annotation(self, *rows):
        return datasets.Annotation(io.StringIO(datasets.Annotation.header + "\n" + "\n".join(rows) + "\n"))

    def test_annotation_alignment_duplicate_stability_and_conflict(self):
        raw = "10,Wazuh: Unit fixture,192.0.2.1,host,short,phase,"
        reader = self.annotation(raw + "-", raw + "-")
        for pos in range(2):
            self.assertEqual(reader.consume(alert(), "wazuh", 10.75, pos), ("-", "phase"))
        reader.finish()
        self.assertEqual(reader.counts["repeated_alignment_rows_excess"], 1)
        reader = self.annotation(raw + "-", raw + "other")
        reader.consume(alert(), "wazuh", 10, 0)
        with self.assertRaisesRegex(ValueError, "Conflicting"):
            reader.consume(alert(), "wazuh", 10, 1)
        reader = self.annotation(raw + "-")
        with self.assertRaisesRegex(ValueError, "source mismatch"):
            reader.consume(alert(), "wazuh", 11, 0)

    def test_txt_parser_utf8_and_schema(self):
        header = (datasets.Annotation.header + "\n").encode()
        row = "10,Wazuh: Unit fixture,192.0.2.1,h,s,phase,đ".encode() + b"\n"
        reader = datasets.Annotation(iter((header, row)), "sample.txt", 1)
        self.assertEqual(reader.consume(alert(), "wazuh", 10, 1), ("đ", "phase"))
        reader.finish()
        for invalid in (b"10,a,b,c,d,e,\xff\n", b"10,a,b,c,d,e\n", b"10,a,b,c,d,e,f,g\n",
                        b"10,a,b,c,d,e,\n", b"10;a;b;c;d;e;f\n"):
            reader = datasets.Annotation(iter((header, invalid)), "sample.txt")
            with self.subTest(invalid=invalid), self.assertRaisesRegex(ValueError, r"sample.txt:2"):
                reader.consume(alert(), "wazuh", 10, 1)
        for invalid in (header.replace(b",", b"\t"), header.replace(b"name,ip", b"ip,name"),
                        b"\xef\xbb\xbf" + header, header.replace(b"\n", b"\r\n")):
            with self.subTest(header=invalid), self.assertRaises(ValueError):
                datasets.Annotation(iter((invalid,)), "sample.txt")

    def test_annotation_inventory_and_portable_manifest(self):
        from hashlib import sha256
        header = (datasets.Annotation.header + "\n").encode()
        sources = {scenario: {"path": f"alerts_csv/{scenario}_alerts.txt",
                              "sha256": sha256(header).hexdigest(), "rows": 0}
                   for scenario in ("b", "a")}
        spec = {"files": {}, "annotations": {"directory": "alerts_csv", "files": sources},
                "source_version": "test", "license": "test", "upstream_revision": "test"}
        with tempfile.TemporaryDirectory() as tmp:
            a, b = Path(tmp) / "a", Path(tmp) / "b"
            for root in (a, b):
                (root / "alerts_csv").mkdir(parents=True)
                for src in sources.values():
                    (root / src["path"]).write_bytes(header)
            first = datasets.verify(a, spec)
            self.assertEqual(first, datasets.verify(b, spec))
            self.assertEqual(list(first["annotations"]["files"]), ["a", "b"])
            bad = b / sources["a"]["path"]
            bad.write_bytes(header + b"changed")
            with self.assertRaisesRegex(ValueError, "SHA-256"):
                datasets.verify(b, spec)
            bad.unlink()
            with self.assertRaisesRegex(ValueError, "Missing.*a_alerts.txt"):
                datasets.verify(b, spec)

    def test_prepare_rejects_stale_cache(self):
        from types import SimpleNamespace
        key = "ait_alert_jsonl_v1"
        with tempfile.TemporaryDirectory() as tmp, patch.dict(
                datasets.LOADERS, {key: (None, lambda root, spec: {})}), patch.object(
                    datasets, "Cache", return_value=SimpleNamespace(info={"identity": {}, "dataset": {}})):
            with self.assertRaisesRegex(ValueError, "cache does not match"):
                training.prepare(ROOT / "ml/configs/training.json", Path(tmp), Path(tmp))

    def test_dataset_factory_extension(self):
        sentinel = object()
        try:
            datasets.register_loader("test", sentinel, sentinel)
            self.assertEqual(datasets.LOADERS["test"], (sentinel, sentinel))
            with self.assertRaises(ValueError):
                datasets.register_loader("test", sentinel, sentinel)
        finally:
            datasets.LOADERS.pop("test", None)


class CacheFixture:
    info = {"episodes": {"1": {"attack": "x"}, "2": {"attack": "y"}}}
    vocab = {"annotation": np.array(["-", "a", "b"], dtype=object)}

    def rows(self, scenario):
        data = np.zeros(40, dtype=datasets.row_dtype(["source"]))
        data["ordinal"] = range(40)
        data["episode"][:33] = 1
        data["episode"][33:39] = 2
        data["annotation"] = data["episode"]
        data["template"] = data["ordinal"] % 4
        data["time_bin"] = data["ordinal"] // 6
        return data


class TrainingTests(unittest.TestCase):
    def test_evaluation_uses_frozen_class_order_after_json_sort(self):
        policy = {"groups": {"z_first": ["x"], "a_second": ["y"]}}
        cache = CacheFixture()
        training_taxonomy = Taxonomy(cache, "interval", policy)
        saved_policy = json.loads(json.dumps(policy, sort_keys=True))
        testing_taxonomy = Taxonomy(cache, "interval", saved_policy, class_order=training_taxonomy.classes)
        self.assertEqual(testing_taxonomy.classes, ("z_first", "a_second"))
        np.testing.assert_array_equal(testing_taxonomy.labels(cache.rows("a")), training_taxonomy.labels(cache.rows("a")))
        with self.assertRaisesRegex(ValueError, "class order"):
            Taxonomy(cache, "interval", saved_policy, class_order=["z_first", "z_first"])

    def test_split_taxonomy_and_seeded_train_only_sampling(self):
        split = {"train": ["a", "b", "c"], "validation": ["d"], "test": ["e", "f"]}
        validate_split("abcdef", split)
        with self.assertRaisesRegex(ValueError, "overlap"):
            validate_split("abcdef", split | {"test": ["a", "e", "f"]})
        cache = CacheFixture()
        t = Taxonomy(cache, "interval", {"groups": {"red": ["x"], "blue": ["y"]}})
        a = Taxonomy(cache, "annotation", {"groups": {"other": ["a"], "named": ["b"]}})
        self.assertEqual(t.labels(cache.rows("a"))[-1], -1)
        self.assertEqual(a.classes, ("other", "named"))
        p1 = sample(cache, t, split["train"], 0, 32)
        self.assertEqual(p1, sample(cache, t, split["train"], 0, 32))
        self.assertEqual(sum(map(len, p1[0].values())), 32)
        self.assertTrue(set(p1[0]).isdisjoint(["d", "e", "f"]))
        self.assertEqual(sum(n for name, n in p1[1].items() if name.startswith("blue")), 16)
        with self.assertRaisesRegex(ValueError, "Insufficient"):
            gate_support({k: {} for k in split}, t.classes)

    def test_registry_projection_snapshot_and_preprocessor_order(self):
        features.register_feature("new_feature", lambda v: 1, "integer", "flag", "Unit fixture")
        try:
            contract = features.contracts({"version": "extension", "sets": {"a": ["new_feature"]}})["a"]
            self.assertEqual(contract.digest, features.Contract.from_snapshot(contract.snapshot()).digest)
            pre = Preprocessor(contract, True)
            self.assertEqual(pre.encoder.max_categories, 128)
            with self.assertRaisesRegex(ValueError, "order"):
                pre.transform({"wrong": [0]})
            with self.assertRaisesRegex(ValueError, "not fitted"):
                pre.transform({"new_feature": [0]})
        finally:
            features.FIELDS.pop("new_feature")

    def test_model_registry_and_explicit_gates(self):
        try:
            register_estimator("test", dict, seeded=False)
            factory, _ = make_estimator("test", {"foo": 1}, 0, 1)
            self.assertEqual(factory["foo"], 1)
        finally:
            FACTORIES.pop("test", None)
        with self.assertRaisesRegex(ValueError, "execute-training"):
            training.pilot(None, None, None, None, None)
        with self.assertRaisesRegex(ValueError, "execute-training"):
            training.train(None, None, None, None, None, None, None)

    def test_metrics_class_order_abstention_and_missing_class(self):
        estimator = type("Stub", (), dict(classes_=np.array([1, 0]), predict_proba=lambda self, m: m))()
        got = aligned_scores(estimator, np.array([[.1, .9], [.7, .3]]), 2)
        truth = np.array([0, 0])
        self.assertEqual(choose_threshold(truth, got), .7)
        output = metrics(truth, got, ["a", "b"], .8)
        self.assertEqual(output["coverage"], .5)
        self.assertEqual(output["per_class"]["b"]["support"], 0)
        self.assertIsNone(output["per_class"]["b"]["recall"])

    def test_active_settings_use_ait_only(self):
        cfg, spec, registered = training.settings(ROOT / "ml/configs/training.json")
        self.assertEqual(spec["loader"], "ait_alert_jsonl_v1")
        self.assertEqual(set(registered), {"rule_only", "context", "rule_aware", "context_behavior", "rule_aware_behavior"})
        self.assertEqual(set(cfg["policies"]), {"interval", "annotation"})


class ArtifactTests(unittest.TestCase):
    def test_bundle_checksums_immutability_and_benchmark_rollback(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            contract = features.contracts({"version": "v1", "sets": {"context": ["source"]}})["context"]
            mock_meta = {"contract_sha256": contract.digest, "taxonomy": ["a", "b"],
                         "taxonomy_version": "test-v1", "confidence_threshold": .5, "deployment_status": "experimental",
                         "eligible_for_selection": True, "target_kind": "interval", "input_schema": "schema",
                         "clock_policy": "clock"}
            metrics = {"validation": {"full": {"macro_f1": .42,
                       "per_class": {"a": {"support": 1}, "b": {"support": 5}}}}}
            docs = {name: {} for name in artifacts.FILES if name != "bundle.joblib"}
            docs.update({"metadata.json": mock_meta, "metrics.json": metrics, "feature_schema.json": contract.snapshot(),
                         "class_mapping.json": {"taxonomy": ["a", "b"], "estimator_classes": [0, 1]}})
            for version in ("r1", "r2"):
                bundle = root / "v1" / version / "candidate"
                with patch("siem_ml.artifacts.joblib.dump", side_effect=lambda model, path, **k: path.write_bytes(b"fixture")):
                    artifacts.publish(bundle, None, None, docs)
                    with self.assertRaises(FileExistsError):
                        artifacts.publish(bundle, None, None, docs)
                sha = hashlib.sha256((bundle / "SHA256.json").read_bytes()).hexdigest()
                write_json(bundle.parent / "selection.json",
                           {"winner": "candidate", "bundle_manifest_sha256": {"candidate": sha}})
                self.assertEqual(artifacts.verify(bundle)[0], mock_meta)
                with self.assertRaisesRegex(ValueError, "trust"):
                    artifacts.load(bundle)
                artifacts.update_pointer(root, f"v1/{version}/candidate", approve=True)
            self.assertEqual(artifacts.update_pointer(root, approve=True, rollback=True)["active"], "v1/r1/candidate")
            (bundle / "bundle.joblib").write_bytes(b"changed")
            with self.assertRaisesRegex(ValueError, "checksum mismatch"):
                artifacts.verify(bundle)


if __name__ == "__main__":
    unittest.main()
