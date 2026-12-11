"""Realtime G contracts. Model fixtures are deterministic and never fitted."""
from contextlib import redirect_stderr, closing
from dataclasses import replace
from io import StringIO
import json
import os
from pathlib import Path
import ssl
import tempfile
import unittest
from unittest.mock import patch

import joblib
import numpy as np

from siem_ml.alerts import adapt
from siem_ml_v2.ait_session_dev import POPULATION, PROTOCOL_SHA256, g_rank_key
from siem_ml_v2.behavior.calibration import AnomalyScale
from siem_ml_v2.behavior.engine import BehaviorEngine
from siem_ml_v2.behavior.session_features import SESSION_FEATURES
from siem_ml_v2.service.main import Service, g_writer, main
from siem_ml_v2.service.replay import BulkMock, drive, read_files
from siem_ml_v2.service.session_pipeline import load_session_pipeline, priority_band, priority_key
from siem_ml_v2.service.session_replay import offline_reference, parity, sort_incidents
from siem_ml_v2.train import sha256
from test_service_g4 import records


class FixtureForest:
    def score_samples(self, values):
        return -(0.1 + (values[:, 0].astype(float) % 5) / 10)


def assets(directory):
    directory = Path(directory)
    model = directory / "models/session"
    model.mkdir(parents=True)
    scale = AnomalyScale.fit([.1, .2, .3, .4, .5, .6], split="validation", population=POPULATION)
    joblib.dump(dict(forest=FixtureForest(), features=SESSION_FEATURES, engine=BehaviorEngine.VERSION, scale=scale),
                model / "model.joblib")
    joblib.dump(scale, model / "scale.joblib")
    selection = directory / "selection.json"
    selection.write_text(json.dumps(dict(protocol_sha256=PROTOCOL_SHA256, selected="G",
        assets={name: sha256(model / f"{name}.joblib") for name in ("model", "scale")})))
    (directory / "selection.sha256").write_text(sha256(selection) + "\n")
    return selection


class SessionServiceTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        scratch = tempfile.TemporaryDirectory()
        cls.addClassCleanup(scratch.cleanup)
        cls.root = Path(scratch.name)
        cls.selection = assets(cls.root / "frozen")

    def test_parity_with_faults_and_partial_bulk(self):
        rows = list(records(190))
        rows[33], rows[34] = rows[34], rows[33]
        pipeline = load_session_pipeline(self.selection, "shaw")
        reference = offline_reference(rows, "shaw", pipeline, self.root / "offline.sqlite")
        fault = dict(faults=True, rotate_every=60, batch_size=12, crash_count=2, session_selection=self.selection)
        target = self.root / "file"
        file_result = drive(rows, self.selection, "shaw", self.root / "file-state", target, **fault)
        self.assertEqual(file_result["injected"]["sigkill"], 2)
        self.assertEqual(file_result["tail"]["rotation"], 2)
        files = read_files(target)
        result = parity(*files, reference)
        self.assertEqual(result["matched_alerts"], len(rows))
        self.assertEqual(result["matched_incidents"], len(reference[2]))
        self.assertTrue(result["ranking_matches"])
        with BulkMock((.09, .09, .05)) as mock:
            result = drive(rows, self.selection, "shaw", self.root / "http-state", self.root / "http",
                           mock=mock, **fault)
            for code in (429, 500, 400):
                self.assertGreater(mock.reply[code], 0)
            self.assertEqual({d["id"] for d in result["dead_letters"]}, mock.dead_alert_ids)
            replay = parity(mock.alerts, mock.incidents, reference, mock.dead_alert_ids)
            self.assertTrue(replay["no_unexpected_missing"])
            self.assertTrue(replay["ranking_matches"])
            self.assertEqual(replay["matched_alerts"], len(mock.alerts))
            self.assertEqual(replay["matched_incidents"], len(reference[2]))
            self.assertEqual(mock.stale_updates, 0)

    def test_checkpoint_restore_and_single_batch_parity(self):
        rows = list(records(12))
        events = [adapt(json.loads(row.line), domain="ait", partition="shaw", ordinal=row.ordinal) for row in rows]
        batch = load_session_pipeline(self.selection, "shaw")
        single = load_session_pipeline(self.selection, "shaw")
        self.assertEqual(list(batch.score_many(events)), [next(single.score_many([alert])) for alert in events])
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            path = root / "alerts.json"
            path.write_bytes(b"".join(row.line for row in rows[:6]))
            config = dict(configuration="G", selection=str(self.selection), alerts=str(path),
                          scratch_dir=str(root / "scratch"), sink_dir=str(root / "sink"), domain="ait",
                          namespace="shaw", batch_size=3)
            with closing(Service(config)) as service:
                for _ in range(2):
                    service.step()
                self.assertEqual(service.sequence, 2)
                self.assertEqual(next(iter(service.pipeline.sessions.active.items.values()))[1].alerts, 6)
            with path.open("ab") as stream:
                stream.write(b"".join(row.line for row in rows[6:]))
            with closing(Service(config)) as restored:
                while restored.step():
                    pass
                result = list(restored.outbox.db.execute("SELECT body FROM outbox WHERE operation='index' ORDER BY rowid"))
                self.assertEqual([json.loads(row[0])["session_anomaly"] for row in result],
                                 [entry.alert["session_anomaly"] for entry in
                                  load_session_pipeline(self.selection, "shaw").score_many(events)])

    def test_priority_key_band_and_rounding_collision(self):
        sample = [(False, 8, 99.0, 1, 5), (True, 12, 5, 1, 4), (False, 9, 0, 1, 3),
                  (False, 8, 98.0, 1, 2), (False, 8, 98.0, 1, 1)]
        by_key = sorted(sample, key=lambda t: (-priority_key(*t[:3]), t[3], t[4]))
        self.assertEqual(by_key, sorted(sample, key=lambda t: g_rank_key(*t)))
        self.assertEqual(priority_key(False, 3, 50.001), priority_key(False, 3, 50.002))
        incidents = {str(i): dict(ai={"priority_key": priority_key(False, 3, value)}, session_anomaly_max=value,
                                  first_seen=f"2022-01-01T00:00:0{i}Z") for i, value in enumerate((50.001, 50.002))}
        self.assertEqual(sort_incidents(incidents), ["1", "0"])
        pipeline = load_session_pipeline(self.selection, "shaw")
        threshold = float(np.quantile([pipeline.scale.continuous_score(v) for v in pipeline.scale.ordered], .99))
        self.assertEqual(pipeline.elevated_threshold, threshold)
        self.assertEqual(priority_band(False, 3, threshold, threshold), "elevated")
        self.assertEqual(priority_band(False, 3, threshold - .01, threshold), "normal")
        self.assertEqual(priority_band(False, 10, threshold, threshold), "high")
        self.assertEqual(priority_band(True, 12, 0, threshold), "critical")

    def test_bad_model_hash_stops_before_tailer_or_deserialization(self):
        selection = assets(self.root / "tampered")
        (selection.parent / "models/session/model.joblib").write_bytes(b"tampered")
        with patch("siem_ml_v2.service.main.AlertTailer") as tailer, patch("joblib.load") as load:
            with self.assertRaisesRegex(ValueError, "model or scale SHA-256"):
                Service(dict(configuration="G", selection=str(selection), alerts="unopened",
                             scratch_dir=str(self.root / "tampered-state")))
            tailer.assert_not_called()
            load.assert_not_called()

    def test_tls_credentials_and_explicit_warning(self):
        secret = "fixture-password"
        with patch.dict(os.environ, dict(WAZUH_INDEXER_URL="https://example.invalid", WAZUH_INDEXER_USER="fixture",
                                        WAZUH_INDEXER_CA="/test/ca.pem", WAZUH_INDEXER_PASSWORD=secret), clear=True):
            with patch("ssl.create_default_context", wraps=ssl.create_default_context) as create:
                create.side_effect = lambda **_opts: ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT)
                writer = g_writer({}, False)
                create.assert_called_once_with(cafile="/test/ca.pem")
                self.assertNotIn(secret, repr(writer))
            with self.assertLogs(level="WARNING") as log:
                g_writer({}, True)
            self.assertIn("--insecure-lab", log.output[0])
            self.assertNotIn(secret, str(log.output))
        with patch.dict(os.environ, {"WAZUH_INDEXER_URL": "http://127.0.0.1:9000"}, clear=True):
            with self.assertRaisesRegex(ValueError, "requires HTTPS"):
                g_writer({}, False)

    def test_incident_retry_idempotent(self):
        with BulkMock((0, 0, 0)) as mock:
            payload = dict(doc={"members": 7, "session_anomaly_max": 33}, doc_as_upsert=True)
            for _ in range(2):
                self.assertEqual(mock.apply("update", "fixture:1", payload), 200)
            self.assertEqual(mock.incidents, {"fixture:1": payload["doc"]})

    def test_dashboard_references_and_mappings(self):
        ml = Path(__file__).resolve().parents[1]
        base = ml / "src/siem_ml_v2/service/templates"
        dashboards = ml / "deploy/dashboards/ai_soc.ndjson"
        objects = [json.loads(line) for line in dashboards.read_text(encoding="utf-8").splitlines()]
        ids = {(obj["type"], obj["id"]) for obj in objects}
        for obj in objects:
            for ref in obj["references"]:
                self.assertIn((ref["type"], ref["id"]), ids)
        mapping = {}
        for name in ("alerts", "incidents"):
            template = json.loads((base / f"wazuh-ai-{name}.json").read_text())
            def fields(properties, prefix=""):
                names = set()
                for field, spec in properties.items():
                    names.add(prefix + field)
                    names.update(fields(spec.get("properties", {}), prefix + field + "."))
                return names
            self.assertEqual(template["template"]["mappings"]["properties"]["ai"]["dynamic"], "strict")
            mapping[template["index_patterns"][0]] = fields(template["template"]["mappings"]["properties"])
        search = next(obj["attributes"] for obj in objects if obj["type"] == "search")
        self.assertTrue(set(search["columns"] + [name for name, _ in search["sort"]]) <= mapping["wazuh-ai-incidents"])
        for obj in objects:
            if obj["type"] == "visualization":
                state = json.loads(obj["attributes"]["visState"])
                spec = json.loads(state["params"]["spec"])
                datasets = spec["data"] if isinstance(spec["data"], list) else [spec["data"]]
                for item in datasets:
                    allowed = mapping[item["url"]["index"]]
                    def check(node):
                        if isinstance(node, dict):
                            for key, value in node.items():
                                if key == "field":
                                    self.assertIn(value, allowed)
                                elif key in ("term", "range"):
                                    self.assertTrue(set(value) <= allowed)
                                else:
                                    check(value)
                        elif isinstance(node, list):
                            for value in node:
                                check(value)
                    check(item["url"]["body"])

    def test_missing_reference_does_not_invent_percentiles(self):
        pipeline = load_session_pipeline(self.selection, "shaw")
        alert = adapt(json.loads(next(records(1)).line), domain="ait", partition="shaw", ordinal=1)
        doc = next(pipeline.score_many([alert])).alert
        self.assertFalse(doc["ai"]["reasons_available"])
        self.assertEqual(doc["ai"]["reasons"], [])
