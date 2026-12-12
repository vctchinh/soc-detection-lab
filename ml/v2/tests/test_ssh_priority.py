from copy import deepcopy
from datetime import datetime, timezone
import json
from pathlib import Path
import tempfile
import unittest
from unittest.mock import patch

from siem_priority.collection import collect, match_source, message_key, read_source
from siem_priority.features import SCHEMAS, History, context
from siem_priority.manifest import Manifest, SCHEMA
from siem_priority.replay import Replay
from siem_priority.ssh import adapt_ssh, source_message
from siem_priority.training import CANDIDATES, readiness

EPOCH = 1760000000


def row(seconds=0, *, identifier="1", user="alex", peer="192.0.2.1", status="Failed", record=None):
    clock = datetime.fromtimestamp(EPOCH + seconds, timezone.utc).isoformat()
    message = record if record is not None else f"{status} password for invalid user {user} from {peer} port 12345 ssh2"
    return {"id": identifier, "timestamp": clock, "location": "/var/log/auth.log",
            "agent": {"id": "001"}, "manager": {"name": "lab"},
            "rule": {"id": "arbitrary", "level": 3}, "data": {"srcip": "198.51.100.1"},
            "full_log": f"{clock} host sshd[10]: {message}"}


def canonical(seconds=0, **kwargs):
    return adapt_ssh(row(seconds, **kwargs), partition="test-fixture", ordinal=1)


class Parser(unittest.TestCase):
    def test_explicit_outcome_and_typed_fields(self):
        ssh = canonical().event
        self.assertEqual((ssh.event_type, ssh.outcome, ssh.method), ("ssh_auth_failure", "failure", "password"))
        self.assertEqual((ssh.account, ssh.peer, ssh.peer_port, ssh.process_id), ("alex", "192.0.2.1", 12345, 10))
        self.assertEqual(canonical(status="Accepted", peer="2001:0db8::2").event.peer, "2001:db8::2")
        self.assertEqual(canonical(status="Partial").event.outcome, "incomplete")

    def test_session_and_weak_sudo_or_pam(self):
        event = canonical(record="pam_unix(sshd:session): session opened for user alex(uid=1000)").event
        self.assertEqual((event.event_type, event.outcome, event.session_action), ("ssh_session", None, "opened"))
        self.assertIsNone(canonical(record="pam_unix(sshd:auth): authentication failure").event.outcome)
        outside = row()
        outside["full_log"] = "Jun 20 22:10:00 host sudo[10]: session opened for user alex"
        self.assertEqual(Replay("case").accept(outside)["triage_route"], "out_of_scope")

    def test_missing_fields_have_semantic_nulls(self):
        item = row(record="")
        item["data"] = {"srcip": [], "dstuser": "bad account", "srcport": -1}
        alert = adapt_ssh(item, partition="test-fixture", ordinal=1)
        self.assertEqual(context(alert)["entity_scope"], "observer")
        self.assertEqual(context(alert)["auth_outcome"], "<missing>")
        self.assertIsNone(alert.event.peer_port)
        item["timestamp"] = "no-clock"
        self.assertEqual(Replay("case").accept(item)["score_status"], "unsupported")

    def test_ipv6_and_syslog_clock_shape(self):
        message = source_message("Nov 19 12:32:28 host sshd-session[23]: Accepted publickey for alex")
        self.assertEqual((message.clock, message.host, message.program), ("Nov 19 12:32:28", "host", "sshd-session"))
        self.assertIsNone(source_message("sudo[10]: invalid module sshd[23]: Accepted"))

    def test_rule_and_identifiers_not_features(self):
        fixture = row()
        event_a = adapt_ssh(fixture, partition="test-fixture", ordinal=1)
        fixture["rule"] = {"id": "other", "level": 14}
        event_b = adapt_ssh(fixture, partition="test-fixture", ordinal=1)
        before = context(event_a)
        self.assertEqual(before, context(event_b))
        self.assertNotIn("alex", str(before))
        self.assertNotIn("192.0.2.1", str(before))
        self.assertEqual(tuple(before), SCHEMAS["context"].columns)


class CausalHistory(unittest.TestCase):
    def test_before_insert_exact_bounds_and_ties(self):
        state = History()
        self.assertEqual(state.observe(canonical())["prior_failures_300s"], 0)
        tie = state.observe(canonical(status="Accepted"))
        self.assertEqual((tie["prior_failures_60s"], tie["prior_successes_60s"], tie["previous_gap_s"]), (1, 0, 0))
        at_60 = state.observe(canonical(60))
        self.assertEqual((at_60["prior_events_60s"], at_60["prior_successes_300s"]), (0, 1))
        at_300 = state.observe(canonical(300))
        self.assertEqual((at_300["prior_events_300s"], at_300["prior_successes_300s"]), (1, 0))
        self.assertEqual(tuple(context(canonical()) | at_300), SCHEMAS["context_history"].columns)

    def test_entity_late_and_bounds(self):
        state = History(max_keys=2, max_events=1)
        state.observe(canonical(10))
        self.assertEqual(state.observe(canonical(11, user="sam"))["has_prior"], 0)
        self.assertEqual(state.observe(canonical(9))["late"], 1)
        self.assertEqual(state.observe(canonical(12))["prior_events_300s"], 1)
        self.assertEqual(state.stats["event_cap_hit"], 1)
        state.observe(canonical(13, peer="192.0.2.5"))
        self.assertEqual(state.stats["key_evicted"], 1)
        state.observe(canonical(400))
        self.assertEqual(state.stats["ttl_evicted"], 2)

    def test_dedup_wrapper_and_preserve_distinct_ids(self):
        engine = Replay("one")
        item = row()
        first = engine.accept(item)
        copy = engine.accept({"_index": "index", "_id": "ref", "_source": deepcopy(item)})
        self.assertEqual((first["score_status"], copy["score_status"]), ("model_unavailable", "duplicate"))
        self.assertEqual(engine.accept(row(identifier="2"))["score_status"], "model_unavailable")
        window = next(iter(engine.history.buckets.values()))[-1]
        self.assertEqual(len(window.events), 2)
        self.assertEqual(Replay("other").accept(item)["score_status"], "model_unavailable")
        self.assertIsNone(first["ai_priority"])
        self.assertIsNone(first["score"])
        self.assertIsNone(first["priority_source"])

    def test_ingest_clock_is_explicit(self):
        engine = Replay("one")
        a = engine.accept(row(20), "2026-12-07T09:00:00+00:00")
        b = engine.accept(row(10, identifier="2"), "2026-12-07T09:00:01+00:00")
        self.assertEqual(a["clock_origin"], "ingest_timestamp")
        self.assertEqual(b["score_status"], "model_unavailable")
        self.assertEqual(engine.history.stats["late"], 0)


class CollectionGate(unittest.TestCase):
    def test_source_join_requires_clock_and_rejects_ambiguous_times(self):
        item = canonical()
        key = message_key(item.event.message)
        with tempfile.TemporaryDirectory() as d:
            path = Path(d) / "auth.txt"
            path.write_text(row()["full_log"] + "\n", encoding="utf-8")
            index = {key: {}}
            read_source(path, "auth", index)
            self.assertEqual(match_source(item, index), ("linked_candidate", [{"source_id": "auth", "line": 1}]))
            index[key][EPOCH + 1] = [{"source_id": "another", "line": 1}]
            self.assertEqual(match_source(item, index)[0], "multiple_source_times")
            self.assertEqual(match_source(canonical(seconds=100), index)[0], "no_source_match")

    def test_gate_uses_groups_and_forbids_test_read(self):
        with tempfile.TemporaryDirectory() as d:
            manifest_file = Path(d) / "manifest.json"
            data = {"schema": SCHEMA, "sources": [{"id": "s", "path": "absent", "sha256": "a" * 64,
                    "kind": "manager_alerts"}], "groups": [{
                        "id": "g", "role": "test", "source_ids": ["s"], "lineage": ["independent"],
                        "independence_verified": True, "prediction_exposure": "unseen", "support_priority": "ROUTINE",
                    }], "cases": []}
            manifest_file.write_text(json.dumps(data), encoding="utf-8")
            manifest = Manifest(manifest_file)
            with self.assertRaisesRegex(ValueError, "test release"):
                manifest.source_path("g", "s")
            self.assertFalse(readiness(manifest)["fit_enabled"])
            data["groups"].append(data["groups"][0] | {"id": "t", "role": "train"})
            manifest_file.write_text(json.dumps(data), encoding="utf-8")
            with self.assertRaisesRegex(ValueError, "lineage"):
                Manifest(manifest_file)

    def test_collection_import_leaves_joined_cases_unlabeled(self):
        with tempfile.TemporaryDirectory() as d:
            root = Path(d)
            raw, snap, output = root / "raw", root / "snap", root / "output"
            raw.mkdir()
            snap.mkdir()
            auth, manager = root / "auth.txt", root / "alerts.json"
            auth.write_text(row()["full_log"] + "\n", encoding="utf-8")
            manager.write_text(json.dumps(row()) + "\n", encoding="utf-8")
            result = collect(raw, snap, [auth], [manager], output)
            self.assertEqual(result["manager_link_candidates"], 1)
            case = next(iter(Manifest(output / "dataset_manifest.json").cases.values()))
            self.assertIsNone(case["priority"])
            self.assertEqual(case["alert_ref"]["line"], 1)
            self.assertEqual(case["auth_refs"][0]["line"], 1)

    def test_candidates_are_constructed_without_fitting(self):
        with patch("sklearn.linear_model.LogisticRegression.fit", side_effect=AssertionError("fit called")), \
                patch("siem_ml.preprocessing.Preprocessor.fit", side_effect=AssertionError("fit called")):
            for candidate in CANDIDATES:
                preprocessor, estimator = candidate.new_unfitted()
                self.assertFalse(hasattr(preprocessor, "fitted_"))
                self.assertFalse(hasattr(estimator, "classes_"))
