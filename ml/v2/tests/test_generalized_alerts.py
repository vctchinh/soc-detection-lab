"""Ground-truth-free tests for generalized feature parity and Manager shadow routing."""
from datetime import datetime, timedelta, timezone
import json
from math import log1p
from pathlib import Path
from tempfile import TemporaryDirectory
import unittest

from siem_priority import shadow
from siem_priority.alert_behavior import NETWORK as FROZEN_TCP
from siem_priority.alert_shadow import load_registry
from siem_priority.behavior import vector
from siem_priority.collection import digest, write_json
from siem_priority.domain_forest import save_model
from siem_priority.generalized import (CLOCK, CONTRACT, HOST, NETWORK, SHADOW_SCHEMA, SharedHistory,
                                       contract_document, project_alert)
from siem_priority.generalized_shadow import GeneralizedObservation
from test_alert_experiment import network
from test_general_native import CONFIG, HYBRID, alert, make_registry, wrapper


def clock(seconds):
    return (datetime(2022, 1, 1, tzinfo=timezone.utc) + timedelta(seconds=seconds)).isoformat()


def web(seconds=0):
    return alert(seconds, decoder={"name": "web-accesslog"}, full_log="HTTP access",
                 data={"protocol": "GET", "id": "404", "srcip": "192.0.2.2"},
                 rule={"id": "31200", "level": 5, "groups": ["web", "accesslog"]})


def net(seconds=0, proto="TCP"):
    record = network(clock=clock(seconds), proto=proto)
    record["timestamp"] = clock(seconds)
    record["agent"] = web()["agent"]
    record["id"] = f"network-{seconds}"
    return record


class GeneralizedFeatureTests(unittest.TestCase):
    def test_same_context_from_ads_and_manager_excludes_identifiers_and_level(self):
        manager = web()
        first = project_alert(manager)
        ads = wrapper(manager | {"rule": {"id": "999999", "level": 16, "groups": ["web", "accesslog"]},
                                 "agent": {"id": "another"}, "data": manager["data"] | {"srcip": "203.0.113.1"}})
        second = project_alert(ads)
        self.assertEqual((first.group, second.group), ("web_service", "web_service"))
        self.assertEqual(vector(first.event.context, HOST, "context"), vector(second.event.context, HOST, "context"))
        self.assertEqual(first.event.context["http_status_family_4xx"], 1)
        self.assertNotEqual(first.event.kind, second.event.kind)

    def test_general_host_families_can_project_without_typed_auth(self):
        records = (
            (web(), "web_service"), (alert(decoder={"name": "sshd"},
                                            full_log="sshd[55]: Connection closed [preauth]"), "host_access"),
            (alert(decoder={"name": "dovecot"}, full_log="mail session"), "mail_service"),
            (alert(decoder={"name": "kernel"}, full_log="host message"), "system_security"),
            (alert(syscheck={"event": "modified"}, full_log="integrity alert"), "file_integrity"),
            (alert(decoder={"name": "dpkg-decoder"}, full_log="package update"), "system_activity"),
        )
        for record, group in records:
            projected = project_alert(record)
            self.assertEqual(projected.group, group)
            self.assertEqual(projected.event.route, HOST)
            self.assertIsInstance(vector(projected.event.context, HOST, "context"), list)

    def test_icmp_not_applicable_and_network_raw_rejected(self):
        wrapped = net(5, "ICMP")
        for key in ("src_port", "dest_port"):
            del wrapped["data"][key]
        result = project_alert(wrapped)
        self.assertEqual((result.group, result.event.route), ("icmp", NETWORK))
        for key in ("src_port", "dest_port", "bytes_toserver", "pkts_toclient"):
            self.assertEqual(result.event.context[key + "_not_applicable"], 1)
        self.assertIsNone(project_alert(wrapped["data"]).event)
        self.assertIsNone(project_alert(wrapped | {"location": "/var/log/suricata/fast.log"}).event)

    def test_shared_history_causal_deduplicates_and_resets_between_acquisitions(self):
        shared = SharedHistory()
        self.assertEqual(shared.features(project_alert(web()))[1], "history_incomplete")
        self.assertEqual(shared.features(project_alert(web()))[1], "duplicate")
        _, quality = shared.features(project_alert(web(251)))
        self.assertEqual(quality, "history_incomplete")
        at = project_alert(net(301))
        values, quality = shared.features(at)
        self.assertEqual(quality, "warm")
        self.assertEqual(values["prior_agent_count_60s"], log1p(1))
        self.assertEqual(values["prior_entity_count_60s"], log1p(1))
        self.assertEqual(values["prior_same_rule_60s"], 0)
        self.assertEqual(shared.features(project_alert(web(29)))[1], "late")
        self.assertEqual(shared.features(project_alert(net(302)))[1], "history_incomplete")
        fresh_values, fresh_status = SharedHistory().features(at)
        self.assertEqual(fresh_status, "history_incomplete")
        self.assertEqual(fresh_values["prior_agent_count_60s"], 0)


class GeneralizedShadowTests(unittest.TestCase):
    def test_checksummed_registry_history_only_route_and_resume(self):
        with TemporaryDirectory() as directory:
            root = Path(directory)
            baseline, _, _ = make_registry(root)
            gen = root / "generalized"
            gen.mkdir()
            write_json(gen / "feature_contracts.json", contract_document())
            for file in ("dataset_manifest.json", "training_support.json"):
                write_json(gen / file, {"fixture": True})
            contract_sha = digest(gen / "feature_contracts.json")
            dataset_sha = digest(gen / "dataset_manifest.json")
            columns = vector(SharedHistory().features(project_alert(web()))[0], HOST, "history")
            rows = [[float(i)] + columns[1:] for i in range(16)]
            path = gen / "models" / HOST / "history"
            save_model(path, HOST, "history", CONFIG, rows[:10], rows[10:], {
                "strategy": "fixture", "scope": "experimental-wazuh-generalized-shadow",
                "observation_semantics": "wazuh-alert-only", "clock_policy": CLOCK,
                "contract": CONTRACT, "contract_sha256": contract_sha, "reference_sha256": dataset_sha,
                "supported_groups": ["web_service"], "reference_ranges": [[0, 16]] * len(columns),
                "calibration_semantics": "fixture",
            })
            write_json(gen / "registry.json", {
                "schema": SHADOW_SCHEMA, "contract_sha256": contract_sha, "dataset_sha256": dataset_sha,
                "support_sha256": digest(gen / "training_support.json"),
                "frozen_tcp": {"registry": "../baseline/registry.json", "sha256": digest(baseline / "registry.json")},
                "selected": {HOST: "history"}, "models": {HOST: {"history": {
                    "sha256": digest(path / "sha256.json"), "ecdf_admitted": True, "shadow_groups": ["web_service"],
                }}},
            })
            registry = load_registry(gen, "context", HYBRID, trust=True)
            source = root / "mixed.jsonl"
            critical = alert(302, rule={"id": "other", "level": 13})
            records = [web(), net(250), web(301), critical]
            source.write_text("".join(json.dumps(row) + "\n" for row in records))
            work = root / "state"
            for expected in (2, 2, 0):
                obs = GeneralizedObservation("fixture", HYBRID, registry)
                observed = shadow.poll(source, work, "fixture", None, CONFIG, limit=2, processor=obs,
                                       bundle_fingerprint=registry.binding())
                self.assertEqual(observed["consumed"], expected)
            journal = work / "rank-input.jsonl"
            rows = [json.loads(line) for line in journal.read_text().splitlines()]
            self.assertEqual(rows[0]["reason"], "generalized_history_history_incomplete")
            self.assertEqual(rows[1]["route"], FROZEN_TCP)
            self.assertEqual(rows[2]["route"], HOST)
            self.assertEqual(rows[2]["score_status"], "scored")
            self.assertEqual(rows[2]["hybrid_priority_score"], 100 * (0.7 * rows[2]["normalized_anomaly_score"] + 0.3 * 5 / 16))
            self.assertIsNone(rows[3]["normalized_anomaly_score"])
            queue = shadow.queue(journal, "hybrid_priority_score", 4)
            self.assertEqual(len(queue), 4)
            self.assertEqual(queue[0]["queue_lane"], "wazuh_high_severity")
            self.assertEqual(queue[0]["wazuh_level"], 13)
            (gen / "training_support.json").write_text("{}")
            with self.assertRaisesRegex(ValueError, "training_support.json checksum"):
                load_registry(gen, "context", HYBRID, trust=True)


if __name__ == "__main__":
    unittest.main()
