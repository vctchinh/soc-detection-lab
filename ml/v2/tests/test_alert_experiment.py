"""Contracts, admission and clock behavior for the separate alert experiment."""
from math import log1p
import unittest

from siem_priority.alert_behavior import ALERT_CONTRACTS, AUTH, NETWORK, PRIVILEGE, model_group, project
from siem_priority.alert_shadow import ExperimentalObservation
from siem_priority.behavior import vector

HYBRID = {"anomaly_weight": 0.7, "severity_weight": 0.3, "max_wazuh_level": 16}


def network(clock="2022-01-01T00:05:01Z", proto="TCP"):
    return {"id": "alert", "timestamp": "2022-01-01T00:05:02Z",
            "agent": {"id": "001", "ip": "192.0.2.1"}, "rule": {"id": "646", "level": 8},
            "location": "/var/log/suricata/eve.json", "data": {
                "event_type": "alert", "timestamp": clock, "src_ip": "192.0.2.2", "dest_ip": "192.0.2.3",
                "src_port": "4455", "dest_port": "443", "proto": proto,
                "alert": {"signature_id": "5", "action": "allowed"}, "flow_id": "9007199254740993",
                "app_proto": "ssl", "direction": "toserver", "flow": {
                    "pkts_toserver": "8", "pkts_toclient": "5", "bytes_toserver": "1000", "bytes_toclient": "2000",
                    "start": "2022-01-01T00:05:00Z"}}}


class FakeScorer:
    version = "experimental-test"
    candidate = "context"

    def score(self, values):
        return 0.37, 0.60


def registry(candidate=None):
    scorer = FakeScorer()
    if candidate:
        scorer.candidate = candidate
    return {NETWORK: (scorer, {"scope": "experimental-wazuh-shadow", "reference_sha256": "spec",
                              "fit_testbed": "first", "calibration_testbed": "second",
                              "calibration_semantics": "reference percentile", "supported_groups": ["tcp"]}, "bundle")}


class AlertExperimentTest(unittest.TestCase):
    def test_project_flow_at_alert_time_and_use_source_clock(self):
        record = network()
        _, family, event = project(record)
        self.assertEqual(family, "network_suricata")
        self.assertEqual(event.route, NETWORK)
        self.assertEqual(event.context["alert_pkts_toserver"], log1p(8))
        self.assertEqual(event.context["alert_flow_age"], log1p(1))
        self.assertFalse(any(key.startswith(("app_proto_", "direction_")) for key in event.context))
        source = record["data"]
        self.assertIsNone(project(source)[2])
        altered = record | {"rule": {"level": 10, "id": "999"}, "data": source | {
            "alert": {"signature_id": "777", "action": "allowed"}, "direction": "to_client", "app_proto": "http"}}
        self.assertEqual(event.context, project(altered)[2].context)
        future = record | {"data": source | {"flow": source["flow"] | {"start": "2022-01-01T00:06:00Z"}}}
        self.assertEqual(project(future)[2].context["alert_flow_age_invalid"], 1)
        obs = ExperimentalObservation("sample", HYBRID, registry())
        row = obs.process(record)
        self.assertEqual(row["manager_epoch_s"] - row["feature_clock_epoch_s"], 1)
        self.assertAlmostEqual(row["hybrid_priority_score"], 57.0)
        self.assertEqual(row["scoring_provenance"]["bundle_sha256"], "bundle")

    def test_outside_calibration_support_and_missing_history(self):
        first = ExperimentalObservation("sample", HYBRID, registry())
        unsupported = first.process(network(proto="ICMP"))
        self.assertEqual(unsupported["reason"], "group_outside_fit_calibration_support")
        self.assertEqual(unsupported["wazuh_level"], 8)
        self.assertIsNone(unsupported["hybrid_priority_score"])
        obs = ExperimentalObservation("sample", HYBRID, registry("context_history"))
        cold = obs.process(network(clock="2022-01-01T00:00:00Z"))
        self.assertIsNone(cold["normalized_anomaly_score"])
        warm = obs.process(network())
        self.assertEqual(warm["score_status"], "scored")
        self.assertEqual(obs.process(network())["score_status"], "duplicate")

    def test_native_routes_capture_semantics_and_causal_windows(self):
        root = {"id": "native1", "timestamp": "2022-01-01T00:00:00Z", "agent": {"id": "001"},
                "rule": {"level": 4}, "location": "/var/log/auth.log"}
        fail = root | {"full_log": "Jan 1 00:00:00 h sshd[1]: Failed password for user from 192.0.2.2 port 4321"}
        good = fail | {"id": "native2", "timestamp": "2022-01-01T00:01:00Z",
                       "full_log": "Jan 1 00:01:00 h sshd[1]: Accepted password for user from 192.0.2.2 port 4321"}
        obs = ExperimentalObservation("sample", HYBRID)
        _, event, first, _, group = obs.features(fail)
        self.assertEqual((event.route, group), (AUTH, "failure"))
        self.assertEqual(first["prior_failure_300s"], 0.0)
        _, event, second, _, group = obs.features(good)
        self.assertEqual((model_group(event), group), ("success", "success"))
        self.assertEqual(second["prior_failure_300s"], log1p(1))
        self.assertEqual(second["prior_failure_ratio_300s"], 1)
        self.assertEqual(len(vector(second, AUTH, "context_history")), len(ALERT_CONTRACTS[AUTH]["context_history"]))
        sudo = root | {"full_log": "sudo[2]: session opened for user root by user(uid=0)"}
        self.assertEqual(project(sudo)[2].route, PRIVILEGE)
