"""General Native feature, registry, ranking and checkpoint regression tests."""
from datetime import datetime, timedelta, timezone
import json
from math import log1p
from pathlib import Path
from tempfile import TemporaryDirectory
import unittest

from siem_priority import shadow
from siem_priority.alert_behavior import CLOCKS, NETWORK, project
from siem_priority.alert_shadow import EXPERIMENT, UNIFIED, ExperimentalObservation, UnifiedRegistry, load_registry
from siem_priority.behavior import columns, vector
from siem_priority.collection import digest, write_json
from siem_priority.domain_forest import load_scorer, save_model
from siem_priority.forest import percentile
from siem_priority.if_cli import DEFAULT_CONFIG
from siem_priority.native_behavior import CONTRACT_VERSION, NATIVE, NATIVE_CLOCK, contract_document, native_projection
from siem_priority.reference import read_config

from test_alert_experiment import network

CONFIG = read_config(DEFAULT_CONFIG)
HYBRID = CONFIG["hybrid"]


def alert(seconds=0, action="Accepted", host="alice", account="user", **fields):
    clock = datetime(2022, 1, 1, tzinfo=timezone.utc) + timedelta(seconds=seconds)
    return {"id": f"native-{seconds}", "timestamp": clock.isoformat(), "agent": {"ip": "192.0.2.7"},
            "rule": {"id": "x", "level": 5}, "location": "/var/log/auth.log",
            "full_log": f"{host} sshd[88]: {action} password for {account} from 192.0.2.5 port 50000"} | fields


def wrapper(record):
    payload = dict(record)
    payload["@timestamp"] = payload.pop("timestamp")
    return {"_source": payload, "_index": "ads", "_id": "synthetic-fixture"}


def features(obs, row):
    observed, event, values, history, group = obs.features(row)
    return observed, event, values, history, group


def make_bundle(path, route, value, metadata, candidate="context"):
    # Numeric fixtures exercise estimator and serialization mechanics only.
    exemplar = vector(value, route, candidate)
    fitting = [exemplar[:1] + [float(i % 5)] + exemplar[2:] for i in range(45)]
    calibration = [exemplar[:1] + [i / 5] + exemplar[2:] for i in range(21)]
    save_model(path, route, candidate, CONFIG, fitting, calibration, metadata)
    return digest(path / "sha256.json")


def make_registry(output, host_candidate="context"):
    baseline = output / "baseline"
    native = output / "unified"
    base_meta = {"scope": "experimental-wazuh-shadow", "observation_semantics": "wazuh-alert-only",
                 "fit_testbed": "fit", "calibration_testbed": "calibration",
                 "calibration_semantics": "fixture reference percentile", "reference_sha256": "network-fixture"}
    net_path = baseline / NETWORK / "context"
    net_meta = base_meta | {"clock_policy": CLOCKS[NETWORK], "supported_groups": ["tcp"]}
    net_digest = make_bundle(net_path, NETWORK, project(network())[2].context, net_meta)
    write_json(baseline / "registry.json", {"schema": EXPERIMENT, "reference_sha256": "network-fixture",
                                          "trained": {NETWORK: {"context": net_digest}}})
    native.mkdir()
    write_json(native / "native_training_support.json", {"status": "fixture"})
    write_json(native / "native_feature_contract.json", contract_document())
    ref_sha = digest(native / "native_training_support.json")
    contract_sha = digest(native / "native_feature_contract.json")
    _, _, value, _, _ = features(ExperimentalObservation("fixture", HYBRID, general_native=True), alert())
    host_meta = base_meta | {"clock_policy": NATIVE_CLOCK, "native_contract": CONTRACT_VERSION, "contract_sha256": contract_sha,
                            "supported_groups": ["ssh/success", "ssh/failure"], "reference_sha256": ref_sha,
                            "reference_ranges": [[0, 6]] * len(columns(NATIVE, host_candidate))}
    host_path = native / NATIVE / host_candidate
    host_digest = make_bundle(host_path, NATIVE, value, host_meta, host_candidate)
    doc = {"schema": UNIFIED, "network": {"registry": "../baseline/registry.json", "sha256": digest(baseline / "registry.json")},
           "host": {"selected": host_candidate, "bundles": {host_candidate: {"sha256": host_digest, "calibration_admitted": True}},
                    "reference_sha256": ref_sha, "contract_sha256": contract_sha}}
    write_json(native / "registry.json", doc)
    return baseline, native, host_path


class GeneralNativeTest(unittest.TestCase):
    def test_context_parity_and_identifier_exclusion(self):
        success = alert()
        fail = alert(1, "Failed")
        _, (family, subtype, passed, _) = native_projection(success)
        _, (_, failed_subtype, failed, _) = native_projection(fail)
        self.assertEqual((family, subtype, failed_subtype), ("ssh", "success", "failure"))
        self.assertEqual((passed.context["outcome_success"], failed.context["outcome_failure"]), (1, 1))
        altered = alert(50, host="changed-host", account="somebody", agent={"ip": "198.51.100.20"},
                        id="changed", rule={"id": 1234, "level": 16}, simulation="external", attack=True)
        altered["full_log"] = altered["full_log"].replace("192.0.2.5", "2001:db8::4")
        ads = native_projection(wrapper(altered))[1][2]
        self.assertEqual(vector(passed.context, NATIVE, "context"), vector(ads.context, NATIVE, "context"))
        self.assertEqual(ads.clock_origin, "ads.@timestamp")

    def test_non_ssh_access_applicability_and_out_of_scope(self):
        command = alert(full_log="sudo[2]: operator : USER=root ; COMMAND=/usr/bin/id")
        _, (family, kind, event, _) = native_projection(command)
        self.assertEqual((family, kind), ("privileged", "privileged_action"))
        self.assertEqual((event.context["privileged"], event.context["privileged_command"]), (1, 1))
        self.assertEqual(event.context["auth_method_not_applicable"], 1)
        self.assertEqual(event.context["peer_not_applicable"], 1)
        pam = alert(full_log="systemd: pam_unix(systemd-user:session): session opened for user routine")
        self.assertEqual(native_projection(pam)[1][:2], ("host_session", "session_opened"))
        local_failure = alert(full_log="login: pam_unix(login:auth): authentication failure; rhost=invalid-peer")
        family, kind, local, _ = native_projection(local_failure)[1]
        self.assertEqual((family, kind), ("host_authentication", "failure"))
        self.assertEqual((local.context["peer_invalid"], local.context["account_missing"]), (1, 1))
        invalid_peer = alert()
        invalid_peer["full_log"] = invalid_peer["full_log"].replace("192.0.2.5", "invalid-peer")
        self.assertEqual(native_projection(invalid_peer)[1][2].context["peer_invalid"], 1)
        self.assertEqual(native_projection(alert(syscheck={"event": "modified"}))[1][0], "file_integrity")
        self.assertIsNone(native_projection(network()))
        mail = alert(full_log="auth: pam_unix(dovecot:auth): authentication failure")
        self.assertEqual(native_projection(mail)[1][0], "mail_host_alert")
        self.assertIsNone(native_projection(mail)[1][2])

    def test_causal_history_windows_and_missing_observer(self):
        obs = ExperimentalObservation("fixture", HYBRID, general_native=True)
        for record, status in ((alert(), "history_incomplete"), (alert(241, "Failed"), "history_incomplete"),
                               (alert(299, full_log="sudo[2]: operator : USER=root ; COMMAND=id"), "history_incomplete")):
            self.assertEqual(features(obs, record)[3], status)
        _, _, values, status, group = features(obs, alert(300, "Failed"))
        self.assertEqual((status, group), ("warm", "ssh/failure"))
        self.assertEqual(values["prior_host_events_60s"], log1p(2))
        self.assertEqual(values["prior_same_subtype_300s"], log1p(1))
        self.assertEqual(values["prior_auth_failure_ratio_300s"], 1)
        self.assertEqual(values["prior_privileged_events_60s"], log1p(1))
        self.assertEqual(values["prior_account_diversity_300s"], log1p(2))
        self.assertEqual(values["gap_seconds"], log1p(1))
        self.assertEqual(features(obs, alert(300, "Failed"))[3], "duplicate")
        self.assertEqual(features(obs, alert(42))[3], "late")
        self.assertEqual(features(obs, alert(301))[3], "history_incomplete")
        _, _, missing, status, _ = features(obs, alert(401, agent={}))
        self.assertEqual(status, "missing_entity")
        self.assertEqual(tuple(missing), columns(NATIVE, "context"))
        self.assertEqual(features(obs, alert(402, timestamp="invalid"))[0]["reason"], "missing_or_invalid_native_clock")

    def test_loaded_models_determinism_network_regression_ecdf_and_integrity(self):
        with TemporaryDirectory() as directory:
            baseline, native, host_path = make_registry(Path(directory))
            combined = load_registry(native, "context", HYBRID, trust=True)
            frozen = load_registry(baseline, "context", HYBRID, trust=True)
            self.assertIsInstance(combined, UnifiedRegistry)
            self.assertEqual(set(combined), {NATIVE, NETWORK})
            old = ExperimentalObservation("fixture", HYBRID, frozen).process(network())
            obs = ExperimentalObservation("fixture", HYBRID, combined)
            for second in range(80):  # Host scope churn must not displace Network state.
                obs.process(alert(second, agent={"id": str(second)}))
            new = obs.process(network())
            for key in ("raw_anomaly_score", "normalized_anomaly_score", "hybrid_priority_score", "scoring_provenance"):
                self.assertEqual(old[key], new[key])
            event = native_projection(alert())[1][2]
            model = combined[NATIVE][0]
            reloaded, _ = load_scorer(host_path, trust=True)
            self.assertEqual(model.score(event.context), reloaded.score(event.context))
            self.assertEqual(model.score(event.context), model.score(event.context))
            self.assertEqual(percentile((0.4, 0.4, 0.8, 0.9), 0.4), 0.25)
            self.assertEqual(percentile((0.4, 0.4, 0.8, 0.9), 0.95), 1.0)
            row = ExperimentalObservation("fixture", HYBRID, combined).process(alert(agent={}))
            self.assertEqual(row["score_status"], "scored")
            self.assertEqual(row["hybrid_priority_score"], 100 * (0.7 * row["normalized_anomaly_score"] + 0.3 * 5 / 16))
            bad = ExperimentalObservation("fixture", HYBRID, combined).process(alert(full_log="unrecognized", rule={"level": 13}))
            self.assertEqual(bad["severity_score"], 13 / 16)
            self.assertIsNone(bad["normalized_anomaly_score"])
            with self.assertRaisesRegex(ValueError, "trusted"):
                load_registry(native, "context", HYBRID)
            contract = native / "native_feature_contract.json"
            contract.write_text("{}")
            with self.assertRaisesRegex(ValueError, "contract checksum"):
                load_registry(native, "context", HYBRID, trust=True)

    def test_warm_host_checkpoint_resume_queue_and_unsupported(self):
        with TemporaryDirectory() as directory:
            output = Path(directory)
            _, native, _ = make_registry(output, "context_history")
            combined = load_registry(native, "context", HYBRID, trust=True)
            source = output / "fixture.jsonl"
            work = output / "work"
            unknown = alert(600, full_log="unrecognized", rule={"level": 13})
            rows = [alert(), network(), alert(299, "Failed"), alert(300), unknown, alert(601, full_log="unknown")]
            payload = [json.dumps(row).encode() + b"\n" for row in rows]
            source.write_bytes(b"".join(payload[:3]) + payload[3][:3])

            def poll():
                obs = ExperimentalObservation("fixture", HYBRID, combined)
                return shadow.poll(source, work, "fixture", None, CONFIG,
                                   processor=obs, bundle_fingerprint="fixture", limit=16)

            self.assertEqual(poll()["consumed"], 3)
            self.assertEqual(poll()["consumed"], 0)
            with source.open("ab") as stream:
                stream.write(payload[3][3:] + b"".join(payload[4:]))
            self.assertEqual(poll()["consumed"], 3)
            self.assertEqual(poll()["consumed"], 0)
            journal = work / "rank-input.jsonl"
            scored = [json.loads(line) for line in journal.read_text().splitlines()]
            self.assertEqual(scored[0]["reason"], "native_history_incomplete")
            self.assertEqual(scored[3]["score_status"], "scored")
            self.assertEqual(scored[3]["history_status"], "warm")
            self.assertIsNone(scored[4]["hybrid_priority_score"])
            self.assertEqual(scored[4]["alert_provenance"]["alert_ref"], unknown["id"])
            queue = shadow.queue(journal, "hybrid_priority_score", len(rows))
            self.assertEqual(len(queue), len(rows))
            self.assertEqual(queue[0]["queue_lane"], "wazuh_high_severity")
            self.assertEqual(queue[-1]["queue_lane"], "wazuh_severity_fallback")
            source.write_bytes(payload[0])
            with self.assertRaisesRegex(ValueError, "truncated or changed"):
                poll()


if __name__ == "__main__":
    unittest.main()
