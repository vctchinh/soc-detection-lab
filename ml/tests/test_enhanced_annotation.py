import unittest

from siem_ml.alerts import History, adapt
from siem_ml.enhanced import EnhancedReplay, RULE_FIELDS, SOURCE_FIELDS, contract, project


def event(body, at="2026-12-09T10:00:01Z"):
    return {"timestamp": at, "id": at, "location": "journald", "agent": {"id": "001"},
            "rule": {"id": "7", "level": 8}, "decoder": {"name": "sshd"}, "full_log": body}


def features(raw, state):
    schema = contract("semantic_ablation")
    canonical = adapt(raw, domain="local", partition="run", ordinal=1)
    return dict(zip(schema.columns, project(raw, canonical, state, schema.columns), strict=True))


class EnhancedAnnotationTest(unittest.TestCase):
    def test_semantics_do_not_require_source_identifiers_and_history_is_causal(self):
        schema = contract("semantic_ablation")
        self.assertFalse(set(schema.columns).intersection((*RULE_FIELDS, *SOURCE_FIELDS)))
        history = History()
        first = features(event("host sshd[12]: Failed password for sample"), history)
        second = features(event("other sshd[15]: Accepted publickey for another", "2026-12-09T10:00:02Z"), history)
        self.assertEqual(first["auth_event"], "ssh_failure")
        self.assertEqual(second["auth_event"], "ssh_success")
        self.assertEqual((first["prior_60s"], second["prior_60s"]), (0, 1))
        self.assertFalse(any("sample" in str(v) or "another" in str(v) for v in (first, second)))

    def test_denied_sudo_is_distinct_from_an_observed_root_command(self):
        denied = features(event("sudo[6]: user : a password is required ; USER=root ; COMMAND=/usr/bin/id"), History())
        executed = features(event("sudo[7]: user : USER=root ; COMMAND=/usr/bin/id"), History())
        self.assertEqual(denied["privilege_event"], "sudo_denied")
        self.assertEqual(executed["privilege_event"], "sudo_root_command")

    def test_unsupported_and_search_hit_fail_closed_without_touching_input(self):
        meta = {"model_version": "test", "history": {"keys": 4, "per_key": 20}}
        runner = EnhancedReplay((None, None, contract("full"), meta), "test")
        raw = event("sample")
        raw["location"] = ""
        outputs = runner.predict([{"_source": []}, raw])
        self.assertEqual([r["score_status"] for r in outputs], ["unsupported", "unsupported"])
        self.assertEqual(outputs[1]["wazuh_severity"], 8)
        self.assertFalse(outputs[1]["accepted"])
        self.assertEqual(raw["rule"]["level"], 8)
