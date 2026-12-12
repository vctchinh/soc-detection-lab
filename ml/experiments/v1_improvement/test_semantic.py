"""Checks for semantic projection, causal history and feature ablations."""
from copy import deepcopy
import unittest

import semantic as sem
from siem_ml.features import Contract, FIELDS


def native(body, decoder, data=None, agent="sensor"):
    return {"full_log": body, "decoder": {"name": decoder}, "agent": {"id": agent},
            "rule": {"id": "111", "description": "label-like description", "level": 5}, "data": data or {}}


def values(record, state=None, at=100, source="native"):
    return dict(zip(sem.COLUMNS, sem.project(record, source, at, state or sem.History()), strict=True))


class SemanticsTests(unittest.TestCase):
    def test_http_schema_parity_and_no_user_agent_identity(self):
        record = native('peer - - [time] "GET /docs/Guide.html?key=value HTTP/1.1" 200 125 "-" "custom/1"',
                        "web-accesslog", {"protocol": "GET", "url": "/docs/Guide.html?key=value", "id": "200"})
        eve = {"agent": {"id": "other"}, "data": {"http": {"http_method": "GET", "url": "/docs/Guide.html?key=value",
                                                        "status": 200, "length": 125, "http_user_agent": "unknownB/2"}}}
        a, b = values(record), values(eve, source="suricata_eve")
        for k in sem.STATIC[:10]:
            self.assertEqual(a[k], b[k], k)
        self.assertEqual(a["sem_uri_depth"], 2)
        self.assertEqual(a["sem_http_method"], sem.MAP["sem_http_method"]["get"])
        self.assertEqual(a["sem_user_agent"], sem.MAP["sem_user_agent"]["other"])

    def test_auth_outcomes_and_privilege_context_are_distinct(self):
        ssh = values(native("sshd[42]: Failed password for alice from 192.0.2.1 port 4242 ssh2", "sshd"))
        sudo = values(native("sudo[43]: alice : TTY=pts/1 ; USER=root ; COMMAND=/usr/bin/id", "sudo"))
        close = values(native("sudo[43]: pam_unix(sudo:session): session closed for user root", "sudo"))
        self.assertEqual(ssh["sem_auth_event"], sem.MAP["sem_auth_event"]["failure"])
        self.assertEqual(ssh["sem_priv_event"], 0)
        self.assertEqual(sudo["sem_priv_event"], sem.MAP["sem_priv_event"]["command_record"])
        self.assertEqual(close["sem_priv_event"], sem.MAP["sem_priv_event"]["session_close"])

    def test_history_uses_prefix_and_ignores_late_updates(self):
        state = sem.History()
        failure = native("sshd[42]: Failed password for alice from 192.0.2.1", "sshd")
        success = native("sshd[42]: Accepted publickey for bob from 192.0.2.1", "sshd")
        first = values(failure, state, at=10)
        second = values(success, state, at=12)
        late = values(failure, state, at=11)
        after = values(success, state, at=13)
        other = values(native("", "unknown", agent="different"), state, at=13)
        expired = values(success, state, at=74)
        self.assertEqual(first["sem_history_auth_failures"], 0)
        self.assertEqual(second["sem_history_auth_failures"], 1)
        self.assertEqual(second["sem_history_auth_successes"], 0)
        self.assertEqual(late["sem_history_rows"], -1)
        self.assertEqual(after["sem_history_auth_failures"], 1)
        self.assertEqual(other["sem_history_rows"], 0)
        self.assertEqual(expired["sem_history_rows"], 0)

    def test_labels_and_metadata_cannot_change_semantic_projection(self):
        r = native("test", "other", {"url": "/route", "srcip": "192.0.2.1", "protocol": "GET"})
        altered = deepcopy(r)
        altered.update({"episode_id": "test", "scenario": "test", "annotation_label": "wpscan"})
        altered["rule"].update({"id": "999", "description": "text that includes directly a class answer"})
        self.assertEqual(values(r), values(altered))
        a = Contract("control", "v1", ("source",), {"source": FIELDS["source"][1]})
        d = sem.contract("D", a)
        self.assertFalse(set(sem.IDENTIFIERS + sem.RISK).intersection(d.columns))
        self.assertTrue(set(sem.HISTORY).issubset(d.columns))


if __name__ == "__main__":
    unittest.main()
