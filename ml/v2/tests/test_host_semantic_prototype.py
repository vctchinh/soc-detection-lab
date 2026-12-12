"""Causal and state-isolation tests with synthetic Manager log fixtures."""

from datetime import datetime, timedelta, timezone
from pathlib import Path
import sys
import unittest
from unittest.mock import patch

sys.path.insert(0, str(Path(__file__).resolve().parents[2] / "experiments/v2_host_semantic"))
import prototype


START = datetime(2026, 12, 1, tzinfo=timezone.utc)
HASH_A, HASH_B = "a" * 64, "b" * 64


def row(second, number, rule, *, agent="001", body="", data=None, decoder="sshd", fim=None):
    alert = {"timestamp": (START + timedelta(seconds=second)).isoformat(), "id": str(number),
             "agent": {"id": agent}, "manager": {"name": "manager"}, "location": "journald",
             "decoder": {"name": decoder}, "full_log": body, "data": data or {},
             "rule": {"id": str(rule), "description": ""}}
    if fim is not None:
        alert["syscheck"] = fim
    return alert


def auth(second, number, *, pid=20, account="alice", peer="192.0.2.1", port=41414,
         state="Accepted", method="publickey", agent="001", data=None):
    return row(second, number, 5715 if state == "Accepted" else 5716, agent=agent, data=data,
               body=f"Dec 1 10:00:00 lab sshd[{pid}]: {state} {method} for {account} from {peer} port {port} ssh2")


def pam(second, number, action="opened", *, pid=20, account="alice", agent="001"):
    return row(second, number, 5501 if action == "opened" else 5502, agent=agent, decoder="pam",
               body=f"Dec 1 10:00:00 lab sshd[{pid}]: pam_unix(sshd:session): session {action} for user {account}(uid=1000)")


def fim(second, number, stage, *, inode=90, path="/lab/probe", digest=HASH_A, **attrs):
    return row(second, number, {"added": 554, "modified": 550, "deleted": 553}[stage], decoder="syscheck",
               fim={"path": path, "event": stage, "inode_after": inode, "sha256_after": digest,
                    "perm_after": "rw-r--r--", "uid_after": "1000", "gid_after": "1000", **attrs})


class SemanticPrototypeTest(unittest.TestCase):
    def test_future_equal_timestamp_accept_does_not_backfill_pam_open(self):
        model = prototype.HostSemanticPrototype()
        first = model.observe(pam(10, 1))
        self.assertEqual(first.ssh_link, "no_prior_anchor")
        self.assertIsNone(first.features["peer_attempt_count_60s"])
        model.observe(auth(10, 2))
        after = model.observe(pam(11, 3, "closed"))
        self.assertEqual(after.ssh_link, "linked")
        self.assertEqual(after.features["ssh_prior_pam_open_seen"], 0)
        self.assertEqual(after.features["ssh_session_age_seconds"], 1)
        self.assertEqual(first.ssh_link, "no_prior_anchor")
        self.assertEqual(model.observe(pam(12, 4)).ssh_link, "no_prior_anchor")

    def test_prior_only_auth_history_count_ratio_and_diversity(self):
        model = prototype.HostSemanticPrototype()
        self.assertEqual(model.observe(auth(0, 1)).features["peer_attempt_count_60s"], 0)
        opened = model.observe(pam(1, 2))
        self.assertEqual(opened.ssh_link, "linked")
        model.observe(auth(3, 3, pid=21, state="Failed", method="password", account="bob", port=51515))
        features = model.observe(auth(4, 4, pid=22, account="alice", port=51516)).features
        self.assertEqual(features["peer_attempt_count_60s"], 2)
        self.assertEqual(features["peer_failure_ratio_60s"], .5)
        self.assertEqual(features["peer_account_diversity_60s"], 2)
        self.assertEqual(features["account_attempt_count_60s"], 1)
        self.assertEqual(features["account_failure_ratio_60s"], 0)
        after = model.observe(auth(64, 5, pid=23, port=51517)).features
        self.assertEqual(after["peer_attempt_count_60s"], 0)
        self.assertIsNone(after["peer_failure_ratio_60s"])
        self.assertEqual(after["peer_attempt_count_300s"], 3)
        self.assertNotIn("alice", str(features))

    def test_session_scope_conflicting_keys_expiry_and_pid_reuse(self):
        model = prototype.HostSemanticPrototype()
        model.observe(auth(0, 1))
        self.assertEqual(model.observe(pam(2, 2, agent="002")).ssh_link, "no_prior_anchor")
        self.assertEqual(model.observe(pam(3, 3, account="eve")).ssh_link, "conflict")
        self.assertEqual(model.observe(pam(301, 4)).ssh_link, "expired")
        model.observe(auth(302, 5, account="bob"))
        self.assertEqual(model.observe(pam(303, 6)).ssh_link, "conflict")
        model.observe(auth(304, 7, state="Failed", account="mallory", port=52345))
        self.assertEqual(model.observe(pam(305, 8, account="bob")).ssh_link, "no_prior_anchor")

    def test_structured_raw_mismatch_blocks_anchor(self):
        model = prototype.HostSemanticPrototype()
        item = model.observe(auth(0, 1, data={"srcip": "192.0.2.8"}))
        self.assertEqual(item.quality["source_ip"], "conflict")
        self.assertIsNone(item.features["peer_attempt_count_60s"])
        self.assertEqual(model.observe(pam(1, 2)).ssh_link, "no_prior_anchor")

    def test_fim_strong_lifecycle_and_deletion_closes_generation(self):
        model = prototype.HostSemanticPrototype()
        start = model.observe(fim(1, 1, "added"))
        self.assertEqual(start.fim_link, "new_generation")
        self.assertEqual(start.features["fim_prior_path_event_count_60s"], 0)
        modify = model.observe(fim(5, 2, "modified", digest=HASH_B, sha256_before=HASH_A))
        self.assertEqual(modify.fim_link, "path_inode")
        self.assertEqual(modify.features["fim_prior_stage"], "create")
        self.assertEqual(modify.features["fim_digest_continues_prev"], 1)
        self.assertEqual(modify.features["fim_sha256_changed"], 1)
        self.assertEqual(modify.features["fim_uid_changed"], 0)
        delete = model.observe(fim(9, 3, "deleted", digest=HASH_B))
        self.assertEqual(delete.fim_link, "path_inode")
        self.assertIsNone(delete.features["fim_sha256_changed"])
        orphan = model.observe(fim(10, 4, "modified"))
        self.assertEqual(orphan.fim_link, "no_prior_live_path")
        self.assertEqual(orphan.features["fim_prior_path_event_count_60s"], 3)
        self.assertIsNone(orphan.features["fim_uid_changed"])

    def test_fim_path_only_or_inode_conflict_is_not_strong_link(self):
        model = prototype.HostSemanticPrototype()
        model.observe(fim(1, 1, "added", inode=None))
        self.assertEqual(model.observe(fim(2, 2, "modified")).fim_link, "path_only")
        result = model.observe(fim(3, 3, "modified", inode=91, inode_before=90))
        self.assertEqual(result.fim_link, "inode_conflict")
        self.assertIsNone(result.features["fim_prior_stage"])
        self.assertIsNone(result.features["fim_digest_continues_prev"])
        self.assertTrue(result.features["fim_inode_changed"])

    def test_delete_ttl_and_conflicting_stage(self):
        model = prototype.HostSemanticPrototype()
        model.observe(fim(0, 1, "added"))
        late_delete = model.observe(fim(prototype.FILE_TTL + 1, 2, "deleted"))
        self.assertEqual(late_delete.fim_link, "no_prior_live_path")
        conflicted = fim(prototype.FILE_TTL + 2, 3, "added")
        conflicted["syscheck"]["event"] = "modified"
        item = model.observe(conflicted)
        self.assertEqual(item.quality["file_stage"], "conflict")
        self.assertIsNone(item.features["fim_stage"])

    def test_late_and_duplicate_do_not_change_session_or_fim_history(self):
        model = prototype.HostSemanticPrototype()
        accepted = auth(10, 1)
        model.observe(accepted)
        self.assertEqual(model.observe(accepted).status, "duplicate")
        late = model.observe(pam(8, 2, "closed"))
        self.assertEqual(late.status, "late")
        self.assertIsNone(late.features["peer_attempt_count_60s"])
        future = model.observe(pam(12, 3, "closed"))
        self.assertEqual(future.ssh_link, "linked")
        self.assertEqual(future.features["peer_attempt_count_60s"], 1)
        model.observe(fim(15, 4, "added"))
        self.assertEqual(model.observe(fim(14, 5, "deleted")).fim_link, "late")
        self.assertEqual(model.observe(fim(18, 6, "modified")).fim_link, "path_inode")

    def test_privilege_success_description_does_not_override_raw_denial(self):
        model = prototype.HostSemanticPrototype()
        item = row(1, 1, 5402, decoder="sudo", data={"srcuser": "alice", "dstuser": "root",
                   "command": "/usr/bin/example"}, body="sudo[2]: alice : a password is required ; COMMAND=/usr/bin/example")
        item["rule"]["description"] = "Successful sudo to ROOT executed."
        result = model.observe(item)
        self.assertEqual(result.features["privilege_action"], "permission_denied")
        self.assertEqual(result.features["privilege_command_present"], 1)
        self.assertEqual(result.quality["privilege_success_description"], "conflict")

    def test_state_caps_and_prefix_invariance(self):
        sequence = [auth(0, 1), pam(0, 2), auth(1, 3, account="bob", pid=21),
                    auth(2, 4, account="eve", pid=22), fim(3, 5, "added")]
        first = [prototype.HostSemanticPrototype().observe(sequence[0])]
        full = prototype.HostSemanticPrototype()
        self.assertEqual(first, [full.observe(sequence[0])])
        self.assertEqual(full.observe(sequence[1]).ssh_link, "linked")
        with patch.object(prototype, "MAX_KEYS", 2), patch.object(prototype, "MAX_EVENTS", 2):
            bounded = prototype.HostSemanticPrototype()
            for data in sequence:
                bounded.observe(data)
            state = bounded.observers["manager/001"]
            self.assertEqual(len(state.accounts), 2)
            self.assertEqual(len(state.sessions), 2)
            self.assertEqual(len(state.peers["192.0.2.1"]), 2)
            self.assertEqual(bounded.stats["peer_event_evictions"], 1)

    def test_metadata_outside_raw_allowlist_does_not_influence_features(self):
        clean = auth(1, 1)
        annotated = clean | {"scenario_id": "future", "grade": 2, "approval": "unknown",
                             "workload_labels": ["deliberate"], "future": {"action": "read_file"}}
        first = prototype.HostSemanticPrototype().observe(clean)
        second = prototype.HostSemanticPrototype().observe(annotated)
        self.assertEqual(first, second)


if __name__ == "__main__":
    unittest.main()
