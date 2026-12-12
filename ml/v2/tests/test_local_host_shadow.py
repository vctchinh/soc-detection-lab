"""Offline integration tests for source continuity and the shipped frozen shadow bundle."""

from dataclasses import replace
from datetime import datetime, timedelta, timezone
import json
from pathlib import Path
import subprocess
import sys
from tempfile import TemporaryDirectory
import unittest
from unittest.mock import patch

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "tools"))
import local_host_shadow as sh
import local_host_shadow_smoke as smoke

BASE = datetime(2026, 12, 1, tzinfo=timezone.utc)


def record(seconds, number, *, level=3, agent="001", kind="auth"):
    row = {"timestamp": (BASE + timedelta(seconds=seconds)).isoformat(), "id": str(number),
           "agent": {"id": agent}, "manager": {"name": "wazuh-manager"}, "location": "journald",
           "rule": {"id": "5715", "level": level}, "decoder": {"name": "sshd"},
           "full_log": "Dec 1 10:00:00 lab sshd[20]: Accepted publickey for alice from 192.0.2.1 port 41414"}
    if kind == "pam":
        row["rule"]["id"] = "5501"
        row["full_log"] = "Dec 1 10:00:00 lab sshd[20]: pam_unix(sshd:session): session opened for user alice"
    if kind == "fim":
        row["syscheck"] = {"path": "/lab/shadow.txt", "event": "added", "inode_after": 9}
        row["rule"]["id"] = "554"
    return sh.lc.json_bytes(row) + b"\n"


class LocalHostShadowTest(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.config = sh.read(sh.CONFIG)
        cls.model, cls.policy = sh.load_bundle(cls.config, True)

    def setUp(self):
        self.temp = self.enterContext(TemporaryDirectory())
        self.root = Path(self.temp)
        self.capture = self.root / "manager" / "alerts.jsonl"
        self.capture.parent.mkdir()
        self.work = self.root / "shadow"
        self.source = sh.FileSource(self.capture)
        self.binding = {"source": str(self.capture), "start": "beginning"}
        self.processor = self.new_processor()

    def new_processor(self):
        return sh.Processor(self.config, self.model, self.policy)

    def poll(self, processor=None, source=None, *, cap=2**20):
        return sh.consume(source or self.source, self.work, self.binding, processor or self.processor, 16 * 1024, cap)

    def rows(self):
        state = sh.inspect(self.work)
        return [json.loads(line) for line in (self.work / "rank-input.jsonl").read_bytes()[:state["committed_bytes"]].splitlines()]

    def test_waits_for_append_at_eof_protects_high_severity_and_retains_duplicate(self):
        alert = record(300, 2, level=14)
        self.capture.write_bytes(record(0, 1) + alert[:40])
        self.binding["start"] = "end"
        self.assertEqual(self.poll()["consumed"], 0)
        next_record = record(301, 3, level=14)
        with self.capture.open("ab") as stream:
            stream.write(alert[40:] + next_record + next_record + b"{invalid}\n")
        self.assertEqual(self.poll(self.new_processor())["consumed"], 3)
        rows = self.rows()
        self.assertEqual([row["score_status"] for row in rows], ["history_incomplete", "duplicate", "invalid"])
        self.assertIsNone(rows[0]["hybrid_priority_score"])
        queue = sh.inspect(self.work, 10)["experimental_hybrid_queue"]
        self.assertEqual(len(queue), 3)
        self.assertEqual(queue[0]["queue_lane"], "wazuh_high_severity")
        self.assertEqual(queue[0]["wazuh_level"], 14)

    def test_restart_retains_shared_and_semantic_state_and_recovers_uncommitted_output(self):
        self.capture.write_bytes(record(0, 1) + record(301, 2))
        self.poll()
        with (self.work / "rank-input.jsonl").open("ab") as stream:
            stream.write(b"crash before checkpoint\n")
        with self.capture.open("ab") as stream:
            stream.write(record(302, 3, kind="pam"))
        self.poll(self.new_processor())
        a, b, c = self.rows()
        self.assertEqual([r["arrival_seq"] for r in self.rows()], [1, 2, 3])
        self.assertEqual(b["score_status"], "scored")
        self.assertEqual(c["score_status"], "scored")
        self.assertEqual(c["semantic_context"]["ssh_link"], "linked")
        self.assertEqual(c["semantic_context"]["audit_observability"]["ssh_session_action_outcome"], None)
        self.assertAlmostEqual(c["hybrid_priority_score"], 100 * (.7 * c["normalized_anomaly_score"] + .3 * 3 / 16))

    def test_live_partial_line_and_no_network_scoring(self):
        network = json.loads(record(301, 3))
        network.update(location="/var/log/suricata/eve.json", data={
            "event_type": "alert", "proto": "ICMP", "src_ip": "192.0.2.1", "dest_ip": "192.0.2.2",
            "alert": {"signature_id": 100101, "action": "allowed"}, "icmp_type": 8, "icmp_code": 0,
        })
        encoded = sh.lc.json_bytes(network) + b"\n"
        self.capture.write_bytes(record(0, 1) + record(300, 2) + encoded[:60])
        self.assertEqual(self.poll()["consumed"], 2)
        self.assertEqual(self.poll(self.new_processor())["consumed"], 0)
        with self.capture.open("ab") as stream:
            stream.write(encoded[60:] + record(302, 4, agent="002"))
        self.assertEqual(self.poll(self.new_processor())["consumed"], 2)
        self.assertIsNone(self.rows()[2]["raw_anomaly_score"])
        self.assertEqual(self.rows()[2]["reason"], "network_local_not_admitted")
        self.assertEqual(self.rows()[3]["reason"], "outside_frozen_observer")

    def test_rename_rotation_drains_old_inode_without_reset_when_continuous(self):
        self.capture.write_bytes(record(0, 1))
        self.poll()
        previous = self.capture.with_name("alerts.old")
        self.capture.rename(previous)
        with previous.open("ab") as stream:
            stream.write(record(301, 2))
        self.capture.write_bytes(record(302, 3))
        self.assertEqual(self.poll()["consumed"], 1)
        self.assertEqual(self.poll()["consumed"], 0)
        self.assertEqual(self.poll()["consumed"], 1)
        self.assertEqual([row["wazuh_alert_id"] for row in self.rows()], ["1", "2", "3"])
        self.assertEqual(self.rows()[-1]["history_epoch"], 0)

    def test_lost_or_truncated_cursor_fails_without_advancing(self):
        self.capture.write_bytes(record(0, 1))
        self.poll()
        saved = (self.work / "checkpoint.json").read_bytes()
        self.capture.write_bytes(b"")
        with self.assertRaisesRegex(ValueError, "anchor changed"):
            self.poll()
        self.assertEqual((self.work / "checkpoint.json").read_bytes(), saved)
        self.capture.rename(self.root / "out-of-source-directory")
        self.capture.write_bytes(record(301, 2))
        with self.assertRaisesRegex(ValueError, "inode unavailable"):
            self.poll()
        self.assertEqual((self.work / "checkpoint.json").read_bytes(), saved)

    def test_manager_restart_resets_both_histories_on_same_inode(self):
        class Origin:
            origin = "first"

            def __init__(self, file_source):
                self.source = file_source

            def read(self, *args):
                return replace(self.source.read(*args), origin=self.origin)

        source = Origin(self.source)
        self.capture.write_bytes(record(0, 1) + record(301, 2))
        self.poll(source=source)
        self.assertEqual(self.rows()[-1]["score_status"], "scored")
        source.origin = "second"
        with self.capture.open("ab") as stream:
            stream.write(record(302, 3, kind="pam"))
        self.poll(self.new_processor(), source)
        row = self.rows()[-1]
        self.assertEqual(row["history_epoch"], 1)
        self.assertEqual(row["score_status"], "history_incomplete")
        self.assertEqual(row["semantic_context"]["ssh_link"], "no_prior_anchor")

    def test_output_cap_fails_and_batch_is_replayed_without_loss(self):
        self.capture.write_bytes(record(0, 1) + record(301, 2))
        with self.assertRaisesRegex(ValueError, "cap reached"):
            self.poll(cap=200)
        self.assertEqual(sh.inspect(self.work)["rows"], 0)
        self.assertEqual(self.poll(self.new_processor())["consumed"], 2)
        self.assertEqual([r["arrival_seq"] for r in self.rows()], [1, 2])

    def test_bundle_requires_trust_and_checksums(self):
        with self.assertRaisesRegex(ValueError, "trust-model"):
            sh.load_bundle(self.config, False)
        with self.assertRaisesRegex(ValueError, "Checksum mismatch"):
            sh.load_bundle(self.config | {"inventory_sha256": "0" * 64}, True)

    def test_docker_read_protocol_offline_and_origin_race(self):
        self.capture.write_bytes(record(0, 1))
        source = sh.ShadowDockerSource("offline-test", str(self.capture))
        identity = "b" * 64
        inspectors = iter(["first", "first", "first", "second"])

        def docker_boundary(command):
            if command[0] == "inspect":
                return f"{identity} {next(inspectors)}\n".encode()
            self.assertEqual(command[:2], ["exec", identity])
            return subprocess.run(command[2:], check=True, capture_output=True).stdout

        with patch.object(source, "call", side_effect=docker_boundary):
            self.assertEqual(self.poll(source=source)["consumed"], 1)
            saved = (self.work / "checkpoint.json").read_bytes()
            with self.assertRaisesRegex(sh.lc.SourceUnavailable, "restarted during the read"):
                self.poll(source=source)
            self.assertEqual((self.work / "checkpoint.json").read_bytes(), saved)

    def test_smoke_fixture_restores_scope_and_only_removes_its_canary(self):
        root = self.root / "fixtures"
        root.mkdir()
        sentinel = root / "existing"
        sentinel.write_text("preserve")
        observed = smoke.file_fixture(root, pause=lambda _: None)
        create, modified, metadata, delete = observed["stages"]
        self.assertNotEqual(create["sha256"], modified["sha256"])
        self.assertEqual(modified["sha256"], metadata["sha256"])
        self.assertEqual(metadata["mode"], "0400")
        self.assertEqual([p.name for p in root.iterdir()], ["existing"])
        self.assertEqual(delete["inode"], create["inode"])


if __name__ == "__main__":
    unittest.main()
