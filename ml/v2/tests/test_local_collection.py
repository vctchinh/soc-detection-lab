"""Transport fixtures replay actual archived Manager rows from the lab when available."""

import io
from pathlib import Path
import subprocess
import sys
from tempfile import TemporaryDirectory
import unittest

from siem_priority import local_collection as lc

REPO = Path(__file__).resolve().parents[3]
SOURCE_DIR = REPO.parent / "datasets/raw"
SCRIPT = REPO / "ml/v2/src/siem_priority/local_collection.py"
FIXTURE_DOCKER = """
import os, pathlib, sys
root = pathlib.Path(sys.argv[1])
args = sys.argv[2:]
if args[0] == 'inspect':
    if (root / 'offline').exists():
        sys.exit(1)
    print('a' * 64, (root / 'started').read_text().strip())
elif args[:2] == ['exec', 'a' * 64]:
    os.execvp(args[2], args[2:])
else:
    sys.exit(2)
"""
FIXTURE_SSH = """
import pathlib, shlex, subprocess, sys
root = pathlib.Path(sys.argv[1])
args = sys.argv[2:]
if (root / 'offline').exists():
    sys.exit(255)
assert '-T' in args and 'BatchMode=yes' in args and 'StrictHostKeyChecking=yes' in args
process = subprocess.run(shlex.split(args[-1]), input=sys.stdin.buffer.read(), capture_output=True)
sys.stdout.buffer.write(process.stdout)
sys.stderr.buffer.write(process.stderr)
sys.exit(process.returncode)
"""


class CollectionTest(unittest.TestCase):
    def setUp(self):
        keys = list(SOURCE_DIR.glob("R202_*/alerts.json"))
        if not keys:
            self.skipTest("archived Wazuh Manager fixtures are unavailable")
        with keys[0].open("rb") as stream:
            self.records = [next(stream) for _ in range(8)]
        for record in self.records:
            lc.alert(record)
        self.sandbox = TemporaryDirectory()
        self.addCleanup(self.sandbox.cleanup)
        self.root = Path(self.sandbox.name)
        self.manager = self.root / "manager"
        self.manager.mkdir()
        self.alerts = self.manager / "alerts.json"
        self.destination = self.root / "dataset"
        self.directory = self.root / "spool"
        self.docker_shim = self.root / "docker_fixture.py"
        self.docker_shim.write_text(FIXTURE_DOCKER)
        self.ssh_shim = self.root / "ssh_fixture.py"
        self.ssh_shim.write_text(FIXTURE_SSH)
        self.started = self.manager / "started"
        self.started.write_text("2026-11-19T00:00:00Z")
        self.transport = lc.SSHTransport("fixture@localhost", str(SCRIPT), str(self.destination),
                                         (sys.executable, str(self.ssh_shim), str(self.root)))

    def initialize(self, start="beginning"):
        declaration = {"manager_version": "unknown", "agent_version": "unknown", "suricata_version": "unknown",
                       "ruleset_identity": "unknown", "fim_configuration_identity": "unknown",
                       "scenario": "transport fixture of existing evaluation capture", "role": "evaluation",
                       "intended_split": "evaluation", "independence_group": "archived-evaluation-fixture"}
        lc.initialize(self.directory, "fixture", declaration, str(self.alerts), "wazuh-manager", start)

    def source(self):
        return lc.DockerSource("wazuh-manager", str(self.alerts),
                               (sys.executable, str(self.docker_shim), str(self.manager)))

    def poll(self):
        return lc.poll(self.directory, self.source())

    def append(self, payload):
        with self.alerts.open("ab") as stream:
            stream.write(payload)

    def publish(self):
        lc.finalize(self.directory, self.source(), 2, 8 * 1024**2)
        lc.push_pending(self.directory, self.transport)
        path = self.destination / "acquisitions" / "fixture"
        return path, *lc.validate_published(path)[:2]

    def test_partial_line_resume_retries_and_exact_preserved_bytes(self):
        a, b, c = self.records[:3]
        original = a + b + c[:25]
        self.alerts.write_bytes(original)
        self.initialize()
        self.assertEqual(self.poll()["events"], 2)
        first_cursor = lc.status(self.directory)["cursor"]["offset"]
        self.assertEqual(first_cursor, len(a+b))
        self.assertEqual(self.alerts.read_bytes(), original)
        lc.request_stop(self.directory)
        self.assertEqual(self.poll(), {"stopped": True})
        self.append(c[25:] + b)
        lc.request_stop(self.directory, False)
        self.assertEqual(self.poll()["events"], 1)
        self.assertEqual(lc.status(self.directory)["duplicate_count"], 1)
        (self.root / "offline").touch()
        with self.assertRaises(lc.SourceUnavailable):
            lc.push_pending(self.directory, self.transport)
        (self.root / "offline").unlink()
        self.assertEqual(lc.status(self.directory)["pending_chunks"], 2)

        class LostAcknowledgment:
            def __init__(self, transport):
                self.transport = transport

            def send(self, header, payload):
                self.transport.send(header, payload)
                raise lc.SourceUnavailable("acknowledgment lost after receiver commit")

        with self.assertRaises(lc.SourceUnavailable):
            lc.push_pending(self.directory, LostAcknowledgment(self.transport))
        self.assertEqual(lc.status(self.directory)["pending_chunks"], 2)
        self.assertFalse((self.destination / "acquisitions" / "fixture").exists())
        path, meta, stats = self.publish()
        self.assertEqual((path/"alerts.jsonl").read_bytes(), a+b+c)
        self.assertEqual(meta["event_count"], 3)
        self.assertEqual(stats["duplicate_count"], 1)
        self.assertEqual(self.alerts.read_bytes(), original+c[25:]+b)
        self.assertEqual(lc.push_pending(self.directory, self.transport)["sent_chunks"], 0)
        self.assertEqual(lc.status(self.directory)["pending_chunks"], 0)

    def test_end_start_preserves_only_complete_new_lines(self):
        a, b, c = self.records[:3]
        self.alerts.write_bytes(a+b[:19])
        self.initialize("end")
        self.assertEqual(self.poll()["events"], 0)
        self.append(b[19:]+c)
        self.assertEqual(self.poll()["events"], 1)
        path, meta, _ = self.publish()
        self.assertEqual(meta["event_count"], 1)
        self.assertEqual((path/"alerts.jsonl").read_bytes(), c)

    def test_drain_same_inode_after_rotation(self):
        a, b, c = self.records[:3]
        self.alerts.write_bytes(a)
        self.initialize()
        self.assertEqual(self.poll()["events"], 1)
        self.append(b)
        archive = self.manager / "nested rotated"
        archive.mkdir()
        self.alerts.rename(archive / "old.json")
        self.alerts.write_bytes(c)
        self.assertEqual(self.poll()["events"], 1)
        self.assertEqual(self.poll()["events"], 0)
        self.assertEqual(self.poll()["events"], 1)
        path, _, stats = self.publish()
        self.assertEqual((path/"alerts.jsonl").read_bytes(), a+b+c)
        self.assertEqual(stats["gap_count"], 0)
        self.assertIn("readable_rotated_inode_drained", [n["kind"] for n in stats["notices"]])

    def test_container_restart_and_missing_rotation_report_gap(self):
        a, b, c = self.records[:3]
        self.alerts.write_bytes(a)
        self.initialize()
        self.assertEqual(self.poll()["events"], 1)
        (self.manager / "offline").touch()
        self.append(b)
        self.assertFalse(self.poll()["available"])
        old = self.manager / "alerts.old"
        self.alerts.rename(old)
        self.alerts.write_bytes(c)
        old.unlink()
        self.started.write_text("2026-11-19T01:00:00Z")
        (self.manager / "offline").unlink()
        self.assertEqual(self.poll()["events"], 1)
        path, meta, stats = self.publish()
        self.assertEqual((path/"alerts.jsonl").read_bytes(), a+c)
        self.assertEqual(meta["collection_gap_count"], 2)
        reasons = {notice["kind"]: notice for notice in stats["notices"]}
        self.assertIn("container_started_again", reasons)
        self.assertIn("source_unavailable_then_restored", reasons)
        self.assertEqual(reasons["rotated_inode_unavailable"]["after_event_count"], 1)

    def test_second_rotation_drains_the_previously_observed_successor(self):
        a, b, c = self.records[:3]
        self.alerts.write_bytes(a)
        self.initialize()
        self.assertEqual(self.poll()["events"], 1)
        self.alerts.rename(self.manager / "first.json")
        self.alerts.write_bytes(b)
        self.assertEqual(self.poll()["events"], 0)
        self.alerts.rename(self.manager / "second.json")
        self.alerts.write_bytes(c)
        self.assertEqual(self.poll()["events"], 0)
        self.assertEqual(self.poll()["events"], 1)
        self.assertEqual(self.poll()["events"], 0)
        self.assertEqual(self.poll()["events"], 1)
        path, _, stats = self.publish()
        self.assertEqual((path / "alerts.jsonl").read_bytes(), a+b+c)
        self.assertEqual(stats["gap_count"], 0)

    def test_successor_lost_during_drain_marks_gap_before_newest_records(self):
        a, b, c = self.records[:3]
        self.alerts.write_bytes(a)
        self.initialize()
        self.assertEqual(self.poll()["events"], 1)
        self.alerts.rename(self.manager / "first.json")
        self.alerts.write_bytes(b)
        self.assertEqual(self.poll()["events"], 0)
        lost = self.manager / "second.json"
        self.alerts.rename(lost)
        self.alerts.write_bytes(c)
        lost.unlink()
        self.assertEqual(self.poll()["events"], 0)
        self.assertEqual(self.poll()["events"], 1)
        path, _, stats = self.publish()
        self.assertEqual((path / "alerts.jsonl").read_bytes(), a+c)
        self.assertEqual(stats["gap_count"], 1)
        gap = next(item for item in stats["notices"] if item["continuity_reset"])
        self.assertEqual((gap["kind"], gap["after_event_count"]), ("rotated_inode_unavailable", 1))

    def test_same_inode_truncation_invalid_utf8_and_forced_final_tail(self):
        a, b, c = self.records[:3]
        self.alerts.write_bytes(a+b)
        self.initialize()
        self.assertEqual(self.poll()["events"], 2)
        inode = self.alerts.stat().st_ino
        self.alerts.write_bytes(b"\xff\n"+c+b"{")
        self.assertEqual(self.alerts.stat().st_ino, inode)
        self.assertEqual(self.poll()["events"], 1)
        with self.assertRaisesRegex(ValueError, "stays open"):
            lc.finalize(self.directory, self.source(), 0, 8 * 1024**2)
        lc.finalize(self.directory, self.source(), 0, 8 * 1024**2, seal_with_gap=True)
        lc.push_pending(self.directory, self.transport)
        path = self.destination / "acquisitions" / "fixture"
        _, stats, _ = lc.validate_published(path)
        self.assertEqual((path/"alerts.jsonl").read_bytes(), a+b+c)
        self.assertEqual(stats["gap_count"], 3)
        self.assertEqual(stats["invalid_count"], 1)

    def test_intake_rejects_bad_bytes_missing_chunk_and_conflicting_retries(self):
        a, b = self.records[:2]
        self.alerts.write_bytes(a)
        self.initialize()
        self.assertEqual(self.poll()["events"], 1)
        self.append(b)
        self.assertEqual(self.poll()["events"], 1)
        lc.finalize(self.directory, self.source(), 2, 8 * 1024**2)
        with lc.connect(self.directory) as db:
            state = lc.read_state(db)
            final = lc.final_header(db, state)
            chunks = db.execute("SELECT header,payload FROM chunks ORDER BY sequence").fetchall()
        def send(header, payload):
            return lc.receive(self.destination, io.BytesIO(lc.json_bytes(header)+b"\n"+payload))
        one = {"action": "chunk", "definition": state["definition"], "chunk": lc.decode(chunks[0][0])}
        with self.assertRaisesRegex(ValueError, "checksum"):
            send(one, b" " + a[1:])
        with self.assertRaisesRegex(ValueError, "missing or unexpected"):
            send(final, b"")
        send(one, a)
        alternate = one | {"chunk": one["chunk"] | {"sha256": lc.checksum(b), "bytes": len(b),
                                                      "source_to_offset": len(b)}}
        with self.assertRaisesRegex(ValueError, "conflicting retry"):
            send(alternate, b)
        two = {"action": "chunk", "definition": state["definition"], "chunk": lc.decode(chunks[1][0])}
        send(two, b)
        send(final, b"")
        self.assertEqual(send(final, b"")["acquisition_id"], "fixture")
        canonical = self.destination / "acquisitions" / "fixture" / "alerts.jsonl"
        self.assertEqual(canonical.read_bytes(), a+b)
        canonical.write_bytes(b)
        with self.assertRaisesRegex(ValueError, "checksum mismatch"):
            send(final, b"")

    def test_support_analyzer_excludes_existing_evaluation_alerts(self):
        a, b = self.records[:2]
        self.alerts.write_bytes(a+b"\xff\n"+b)
        self.initialize()
        self.assertEqual(self.poll()["events"], 2)
        self.publish()
        report_path = self.root / "support.json"
        result = subprocess.run(
            [sys.executable, "-B", str(REPO/"ml/v2/tools/local_collection_support.py"), "--root",
             str(self.destination), "--output", str(report_path)], check=False, capture_output=True, text=True)
        self.assertEqual(result.returncode, 0, result.stderr)
        report = lc.decode(report_path.read_bytes())
        self.assertEqual(report["total_alerts"], 2)
        summary = report["acquisitions"]["fixture"]
        self.assertEqual(summary["overlap"]["frozen_evaluation_identity"], 2)
        self.assertEqual(summary["history_resets_before_events"], 1)
        self.assertIn("frozen_evaluation_overlap", summary["exclusion_reasons"])
        self.assertFalse(report["eligible_acquisitions"])
        self.assertTrue(all(s["status"] == "BLOCKED" for s in report["reference_strategies"].values()))

    def test_support_history_spans_verified_chunks_without_reset(self):
        source = next(SOURCE_DIR.glob("R102_scan_20261119T030144Z/alerts.json"))
        rows = source.read_bytes().splitlines(keepends=True)
        self.alerts.write_bytes(b"".join(rows[:35]))
        self.initialize()
        self.assertEqual(self.poll()["events"], 35)
        self.append(b"".join(rows[35:]))
        self.assertEqual(self.poll()["events"], 35)
        _, _, stats = self.publish()
        self.assertEqual(len(stats["chunks"]), 2)
        output = self.root / "support-history.json"
        subprocess.run([sys.executable, "-B", str(REPO / "ml/v2/tools/local_collection_support.py"),
                        "--root", str(self.destination), "--output", str(output)], check=True, capture_output=True)
        summary = lc.decode(output.read_bytes())["acquisitions"]["fixture"]
        self.assertGreater(summary["counts"]["history"].get("warm", 0), 0)
        self.assertEqual(summary["history_resets_before_events"], 0)
        self.assertEqual(summary["overlap"]["frozen_evaluation_identity"], 70)


if __name__ == "__main__":
    unittest.main()
