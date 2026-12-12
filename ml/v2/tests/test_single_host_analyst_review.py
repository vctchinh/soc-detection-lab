"""Fictional packet fixtures for the score-blind review workflow."""

from collections import Counter
from contextlib import redirect_stdout
import csv
import hashlib
import io
import json
from pathlib import Path
import sys
from tempfile import TemporaryDirectory
import unittest
from unittest.mock import patch

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "tools"))

import single_host_analyst_review as cli
import single_host_review_session as session


AT = "2026-12-01T10:00:00+00:00"


def record(number, full_log="", file_path=None):
    row = {"timestamp": AT, "id": str(number), "rule": {"id": str(5000 + number), "description": f"fixture {number}"},
           "full_log": full_log}
    if file_path:
        row["syscheck"] = {"path": file_path, "sha256_after": "original-fixture-hash"}
    return row


def write(path, value):
    path.write_text(json.dumps(value) + "\n", encoding="utf-8")


class AnalystReviewTest(unittest.TestCase):
    def setUp(self):
        temp = self.enterContext(TemporaryDirectory())
        self.root = Path(temp)
        self.packet = self.root / "evidence"
        self.packet.mkdir()
        self.state = self.root / "progress.json"
        self.co = {"evaluation_sha256": "fictional-cohort", "alerts": {}}
        self.file_path = "/fixture/reused.txt"
        self.add_acquisition("run-a", [
            record(1, "Dec 1 10:00:00 fixture sshd[101]: Accepted publickey from 192.0.2.2 port 1234"),
            record(2, "Dec 1 10:00:00 fixture sshd[101]: session closed"),
            record(3, file_path=self.file_path), record(4, file_path=self.file_path),
            record(5, "Dec 1 10:00:00 fixture sshd[333]: Fixture rejected"),
            record(6), record(7),
        ], [[1, 2, 3], [4]], scenarios=[{"scenario_id": "fixture-policy", "manager_alerts": [],
                                         "server_evidence": {"fim_stages": [{"purpose": "restore"}]}}])
        self.add_acquisition("run-b", [record(1, "Dec 1 10:00:00 fixture sshd[101]: Other run")], [])
        del self.co["alerts"]["run-a-7"]  # A surrounding Manager alert that is outside the cohort.
        write(self.packet / "review-cohort.json", self.co)
        write(self.packet / "ssh-preauth-corroboration.json", {"matches": [
            {"acquisition": "run-a", "scenario_id": "fixture-policy", "line": 5, "alert_id": "run-a-5"}]})
        sums = [f"{hashlib.sha256(file.read_bytes()).hexdigest()}  {file.relative_to(self.packet)}"
                for file in sorted(self.packet.rglob("*")) if file.is_file()]
        (self.packet / "SHA256SUMS").write_text("\n".join(sums) + "\n", encoding="utf-8")

    def add_acquisition(self, acquisition, rows, assignments, scenarios=()):
        folder = self.packet / acquisition
        folder.mkdir()
        for index, row in enumerate(rows, 1):
            family = "file_integrity" if "syscheck" in row else "host_access"
            self.co["alerts"][f"{acquisition}-{index}"] = {"acq": acquisition, "line": index, "family": family}
        (folder / "alerts.jsonl").write_text(
            "".join(json.dumps(row) + "\n" for row in rows), encoding="utf-8")
        (folder / "ssh-journal.txt").write_text(
            f"{AT} fixture sshd[101]: Accepted publickey from 192.0.2.2 port 1234\n"
            f"{AT} fixture sshd[102]: Disconnected from 192.0.2.2 port 1234\n", encoding="utf-8")
        (folder / "LAB-FIXTURE.txt").write_text("Scope: fixture-only activity\n", encoding="utf-8")
        write(folder / "security-correspondence.json",
              {"approval_reference": f"/fixture/{acquisition}/LAB-FIXTURE.txt", "scenario_evidence": scenarios})
        activities, timeline = {}, []
        for number, lines in enumerate(assignments, 1):
            activity = {"id": number, "kind": "fim", "variant": "fixture"}
            activities[str(number)] = {"activity": activity, "matches": [
                {"alert_line": line, "method": ("fim_path_rule_and_window" if rows[line - 1].get("syscheck")
                                               else "ssh_lifecycle_pid_window")} for line in lines]}
            timeline.append({"activity": activity, "outcome": {"fim_stages": [{"operation": "delete"}]}})
        write(folder / "correspondence.json", {"activities": activities})
        (folder / "activity.jsonl").write_text(
            "".join(json.dumps(row) + "\n" for row in timeline), encoding="utf-8")

    def test_groups_overlap_but_queue_covers_every_cohort_alert_once(self):
        packet = session.ReviewPacket(self.packet, self.co)
        self.assertEqual(Counter(packet.order), Counter(self.co["alerts"].keys()))
        stats = packet.statistics({})
        self.assertEqual(stats["by_group_kind"], {"scenario": 1, "fim": 2, "ssh": 3, "workload": 2, "unlinked": 1})
        self.assertEqual(stats["primary_alerts"], {"scenario": 1, "fim": 2, "ssh": 3, "workload": 0, "unlinked": 1})
        self.assertEqual(packet.cases["run-a-5"]["primary"], ("scenario", "run-a", "fixture-policy"))
        self.assertEqual(packet.cases["run-a-6"]["primary"], ("unlinked", "run-a", "6"))
        self.assertEqual(stats["manager_alerts_without_formal_links"], 4)
        unmatched = stats["manager_alerts_without_workload_or_scenario_links"]
        self.assertIn(None, [item["cohort_alert_id"] for item in unmatched])
        self.assertNotIn("run-a-5", [item["cohort_alert_id"] for item in unmatched])
        self.assertEqual(stats["pending"], len(self.co["alerts"]))

    def test_context_has_journal_file_lifecycle_and_lab_approval(self):
        packet = session.ReviewPacket(self.packet, self.co)
        out = io.StringIO()
        with redirect_stdout(out):
            packet.context("run-a-1")
            packet.context("run-a-5")
        rendered = out.getvalue()
        for expected in ("Scope: fixture-only activity", "ssh-journal.txt", "sshd[102]", "delete",
                         "restore", "supplemental_manager_journal_match", "alerts.jsonl"):
            self.assertIn(expected, rendered)

    def test_review_saves_individual_confirmation_and_resumes_deferred_alerts(self):
        packet = session.ReviewPacket(self.packet, self.co)
        inputs = ["d", "2", "fixture reason", "fixture-ref", "no", "d", "1", "verified reason", "alerts.jsonl:1",
                  "yes", "defer", "missing context", "q"]
        with patch("builtins.input", side_effect=inputs), redirect_stdout(io.StringIO()):
            session.review(packet, self.state, self.co, "fixture-reviewer")
        state = session.read_state(self.state, self.co)
        self.assertEqual(state["cursor"], packet.order[2])
        self.assertEqual(set(state["labels"]), {packet.order[0]})
        self.assertEqual(state["labels"][packet.order[0]], {"grade": 1, "reviewer": "fixture-reviewer",
                          "evidence": "Lý do: verified reason\nEvidence: alerts.jsonl:1"})
        self.assertEqual(state["deferred"], {packet.order[1]: "missing context"})
        with patch("builtins.input", side_effect=["status", "q"]), redirect_stdout(io.StringIO()) as resumed:
            session.review(packet, self.state, self.co, "other-reviewer")
        self.assertIn("Đã chốt 1/7", resumed.getvalue())
        self.assertNotIn("grade 2", resumed.getvalue())
        self.assertEqual(session.load(self.state), state)

    def test_eof_saves_cursor_and_lock_rejects_concurrent_edit(self):
        packet = session.ReviewPacket(self.packet, self.co)
        with patch("builtins.input", side_effect=["n", EOFError()]), redirect_stdout(io.StringIO()):
            session.review(packet, self.state, self.co, "fixture-reviewer")
        self.assertEqual(session.read_state(self.state, self.co)["cursor"], packet.order[1])
        with session.state_lock(self.state), self.assertRaisesRegex(ValueError, "phiên khác"):
            with session.state_lock(self.state):
                self.fail("Allowed concurrent writer")

    def test_complete_single_decision_per_id_and_read_only_final(self):
        out = self.root / "locked.json"
        labels = {key: {"grade": index % 3, "reviewer": "fixture-reviewer", "evidence": "fixture reference"}
                  for index, key in enumerate(self.co["alerts"])}
        with self.assertRaisesRegex(ValueError, "chưa chốt"):
            session.finish(self.co, {}, out, "fixture rubric")
        self.assertFalse(out.exists())
        session.finish(self.co, labels, out, "fixture rubric")
        locked = session.load(out)
        self.assertEqual(locked["labels"], labels)
        self.assertEqual(out.stat().st_mode & 0o777, 0o400)
        self.assertEqual(session.grade_support(self.co, locked)["all"]["total"], 7)
        with self.assertRaises(FileExistsError):
            session.finish(self.co, labels, out, "replacement rubric")
        self.assertEqual(session.load(out), locked)
        with self.assertRaises(ValueError):
            session.grade_support(self.co, locked | {"evaluation_sha256": "wrong"})

    def test_csv_finalization_keeps_protocol_and_rejects_duplicates(self):
        sheet = self.root / "review.csv"
        out = self.root / "locked.json"
        rows = [{"alert_id": key, "acquisition": entry["acq"], "alert_line": entry["line"], "family": entry["family"],
                 "grade": "0", "reviewer": "fixture-reviewer", "evidence": "fixture evidence"}
                for key, entry in self.co["alerts"].items()]
        with sheet.open("w", encoding="utf-8-sig", newline="") as stream:
            writer = csv.DictWriter(stream, cli.FIELDS)
            writer.writeheader()
            writer.writerows(rows + rows[:1])
        with self.assertRaisesRegex(ValueError, "duplicate"):
            cli.finalize(self.co, sheet, out, "fixture rubric")
        self.assertFalse(out.exists())
        with sheet.open("w", encoding="utf-8-sig", newline="") as stream:
            writer = csv.DictWriter(stream, cli.FIELDS)
            writer.writeheader()
            writer.writerows(rows)
        cli.finalize(self.co, sheet, out, "fixture rubric")
        self.assertEqual(session.grade_support(self.co, session.load(out))["all"]["nonrelevant"], 7)

    def test_packet_tampering_and_duplicate_json_are_rejected(self):
        session.check_packet(self.packet)
        (self.packet / "run-a" / "LAB-FIXTURE.txt").write_text("Changed\n", encoding="utf-8")
        with self.assertRaisesRegex(ValueError, "Checksum"):
            session.check_packet(self.packet)
        self.state.write_text('{"labels":{"duplicate":1,"duplicate":2}}', encoding="utf-8")
        with self.assertRaisesRegex(ValueError, "bị lặp"):
            session.load(self.state)


if __name__ == "__main__":
    unittest.main()
