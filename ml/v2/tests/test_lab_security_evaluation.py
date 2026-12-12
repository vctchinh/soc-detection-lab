import argparse
from datetime import datetime, timedelta, timezone
import os
from pathlib import Path
import subprocess
import sys
from tempfile import TemporaryDirectory
import unittest
from unittest.mock import patch

TOOLS = Path(__file__).resolve().parents[1] / "tools"
sys.path.insert(0, str(TOOLS))
import lab_security_evaluation as sidecar
import lab_security_evidence as evidence
import lab_workload_runner as runner

ACQ = "mixed-evaluation-sidecar-fixture"
ANCHOR = datetime(2026, 12, 11, 9, tzinfo=timezone.utc)
lc = sidecar.lc


def utc(offset):
    return (ANCHOR + timedelta(seconds=offset)).isoformat()


def run_for(seed):
    profile = lc.decode(runner.PROFILES.read_bytes())["profiles"]["mixed-evaluation"]
    args = argparse.Namespace(profile="mixed-evaluation", minutes=60, interval=26, seed=seed,
                              vm="vanh@192.168.92.143", client_ip="192.168.92.1", dns_server=None,
                              dns_name="ubuntu-victim.lab.test", http_url=None, udp_echo_port=None,
                              allow_sudo=False, auth_policy_check=False, fim_focused=False)
    config = runner.configuration(args, profile)
    return {"acquisition_id": ACQ, "independence_group": ACQ, "configuration": config,
            "configuration_sha256": lc.checksum(lc.json_bytes(config)), "plan": runner.schedule(config)}


def fake_sidecar(run, *records):
    seed = run["configuration"]["seed"]
    header = {"schema": sidecar.SCHEMA, "acquisition_id": ACQ, "seed": seed, "actor": "vanh"}
    start = {"utc": utc(2), "activity": run["plan"]["activities"][0]}
    timeline = [{"record": "plan", "plan": sidecar.work_plan(seed), "approval_reference": "fixture",
                 "utc": utc(4), "runner_anchor_utc": utc(0)}, *records]
    raw = b"".join(lc.json_bytes(entry | header) + b"\n" for entry in timeline)
    return evidence.read_sidecar(raw, run, (ANCHOR, ANCHOR + timedelta(seconds=3610)), start)


def alert(ref, at, full_log, agent="001", **extra):
    return {"id": ref, "timestamp": utc(at), "full_log": full_log, "location": "journald",
            "agent": {"id": agent, "name": "lab"}, "manager": {"name": "wazuh-manager"},
            "rule": {"id": "5715", "level": 3, "groups": ["syslog", "sshd", "authentication_success"]},
            **extra}


class SecuritySidecarTests(unittest.TestCase):
    def test_two_locked_plans_preserve_reserved_windows_and_base_slots(self):
        for seed, count in ((260301, 144), (260302, 139)):
            with self.subTest(seed=seed):
                run = run_for(seed)
                plan = sidecar.validate_run(run, ACQ, seed)
                schedule = run["plan"]
                self.assertEqual(len(schedule["activities"]), count)
                self.assertEqual((schedule["quiet_start_seconds"], schedule["quiet_end_seconds"]), (1400, 1500))
                self.assertEqual(sum(i["kind"] == "fim" for i in schedule["activities"]), 12)
                self.assertEqual(len(plan["scenarios"]), 8)
                self.assertTrue(all(i["offset_seconds"] > 1500 for i in plan["scenarios"]))

    def test_modified_runner_slot_is_rejected(self):
        run = run_for(260301)
        run["plan"]["activities"][0]["offset_seconds"] += 1
        with self.assertRaisesRegex(ValueError, "locked evaluation"):
            sidecar.validate_run(run, ACQ, 260301)

    @unittest.skipIf(not hasattr(os, "geteuid") or (hasattr(os, "geteuid") and os.geteuid() == 0),
                     "unprivileged POSIX DAC fixture")
    def test_mode_control_uses_actual_denial_and_restores_mode(self):
        actual, detail = sidecar.access_fixture(True)
        self.assertEqual(actual, "read_allowed_and_mode_000_read_denied")
        self.assertTrue(detail["protected_read"]["denied"])
        self.assertEqual(detail["allowed"]["read_sha256"], detail["restored_sha256"])
        self.assertFalse(Path(detail["path"]).exists())

    @unittest.skipUnless(hasattr(os, "O_NOFOLLOW"), "POSIX canary fixture")
    def test_canary_hashes_restore_and_exclusive_create(self):
        with TemporaryDirectory() as folder:
            root = Path(folder)
            path = root / "canary"
            path.write_bytes(b"pre-existing")
            with self.assertRaises(FileExistsError):
                sidecar.canary_fixture(root, path.name, True, pause=lambda _: None)
            self.assertEqual(path.read_bytes(), b"pre-existing")
            outcome = sidecar.canary_fixture(root, "new-canary", True, pause=lambda _: None)
            baseline, changed, restored, deleted = outcome["fim_stages"]
            self.assertNotEqual(changed["sha256"], baseline["sha256"])
            self.assertEqual(restored["sha256"], baseline["sha256"])
            self.assertEqual(deleted["purpose"], "cleanup")
            self.assertFalse((root / "new-canary").exists())

    @unittest.skipUnless(hasattr(os, "O_NOFOLLOW"), "POSIX canary fixture")
    def test_interrupted_canary_cleans_up_owned_file(self):
        with TemporaryDirectory() as folder:
            root = Path(folder)
            with self.assertRaises(KeyboardInterrupt):
                sidecar.canary_fixture(root, "canary", False,
                                       pause=lambda _: (_ for _ in ()).throw(KeyboardInterrupt()))
            self.assertFalse((root / "canary").exists())

    def test_rejected_session_disables_all_credential_attempts(self):
        completed = subprocess.CompletedProcess([], 255, b"", b"vanh@lab: Permission denied (publickey).")
        case = next(c for c in sidecar.work_plan(260301)["scenarios"] if c["scenario_id"] == "auth-policy")
        with patch.object(sidecar.subprocess, "run", return_value=completed) as run:
            outcome = sidecar.launch_case(ACQ, case, 260301, ANCHOR)
        cmd = run.call_args.args[0]
        self.assertEqual(outcome["actual_outcome"], "denied_without_credentials")
        self.assertEqual(cmd[-2:], ["vanh@192.168.92.143", "true"])
        self.assertTrue(all(f"{option}=no" in cmd for option in sidecar.NO_CREDENTIALS))

    def test_ubuntu_declines_fixture_outside_scheduled_launch(self):
        with (patch.object(sidecar, "ssh_connection", return_value={}),
              patch.object(sidecar.lc, "now", return_value=utc(1450)),
              patch.object(sidecar, "canary_fixture") as canary):
            with self.assertRaisesRegex(ValueError, "outside the scheduled launch"):
                sidecar.remote_fixture(ACQ, "fim-approved-01", 260301, utc(0))
        canary.assert_not_called()

    def test_evidence_rejects_activity_in_reserved_window_and_marks_missing(self):
        run = run_for(260301)
        case = sidecar.work_plan(260301)["scenarios"][0]
        _, cases = fake_sidecar(run, case | {"record": "start", "utc": utc(case["offset_seconds"])})
        self.assertEqual(cases[0]["execution_status"], "incomplete")
        self.assertEqual(cases[1]["execution_status"], "missing")
        with self.assertRaisesRegex(ValueError, "outside its locked slot"):
            fake_sidecar(run, case | {"record": "start", "utc": utc(1450)})

    def test_watcher_never_dispatches_after_runner_finishes(self):
        seed = 260301
        plan = sidecar.work_plan(seed)
        status = {"last_source_read_utc": utc(32), "stop_requested": True, "finalized_at_utc": None,
                  "unavailable_since_utc": None}
        with TemporaryDirectory() as folder:
            work = Path(folder)
            entry = work / "workloads" / ACQ
            entry.mkdir(parents=True)
            (entry / "run_status.json").touch()
            with (patch.object(sidecar, "first_activity", return_value=(plan, ANCHOR, 0)),
                  patch.object(sidecar.lc, "status", return_value=status),
                  patch.object(sidecar, "launch_case") as launch):
                result = sidecar.watch(work, ACQ, seed, "fixture")
            launch.assert_not_called()
            records = [lc.decode(line) for line in Path(result["evidence"]).read_bytes().splitlines()]
            self.assertEqual([r["record"] for r in records], ["plan", *(["skipped"] * len(plan["scenarios"]))])
            self.assertTrue(all(r["actual_outcome"] == "runner_or_collector_inactive" for r in records[1:]))

    def test_correspondence_excludes_routine_collision_and_requires_scope_and_source(self):
        accepted = "Accepted publickey for vanh from 192.168.92.1 port 49001"
        denial = "Connection closed by authenticating user vanh 192.168.92.1 port 49002 [preauth]"
        auth_case = {"scenario_id": "auth-policy", "family": "host_access", "execution_status": "finished",
                     "actual_outcome": "denied_without_credentials", "started_utc": utc(1603), "finished_utc": utc(1604),
                     "server_journal": {"status": "unique_preauth_session", "entries": [{"pid": 201, "body": denial}]}}
        positive = {"scenario_id": "access-control", "family": "host_access", "execution_status": "finished",
                    "started_utc": utc(1600), "finished_utc": utc(1601),
                    "server_evidence": {"ssh_connection": {"client_port": 49001}}}
        base = {"activities": {1: {"matches": [{"alert_line": 1}]}}}
        docs = [alert("base-collision", 1601, f"sshd[200]: {accepted}"),
                alert("same-prefix-other-pid", 1605, f"sshd[202]: {denial}"),
                alert("other-agent", 1605, f"sshd[201]: {denial}", agent="002"),
                alert("matched", 1605, f"sshd[201]: {denial}")]
        with TemporaryDirectory() as folder:
            source = Path(folder) / "alerts.jsonl"
            source.write_bytes(b"".join(lc.json_bytes(doc) + b"\n" for doc in docs))
            conflicts = evidence.correspond(source, base, [positive, auth_case])
            self.assertTrue(conflicts[0]["also_matched_runner"])
            self.assertEqual(positive["manager_alerts"], [])
            self.assertEqual([m["manager_alert_id"] for m in auth_case["manager_alerts"]], ["matched"])
            auth_case["server_journal"]["status"] = "ambiguous_preauth_sessions"
            evidence.correspond(source, base, [positive, auth_case])
            self.assertEqual(auth_case["manager_alerts"], [])

    def test_fim_modify_and_restore_require_hash_direction(self):
        server = {"fim_stages": [{"operation": "create", "sha256": "a"}, {"operation": "modify",
                   "purpose": "scenario_change", "sha256": "b"}, {"operation": "modify", "purpose": "restore", "sha256": "a"}]}
        self.assertEqual(evidence.purpose_for_fim({"syscheck": {"sha256_before": "a", "sha256_after": "b"}}, "550", server),
                         "scenario_change")
        self.assertEqual(evidence.purpose_for_fim({"syscheck": {"sha256_before": "b", "sha256_after": "a"}}, "550", server),
                         "restore")
        self.assertEqual(evidence.purpose_for_fim({"syscheck": {}}, "550", server), "modify_stage_unresolved")


if __name__ == "__main__":
    unittest.main()
