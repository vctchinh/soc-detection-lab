"""Workload tests use real lab Manager rows and subprocess intake in temporary roots."""

from argparse import Namespace
from pathlib import Path
import json
import sys
from tempfile import TemporaryDirectory
import unittest
from unittest.mock import patch

from siem_priority import local_collection as lc
import test_local_collection as collector_fixture

REPO = Path(__file__).resolve().parents[3]
sys.path.insert(0, str(REPO / "ml/v2/tools"))
import lab_workload_evidence as evidence
import lab_workload_runner as runner
import lab_workload_ubuntu as ubuntu

PROFILES = json.loads(runner.PROFILES.read_text())["profiles"]
DATASET = REPO.parent / "datasets/local-adaptation"
SMOKE = DATASET / "acquisitions/smoke-test-20261209-143002"
FROZEN = REPO / "ml/outputs/base-ai-v2/generalized-20261209/frozen_input_manifest.json"


def arguments(profile="pilot", seed=41, **overrides):
    args = dict(profile=profile, seed=seed, minutes=12, interval=19,
                vm="vanh@192.168.92.143", client_ip="192.168.92.1", http_url=None,
                dns_server=None, dns_name="ubuntu-victim.lab.test", udp_echo_port=None,
                allow_sudo=False, auth_policy_check=False, acquisition="fixture-workload",
                independence_group=None, fim_config_sha256=None, repo=str(REPO), dataset=str(DATASET))
    return Namespace(**(args | overrides))


class WorkloadTest(unittest.TestCase):
    def test_fim_focused_preserves_host_fit_role_and_avoids_prelude_cycles(self):
        args = arguments("host-fit", seed=260102, minutes=70, fim_focused=True)
        config = runner.configuration(args, PROFILES["host-fit"])
        plan = runner.schedule(config)
        self.assertEqual(plan, runner.schedule(config))
        self.assertEqual((config["profile"], config["split"], config["role"]),
                         ("host-fit", "fit", "routine-reference-candidate"))
        actions = plan["activities"]
        fim = [item for item in actions if item["kind"] == "fim"]
        self.assertEqual((len(actions), len(fim)), (49, 42))
        self.assertEqual({item["variant"] for item in fim}, set(ubuntu.FIM_VARIANTS))
        self.assertTrue(all(item["offset_seconds"] >= 383 for item in fim))
        self.assertGreaterEqual(min(b["offset_seconds"] - a["offset_seconds"] for a,b in zip(actions,actions[1:])), 18)
        self.assertTrue(all(not plan["quiet_start_seconds"] - 18 <= item["offset_seconds"] < plan["quiet_end_seconds"]
                            for item in actions))
        with self.assertRaises(ValueError):
            runner.configuration(arguments("host-calibration", minutes=55, fim_focused=True), PROFILES["host-calibration"])

    def test_fim_focused_calibration_preserves_role_and_fits_the_window(self):
        profile = "host-calibration"
        for seed in (260201, 260202):
            for minutes, cycles in ((30, 20), (45, 30)):
                with self.subTest(seed=seed, minutes=minutes):
                    args = arguments(profile, minutes=minutes, seed=seed, fim_focused=True)
                    config = runner.configuration(args, PROFILES[profile])
                    plan = runner.schedule(config)
                    actions = plan["activities"]
                    self.assertEqual((config["profile"], config["split"], config["role"]),
                                     (profile, "calibration", "routine-reference-candidate"))
                    self.assertEqual(config["workload_variant"], "fim-focused-calibration-1")
                    self.assertEqual(len(actions), cycles + 7)
                    self.assertEqual(sum(item["kind"] == "fim" and item["phase"] == "workload"
                                         for item in actions), cycles)
                    offsets = [item["offset_seconds"] for item in actions]
                    self.assertTrue(all(b - a >= 18 for a, b in zip(offsets, offsets[1:])))
                    self.assertTrue(all(not plan["quiet_start_seconds"] - 18 <= at < plan["quiet_end_seconds"]
                                        for at in offsets))
                    self.assertLessEqual(offsets[-1] + 18, minutes * 60)
                    self.assertNotEqual(plan, runner.schedule(config | {"seed": seed + 1}))
        with self.assertRaises(ValueError):
            args = arguments(profile, minutes=45, fim_focused=True, allow_sudo=True)
            runner.configuration(args, PROFILES[profile])

    def test_fim_focus_variants_use_real_file_operations_and_cleanup(self):
        with TemporaryDirectory() as tmp, patch.object(ubuntu, "FIM", Path(tmp)), patch.object(ubuntu, "sleep"):
            for i, (variant, pattern) in enumerate(ubuntu.FIM_VARIANTS.items(), 1):
                result = ubuntu.run_activity(variant, "fixture-fim-focus", i, 5)
                self.assertEqual(Path(result["path"]).suffix, "." + pattern[0])
                self.assertEqual([stage["operation"] for stage in result["fim_stages"]], ["create", "modify", "delete"])
                self.assertFalse(Path(result["path"]).exists())

    def test_reproducibility_quiet_period_prelude_and_distinct_profiles(self):
        plans = {}
        for profile, spec in PROFILES.items():
            config = runner.configuration(arguments(profile), spec)
            plan = runner.schedule(config)
            self.assertEqual(plan, runner.schedule(config))
            self.assertNotEqual(plan, runner.schedule(config | {"seed": 216}))
            self.assertTrue(any(row["phase"] == "prelude" for row in plan["activities"]))
            self.assertTrue(any(row["phase"] == "workload" for row in plan["activities"]))
            self.assertFalse(any(plan["quiet_start_seconds"] <= row["offset_seconds"] < plan["quiet_end_seconds"]
                                 for row in plan["activities"]))
            self.assertEqual(config["prelude_seconds"], 300)
            plans[profile] = plan
        self.assertEqual(PROFILES["pilot"]["split"], "unassigned")
        self.assertEqual(PROFILES["mixed-evaluation"]["role"], "evaluation")
        self.assertEqual(len({repr(item) for item in plans.values()}), len(plans))

    def test_bounded_private_endpoints_and_one_optional_auth_policy_check(self):
        for override in ({"vm": "vanh@8.8.8.8"}, {"http_url": "http://192.168.92.4"},
                         {"dns_server": "192.168.93.1"}, {"minutes": 5}, {"interval": 2}):
            with self.subTest(override=override), self.assertRaises(ValueError):
                runner.configuration(arguments(**override), PROFILES["pilot"])
        cfg = runner.configuration(arguments(minutes=240, interval=7, auth_policy_check=True), PROFILES["pilot"])
        actions = runner.schedule(cfg)["activities"]
        self.assertLessEqual(len(actions), 2000)
        self.assertEqual(sum(row["kind"] == "auth-policy" for row in actions), 1)
        self.assertLessEqual(sum(row["kind"] == "fim" for row in actions), 12)

    def test_fim_only_removes_own_created_file_even_on_interruption(self):
        with TemporaryDirectory() as tmp:
            target = Path(tmp) / "activity.txt"
            with patch.object(ubuntu, "sleep", side_effect=KeyboardInterrupt):
                with self.assertRaises(KeyboardInterrupt):
                    ubuntu.fim_cycle(target, 3)
            self.assertFalse(target.exists())
            target.write_text("previous evidence")
            with self.assertRaises(FileExistsError):
                ubuntu.fim_cycle(target, 3)
            self.assertEqual(target.read_text(), "previous evidence")
            target.unlink()
            with patch.object(ubuntu, "sleep"):
                stages = ubuntu.fim_cycle(target, 3)
            self.assertEqual([stage["operation"] for stage in stages], ["create", "modify", "delete"])

    def test_timeline_recovers_observed_start_and_rejects_forged_order(self):
        config = runner.configuration(arguments(), PROFILES["pilot"])
        plan = runner.schedule(config)
        run = {"acquisition_id": "fixture", "plan": plan}
        event = {"schema": runner.SCHEMA, "acquisition_id": "fixture", "utc": lc.now(),
                 "activity": plan["activities"][0], "record": "start"}
        self.assertEqual(evidence.timeline_rows(run, json.dumps(event) + "\n"), [[event, None]])
        with self.assertRaises(ValueError):
            evidence.timeline_rows(run, json.dumps(event | {"activity": plan["activities"][1]}) + "\n")

    def test_correspondence_links_lab_fim_rules_from_actual_smoke_alerts(self):
        if not SMOKE.is_dir():
            self.skipTest("local smoke acquisition unavailable")
        metadata, _, _ = lc.validate_published(SMOKE)
        alertfile = SMOKE / "alerts.jsonl"
        alerts = [lc.alert(line) for line in alertfile.read_bytes().splitlines(keepends=True)]
        path = alerts[0][0]["syscheck"]["path"]
        stages = [{"operation": evidence.FIM_RULES[str(alert["rule"]["id"])], "utc": at.isoformat()}
                  for alert, at in alerts]
        pair = [{"activity": {"id": 1, "kind": "fim"}, "utc": metadata["start_utc"]},
                {"utc": metadata["end_utc"], "outcome": {"status": "ok", "path": path, "fim_stages": stages}}]
        metrics = evidence.correlate(alertfile, [pair], "192.168.92.1", "vanh")
        self.assertEqual(metrics["linked_alerts"], 3)
        pair[1]["outcome"]["path"] = path + ".different"
        self.assertEqual(evidence.correlate(alertfile, [pair], "192.168.92.1", "vanh")["linked_alerts"], 0)

    def test_orchestration_publication_recovery_and_frozen_overlap(self):
        captures = json.loads(FROZEN.read_text())["local"]["evaluation_captures"]
        source_file = Path(next(iter(captures.values()))["path"])
        if not source_file.is_file():
            self.skipTest("actual archived Manager fixture unavailable")
        with source_file.open("rb") as stream:
            archive = stream.readline()
        with TemporaryDirectory() as temp:
            base = Path(temp)
            src = base / "alerts.json"
            src.touch()
            args = arguments(dataset=str(base / "datasets"), work=base / "work")
            config = runner.configuration(args, PROFILES["pilot"])
            started = base / "started"
            started.write_text("2026-11-19T00:00:00Z")
            docker = base / "docker.py"
            docker.write_text(collector_fixture.FIXTURE_DOCKER)
            ssh = base / "ssh.py"
            ssh.write_text(collector_fixture.FIXTURE_SSH)
            root = Path(args.dataset)
            source = lc.DockerSource("wazuh-manager", str(src), (sys.executable, str(docker), temp))
            transport = lc.SSHTransport("fixture@localhost", str(collector_fixture.SCRIPT), str(root),
                                        (sys.executable, str(ssh), temp))
            lab_facts = {"agent_version": "fixture", "suricata_version": "fixture", "ruleset_sha256": {},
                         "fim_config_sha256": None, "fim_path": "/opt/soc-lab/fim",
                         "fim_writable": True, "sudo_command_available": False,
                         "ssh_connection": {"client": "192.168.92.1", "server": "192.168.92.143", "server_port": 22}}

            def remote(_config, _python, _tool, command, _root=None, acq=None, **kwargs):
                if command == "facts":
                    return lab_facts
                if command == "check-id":
                    return {"available": True}
                if command == "publish":
                    return evidence.publish(root, acq, kwargs["data"])
                return evidence.analyze(root, acq)

            def collect_activity(timeline, run, _ubuntu, _collector):
                src.write_bytes(archive)
                for item in run["plan"]["activities"]:
                    record = {"schema": runner.SCHEMA, "acquisition_id": args.acquisition, "activity": item}
                    runner.append_event(timeline, record | {"record": "start", "utc": lc.now()})
                    result = ubuntu.run_activity("identity", args.acquisition, item["id"], 3)
                    runner.append_event(timeline, record | {"record": "finish", "utc": lc.now(),
                                                            "outcome": result | {"status": "ok"}})

            with (patch.object(runner, "ssh_json", side_effect=remote),
                  patch.object(runner, "manager_version", return_value="fixture"),
                  patch.object(runner, "workload", side_effect=collect_activity),
                  patch.object(runner, "TAIL_SECONDS", 0),
                  patch.object(runner.lc, "build_source", return_value=source),
                  patch.object(runner.lc, "SSHTransport", return_value=transport)):
                runner.run_acquisition(args, config)
                entry = args.work / "workloads" / args.acquisition
                run = lc.decode((entry / "run.json").read_bytes())
                runner.publish(args, entry, run)
                with self.assertRaises(FileExistsError):
                    runner.run_acquisition(args, config)
            published = root / "acquisitions" / args.acquisition
            self.assertEqual((published / "alerts.jsonl").read_bytes(), archive)
            published_evidence = root / "manifests" / f"{args.acquisition}.workload"
            self.assertTrue((published_evidence / "receipt.json").is_file())
            metrics_path = root / "prepared" / f"{args.acquisition}.workload/support.json"
            metrics = json.loads(metrics_path.read_text())
            item = metrics["acquisitions"][args.acquisition]
            self.assertEqual(metrics["eligible_acquisitions"], [])
            self.assertEqual(item["role"], "unknown")
            self.assertTrue(item["overlap"]["frozen_evaluation_identity"] or
                            item["overlap"]["frozen_evaluation_source_identity"])

    def test_network_correspondence_requires_exact_endpoint_tuple(self):
        captures = json.loads(FROZEN.read_text())["local"]["evaluation_captures"]
        for value in captures.values():
            path = Path(value["path"])
            if not path.is_file():
                continue
            with path.open("rb") as stream:
                for raw in stream:
                    alert, at = lc.alert(raw)
                    data = lc.object_value(alert.get("data"))
                    if data.get("event_type") == "alert" and data.get("proto") == "TCP" and all(
                            data.get(key) for key in ("src_ip", "dest_ip", "src_port", "dest_port")):
                        break
                else:
                    continue
                break
        else:
            self.skipTest("TCP Manager fixture unavailable")
        start = {"activity": {"id": 1, "kind": "ssh"}, "utc": at.isoformat()}
        finish = {"utc": at.isoformat(), "outcome": {"status": "ok", "protocol": "tcp",
                                                       "remote_ip": data["dest_ip"],
                                                       "client_port": int(data["src_port"]),
                                                       "remote_port": int(data["dest_port"])}}
        with TemporaryDirectory() as temp:
            source = Path(temp) / "alerts.jsonl"
            source.write_bytes(raw)
            linked = evidence.correlate(source, [[start, finish]], data["src_ip"], "fixture")
            self.assertEqual(linked["linked_alerts"], 1)
            finish["outcome"]["client_port"] += 1
            unlinked = evidence.correlate(source, [[start, finish]], data["src_ip"], "fixture")
            self.assertEqual(unlinked["linked_alerts"], 0)


if __name__ == "__main__":
    unittest.main()
