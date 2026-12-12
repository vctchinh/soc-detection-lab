import gzip
import json
from math import log1p
from pathlib import Path
from tempfile import TemporaryDirectory
import unittest
from zipfile import ZipFile

from siem_priority import shadow
from siem_priority.behavior import (ALERT, DNS, FULL, HTTP, BehavioralHistory, columns, parse_dns, parse_eve,
                                    parse_http, vector)
from siem_priority.domain_forest import load_scorer, save_model
from siem_priority.multi_shadow import MultiObservation
from siem_priority.pilot import class_metrics
from siem_priority.public_reference import guarded_reference, joined, split_name


HYBRID = {"anomaly_weight": 0.7, "severity_weight": 0.3, "max_wazuh_level": 16}


def eve(at="2022-01-01T00:00:00Z"):
    return {"timestamp": at, "event_type": "alert", "flow_id": 18014398509481985,
            "proto": "ICMP", "src_ip": "192.0.2.10", "dest_ip": "192.0.2.20", "src_port": 0,
            "direction": "to_server", "alert": {"signature_id": 5, "action": "allowed"}, "icmp_type": 8}


def wrapped(eve_row, manager="2022-01-01T00:05:00Z", level=12):
    return {"id": "w-1", "location": "/var/log/suricata/eve.json", "timestamp": manager,
            "agent": {"ip": "192.0.2.1"}, "rule": {"id": "999", "level": level}, "data": eve_row}


class BehavioralTests(unittest.TestCase):
    def test_http_offset_and_missing_fields(self):
        row = parse_http('192.0.2.3 - - [01/Jan/2022:07:00:00 +0700] "-" 400 -', "server", "access")
        self.assertEqual(row.event_time, 1640995200)
        self.assertEqual(row.route, HTTP)
        self.assertEqual(row.context["response_bytes_missing"], 1)
        self.assertEqual(row.context["request_target_missing"], 1)
        self.assertEqual(row.context["status_family_4"], 1)
        self.assertIsNone(parse_http("anything else", "server", "access"))

    def test_dns_query_only_and_oov(self):
        first = parse_dns("Jan  1 00:00:00 dnsmasq[2]: query[TYPE999] Alpha.test. from 192.0.2.1", "r", "dns", 2022)
        other = parse_dns("Jan  1 00:00:00 dnsmasq[2]: query[TYPE999] Other.test. from 192.0.2.2", "r", "dns", 2022)
        self.assertEqual(first.route, DNS)
        self.assertEqual(first.context["qtype_unknown"], 1)
        self.assertEqual(vector(first.context, DNS, "context"), vector(other.context, DNS, "context"))
        self.assertNotEqual(first.target, other.target)
        self.assertIsNone(parse_dns("Jan  1 00:00:01 dnsmasq[2]: reply alpha.test is 192.0.2.2", "r", "dns", 2022))

    def test_eve_numeric_and_clock_parity(self):
        row = eve()
        native = parse_eve(row, "192.0.2.1")
        wrapped_row = wrapped(row | {"flow_id": "18014398509481985.0", "src_port": "0", "proto": "icmp",
                                    "direction": "toserver", "icmp_type": "8", "alert": {"signature_id": "5", "action": "allowed"}})
        event = parse_eve(wrapped_row, clock="manager")
        self.assertEqual(native.identity, event.identity)
        self.assertEqual(native.context, event.context)
        self.assertEqual(event.available_at - native.available_at, 300)
        self.assertEqual(event.context["src_port_not_applicable"], 1)
        self.assertEqual(event.context["icmp_code_missing"], 1)
        self.assertNotIn("signature_id", columns(ALERT, "context"))
        self.assertIsNone(parse_eve(wrapped_row, full=True))
        full = parse_eve({"timestamp": row["timestamp"], "event_type": "flow",
                          "src_ip": "192.0.2.50", "flow": {"bytes_toserver": 10, "state": "closed"}}, "sensor", full=True)
        self.assertEqual(full.route, FULL)
        self.assertEqual(full.context["bytes_toserver"], log1p(10))
        self.assertTrue(parse_eve(row | {"src_ip": ["bad"]}, "sensor").context["peer_missing"])

    def test_history_preinsert_repeated_queries_late_and_port_identity(self):
        history = BehavioralHistory()
        line = "Jan  1 00:00:00 dnsmasq[2]: query[A] test.example from 192.0.2.1"
        event = parse_dns(line, "r", "dns", 2022)
        first, first_status = history.observe(event)
        next_, _ = history.observe(event)
        self.assertEqual(first_status, "history_incomplete")
        self.assertEqual(first["prior_count_60s"], 0)
        self.assertEqual(next_["prior_count_60s"], log1p(1))
        later = parse_dns(line.replace("00:00:00", "00:05:00"), "r", "dns", 2022)
        values, status = history.observe(later)
        self.assertEqual(status, "warm")
        self.assertEqual(values["prior_count_300s"], 0)
        self.assertEqual(history.observe(event)[1], "late")
        self.assertEqual(history.observe(later)[1], "history_incomplete")

        network = BehavioralHistory()
        native = parse_eve(eve(), "192.0.2.1")
        same = parse_eve(wrapped(eve()))
        self.assertEqual(network.observe(native)[1], "history_incomplete")
        self.assertEqual(network.observe(same), (None, "duplicate"))

    def test_original_ordinal_and_guard(self):
        with TemporaryDirectory() as tmp:
            path = Path(tmp) / "fixture.zip"
            with ZipFile(path, "w") as archive:
                archive.writestr("logs/a.log.2.gz", gzip.compress(b"old\n\nmatched\n"))
                archive.writestr("labels/a.log.2", '{"line":3,"labels":["fixture"]}\n')
            with ZipFile(path) as archive:
                joined_rows = list(joined(archive, {"path": "logs/a.log.2.gz", "label_path": "labels/a.log.2"}))
            self.assertEqual(joined_rows[1], (2, b"\n", None))
            self.assertEqual(joined_rows[2][2]["labels"], ["fixture"])
        self.assertEqual(split_name("logs/a.log.2.gz"), ("logs/a.log", 2))
        self.assertEqual(guarded_reference(700, None, [(1000, 1100)], [], set()), "guard_timeline_or_ads")
        self.assertEqual(guarded_reference(1999, None, [], [1700], set()), "guard_line_positive")
        self.assertEqual(guarded_reference(2001, "hash", [], [1700], {"hash"}), "positive_qname_overlap")

    def test_metrics_with_ties_and_proxy_threshold(self):
        metrics = class_metrics([0.9, 0.9, 0.1], [1.0, 1.0, 0.0], [False, True, False],
                                {"top_k": [1, 2], "ecdf_threshold": 0.99})
        self.assertEqual(metrics["top_k"][1]["hits"], 0)
        self.assertEqual(metrics["top_k"][2]["precision"], 0.5)
        self.assertEqual(metrics["proxy_fpr"], 0.5)
        self.assertEqual(metrics["roc_auc"], 0.75)

    def test_multidomain_shadow_restart_deduplicates_and_keeps_severity_lane(self):
        with TemporaryDirectory() as tmp:
            source = Path(tmp) / "input.jsonl"
            work = Path(tmp) / "work"
            first = wrapped(eve())
            second = first | {"id": "w-2"}
            third = {"id": "fast", "timestamp": first["timestamp"], "location": "/var/log/suricata/fast.log",
                     "rule": {"level": 13}}
            source.write_text("".join(json.dumps(row) + "\n" for row in (first, second, third)))
            for expected in (1, 1, 1, 0):
                processor = MultiObservation("test", HYBRID)
                result = shadow.poll(source, work, "test", None, {"hybrid": HYBRID}, processor=processor, limit=1)
                self.assertEqual(result["consumed"], expected)
            rows = [json.loads(line) for line in (work / "rank-input.jsonl").read_text().splitlines()]
            self.assertEqual([row["score_status"] for row in rows], ["model_unavailable", "duplicate", "out_of_scope"])
            top = shadow.queue(work / "rank-input.jsonl", "hybrid_priority_score", 3)
            self.assertEqual([row["alert_ref"] for row in top], ["fast", "w-1"])
            self.assertTrue(all(row["hybrid_priority_score"] is None for row in top))

    def test_domain_artifact_checksums_and_trusted_load(self):
        with TemporaryDirectory() as tmp:
            path = Path(tmp) / "dns"
            values = parse_dns("Jan 1 00:00:00 dnsmasq: query[A] a.test from 192.0.2.1", "d", "dns", 2022).context
            test = vector(values, DNS, "context")
            alt = list(test)
            alt[0] = 1 - alt[0]
            config = {"hybrid": HYBRID, "estimator": {"n_jobs": 1, "n_estimators": 4, "random_state": 42}}
            save_model(path, DNS, "context", config, [test, alt] * 5, [test, alt], {})
            with self.assertRaisesRegex(ValueError, "trusted local"):
                load_scorer(path)
            scorer, data = load_scorer(path, trust=True)
            self.assertEqual(scorer.route, DNS)
            self.assertEqual(data["fit_rows"], 10)
            self.assertTrue(0 <= scorer.score(values)[1] <= 1)
            (path / "calibration.json").write_text("[]")
            with self.assertRaisesRegex(ValueError, "checksum"):
                load_scorer(path, trust=True)


if __name__ == "__main__":
    unittest.main()
