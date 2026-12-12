from math import log1p
import unittest

from siem_priority.behavior import DNS, BehavioralHistory, parse_dns, vector
from siem_priority.eve_dns import ROUTE, contract, parse, query_event, raw_context_projection


class DnsWireTests(unittest.TestCase):
    def setUp(self):
        self.event = {"event_type": "dns", "timestamp": "2026-12-08T22:00:00.123456+0700",
                      "src_ip": "192.0.2.10", "src_port": 45678, "dest_ip": "192.0.2.53", "dest_port": 53,
                      "proto": "UDP", "flow_id": "9007199254740993"}

    def test_v2_projections_preserve_raw_context_for_same_question(self):
        request = parse(self.event | {"dns": {"type": "query", "rrname": "Example.Test.", "rrtype": "AAAA",
                                              "id": 70, "tx_id": 0}})
        raw = parse_dns("Dec 8 15:00:00 dnsmasq: query[AAAA] example.test from 192.0.2.10", "r", "dns", 2026)
        self.assertEqual(vector(raw_context_projection(request), DNS, "context"),
                         vector(raw.context, DNS, "context"))
        self.assertAlmostEqual(request.event_time - raw.event_time, 0.123456, places=5)
        self.assertEqual(request.flow, 9007199254740993)
        event = query_event(request, "sensor")
        self.assertEqual(event.route, ROUTE)
        self.assertEqual(event.context["question_count"], log1p(1))
        self.assertEqual(tuple(event.context), tuple(contract()["columns"]["context"]))

    def test_response_client_mapping_and_no_query_update(self):
        question = {"rrname": "example.test", "rrtype": "A"}
        answers = {"version": 2, "type": "answer", "id": 70, "rcode": "NOERROR", **question, "answers": []}
        old = parse(self.event | {"dns": answers})
        new = parse(self.event | {"src_ip": self.event["dest_ip"], "dest_ip": self.event["src_ip"],
                                  "src_port": self.event["dest_port"], "dest_port": self.event["src_port"],
                                  "dns": answers | {"version": 3, "type": "response", "queries": [question]}})
        self.assertEqual((old.client, old.client_port, old.resolver, old.questions),
                         (new.client, new.client_port, new.resolver, new.questions))
        self.assertEqual(new.rcode, "noerror")
        self.assertIsNone(query_event(new, "sensor"))
        self.assertIsNone(raw_context_projection(old))

    def test_v3_request_is_one_event_even_with_multiple_questions(self):
        v3 = parse(self.event | {"dns": {"version": 3, "type": "request", "id": 5, "tx_id": 13,
                                       "queries": [{"rrname": "example.test", "rrtype": "A"},
                                                   {"rrname": "example.test", "rrtype": "HTTPS"}]}})
        self.assertIsNone(raw_context_projection(v3))
        request = query_event(v3, "sensor")
        self.assertEqual(request.context["qtype_mixed"], 1)
        self.assertEqual(request.context["question_count"], log1p(2))
        history = BehavioralHistory()
        first, _ = history.observe(request)
        self.assertEqual(first["prior_count_60s"], 0)
        self.assertEqual(history.observe(request), (None, "duplicate"))

    def test_unsupported_and_invalid_inputs_abstain(self):
        self.assertIsNone(parse({"data": self.event}))
        self.assertIsNone(query_event(parse(self.event | {"dns": {"version": 1, "type": "answer"}}), "sensor"))
        self.assertIsNone(query_event(parse(self.event | {"dns": {"version": 3, "type": "request",
                                                                 "queries": [None, {"rrname": [], "rrtype": "A"}]}}),
                                      "sensor"))
