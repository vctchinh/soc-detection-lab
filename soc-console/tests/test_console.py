from dataclasses import replace
from datetime import datetime, timedelta
import json
from pathlib import Path
from tempfile import TemporaryDirectory
import time
import unittest

from fastapi.testclient import TestClient
import httpx
from pydantic import ValidationError

from app import queries
from app.clients.indexer import ALERTS, AI_ALERTS, INCIDENTS
from app.config import Settings
from app.data import safe_cell
from app.main import create_app
from app.models import Alerts, Holdout, Incidents
from app.passwords import password_hash, verify_password
from app.security import COOKIE, Signed, encode


START = "2026-12-09T12:00:00Z"
END = "2026-12-09T13:00:00Z"
AT = "2026-12-09T12:30:00Z"
CAMPAIGN = "lab:0001"
SECRET = "console-session-key-for-tests-" * 2
INDEX_SECRET = "index-secret-in-fixture"
API_SECRET = "api-secret-in-fixture"
PASS = "mật khẩu test dài"
JWT = ".".join((encode(b'{"alg":"HS256"}'), encode(json.dumps({"exp": time.time() + 120}).encode()), "c2ln"))


class QueryTests(unittest.TestCase):
    def test_g_sort_and_nested_band(self):
        params = Incidents(start=START, end=END, band="high", host="lab", triage="new")
        body = queries.incident_query(params, params.bounds(), 10, [42, 0.9, 100, CAMPAIGN], [CAMPAIGN])
        self.assertEqual(body["sort"], [{"ai.priority_key": "desc"}, {"session_anomaly_max": "desc"},
                                        {"first_seen": "asc"}, {"campaign_id": "asc"}])
        self.assertIn({"term": {"ai.priority_band": "high"}}, body["query"]["bool"]["filter"])
        self.assertEqual(body["query"]["bool"]["must_not"], [{"terms": {"campaign_id": [CAMPAIGN]}}])
        self.assertEqual(body["search_after"], [42, 0.9, 100, CAMPAIGN])

    def test_alert_keyword_is_literal_and_whitelisted(self):
        keyword = 'agent.name:* OR ("abc") + foo\\bar'
        params = Alerts(start=START, end=END, src="2001:db8::1", level=8, keyword=keyword, agent="001",
                        rule_id="100101", mitre="T1018")
        body = queries.alert_query(params, params.bounds(), 12)
        filters = body["query"]["bool"]["filter"]
        self.assertEqual(filters[-1], {"match_phrase": {"full_log": {"query": keyword, "zero_terms_query": "none"}}})
        self.assertNotIn("query_string", json.dumps(body))
        self.assertEqual(filters[1], {"term": {"agent.id": "001"}})
        self.assertEqual(filters[-2]["bool"]["should"][0], {"term": {"data.srcip": "2001:db8::1"}})
        self.assertEqual(safe_cell(" =2+2"), "' =2+2")
        self.assertEqual(safe_cell("@foo"), "'@foo")

    def test_validation(self):
        for values in ({"query": {"match_all": {}}}, {"src": "10.1.2.*"}, {"src": "fe80::1%eth0"}, {"limit": 101},
                       {"start": START}, {"start": END, "end": START}, {"keyword": "x\nfoo"},
                       {"start": "2026-10-01T12:00:00Z", "end": END}, {"mitre": "TA1234"}):
            with self.subTest(values=values), self.assertRaises(ValidationError):
                Alerts(**values)
        phase = {"name": "ghi nhận", "start": START, "end": END}
        with self.assertRaises(ValidationError):
            Holdout(start=START, end=END, agent_id="001", phases=[phase, phase])

    def test_hash_and_signatures(self):
        hashed = password_hash(PASS)
        self.assertTrue(verify_password(PASS, hashed))
        self.assertFalse(verify_password(PASS + "x", hashed))
        self.assertNotEqual(hashed, password_hash(PASS))
        signed = Signed(SECRET)
        token = signed.create("a", {"id": 2}, 5)
        self.assertEqual(signed.read("a", token), {"id": 2})
        self.assertIsNone(signed.read("b", token))
        self.assertIsNone(signed.read("a", token[:-4] + "zzzz"))
        self.assertIsNone(signed.read("a", signed.create("a", {}, -10)))


def hit(source, sort):
    return {"_source": source, "sort": sort}


class MockWazuh:
    def __init__(self):
        self.index_requests = []
        self.manager_requests = []
        self.index_status = 200
        self.manager_status = 200
        self.reject_token_once = False
        self.timed_out = False
        self.incident = {"campaign_id": CAMPAIGN, "configuration": "G", "severity_max": 12, "session_anomaly_max": 0.75,
                         "members": 1, "src": "192.0.2.1", "hosts": ["lab"], "families": ["discovery"],
                         "first_seen": AT, "last_seen": AT, "lane": "normal",
                         "ai": {"priority_key": 12007, "priority_band": "high", "secret": API_SECRET}}
        self.alert = {"id": "1", "timestamp": AT, "agent": {"id": "001", "name": "lab", "key": API_SECRET},
                      "rule": {"id": "100101", "level": 7, "description": "Ghi nhận", "mitre": {"id": ["T1018"]}},
                      "full_log": f"fixture {INDEX_SECRET}"}
        self.ai = {"campaign_id": CAMPAIGN, "alert_id": "1", "@timestamp": AT, "scored_at": AT,
                   "ai": {"session_features": {"s_ports": 0.693, "s_families": 1.1}}}

    def index(self, req):
        assert req.method == "POST"
        assert req.headers["authorization"].startswith("Basic ")
        index, search = req.url.path.lstrip("/").split("/")
        assert index in (ALERTS, INCIDENTS, AI_ALERTS) and search == "_search"
        body = json.loads(req.content)
        self.index_requests.append((index, body))
        assert body["timeout"] == "10s"
        if self.index_status != 200:
            return httpx.Response(self.index_status, json={"password": INDEX_SECRET})
        rows, aggs = [], {}
        if "distribution" in body.get("aggs", {}):
            value = "high" if index == INCIDENTS else 7
            aggs["distribution"] = {"buckets": [{"key": value, "doc_count": 1}]}
        elif "rules" in body.get("aggs", {}):
            aggs["rules"] = {"buckets": [{"key": "100101", "doc_count": 3, "last_day": {"doc_count": 2}}]}
        elif index == INCIDENTS:
            filters = body["query"]["bool"]["filter"]
            if {"match_none": {}} not in filters:
                if {"term": {"campaign_id": "missing"}} not in filters:
                    other = {**self.incident, "campaign_id": "lab:0002"}
                    rows = [hit(self.incident, [12007, 0.75, 100, CAMPAIGN])]
                    if body.get("size") == 2 and not body.get("search_after"):
                        rows.append(hit(other, [12007, 0.75, 100, "lab:0002"]))
                    elif body.get("search_after"):
                        rows = [hit(other, [12007, 0.75, 100, "lab:0002"])]
        elif index == AI_ALERTS:
            rows = [hit(self.ai, [AT, "1"])]
        else:
            rows = [hit(self.alert, [AT, "1"])]
        return httpx.Response(200, json={"timed_out": self.timed_out, "_shards": {"failed": 0},
                                        "hits": {"hits": rows, "total": {"value": 1}}, "aggregations": aggs})

    def manager(self, req):
        self.manager_requests.append((req.method, req.url.path, dict(req.url.params)))
        assert req.extensions["sni_hostname"] == "localhost"
        if self.manager_status != 200:
            return httpx.Response(self.manager_status, json={"password": API_SECRET})
        if req.url.path == "/security/user/authenticate":
            assert req.method == "POST" and req.headers["authorization"].startswith("Basic ")
            return httpx.Response(200, json={"data": {"token": JWT}})
        assert req.method == "GET" and req.headers["authorization"] == f"Bearer {JWT}"
        if self.reject_token_once:
            self.reject_token_once = False
            return httpx.Response(401, json={})
        if req.url.path == "/agents":
            assert "select" in req.url.params
            rows = [{"id": "001", "name": "lab", "status": "active", "version": "Wazuh v4.14.11",
                     "lastKeepAlive": AT, "secret": API_SECRET}]
            if req.url.params.get("status") == "disconnected":
                rows = []
        elif req.url.path == "/sca/001":
            rows = [{"policy_id": "lab-policy", "pass": 1, "fail": 1, "secret": API_SECRET}]
        else:
            raise AssertionError("Unexpected Manager API path")
        return httpx.Response(200, json={"data": {"affected_items": rows, "total_affected_items": len(rows)}})


class IntegrationTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.hashed = password_hash(PASS)

    def setUp(self):
        fixture = self.enterContext(TemporaryDirectory())
        folder = Path(fixture)
        health = folder / "health.json"
        health.write_text('{"outbox":{"pending":6,"dead_letter":0},"event_lag_s":43,"bulk_documents_with_errors":1}')
        self.mock = MockWazuh()
        self.settings = replace(Settings("analyst", self.hashed, SECRET, "indexer", INDEX_SECRET, "wazuh-wui", API_SECRET),
                                db=folder / "triage.db", health=health)
        self.app = create_app(self.settings, httpx.MockTransport(self.mock.index), httpx.MockTransport(self.mock.manager))
        self.client = self.enterContext(TestClient(self.app, base_url="https://localhost:18080"))
        self.csrf = self.client.get("/api/session").json()["csrf"]

    def post(self, path, body, **headers):
        return self.client.post(path, json=body, headers={"X-CSRF-Token": self.csrf, **headers})

    def login(self):
        response = self.post("/api/login", {"user": "analyst", "password": PASS})
        self.assertEqual(response.status_code, 200, response.text)
        self.csrf = response.json()["csrf"]
        return response

    def test_auth_cookie_csrf_and_host(self):
        self.assertEqual(self.client.get("/api/incidents").status_code, 401)
        self.assertEqual(self.client.post("/api/login", json={}).status_code, 403)
        self.assertEqual(self.post("/api/login", {}, Origin="https://different.test").status_code, 403)
        self.assertEqual(self.client.get("/", headers={"Host": "different.test"}).status_code, 400)
        old_csrf = self.csrf
        result = self.login()
        self.assertEqual(result.json()["user"], "analyst")
        cookie = result.headers["set-cookie"]
        for flag in (COOKIE, "HttpOnly", "Secure", "SameSite=strict"):
            self.assertIn(flag, cookie)
        self.assertNotEqual(old_csrf, self.csrf)
        self.assertEqual(self.post("/api/logout", {}, **{"X-CSRF-Token": old_csrf}).status_code, 403)
        self.assertEqual(self.post("/api/logout", {}).status_code, 204)
        self.assertEqual(self.client.get("/api/agents").status_code, 401)

    def test_login_rate_limit(self):
        for _ in range(5):
            self.assertEqual(self.post("/api/login", {"user": "analyst", "password": "wrong"}).status_code, 401)
        self.assertEqual(self.post("/api/login", {"user": "analyst", "password": PASS}).status_code, 429)

    def test_pages_csv_join_holdout_and_secret_redaction(self):
        self.login()
        result = self.client.get("/")
        self.assertIn("SOC Console", result.text)
        self.assertEqual(self.client.get("/static/vendor/chart.umd.min.js").status_code, 200)
        calls = ["/api/overview", "/api/incidents?limit=5", f"/api/incidents/{CAMPAIGN}",
                 f"/api/incidents/{CAMPAIGN}/timeline", "/api/alerts?keyword=a%3A%2A",
                 "/api/agents", "/api/agents/001", "/api/rules", "/api/incidents.csv", "/api/alerts.csv"]
        results = {}
        for path in calls:
            response = self.client.get(path)
            self.assertEqual(response.status_code, 200, response.text)
            for value in (INDEX_SECRET, API_SECRET, JWT, SECRET, PASS, self.hashed):
                self.assertNotIn(value, response.text, path)
            results[path] = response
        self.assertEqual(results["/api/overview"].json()["health"]["pending"], 6)
        self.assertEqual(results["/api/overview"].json()["agents"], {"active": 1, "disconnected": 0})
        self.assertEqual(results["/api/overview"].json()["reduction"], 0)
        self.assertEqual(results["/api/incidents?limit=5"].json()["items"][0]["ai"]["priority_band"], "high")
        event = results[f"/api/incidents/{CAMPAIGN}/timeline"].json()["items"][0]
        self.assertEqual(event["ai_alert"]["ai"]["session_features"]["s_ports"], 0.693)
        self.assertEqual(event["original"]["rule"]["mitre"]["id"], ["T1018"])
        self.assertEqual(results["/api/agents/001"].json()["sca"][0]["pass"], 1)
        self.assertEqual(results["/api/rules"].json()["items"][0]["hits_24h"], 2)
        self.assertIn("text/csv", results["/api/incidents.csv"].headers["content-type"])
        self.assertEqual(sum(method == "POST" for method, _, _ in self.mock.manager_requests), 1)
        result = self.post("/api/holdout", {
            "agent_id": "001", "start": START, "end": END,
            "phases": [{"name": "Bước đã ghi nhận", "start": "2026-12-09T12:29:00Z", "end": "2026-12-09T12:31:00Z"}],
        })
        self.assertEqual(result.status_code, 200, result.text)
        self.assertEqual([row["workload"] for row in result.json()["items"]], [1, 1])
        self.assertIn("1/1 (100.0%)", result.json()["markdown"])

    def test_overview_window(self):
        self.login()
        cases = (
            ({}, timedelta(days=1)),
            ({"period": "1h"}, timedelta(hours=1)),
            ({"period": "24h"}, timedelta(days=1)),
            ({"period": "7d"}, timedelta(days=7)),
            ({"period": "custom", "start": START, "end": END}, timedelta(hours=1)),
        )
        for params, duration in cases:
            with self.subTest(params=params):
                self.mock.index_requests.clear()
                response = self.client.get("/api/overview", params=params)
                self.assertEqual(response.status_code, 200, response.text)
                data = response.json()
                start, end = data["window"]
                self.assertEqual(datetime.fromisoformat(end) - datetime.fromisoformat(start), duration)
                if "start" in params:
                    self.assertEqual((start, end), ("2026-12-09T12:00:00+00:00", "2026-12-09T13:00:00+00:00"))
                for index, query in self.mock.index_requests:
                    field = "last_seen" if index == INCIDENTS else "timestamp"
                    self.assertIn({"range": {field: {"gte": start, "lt": end}}}, query["query"]["bool"]["filter"])
                self.assertEqual(len(self.mock.index_requests), 2)
                self.assertEqual(data["alerts_total"], 1)
                self.assertEqual(data["incidents_total"], 1)
                self.assertEqual(data["agents"], {"active": 1, "disconnected": 0})
                if params.get("period", "24h") == "24h":
                    self.assertEqual(data["alerts_24h"], data["alerts_total"])
                    self.assertEqual(data["incidents_24h"], data["incidents_total"])
                else:
                    self.assertNotIn("alerts_24h", data)
        for params in ({"period": "100h"}, {"period": "custom"}, {"period": "1h", "start": START, "end": END},
                       {"start": END, "end": START}, {"start": "2026-10-01T12:00:00Z", "end": END}):
            with self.subTest(params=params):
                self.mock.index_requests.clear()
                self.assertEqual(self.client.get("/api/overview", params=params).status_code, 422)
                self.assertEqual(self.mock.index_requests, [])

    def test_triage_transitions_and_cursor(self):
        self.login()
        first = self.client.get("/api/incidents?limit=1").json()
        cursor = first["next_cursor"]
        second = self.client.get("/api/incidents", params={"limit": 1, "cursor": cursor}).json()
        self.assertEqual(second["items"][0]["campaign_id"], "lab:0002")
        self.assertEqual(first["window"], second["window"])
        self.assertEqual(self.client.get("/api/incidents", params={"limit": 2, "cursor": cursor}).status_code, 400)
        self.assertEqual(self.client.get("/api/incidents?evil=1").status_code, 422)
        self.assertEqual(self.client.get("/api/incidents?src=evil-ip").status_code, 422)
        path = f"/api/incidents/{CAMPAIGN}/triage"
        self.assertEqual(self.post(path, {"state": "resolved", "revision": 0}).status_code, 409)
        result = self.post(path, {"state": "in_progress", "revision": 0, "note": "kiểm tra"}).json()
        self.assertEqual(result["actor"], "analyst")
        self.assertEqual(result["revision"], 1)
        self.assertTrue(datetime.fromisoformat(result["updated_at"]).tzinfo is not None)
        self.assertEqual(self.post(path, {"state": "false_positive", "revision": 0}).status_code, 409)
        self.assertEqual(self.post(path, {"state": "false_positive", "revision": 1}).status_code, 200)
        history = self.client.get(f"/api/incidents/{CAMPAIGN}").json()["history"]
        self.assertEqual([row["state"] for row in history], ["false_positive", "in_progress"])
        self.client.get("/api/incidents?triage=false_positive").raise_for_status()
        self.assertIn({"bool": {"should": [{"terms": {"campaign_id": [CAMPAIGN]}}], "minimum_should_match": 1}},
                      self.mock.index_requests[-1][1]["query"]["bool"]["filter"])
        self.client.get("/api/incidents?triage=new").raise_for_status()
        self.assertEqual(self.mock.index_requests[-1][1]["query"]["bool"]["must_not"],
                         [{"terms": {"campaign_id": [CAMPAIGN]}}])

    def test_upstream_errors_retries_and_whitelist(self):
        self.login()
        self.mock.manager_status = 401
        result = self.client.get("/api/agents")
        self.assertEqual(result.status_code, 502)
        self.assertIn("xác thực", result.json()["detail"])
        self.assertNotIn(API_SECRET, result.text)
        self.mock.manager_status = 200
        self.mock.reject_token_once = True
        self.assertEqual(self.client.get("/api/agents").status_code, 200)
        self.mock.index_status = 503
        result = self.client.get("/api/incidents")
        self.assertEqual(len(self.mock.index_requests), 2)
        self.assertEqual(result.status_code, 502)
        self.assertIn("Không đọc được", result.json()["detail"])
        self.assertNotIn(INDEX_SECRET, result.text)
        result = self.client.get("/api/overview")
        self.assertEqual(result.status_code, 200)
        self.assertTrue(result.json()["errors"])
        self.mock.index_status = 200
        self.mock.timed_out = True
        self.assertEqual(self.client.get("/api/alerts").status_code, 504)
        self.assertEqual(self.client.post("/api/proxy", json={}).status_code, 403)
        self.assertEqual(self.post("/api/proxy", {}).status_code, 404)
        self.assertEqual(self.client.get("/docs").status_code, 404)


if __name__ == "__main__":
    unittest.main()
