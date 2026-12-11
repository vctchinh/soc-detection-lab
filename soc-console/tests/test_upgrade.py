import asyncio
from dataclasses import replace
from datetime import datetime, timedelta, timezone
import json
import math
from pathlib import Path
from tempfile import TemporaryDirectory
import unittest
from unittest.mock import patch
from urllib.parse import parse_qs, urlsplit

import httpx
from fastapi import HTTPException
from fastapi.testclient import TestClient

from app import queries
from app.config import Settings
from app.data import ai_health, redaction_pattern
from app.discover import discover_url, rison
from app.main import create_app
from app.models import Triage, TriageMetrics
from app.monitor import Webhook, sample_health
from app.passwords import password_hash
from app.routes.investigation import actor_keys, actor_summary, explanations
from app.routes.triage_metrics import metrics
from app.stages import STAGE_MAP, stage_for
from app.triage import INITIAL, TriageStore
from test_console import AT, CAMPAIGN, END, START, API_SECRET, INDEX_SECRET, MockWazuh, PASS, SECRET


HASH = password_hash(PASS)


def settings(**kwargs):
    return replace(Settings("analyst", HASH, SECRET, "indexer", INDEX_SECRET, "wazuh-wui", API_SECRET), **kwargs)


class QueryUpgradeTests(unittest.TestCase):
    def test_read_builders(self):
        now = datetime.fromisoformat(END)
        start = datetime.fromisoformat(START)
        changes = queries.incident_changes((start, now), 1000, local_ids=["local:1"], high_only=True)
        self.assertEqual(changes["size"], 201)
        match, bands = changes["query"]["bool"]["filter"][1:]
        self.assertIn({"terms": {"campaign_id": ["local:1"]}}, match["bool"]["should"])
        self.assertEqual(bands, {"terms": {"ai.priority_band": ["critical", "high"]}})
        self.assertEqual(changes["sort"], queries.CHANGE_SORT)
        self.assertNotIn("full_log", changes["_source"])
        member = queries.explanation_alert(CAMPAIGN)
        self.assertEqual(member["size"], 1)
        self.assertEqual(member["sort"][0], {"session_anomaly": "desc"})
        ranks = queries.explanation_percentiles(now, {"s_ports": 3, "script": "unwanted"})
        self.assertEqual(ranks["size"], 0)
        self.assertEqual(list(ranks["aggs"]), ["s_ports"])
        self.assertEqual(ranks["aggs"]["s_ports"]["aggs"]["rank"]["percentile_ranks"]["field"],
                         "ai.session_features.s_ports")
        actor = queries.actors((start, now), 1000, kind="host", value="test")
        self.assertEqual(actor["size"], 200)
        self.assertIn({"term": {"hosts": "test"}}, actor["query"]["bool"]["filter"])
        scope = queries.triage_scope(TriageMetrics(band="high"), (start, now), 2000, None)
        self.assertEqual(scope["_source"], ["campaign_id", "first_seen"])
        self.assertEqual(scope["sort"], queries.INCIDENT_SORT)
        self.assertEqual(scope["size"], 200)
        self.assertIn({"term": {"ai.priority_band": "high"}}, scope["query"]["bool"]["filter"])

    def test_explanations_and_rison(self):
        rank = lambda n, value: {"doc_count": n, "rank": {"values": [{"value": value}]}}
        items, sentences = explanations(
            {"s_ports": math.log1p(47), "s_families": math.log1p(2), "s_stage_max": 2.0},
            {"s_ports": rank(800, 99), "s_families": rank(499, 99), "s_stage_max": rank(500, 98)},
            "<sensor>",
        )
        self.assertEqual(next(i for i in items if i["feature"] == "s_ports")["value"], 47)
        self.assertIsNone(next(i for i in items if i["feature"] == "s_families")["percentile"])
        self.assertIn("chạm 47 cổng", sentences[0])
        self.assertIn("Xác thực", sentences[1])
        self.assertEqual(len(sentences), 2)
        url = discover_url("https://dashboard.test:18443", START, END,
                           {"agent.name": "a!'# <x>", "rule.id": "100100", "evil": "secret"})
        normal = urlsplit(url)
        self.assertEqual(normal.path, "/app/discover")
        fragments = parse_qs(normal.fragment.split("?", 1)[1])
        self.assertIn(rison("a!'# <x>"), fragments["_a"][0])
        self.assertIn("'wazuh-alerts-*'", fragments["_a"][0])
        self.assertIn("'rule.id'", fragments["_a"][0])
        self.assertNotIn("evil", fragments["_a"][0])
        self.assertIn(START, fragments["_g"][0])

    def test_actor_stage_source_and_fallback(self):
        from siem_ml_v2.behavior.session import STAGE_MAP as source_map, stage_for as source_stage
        self.assertEqual(STAGE_MAP, source_map)
        for family in (*STAGE_MAP, "other", "audit", "system", "new"):
            for groups in ([], ["process_creation"], ["authentication_success"]):
                self.assertEqual(stage_for(family, groups), source_stage(family, groups))
        row = {"hosts": ["web", "web", "db"], "src": "", "families": ["tcp", "http", "auth"],
               "members": 7, "first_seen": START, "last_seen": END}
        self.assertEqual(actor_keys(row), [("host", "db"), ("host", "web")])
        self.assertEqual(actor_keys({**row, "src": "192.0.2.1"}), [("src", "192.0.2.1")])
        self.assertEqual(actor_summary("host", "db", [row])["stages"], ["Trinh sát", "Web", "Xác thực"])


class StorageUpgradeTests(unittest.IsolatedAsyncioTestCase):
    def setUp(self):
        folder = self.enterContext(TemporaryDirectory())
        self.db = Path(folder) / "triage.db"
        self.health = Path(folder) / "health.json"
        self.store = TriageStore(self.db)

    def test_migration_and_atomicity(self):
        with self.store.connect() as db:
            db.executescript("""
                CREATE TABLE triage (
                  campaign_id TEXT PRIMARY KEY, state TEXT, note TEXT, actor TEXT, updated_at TEXT, revision INT
                );
                CREATE TABLE history (
                  campaign_id TEXT, state TEXT, note TEXT, actor TEXT, updated_at TEXT, revision INT,
                  PRIMARY KEY(campaign_id, revision)
                );
            """)
            db.execute("INSERT INTO triage VALUES (?,?,?,?,?,?)", (CAMPAIGN, "resolved", "ghi chú", "analyst", END, 2))
            db.executemany("INSERT INTO history VALUES (?,?,?,?,?,?)", [
                (CAMPAIGN, "in_progress", "cũ", "analyst", AT, 1),
                (CAMPAIGN, "resolved", "ghi chú", "analyst", END, 2),
            ])
        self.store.initialize()
        self.store.initialize()
        record = self.store.get_many([CAMPAIGN])[CAMPAIGN]
        self.assertEqual((record["revision"], record["note"], record["assignee"]), (2, "ghi chú", "analyst"))
        self.assertEqual((record["acknowledged"], record["resolved"]), (AT, END))
        with self.store.connect() as db:
            self.assertEqual(db.execute("PRAGMA user_version").fetchone()[0], 1)
        with self.assertRaises(HTTPException):
            self.store.update_many([("new", Triage(state="in_progress", revision=0), START),
                                    (CAMPAIGN, Triage(state="in_progress", revision=2), START)], "analyst")
        self.assertEqual(self.store.get_many(["new"]), {})

    def test_metric_fixture(self):
        other = {**INITIAL, "created": START, "acknowledged": AT, "resolved": END, "state": "false_positive"}
        rows = [{"campaign_id": name, "first_seen": START} for name in ("one", "two", "three")]
        result = metrics(rows, {"one": other, "two": {**other, "acknowledged": "2026-12-09T12:10:00Z", "state": "resolved"}})
        self.assertEqual(result["mtta"], {"n": 2, "median_s": 1200, "p90_s": 1680})
        self.assertEqual(result["mttr"]["p90_s"], 2880)
        self.assertEqual(result["fp_at_k"][0], {"k": 10, "seen": 3, "false_positive": 1, "rate": 1 / 3})

    async def test_health_sampler_retention_and_thresholds(self):
        self.store.initialize()
        self.store.record_health(10, {"pending": 1})
        self.health.write_text(json.dumps({"outbox": {"pending": 1200}, "event_lag_s": 61,
                                           "latency_ms": {"read_to_sent": {"n": 5, "p95": 99}}}))
        config = settings(db=self.db, health=self.health)
        await sample_health(config, self.store)
        self.assertEqual(ai_health(self.health, config)["status"], "warning")
        self.assertEqual(ai_health(self.health, replace(config, lag_critical=60, lag_warn=30))["status"], "critical")
        self.assertEqual(len(self.store.health_series(0)), 1)
        self.assertEqual(self.store.health_series(0)[0]["p95_ms"], 99)
        with patch("app.data.time.time", return_value=self.health.stat().st_mtime + 121):
            self.assertEqual(ai_health(self.health, config)["status"], "stale")

    async def test_webhook_guard_retry_dedupe_and_secrets(self):
        self.store.initialize()
        with self.assertRaisesRegex(ValueError, "HTTPS"):
            settings(webhook_url="http://invalid.test/very-private")
        disabled = settings()
        await Webhook(disabled, self.store, None, redaction_pattern(disabled)).run()
        config = settings(webhook_url="https://discord.com/api/webhooks/private-value")
        payloads = []

        def upstream(request):
            payloads.append(json.loads(request.content))
            return httpx.Response(503 if len(payloads) <= 3 else 204)

        transport = httpx.MockTransport(upstream)
        webhook = Webhook(config, self.store, None, redaction_pattern(config), transport)
        item = {"campaign_id": CAMPAIGN, "ai": {"priority_band": "critical"}, "severity_max": 13,
                "src": "192.0.2.1", "hosts": ["app"], "members": 3, "full_log": "sensitive test log"}
        async with httpx.AsyncClient(transport=transport) as client:
            with patch("app.monitor.asyncio.sleep"):
                with self.assertNoLogs("soc_console", "WARNING"):
                    await webhook.dispatch(client, item)
                    await webhook.dispatch(client, item)
        self.assertEqual(len(payloads), 4)
        encoded = json.dumps(payloads)
        self.assertNotIn("sensitive test log", encoded)
        self.assertNotIn("private-value", encoded)
        self.assertIn("192.0.2.1", encoded)
        self.assertTrue(self.store.notified(CAMPAIGN))


class ApiUpgradeTests(unittest.TestCase):
    def test_endpoints_and_csrf(self):
        folder = Path(self.enterContext(TemporaryDirectory()))
        mock = MockWazuh()
        mock.incident["families"] = ["tcp", "http"]
        mock.ai["session_anomaly"] = 0.75

        def index(request):
            data = json.loads(request.content)
            aggs = data.get("aggs", {})
            if "s_ports" in aggs:
                return httpx.Response(200, json={
                    "timed_out": False, "_shards": {"failed": 0}, "hits": {"hits": []},
                    "aggregations": {"s_ports": {"doc_count": 700, "rank": {"values": [{"value": 97}]}},
                                     "s_families": {"doc_count": 10, "rank": {"values": [{"value": 99}]}}},
                })
            return mock.index(request)

        config = settings(db=folder / "triage.db", health=folder / "health.json")
        app = create_app(config, httpx.MockTransport(index), httpx.MockTransport(mock.manager))
        with TestClient(app, base_url="https://localhost:18080") as client:
            csrf = client.get("/api/session").json()["csrf"]
            login = client.post("/api/login", json={"user": "analyst", "password": PASS},
                                headers={"X-CSRF-Token": csrf})
            headers = {"X-CSRF-Token": login.json()["csrf"]}
            since = (datetime.now(timezone.utc) - timedelta(days=1)).isoformat()
            self.assertEqual(client.get("/api/incidents/changes", params={"since": since}).json()["items"][0]["campaign_id"], CAMPAIGN)
            result = client.get(f"/api/incidents/{CAMPAIGN}/explain")
            self.assertEqual(result.status_code, 200, result.text)
            self.assertIn("chạm 1 cổng", result.json()["sentences"][0])
            self.assertIn("s_rate_per_min", result.json()["unavailable"])
            self.assertEqual(client.get("/api/actors").json()["items"][0]["key"], "src:192.0.2.1")
            detail = client.get("/api/actors/src:192.0.2.1", params={"start": START, "end": END}).json()
            self.assertEqual(detail["mitre"], [{"id": "T1018", "count": 1}])
            self.assertNotIn("full_log", json.dumps(detail))
            body = {"items": [{"campaign_id": CAMPAIGN, "state": "in_progress", "assignee": "on-call", "revision": 0}]}
            self.assertEqual(client.post("/api/incidents/bulk-triage", json=body).status_code, 403)
            completed = client.post("/api/incidents/bulk-triage", json=body, headers=headers)
            self.assertEqual(completed.status_code, 200, completed.text)
            self.assertEqual(completed.json()["items"][0]["created"], AT)
            self.assertEqual(completed.json()["items"][0]["assignee"], "on-call")
            client.get("/api/incidents?mine=true").raise_for_status()
            self.assertIn({"terms": {"campaign_id": [CAMPAIGN]}}, mock.index_requests[-1][1]["query"]["bool"]["must_not"])
            self.assertEqual(client.get("/api/triage/metrics").json()["states"]["in_progress"], 1)
            self.assertIn("FP@10", client.get("/api/triage/metrics/md").text)
            self.assertIn("text/csv", client.get("/api/triage/metrics/csv").headers["content-type"])
            self.assertEqual(client.get("/api/health/pipeline").status_code, 200)
            client.get("/api/overview").raise_for_status()
            count = len(mock.index_requests)
            client.get("/api/overview").raise_for_status()
            self.assertEqual(len(mock.index_requests), count)
