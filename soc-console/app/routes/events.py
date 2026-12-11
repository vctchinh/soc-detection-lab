import asyncio
from datetime import datetime, timedelta
from typing import Annotated

from fastapi import APIRouter, Depends, HTTPException, Query, Request
from starlette.concurrency import run_in_threadpool

from ..clients.indexer import AI_ALERTS, ALERTS, INCIDENTS
from ..clients.common import ServiceError
from ..data import Cursor, clean, csv_response, hits, project
from ..discover import discover_url
from ..models import Alerts, CampaignID, Incidents, Timeline, Triage
from .. import queries
from ..security import require_session
from ..triage import INITIAL


router = APIRouter(dependencies=[Depends(require_session)])
MAX_RESULTS = 10_000
STATES = {"new": "Mới", "in_progress": "Đang xử lý", "resolved": "Đã xử lý", "false_positive": "Dương tính giả"}


class Events:
    def __init__(self, request):
        self.state = request.app.state
        self.indexer = self.state.indexer
        self.store = self.state.store

    def initial(self, incident):
        return {**INITIAL, "assignee": self.state.settings.user[:64], "created": incident.get("first_seen")}

    async def incident(self, campaign_id):
        result = hits(await self.indexer.search(INCIDENTS, queries.incident_detail(campaign_id)))
        if not result:
            raise HTTPException(404, "Không tìm thấy incident AI G.")
        return project(result[0]["_source"], queries.INCIDENT_FIELDS)

    async def fetch(self, index, query, maximum, limit, used, after):
        size = min(limit, maximum - used)
        if size <= 0:
            return [], False
        found = hits(await self.indexer.search(index, query(size + 1, after)))
        return found[:size], len(found) > size

    async def details(self, rows):
        items = [project(row["_source"], queries.INCIDENT_FIELDS) for row in rows]
        states = await run_in_threadpool(self.store.get_many, [item["campaign_id"] for item in items])
        for item in items:
            item["triage"] = states.get(item["campaign_id"], self.initial(item))
            if item["triage"]["created"] is None:
                item["triage"]["created"] = item.get("first_seen")
        return items

    async def timeline(self, campaign_id, params):
        cursor = Cursor(self.state.signed, "timeline", params, campaign_id)
        query = lambda size, after: queries.timeline(campaign_id, size, after)
        rows, more = await self.fetch(AI_ALERTS, query, MAX_RESULTS, params.limit, cursor.used, cursor.after)
        items = [project(row["_source"], queries.AI_FIELDS) for row in rows]
        ids = list({item["alert_id"] for item in items})
        originals = {}
        if ids:
            result = hits(await self.indexer.search(ALERTS, queries.original_alerts(ids)))
            originals = {row["_source"]["id"]: project(row["_source"], queries.ALERT_FIELDS) for row in result}
        return {"items": [{"ai_alert": item, "original": originals.get(item["alert_id"])} for item in items],
                **page_result(cursor, rows, more)}

    async def page(self, name, params, export=False):
        incidents = name == "incidents"
        cursor = Cursor(self.state.signed, name, params)
        index = INCIDENTS if incidents else ALERTS
        ids = await run_in_threadpool(self.store.ids, params.triage) if incidents and params.triage else None
        others = await run_in_threadpool(self.store.assigned_elsewhere, self.state.settings.user[:64]) if incidents and params.mine else ()

        def query(size, after):
            if incidents:
                return queries.incident_query(params, cursor.bounds, size, after, ids, others)
            return queries.alert_query(params, cursor.bounds, size, after)

        async def convert(rows):
            if incidents:
                return await self.details(rows)
            return [project(row["_source"], queries.ALERT_FIELDS) for row in rows]

        if not export:
            rows, more = await self.fetch(index, query, MAX_RESULTS, params.limit, cursor.used, cursor.after)
            items = await convert(rows)
            result = {"items": items, "window": cursor.window(), **page_result(cursor, rows, more)}
            if not incidents:
                filters = {"agent.name": params.agent if params.agent and not params.agent.isdigit() else None,
                           "data.srcip": str(params.src) if params.src else None, "rule.id": params.rule_id}
                result["discover_url"] = discover_url(self.state.settings.dashboard_url, *cursor.window(), filters)
                for item in items:
                    data = item.get("data", {})
                    row_filters = {"agent.name": item.get("agent", {}).get("name"),
                                   "data.srcip": data.get("srcip") or data.get("src_ip"),
                                   "rule.id": item.get("rule", {}).get("id")}
                    item["discover_url"] = discover_url(self.state.settings.dashboard_url, *cursor.window(), row_filters)
            return result

        rows = []
        after = None
        while len(rows) < MAX_RESULTS:
            batch, more = await self.fetch(index, query, MAX_RESULTS, 100, len(rows), after)
            rows.extend(await convert(batch))
            if not more:
                break
            after = batch[-1]["sort"]
        return export_csv(name, clean(rows, self.state.redact))


def page_result(cursor, rows, more):
    used = cursor.used + len(rows)
    return {"next_cursor": cursor.next(rows) if more and used < MAX_RESULTS else None,
            "current_cursor": cursor.token(cursor.after, cursor.used) if cursor.after is not None else None,
            "capped": more and used >= MAX_RESULTS}


def export_csv(name, items):
    if name == "incidents":
        columns = ("ID incident", "Band", "Level tối đa", "Điểm phiên", "Nguồn", "Host", "Nhóm hành vi",
                   "Số alert", "Mở lúc", "Cập nhật lúc", "Trạng thái", "Ghi chú", "Người phụ trách", "Người cập nhật", "Giờ triage")
        rows = [(i["campaign_id"], i.get("ai", {}).get("priority_band"), i.get("severity_max"),
                 i.get("session_anomaly_max"), i.get("src"), i.get("hosts"), i.get("families"), i.get("members"),
                 i.get("first_seen"), i.get("last_seen"), STATES[i["triage"]["state"]], i["triage"]["note"],
                 i["triage"]["assignee"], i["triage"]["actor"], i["triage"]["updated_at"]) for i in items]
    else:
        columns = ("ID alert", "Thời gian", "ID agent", "Agent", "ID luật", "Level", "Mô tả", "IP nguồn", "MITRE",
                   "Log gốc")
        rows = []
        for i in items:
            agent, rule, data = i.get("agent", {}), i.get("rule", {}), i.get("data", {})
            rows.append((i.get("id"), i.get("timestamp"), agent.get("id"), agent.get("name"), rule.get("id"),
                         rule.get("level"), rule.get("description"), data.get("srcip") or data.get("src_ip"),
                         rule.get("mitre", {}).get("id"), i.get("full_log")))
    return csv_response(name, columns, rows)


@router.get("/api/incidents")
async def incidents(request: Request, params: Annotated[Incidents, Query()]):
    return await Events(request).page("incidents", params)


@router.get("/api/incidents.csv")
async def incidents_csv(request: Request, params: Annotated[Incidents, Query()]):
    return await Events(request).page("incidents", params, export=True)


@router.get("/api/incidents/{campaign_id}")
async def detail(request: Request, campaign_id: CampaignID):
    events = Events(request)
    incident = await events.incident(campaign_id)
    history = await run_in_threadpool(events.store.history, campaign_id)
    current = await run_in_threadpool(events.store.get_many, [campaign_id])
    incident["triage"] = current.get(campaign_id, events.initial(incident))
    if incident["triage"]["created"] is None:
        incident["triage"]["created"] = incident.get("first_seen")
    end = datetime.fromisoformat(incident["last_seen"]) + timedelta(milliseconds=1)
    filters = {"data.srcip": incident.get("src")}
    if not filters["data.srcip"] and len(incident.get("hosts", [])) == 1:
        filters["agent.name"] = incident["hosts"][0]
    return {"incident": incident, "history": history, "discover_url": discover_url(
        events.state.settings.dashboard_url, incident["first_seen"], end.isoformat(), filters)}


@router.get("/api/incidents/{campaign_id}/timeline")
async def timeline(request: Request, campaign_id: CampaignID, params: Annotated[Timeline, Query()]):
    return await Events(request).timeline(campaign_id, params)


@router.post("/api/incidents/{campaign_id}/triage")
async def change_triage(request: Request, campaign_id: CampaignID, change: Triage,
                        current: Annotated[dict, Depends(require_session)]):
    events = Events(request)
    incident = await events.incident(campaign_id)
    return await run_in_threadpool(events.store.update, campaign_id, change, current["user"], incident.get("first_seen"))


@router.get("/api/alerts")
async def alerts(request: Request, params: Annotated[Alerts, Query()]):
    try:
        async with asyncio.timeout(10):
            return await Events(request).page("alerts", params)
    except TimeoutError:
        raise ServiceError("Indexer", 504) from None


@router.get("/api/alerts.csv")
async def alerts_csv(request: Request, params: Annotated[Alerts, Query()]):
    try:
        async with asyncio.timeout(10):
            return await Events(request).page("alerts", params, export=True)
    except TimeoutError:
        raise ServiceError("Indexer", 504) from None
