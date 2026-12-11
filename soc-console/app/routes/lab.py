import asyncio
from datetime import datetime, timedelta, timezone
from typing import Annotated
import xml.etree.ElementTree as ET

from fastapi import APIRouter, Depends, HTTPException, Query, Request
from starlette.concurrency import run_in_threadpool

from ..clients.common import ServiceError
from ..clients.indexer import AI_ALERTS, ALERTS, INCIDENTS
from ..data import ai_health, buckets, hits, local_rules, project, total
from ..models import AgentID, AgentPage, OverviewWindow
from .. import queries
from ..security import require_session


router = APIRouter(dependencies=[Depends(require_session)])


async def capture(awaitable):
    try:
        return await awaitable, None
    except ServiceError as error:
        return None, error.message


@router.get("/api/overview")
async def overview(request: Request, params: Annotated[OverviewWindow, Query()]):
    state = request.app.state
    key = ("overview", params.period, params.start, params.end)
    return await state.cache.get(key, 15, lambda: overview_data(state, params))


async def overview_data(state, params):
    start, end = params.bounds()
    (alerts, e1), (incidents, e2), (active, e3), (disconnected, e4), health = await asyncio.gather(
        capture(state.indexer.search(ALERTS, queries.overview(start, end, False))),
        capture(state.indexer.search(INCIDENTS, queries.overview(start, end, True))),
        capture(state.manager.agents(limit=1, status="active")),
        capture(state.manager.agents(limit=1, status="disconnected")),
        run_in_threadpool(ai_health, state.settings.health, state.settings),
    )
    counts = [total(alerts) if alerts is not None else None, total(incidents) if incidents is not None else None]
    result = {
        "window": [start.isoformat(), end.isoformat()],
        "alerts_total": counts[0], "incidents_total": counts[1],
        "levels": {b["key"]: b["doc_count"] for b in buckets(alerts or {}, "distribution")},
        "bands": {b["key"]: b["doc_count"] for b in buckets(incidents or {}, "distribution")},
        "agents": {"active": active["total"] if active else None,
                   "disconnected": disconnected["total"] if disconnected else None},
        "health": health, "reduction": (1 - counts[1] / counts[0]) if counts[0] and counts[1] is not None else None,
        "errors": list(dict.fromkeys(error for error in (e1, e2, e3, e4) if error)),
    }
    if params.start is None and params.period in (None, "24h"):
        result.update(alerts_24h=counts[0], incidents_24h=counts[1])
    return result


@router.get("/api/health/pipeline")
async def pipeline_health(request: Request):
    state = request.app.state

    async def collect():
        end = datetime.now(timezone.utc)
        start = end - timedelta(days=1)
        (alerts, alert_error), (ai, ai_error), samples = await asyncio.gather(
            capture(state.indexer.search(ALERTS, queries.pipeline_volume(start, end, False))),
            capture(state.indexer.search(AI_ALERTS, queries.pipeline_volume(start, end, True))),
            run_in_threadpool(state.store.health_series, int(start.timestamp())),
        )
        return {
            "samples": samples,
            "alerts": [[b["key"], b["doc_count"] / 5] for b in buckets(alerts or {}, "per_interval")],
            "ai": [[b["key"], b["doc_count"] / 5] for b in buckets(ai or {}, "per_interval")],
            "avg_alerts": total(alerts) / 1440 if alerts is not None else None,
            "avg_ai": total(ai) / 1440 if ai is not None else None,
            "e2e": {"available": False, "note": "Template hiện chỉ có scored_at, chưa có timestamp ingest AI. "
                    "Độ trễ sự kiện và p95 đọc → gửi lấy từ health worker."},
            "errors": [error for error in (alert_error, ai_error) if error],
        }

    return await state.cache.get(("pipeline",), 15, collect)


@router.get("/api/agents")
async def agents(request: Request, params: Annotated[AgentPage, Query()]):
    return await request.app.state.manager.agents(params.offset, params.limit)


@router.get("/api/agents/{agent_id}")
async def agent(request: Request, agent_id: AgentID):
    state = request.app.state
    records = await state.manager.agents(limit=1, agent_id=agent_id)
    if not records["items"]:
        raise HTTPException(404, "Không tìm thấy agent.")
    (sca, e1), (alerts, e2) = await asyncio.gather(
        capture(state.manager.sca(agent_id)),
        capture(state.indexer.search(ALERTS, queries.latest_alerts(agent_id))),
    )
    return {"agent": records["items"][0], "sca": sca,
            "alerts": [project(row["_source"], queries.ALERT_FIELDS) for row in hits(alerts)] if alerts else None,
            "errors": [error for error in (e1, e2) if error]}


@router.get("/api/rules")
async def rules(request: Request):
    state = request.app.state
    try:
        items = await run_in_threadpool(local_rules, state.settings.rules)
    except (OSError, ValueError, KeyError, ET.ParseError):
        raise HTTPException(503, "Không đọc được tệp luật tùy chỉnh.") from None
    if items:
        result = await state.indexer.search(
            ALERTS, queries.rule_counts([item["id"] for item in items], datetime.now(timezone.utc)))
        counts = {str(row["key"]): (row["last_day"]["doc_count"], row["doc_count"])
                  for row in buckets(result, "rules")}
        for item in items:
            item["hits_24h"], item["hits_7d"] = counts.get(item["id"], (0, 0))
    return {"items": items}
