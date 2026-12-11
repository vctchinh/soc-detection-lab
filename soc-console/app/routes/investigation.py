from collections import Counter
from datetime import datetime, timedelta, timezone
from math import expm1, isfinite
from typing import Annotated

from fastapi import APIRouter, Depends, HTTPException, Query, Request
from starlette.concurrency import run_in_threadpool

from .. import queries
from ..clients.indexer import AI_ALERTS, ALERTS, INCIDENTS
from ..data import Cursor, hits, project
from ..discover import discover_url
from ..models import Actors, CampaignID, Changes, Page
from ..security import require_session
from ..stages import EXECUTION_FAMILIES, STAGE_MAP, STAGE_NAMES, stage_for
from .events import Events, page_result


router = APIRouter(dependencies=[Depends(require_session)])
ACTOR_CONTEXT = ["id", "timestamp", "agent.name", "rule.id", "rule.description", "rule.groups",
                 "rule.mitre.id", "rule.mitre.technique", "data.srcip", "data.src_ip", "data.proto", "data.app_proto"]
DISCLAIMER = "Giải thích mô tả, dựa trên phân phối dữ liệu gần đây; không phải xác suất tấn công."
FEATURE_LABELS = {
    "s_families": "Số nhóm hành vi",
    "s_ports": "Số cổng đích",
    "s_hosts": "Số host",
    "s_stage_max": "Chỉ số giai đoạn cao nhất",
    "s_stage_ups": "Số lần chuyển lên giai đoạn cao hơn",
    "s_burst": "Mức dồn dập",
    "s_max_rank5": "Phân vị hoạt động 5 phút của host",
    "s_rate_per_min": "Tốc độ cảnh báo mỗi phút",
}
COUNT_FEATURES = {"s_families", "s_ports", "s_hosts", "s_stage_ups"}


async def scan(indexer, builder, maximum):
    rows, after = [], None
    while len(rows) < maximum:
        size = min(200, maximum - len(rows))
        page = hits(await indexer.search(INCIDENTS, builder(size, after)))
        rows.extend(row["_source"] for row in page)
        if len(page) < size:
            return rows, False
        after = page[-1]["sort"]
    return rows, True


@router.get("/api/incidents/changes")
async def changes(request: Request, params: Annotated[Changes, Query()]):
    state = request.app.state
    cursor = Cursor(state.signed, "changes", params)
    start = params.since.astimezone(timezone.utc)
    end = datetime.now(timezone.utc)
    if cursor.bounds:
        start, end = cursor.bounds
    else:
        cursor.bounds = (start, end)
    if start > end or end - start > timedelta(days=30):
        raise HTTPException(422, "Mốc theo dõi phải nằm trong 30 ngày gần nhất.")
    local = await run_in_threadpool(state.store.changed, start, end)
    rows = hits(await state.indexer.search(
        INCIDENTS, queries.incident_changes((start, end), 201, cursor.after, list(local))))
    items = []
    for row in rows[:200]:
        item = project(row["_source"], queries.CHANGE_FIELDS)
        item["triage_updated_at"] = local.get(item["campaign_id"])
        items.append(item)
    return {"items": items, "through": end.isoformat(),
            "next_cursor": cursor.next(rows[:200]) if len(rows) > 200 else None}


def explanations(values, aggs, source):
    items = []
    for name in queries.SESSION_FIELDS:
        if name not in values:
            continue
        group = aggs.get(name, {})
        samples = group.get("doc_count", 0)
        rank = group.get("rank", {}).get("values", [])
        percentile = rank[0]["value"] if samples >= 500 and rank else None
        if percentile is not None:
            percentile = round(max(0, min(100, percentile)), 1) if isfinite(percentile) else None
        raw = values[name]
        value = round(expm1(raw)) if name in COUNT_FEATURES and 0 <= raw < 20 else round(raw, 3)
        items.append({"feature": name, "label": FEATURE_LABELS[name], "value": value,
                      "samples": samples, "percentile": percentile})
    ranked = sorted((item for item in items if item["percentile"] is not None),
                    key=lambda item: item["percentile"], reverse=True)
    sentences = []
    for item in ranked[:3]:
        label, value, rank = item["label"], item["value"], item["percentile"]
        if item["feature"] == "s_ports":
            subject = f"Nguồn {source}" if source else "Phiên"
            label = f"{subject} chạm {value} cổng đích khác nhau"
        elif item["feature"] == "s_stage_max" and value == int(value) and 0 < value < len(STAGE_NAMES):
            label = f"Phiên đạt giai đoạn {STAGE_NAMES[int(value)]}"
        else:
            label = f"{label} của phiên đạt {value:g}"
        sentences.append(f"{label}, ở phân vị {rank:g}% so với hoạt động G trong 7 ngày qua.")
    return items, sentences


@router.get("/api/incidents/{campaign_id}/explain")
async def explain(request: Request, campaign_id: CampaignID):
    events = Events(request)
    incident = await events.incident(campaign_id)
    state = request.app.state

    async def calculate():
        members = hits(await state.indexer.search(AI_ALERTS, queries.explanation_alert(campaign_id)))
        alert = project(members[0]["_source"], queries.AI_FIELDS) if members else {}
        values = {name: float(value) for name, value in alert.get("ai", {}).get("session_features", {}).items()
                  if isinstance(value, (int, float)) and isfinite(value)}
        groups = {}
        if values:
            key = ("percentiles", tuple(sorted(values.items())))

            async def ranks():
                now = datetime.now(timezone.utc)
                result = await state.indexer.search(AI_ALERTS, queries.explanation_percentiles(now, values))
                return result.get("aggregations", {})

            groups = await state.cache.get(key, 600, ranks)
        items, sentences = explanations(values, groups, incident.get("src"))
        return {"items": items, "sentences": sentences, "alert_id": alert.get("alert_id"),
                "unavailable": [name for name in queries.SESSION_FIELDS if name not in values],
                "note": DISCLAIMER, "low_sample": not any(i["percentile"] is not None for i in items)}

    return await calculate()


def actor_keys(incident):
    if incident.get("src"):
        return [("src", incident["src"])]
    return [("host", host) for host in sorted(set(incident.get("hosts", []))) if host]


def actor_summary(kind, key, incidents):
    families = set().union(*(doc.get("families", []) for doc in incidents))
    hosts = set().union(*(doc.get("hosts", []) for doc in incidents))
    stages = sorted({STAGE_MAP[name] for name in families if name in STAGE_MAP})
    return {
        "key": f"{kind}:{key}", "name": key, "kind": kind, "incidents": len(incidents),
        "alerts": sum(doc.get("members", 0) for doc in incidents),
        "level": max(doc.get("severity_max", 0) for doc in incidents),
        "anomaly": max(doc.get("session_anomaly_max", 0) for doc in incidents),
        "first_seen": min(doc["first_seen"] for doc in incidents),
        "last_seen": max(doc["last_seen"] for doc in incidents),
        "families": sorted(families), "hosts": sorted(hosts), "stages": [STAGE_NAMES[n] for n in stages],
    }


@router.get("/api/actors")
async def actors_list(request: Request, params: Annotated[Actors, Query()]):
    state = request.app.state
    bounds = params.bounds()
    rows, capped = await scan(state.indexer, lambda size, after: queries.actors(bounds, size, after), 10_000)
    grouped = {}
    for row in rows:
        for key in actor_keys(row):
            grouped.setdefault(key, []).append(row)
    items = [actor_summary(*key, docs) for key, docs in grouped.items()]
    items.sort(key=lambda item: (-item["level"], -item["anomaly"], item["first_seen"], item["key"]))
    return {"items": items[:params.limit], "total": len(items), "capped": capped,
            "window": [value.isoformat() for value in bounds]}


def stage_timeline(incidents, pairs):
    inferred, direct = {}, {}
    for incident in incidents:
        for family in incident.get("families", []):
            stage = stage_for(family, ())
            if stage is not None:
                at = incident["first_seen"]
                inferred[stage] = min(inferred.get(stage, at), at)
    for alert, original in pairs:
        groups = original.get("rule", {}).get("groups", [])
        data = original.get("data", {})
        observed = [*groups, data.get("proto"), data.get("app_proto")]
        stages = {stage_for(name.lower(), groups) for name in observed if isinstance(name, str)}
        if any(stage_for(family, groups) == 3 for family in EXECUTION_FAMILIES):
            stages.add(3)
        at = original.get("timestamp") or alert["@timestamp"]
        for stage in stages - {None}:
            direct[stage] = min(direct.get(stage, at), at)
    return [{"stage": name, "first_seen": direct.get(stage, inferred.get(stage)),
             "basis": "alert" if stage in direct else "incident" if stage in inferred else None}
            for stage, name in enumerate(STAGE_NAMES)]


@router.get("/api/actors/{key}")
async def actor_detail(request: Request, key: str, params: Annotated[Page, Query()]):
    kind, sep, value = key.partition(":")
    if not sep or kind not in {"src", "host"} or not 1 <= len(value) <= 128 or any(ord(ch) < 32 for ch in value):
        raise HTTPException(422, "Mã tác nhân không hợp lệ.")
    events = Events(request)
    state = events.state
    cursor = Cursor(state.signed, "actors", params, key)
    bounds = cursor.bounds
    source, more = await events.fetch(INCIDENTS, lambda size, after: queries.actors(bounds, size, after, kind, value),
                                      10_000, params.limit, cursor.used, cursor.after)
    if not source:
        raise HTTPException(404, "Không có incident cho tác nhân trong khoảng đã chọn.")
    docs = [project(hit["_source"], queries.INCIDENT_FIELDS) for hit in source]
    alerts = hits(await state.indexer.search(
        AI_ALERTS, queries.actor_alerts([doc["campaign_id"] for doc in docs], bounds, 200)))
    members = [project(hit["_source"], queries.AI_FIELDS) for hit in alerts]
    originals = {}
    if members:
        result = await state.indexer.search(ALERTS, queries.original_alerts(
            list({member["alert_id"] for member in members}), ACTOR_CONTEXT))
        originals = {row["_source"]["id"]: project(row["_source"], ACTOR_CONTEXT) for row in hits(result)}
    pairs = [(alert, originals.get(alert["alert_id"], {})) for alert in members]
    techniques = Counter(technique for _, original in pairs
                         for technique in set(original.get("rule", {}).get("mitre", {}).get("id", [])))
    filters = {"data.srcip": value} if kind == "src" else {"agent.name": value}
    return {"actor": actor_summary(kind, value, docs), "incidents": docs,
            "alerts": [{"ai_alert": alert, "original": original} for alert, original in pairs],
            "stages": stage_timeline(docs, pairs),
            "mitre": [{"id": tech, "count": count} for tech, count in techniques.most_common()],
            "alerts_capped": len(members) == 200, **page_result(cursor, source, more),
            "discover_url": discover_url(state.settings.dashboard_url, *(v.isoformat() for v in bounds), filters)}
