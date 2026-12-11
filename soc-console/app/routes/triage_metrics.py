from collections import Counter
from datetime import datetime
from statistics import median
from typing import Annotated, Literal

from fastapi import APIRouter, Depends, HTTPException, Query, Request, Response
from starlette.concurrency import run_in_threadpool

from .. import queries
from ..clients.indexer import INCIDENTS
from ..data import csv_response, hits
from ..models import BulkTriage, TriageMetrics
from ..security import require_session
from ..triage import INITIAL
from .events import STATES
from .investigation import scan


router = APIRouter(dependencies=[Depends(require_session)])


@router.post("/api/incidents/bulk-triage")
async def bulk_triage(request: Request, batch: BulkTriage, session: Annotated[dict, Depends(require_session)]):
    state = request.app.state
    result = await state.indexer.search(INCIDENTS, queries.incidents_by_id([item.campaign_id for item in batch.items]))
    incidents = {hit["_source"]["campaign_id"]: hit["_source"] for hit in hits(result)}
    if any(item.campaign_id not in incidents for item in batch.items):
        raise HTTPException(404, "Không tìm thấy một hoặc nhiều incident trong lô triage.")
    changes = [(item.campaign_id, item, incidents[item.campaign_id].get("first_seen")) for item in batch.items]
    return {"items": await run_in_threadpool(state.store.update_many, changes, session["user"])}


def seconds_between(start, end):
    if start and end:
        delta = (datetime.fromisoformat(end) - datetime.fromisoformat(start)).total_seconds()
        return delta if delta >= 0 else None
    return None


def distribution(values):
    values = sorted(value for value in values if value is not None)
    if not values:
        return {"n": 0, "median_s": None, "p90_s": None}
    position = (len(values) - 1) * 0.9
    left = int(position)
    right = min(left + 1, len(values) - 1)
    return {"n": len(values), "median_s": median(values),
            "p90_s": round(values[left] + (values[right] - values[left]) * (position - left), 3)}


def metrics(ordered, records):
    states, ack, resolution = [], [], []
    for item in ordered:
        record = records.get(item["campaign_id"], INITIAL)
        states.append(record["state"])
        ack.append(seconds_between(record["created"] or item.get("first_seen"), record["acknowledged"]))
        resolution.append(seconds_between(record["acknowledged"], record["resolved"]))
    counts = Counter(states)
    top = []
    for k in (10, 20, 50):
        subset = states[:k]
        false = subset.count("false_positive")
        top.append({"k": k, "seen": len(subset), "false_positive": false,
                    "rate": false / len(subset) if subset else None})
    return {"states": {name: counts[name] for name in STATES},
            "mtta": distribution(ack), "mttr": distribution(resolution), "fp_at_k": top}


async def evaluate(state, params):
    bounds = params.bounds()
    rows, capped = await scan(state.indexer, lambda size, after: queries.triage_scope(params, bounds, size, after), 10_000)
    records = await run_in_threadpool(state.store.get_many, [item["campaign_id"] for item in rows])
    return {**metrics(rows, records), "window": [value.isoformat() for value in bounds],
            "band": params.band, "capped": capped}


@router.get("/api/triage/metrics")
async def triage_metrics(request: Request, params: Annotated[TriageMetrics, Query()]):
    return await evaluate(request.app.state, params)


@router.get("/api/triage/metrics/{format}")
async def triage_metrics_export(request: Request, format: Literal["csv", "md"], params: Annotated[TriageMetrics, Query()]):
    result = await evaluate(request.app.state, params)
    rows = [(STATES[key], count) for key, count in result["states"].items()]
    for key in ("mtta", "mttr"):
        value = result[key]
        rows.extend([(f"{key.upper()} - số mẫu", value["n"]), (f"{key.upper()} - trung vị (giây)", value["median_s"]),
                     (f"{key.upper()} - p90 (giây)", value["p90_s"])])
    for value in result["fp_at_k"]:
        rate = "—" if value["rate"] is None else f"{value['rate']:.1%}"
        rows.append((f"FP@{value['k']}", f"{value['false_positive']}/{value['seen']} ({rate})"))
    rows.extend([("Bắt đầu UTC", result["window"][0]), ("Kết thúc UTC", result["window"][1]),
                 ("Band", result["band"] or "Tất cả"), ("Đạt giới hạn dữ liệu", "Có" if result["capped"] else "Không")])
    if format == "csv":
        return csv_response("triage-metrics", ("Chỉ số", "Giá trị"), rows)
    table = "\n".join(f"| {label} | {'—' if value is None else value} |" for label, value in rows)
    return Response(f"# Chỉ số triage\n\n| Chỉ số | Giá trị |\n| --- | --- |\n{table}\n",
                    media_type="text/markdown; charset=utf-8",
                    headers={"Content-Disposition": 'attachment; filename="triage-metrics.md"'})
