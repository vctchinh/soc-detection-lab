"""Bridge the existing evaluator to the Console's read-only Indexer client."""

import asyncio
from contextvars import ContextVar
from datetime import datetime, timezone
import importlib.util
from pathlib import Path
import sys
from time import monotonic

from fastapi import APIRouter, Depends, HTTPException, Request
from starlette.concurrency import run_in_threadpool

from ..clients.indexer import AI_ALERTS, ALERTS, INCIDENTS
from ..clients.common import ServiceError
from ..models import Holdout
from ..security import require_session


router = APIRouter(dependencies=[Depends(require_session)])
ROOT = Path(__file__).resolve().parents[3]
sys.path.insert(0, str(ROOT / "ml/src"))
spec = importlib.util.spec_from_file_location("_soc_holdout_eval", ROOT / "ml/deploy/lab/holdout_eval.py")
evaluator = importlib.util.module_from_spec(spec)
spec.loader.exec_module(evaluator)
from siem_ml_v2.ait_behavior_metrics import Phase

bridge = ContextVar("holdout_bridge")
INDEXES = {"wazuh-alerts-*": ALERTS, AI_ALERTS: AI_ALERTS, INCIDENTS: INCIDENTS}


def search(index, query, fields, sort):
    loop, client, budget = bridge.get()
    body = {"size": 500, "query": query, "_source": fields, "sort": sort}
    while True:
        budget["pages"] += 1
        if budget["pages"] > 400:
            raise HTTPException(422, "Holdout vượt giới hạn 400 lượt truy vấn. Hãy thu hẹp khoảng thời gian.")
        remaining = budget["deadline"] - monotonic()
        if remaining <= 0:
            raise HTTPException(504, "Holdout vượt quá 60 giây. Hãy thu hẹp khoảng thời gian.")
        pending = asyncio.run_coroutine_threadsafe(client.search(INDEXES[index], body.copy()), loop)
        try:
            result = pending.result(timeout=min(10, remaining))
        except TimeoutError:
            pending.cancel()
            raise ServiceError("Indexer", 504) from None
        rows = result["hits"]["hits"]
        budget["rows"] += len(rows)
        if budget["rows"] > 50_000:
            raise HTTPException(422, "Holdout vượt giới hạn 50.000 bản ghi đọc. Hãy thu hẹp khoảng thời gian.")
        yield from (row["_source"] for row in rows)
        if len(rows) < body["size"]:
            return
        body["search_after"] = rows[-1]["sort"]


# The module is loaded privately for the Console. Its CLI, rank and metrics stay intact.
evaluator.search = search


def run_evaluation(params):
    start, end = params.bounds()
    phases = {"lab": [Phase("lab", phase.name, phase.start.timestamp(), phase.end.timestamp())
                      for phase in sorted(params.phases, key=lambda phase: phase.start)]}
    rows = list(evaluator.lab_rows(start, end, params.agent_id))
    ordered, critical = evaluator.rank(rows)
    evaluation = evaluator.Evaluation(phases, rows)
    coverage = evaluator.rate(evaluation.summary()["siem_coverage"])
    summary = {"alerts": len(rows), "incidents": len(ordered["G"]), "coverage": coverage}
    markdown = [
        "# Lab holdout", "", f"Agent {params.agent_id}. UTC {start.isoformat()} đến {end.isoformat()}.",
        f"Thời điểm đánh giá UTC {datetime.now(timezone.utc).isoformat()}.",
        f"Alert G đối chiếu được: {len(rows)}. Incident: {len(ordered['G'])}. Coverage: {coverage}.",
        "", "| Cấu hình | Recall@10 | Recall@20 | Recall@50 | Workload@80% |",
        "| --- | --- | --- | --- | ---: |",
    ]
    metrics_rows = []
    for name, order in ordered.items():
        metrics = evaluation.metrics(order, critical)
        recall = [evaluator.rate(metrics["budgets"][f"K{k}"]["recall"]) for k in (10, 20, 50)]
        workload = metrics["workload_at_coverage"]["0.8"]
        metrics_rows.append({"configuration": name, "recall": recall, "workload": workload})
        markdown.append(f"| {name} | {' | '.join(recall)} | {workload if workload is not None else '—'} |")
    return {"summary": summary, "items": metrics_rows, "markdown": "\n".join(markdown) + "\n"}


@router.post("/api/holdout")
async def holdout(request: Request, params: Holdout):
    state = request.app.state
    if state.holdout_lock.locked():
        raise HTTPException(429, "Đang có một lượt đánh giá holdout.")
    async with state.holdout_lock:
        budget = {"rows": 0, "pages": 0, "deadline": monotonic() + 60}
        token = bridge.set((asyncio.get_running_loop(), state.indexer, budget))
        try:
            return await run_in_threadpool(run_evaluation, params)
        except (KeyError, TypeError):
            raise HTTPException(502, "Dữ liệu Indexer thiếu trường cần cho holdout.") from None
        except ValueError:
            raise HTTPException(422, "Không thể tính holdout. Kiểm tra độ dài cửa sổ và đợi AI đồng bộ incident.") from None
        finally:
            bridge.reset(token)
