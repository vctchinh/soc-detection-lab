"""Read indexed holdout events and evaluate baseline A and deployed G."""

import argparse
from datetime import datetime, timezone
import json
from pathlib import Path
import sys

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
from deploy_assets import request
from siem_ml_v2.ait_behavior_metrics import Evaluation, read_phases


def utc(value):
    parsed = datetime.fromisoformat(value)
    if parsed.tzinfo is None:
        raise ValueError("Dùng timestamp có timezone, ví dụ 2026-12-09T13:00:00Z.")
    return parsed.astimezone(timezone.utc)


def search(index, query, fields, sort):
    body = {"size": 500, "query": query, "_source": fields, "sort": sort}
    while True:
        page = request("templates", f"/{index}/_search", json.dumps(body).encode(),
                       "application/json", "POST")
        if page["timed_out"] or page["_shards"]["failed"]:
            raise ValueError(f"Truy vấn {index} trả kết quả thiếu.")
        hits = page["hits"]["hits"]
        yield from (hit["_source"] for hit in hits)
        if len(hits) < body["size"]:
            break
        body["search_after"] = hits[-1]["sort"]


def chunks(items):
    for offset in range(0, len(items), 300):
        yield items[offset:offset + 300]


def lab_rows(start, end, agent):
    alerts = list(search(
        "wazuh-ai-alerts-*",
        {"bool": {"filter": [{"term": {"configuration": "G"}},
                             {"range": {"@timestamp": {"gte": start.isoformat(), "lt": end.isoformat()}}}]}},
        ["alert_id", "@timestamp", "scored_at", "campaign_id"], ["@timestamp", "alert_id"],
    ))
    hosts = {}
    for ids in chunks([doc["alert_id"] for doc in alerts]):
        query = {"bool": {"filter": [{"terms": {"id": ids}}, {"term": {"agent.id": agent}}]}}
        for doc in search("wazuh-alerts-*", query, ["id", "agent.id"], ["id"]):
            hosts[doc["id"]] = doc["agent"]["id"]
    for doc in alerts:
        host = hosts.get(doc["alert_id"])
        if host is None:
            continue
        event = utc(doc["@timestamp"]).timestamp()
        scored = utc(doc["scored_at"]).timestamp() if "scored_at" in doc else event
        yield "lab", doc["campaign_id"], event, host, max(0, round((scored - event) * 1e9))


def rank(rows):
    incidents = {}
    for ids in chunks(sorted({row[1] for row in rows})):
        query = {"bool": {"filter": [{"terms": {"campaign_id": ids}}, {"term": {"configuration": "G"}}]}}
        for doc in search("wazuh-ai-incidents", query,
                          ["campaign_id", "severity_max", "first_seen", "members", "lane",
                           "ai.priority_key", "session_anomaly_max"], ["campaign_id"]):
            incidents[doc["campaign_id"]] = doc
    if {row[1] for row in rows} != incidents.keys():
        raise ValueError("Một số alert chưa có incident. Chờ service đồng bộ rồi đánh giá lại.")
    key_a = lambda doc: (doc["lane"] != "critical", -doc["severity_max"], -doc["members"],
                         utc(doc["first_seen"]), doc["campaign_id"])
    key_g = lambda doc: (-doc["ai"]["priority_key"], -doc["session_anomaly_max"],
                         utc(doc["first_seen"]), doc["campaign_id"])
    critical = sum(doc["lane"] == "critical" for doc in incidents.values())
    return {name: [doc["campaign_id"] for doc in sorted(incidents.values(), key=key)]
            for name, key in (("A", key_a), ("G", key_g))}, critical


def rate(metric):
    numerator, denominator = metric["numerator"], metric["denominator"]
    return f"{numerator}/{denominator} ({metric['value']:.1%})" if denominator else "0/0 (—)"


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--start", required=True, type=utc)
    parser.add_argument("--end", required=True, type=utc)
    parser.add_argument("--phases", required=True, type=Path)
    parser.add_argument("--agent-id", default="001")
    args = parser.parse_args()
    if not args.start < args.end:
        parser.error("--start phải trước --end")
    phases = read_phases(args.phases, ["lab"])
    if not phases["lab"] or any(
        phase.start < args.start.timestamp() or phase.end > args.end.timestamp() for phase in phases["lab"]
    ):
        parser.error("CSV cần ít nhất một phase lab nằm trọn trong cửa sổ đánh giá")
    rows = list(lab_rows(args.start, args.end, args.agent_id))
    ordered, critical = rank(rows)
    evaluation = Evaluation(phases, rows)

    print("# Lab holdout\n")
    print(f"Agent `{args.agent_id}`. UTC {args.start.isoformat()} đến {args.end.isoformat()} (không gồm mốc cuối).")
    print(f"Có {len(rows)} alert G đã đối chiếu với Wazuh và {len(ordered['G'])} incident.")
    print(f"Coverage trên tập cảnh báo đã đối chiếu {rate(evaluation.summary()['siem_coverage'])}.")
    print("Thứ hạng dùng snapshot incident tại lúc truy vấn. Kết quả có thể thay đổi khi incident nhận thêm sự kiện.")
    print("\n| Cấu hình | Recall@10 | Recall@20 | Recall@50 | Workload@80% |")
    print("| --- | --- | --- | --- | ---: |")
    for name, order in ordered.items():
        metrics = evaluation.metrics(order, critical)
        recall = [rate(metrics["budgets"][f"K{k}"]["recall"]) for k in (10, 20, 50)]
        workload = metrics["workload_at_coverage"]["0.8"]
        print(f"| {name} | {' | '.join(recall)} | {workload if workload is not None else '—'} |")


if __name__ == "__main__":
    try:
        main()
    except (ValueError, KeyError, OSError) as exc:
        sys.exit(str(exc) if isinstance(exc, ValueError) else "Không đọc được dữ liệu holdout hoặc cấu hình Indexer.")
