"""Print aggregate FileSink metrics without exposing document bodies."""
import json
from pathlib import Path
import sqlite3
import sys


def summarize(root):
    by_kind = {"alerts": set(), "incidents": set()}
    for path in sorted((root / "preview").glob("*.jsonl")):
        kind = "incidents" if path.stem == "wazuh-ai-incidents" else "alerts"
        for line in path.read_text(encoding="utf-8").splitlines():
            doc = json.loads(line)
            assert doc["_source"]["configuration"] == "G"
            if doc["_id"] in by_kind[kind]:
                raise ValueError(f"duplicate external ID in {kind}")
            by_kind[kind].add(doc["_id"])
    with sqlite3.connect((root / "state/service.sqlite").as_uri() + "?mode=ro", uri=True) as db:
        checkpoint = db.execute("SELECT sequence,position FROM batches ORDER BY sequence DESC LIMIT 1").fetchone()
        outbox = dict(db.execute("SELECT state,count(*) FROM outbox GROUP BY state"))
    health_path = root / "state/health.json"
    health = json.loads(health_path.read_text()) if health_path.exists() else {}
    return dict(documents={kind: len(ids) for kind, ids in by_kind.items()}, checkpoint=checkpoint,
                checkpoint_file_bytes=(root / "state/checkpoint.bin").stat().st_size,
                outbox=outbox, latency_ms=health.get("latency_ms"), rss_mib=health.get("rss_mib"),
                alerts_per_s=health.get("alerts_per_s"), event_lag_s=health.get("event_lag_s"),
                counters=health.get("counters"))


if __name__ == "__main__":
    print(json.dumps(summarize(Path(sys.argv[1]).resolve()), ensure_ascii=False, indent=2))
