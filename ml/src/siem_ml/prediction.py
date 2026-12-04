"""Bounded offline prediction on Wazuh alert JSONL."""
from collections import Counter, OrderedDict
import json
import time

import numpy as np
from threadpoolctl import threadpool_limits

from .alerts import History, adapt
from .common import write_json
from .evaluation import aligned_scores
from .features import extract


class Predictor:
    def __init__(self, loaded, partition):
        self.model, self.prep, self.contract, self.metadata = loaded
        self.history = History(**self.metadata["history"])
        self.partition = partition
        self.seen = 0
        self.recent = OrderedDict()

    def predict(self, records):
        rows, positions, output = [], [], []
        m = self.metadata
        key = "predicted_phase_group" if m["target_kind"] == "interval" else "predicted_annotation_category"
        for record in records:
            self.seen += 1
            row = {"model_version": m["model_version"], "feature_contract_version": self.contract.version,
                   "taxonomy_version": m["taxonomy_version"], "label_policy": m["target_kind"],
                   key: None, "class_scores": None, "score_status": "unsupported",
                   "confidence_status": "unavailable", "reason": None, "arrival_seq": self.seen}
            try:
                alert = adapt(record, domain="local", partition=self.partition, ordinal=self.seen)
                row.update(source_kind=alert.source, dedup_key=alert.dedup_key.hex(),
                           correlation_id=alert.correlation_id, clock_origin=alert.clock_origin)
                if alert.dedup_key in self.recent:
                    row.update(score_status="duplicate", reason="recent_canonical_duplicate")
                else:
                    self.recent[alert.dedup_key] = None
                    if len(self.recent) > 32768:
                        self.recent.popitem(last=False)
                    rows.append(extract(alert, self.history, self.contract.columns))
                    positions.append(len(output))
            except ValueError as exc:
                row["reason"] = str(exc)
            output.append(row)
        if rows:
            table = self.contract.transform({k: np.asarray(v) for k, v in zip(self.contract.columns, zip(*rows))})
            novel = self.prep.unknown(table)
            scores = aligned_scores(self.model, self.prep.transform(table), len(m["taxonomy"]))
            for i, pos in enumerate(positions):
                probability = scores[i]
                confident = probability.max() >= m["confidence_threshold"]
                unknown = [field for field, unseen in novel.items() if unseen[i]]
                output[pos].update({
                    key: m["taxonomy"][probability.argmax()] if confident else None,
                    "class_scores": dict(zip(m["taxonomy"], probability.tolist(), strict=True)),
                    "score_status": ("scored_with_unknown_categories" if unknown else "scored") if confident else "unknown",
                    "confidence_status": "above_validation_threshold" if confident else "abstained",
                    "unseen_feature_categories": unknown,
                    "reason": "below_validation_threshold" if not confident else None,
                })
        return output


def records(path):
    with path.open(encoding="utf-8") as reader:
        for line in reader:
            try:
                yield json.loads(line)
            except ValueError:
                yield None


def _predict(inputs, output, loaded, batch_size):
    if not 1 <= batch_size <= 512:
        raise ValueError("Batch size must be 1..512")
    from itertools import islice
    totals, timing, per_run = Counter(), [], {}
    start = time.monotonic()
    with output.open("x", encoding="utf-8") as writer, threadpool_limits(limits=1):
        for name, path in inputs:
            predictor = Predictor(loaded, name)
            stream = records(path)
            counts = Counter()
            while chunk := list(islice(stream, batch_size)):
                tick = time.perf_counter()
                predictions = predictor.predict(chunk)
                timing.append((time.perf_counter() - tick) * 1000)
                for result in predictions:
                    counts[result["score_status"]] += 1
                    counts["source:" + result.get("source_kind", "-")] += 1
                    counts["rows"] += 1
                    counts["rows_with_unseen_categories"] += bool(result.get("unseen_feature_categories"))
                    writer.write(json.dumps({"partition": name} | result, allow_nan=False) + "\n")
            counts.update({f"history:{k}": v for k, v in predictor.history.stats.items()})
            totals.update(counts)
            per_run[name] = dict(counts)
    seconds = time.monotonic() - start
    return {"counts": dict(totals), "per_run": per_run, "wall_seconds": seconds,
            "rows_per_second": totals["rows"] / seconds, "batch_size": batch_size,
            "batch_latency_ms_p50_p95": np.percentile(timing, [50, 95]).tolist() if timing else [],
            "accuracy_status": "local alerts are unadjudicated"}


def predict_file(source, destination, loaded, batch_size=128):
    return _predict([(source.stem, source)], destination, loaded, batch_size)


def shadow(root, output, stats, loaded, batch_size=128):
    inputs = [(path.parent.name, path) for path in sorted(root.glob("*/alerts.json"))]
    if not inputs:
        raise ValueError("No local raw alerts.json files")
    result = _predict(inputs, output, loaded, batch_size)
    write_json(stats, result)
    return result


def schema_replay(root, history_settings, names):
    """Inspect local inputs without loading an artifact or fitting."""
    totals, per_run = Counter(), {}
    for path in sorted(root.glob("*/alerts.json")):
        state = History(**history_settings)
        counts = Counter()
        for i, record in enumerate(records(path), 1):
            counts["rows"] += 1
            try:
                alert = adapt(record, domain="local", partition=path.parent.name, ordinal=i)
                extract(alert, state, names)
                counts["supported"] += 1
                counts["source:" + alert.source] += 1
            except ValueError as exc:
                counts["unsupported"] += 1
                counts["reason:" + str(exc)] += 1
        counts.update({f"history:{k}": v for k, v in state.stats.items()})
        per_run[path.parent.name] = dict(counts)
        totals.update(counts)
    if not per_run:
        raise ValueError("No local alert streams found")
    return {"per_run": per_run, "counts": dict(totals), "rows_scored": 0}
