"""Tail Wazuh alerts, score complete arrivals, and deliver committed documents."""
import argparse
from collections import Counter
from dataclasses import asdict
from hashlib import file_digest, sha256
import json
import os
from pathlib import Path
import resource
import signal
import time
import logging
from urllib.parse import urlsplit

import joblib
import numpy as np
from threadpoolctl import threadpool_limits

from siem_ml.alerts import adapt
from siem_ml.common import read_json
from ..behavior.engine import BehaviorEngine
from ..behavior.model import SingleAlertScorer
from .checkpoint import encode, publish
from .dedup import Deduplicator
from .indexer import FileSink, IndexerWriter
from .outbox import Document, Outbox
from .pipeline import PipelineState, score_one, timestamp
from .reorder import ReorderBuffer
from .storage import atomic_write, scratch_path
from .tailer import AlertTailer

DEFAULT_BATCH = 48
DEFAULT_FLUSH = 0.05
FULL_CHECKPOINT_INTERVAL = 16
INCIDENT_INDEX = "wazuh-ai-incidents"


def quantiles(values):
    if not values:
        return {}
    return {f"p{q}": float(v) for q, v in zip((50, 95, 99), np.percentile(values, (50, 95, 99)))}


def g_writer(config, insecure_lab):
    url = os.environ["WAZUH_INDEXER_URL"]
    parsed = urlsplit(url)
    ca = os.environ.get("WAZUH_INDEXER_CA")
    if insecure_lab:
        logging.warning("--insecure-lab: TLS certificate verification disabled")
        if parsed.scheme != "https" and parsed.hostname not in ("127.0.0.1", "::1"):
            raise ValueError("insecure HTTP is restricted to loopback")
    elif parsed.scheme != "https" or not ca:
        raise ValueError("configuration G requires HTTPS and WAZUH_INDEXER_CA")
    return IndexerWriter(url, verify_tls=not insecure_lab, ca_path=ca,
                         username_env="WAZUH_INDEXER_USER", timeout=float(config.get("http_timeout_s", 5)))


class Service:
    def __init__(self, config, *, insecure_lab=False):
        self.config = config
        self.batch_size = int(config.get("batch_size", DEFAULT_BATCH))
        self.flush_interval = float(config.get("flush_interval_s", DEFAULT_FLUSH))
        if self.batch_size < 1 or self.flush_interval <= 0:
            raise ValueError("invalid service batching configuration")
        self.domain = config.get("domain", "local")
        self.partition = config.get("namespace", "local")
        if self.domain == "ait":
            train = read_json(Path("ml/configs/training.json"))["split"]["train"]
            if self.partition not in train:
                raise ValueError("service replay requires a train scenario")
        elif self.domain != "local":
            raise ValueError("invalid source domain")
        directory = config.get("scratch_dir")
        if not directory:
            directory = scratch_path() / ("service-" + sha256(self.partition.encode()).hexdigest()[:12])
        self.directory = scratch_path(directory)
        self.is_g = config.get("configuration") == "G"
        if self.is_g:
            from ..ait_behavior_dev import runtime_check
            from .session_pipeline import load_session_pipeline
            runtime_check()
            if config.get("verify_tls", True) is not True:
                raise ValueError("TLS verification can only be disabled with --insecure-lab")
            self.pipeline = load_session_pipeline(config["selection"], self.partition,
                                                  config.get("feature_percentiles"))
            version, scale = self.pipeline.model_version, self.pipeline.scale
        else:
            self.model_path = Path(config["model"])
            with self.model_path.open("rb") as stream:
                version = file_digest(stream, "sha256").hexdigest()
            bundle = joblib.load(self.model_path)
            if bundle["engine_version"] != BehaviorEngine.VERSION:
                raise ValueError("model engine version mismatch")
            scale = bundle["scale"]
            scale_config = config.get("scale")
            if scale_config is not None:
                scale = joblib.load(scale_config)
            self.pipeline = PipelineState(SingleAlertScorer(bundle), scale, version,
                                          configuration=config.get("configuration", "D"), namespace=self.partition)
        fingerprint = dict(version=version, scale=sha256(encode(scale)).hexdigest(), domain=self.domain,
                           namespace=self.partition, variant=self.pipeline.configuration,
                           source=str(Path(config["alerts"]).resolve()), delay=config.get("max_delay_s", 0))
        if self.is_g:
            fingerprint["feature_percentiles"] = (config.get("feature_percentiles") or {}).get("sha256")
        self.fingerprint = json.dumps(fingerprint, sort_keys=True)
        self.outbox = Outbox(self.directory, history=2 * FULL_CHECKPOINT_INTERVAL + 1)
        chain = self.outbox.state_chain()
        state = chain[-1][1] if chain else None
        self.dedup = Deduplicator()
        self.reorder = ReorderBuffer(config.get("max_delay_s", 0))
        self.counters = Counter()
        self.sequence = self.ordinal = 0
        self.checkpoint_size = 0
        self.chain_bytes = 0
        if state is not None:
            if self.fingerprint != state["config"]:
                self.outbox.close()
                raise ValueError("checkpoint configuration mismatch")
            base = chain[0][1]
            self.pipeline.engine, self.pipeline.campaignizer, self.pipeline.incidents = base["engine_state"]
            if self.is_g:
                self.pipeline.sessions = base["session_state"]
            self.dedup = base["dedup"]
            for _, delta, _ in chain[1:]:
                accepted = (alert for alert in delta["actions"] if self.dedup.admit(alert, alert.available_at))
                for _ in self._score(accepted):
                    pass
                self.pipeline.prune()
            self.reorder = state["reorder"]
            self.sequence, self.ordinal, self.counters = state["sequence"], state["ordinal"], state["counts"]
            self.chain_bytes = sum(size for _, _, size in chain)
            self.checkpoint_size = max(state["max_checkpoint"], self.chain_bytes)
        self.tailer = AlertTailer(config["alerts"], state["position"] if state else None)
        self.tailer.stats.update(state["tail_stats"] if state else {})
        self.checkpoint_file = self.directory / "checkpoint.bin"
        self.last_published = 0.0
        self.last_snapshot = None
        sink = config.get("sink", "file")
        if sink == "file":
            self.sink = FileSink(config["sink_dir"])
        elif sink == "indexer":
            self.sink = g_writer(config, insecure_lab) if self.is_g else IndexerWriter(os.environ["WAZUH_INDEXER_URL"],
                                      verify_tls=config.get("verify_tls", True),
                                      ca_path=os.environ.get("WAZUH_INDEXER_CA"),
                                      timeout=float(config.get("http_timeout_s", 5)))
        else:
            raise ValueError("invalid sink")

    def _score(self, alerts):
        if self.is_g:
            return self.pipeline.score_many(alerts)
        return (score_one(alert, self.pipeline) for alert in alerts)

    def close(self):
        self.tailer.close()
        self.outbox.close()

    def _snapshot(self, *, full, actions=None):
        state = dict(kind="full" if full else "delta", config=self.fingerprint, sequence=self.sequence,
                     ordinal=self.ordinal, counts=self.counters, tail_stats=self.tailer.stats, position=self.tailer.position,
                     max_checkpoint=self.checkpoint_size, reorder=self.reorder)
        if full:
            state.update(engine_state=(self.pipeline.engine, self.pipeline.campaignizer, self.pipeline.incidents),
                         dedup=self.dedup)
            if self.is_g:
                state["session_state"] = self.pipeline.sessions
        else:
            state["actions"] = actions
        return encode(state)

    def _commit(self, docs, actions):
        self.pipeline.prune()
        self.sequence += 1
        full = (self.sequence - 1) % FULL_CHECKPOINT_INTERVAL == 0
        blob = self._snapshot(full=full, actions=actions)
        position = self.tailer.position
        self.outbox.commit(self.sequence, json.dumps(dict(inode=position.inode, offset=position.offset,
                                                         file_id=position.file_id)), blob, docs)
        self.chain_bytes = len(blob) if full else self.chain_bytes + len(blob)
        self.checkpoint_size = max(self.checkpoint_size, self.chain_bytes)
        self.last_snapshot = blob
        now = time.monotonic()
        if full and now - self.last_published >= 1:
            publish(self.checkpoint_file, blob)
            self.last_published = now
        return len(docs)

    def step(self, *, drain=False):
        old = (self.tailer.position.file_id, self.tailer.position.offset)
        ready = []
        records = [] if drain else self.tailer.read(self.batch_size)
        for record, read_at in records:
            self.ordinal += 1
            ordinal = self.ordinal
            if self.domain == "ait" and "_ait_ordinal" in record:
                ordinal = record.pop("_ait_ordinal")
            try:
                alert = adapt(record, domain=self.domain, partition=self.partition, ordinal=ordinal)
            except (ValueError, KeyError, TypeError, OverflowError):
                self.counters["adapter_rejected"] += 1
                continue
            ready.extend(self.reorder.push((alert, read_at), alert.available_at, read_at))
        ready.extend(self.reorder.flush() if drain else self.reorder.ready(time.monotonic()))
        docs, incidents = [], {}
        def admitted():
            for alert, read_at in ready:
                if self.dedup.admit(alert, alert.available_at):
                    yield alert, read_at
                else:
                    self.counters["dedup"] += 1
        records_to_score = admitted()
        if self.is_g:
            batch = list(records_to_score)
            results = zip((read_at for _, read_at in batch), self._score(alert for alert, _ in batch))
        else:
            results = ((read_at, score_one(alert, self.pipeline)) for alert, read_at in records_to_score)
        for read_at, result in results:
            scored = time.monotonic()
            doc = result.alert | {"scored_at": timestamp(time.time())}
            docs.append(Document("alert:" + result.doc_id, result.index, result.doc_id, "index", doc, read_at, scored))
            incident = result.incident
            key = incident["campaign_id"]
            incidents[key] = Document(f"incident:{key}:{incident['members']}", INCIDENT_INDEX, key, "update", incident)
            self.counters["scored"] += 1
            self.counters["late"] += result.alert["late"]
        changed = old != (self.tailer.position.file_id, self.tailer.position.offset)
        if changed or records or ready:
            self._commit([*docs, *incidents.values()], [alert for alert, _ in ready])
        return changed or bool(records or ready)

    def metrics(self, *, recent=False):
        batch_data = self.outbox.db.execute("""
            SELECT read_at,scored_at,committed_at,sent_at FROM outbox
            LEFT JOIN batch_times ON batch=sequence WHERE operation='index' """
            + ("ORDER BY outbox.rowid DESC LIMIT 10000" if recent else ""))
        stages = {name: [] for name in ("read_to_score", "score_to_outbox", "outbox_to_sent", "read_to_outbox", "read_to_sent")}
        for read, scored, committed, sent in batch_data:
            times = ((read, scored), (scored, committed), (committed, sent), (read, committed), (read, sent))
            for name, (start, end) in zip(stages, times):
                if start is not None and end is not None and end >= start:
                    stages[name].append((end - start) * 1000)
        return dict(counters=dict(self.counters), tail=dict(self.tailer.stats), outbox=self.outbox.counts(),
                    latency_ms={name: quantiles(values) | {"n": len(values)} for name, values in stages.items()},
                    checkpoint_bytes=self.checkpoint_size, batches=self.sequence,
                    rss_mib=resource.getrusage(resource.RUSAGE_SELF).ru_maxrss / 1024)


def run(config, *, insecure_lab=False):
    started = time.monotonic()
    service = Service(config, insecure_lab=insecure_lab)
    recovery = time.monotonic() - started
    stopping = False
    def stop(_signum, _frame):
        nonlocal stopping
        stopping = True
    signal.signal(signal.SIGTERM, stop)
    signal.signal(signal.SIGINT, stop)
    sink = service.sink
    done = Path(config["done_file"]) if config.get("done_file") else None
    ready_file = Path(config["ready_file"]) if config.get("ready_file") else None
    if ready_file:
        atomic_write(ready_file, json.dumps({"recovery_s": recovery, "batch": service.sequence}).encode())
    end_retry = None
    next_export = time.monotonic() + float(config.get("file_publish_interval_s", 30))
    peak_pending = 0
    health_interval = float(config.get("health_interval_s", 30))
    if service.is_g and health_interval <= 0:
        service.close()
        raise ValueError("health_interval_s must be positive")
    health_time, health_count = started, service.counters["scored"]
    try:
        while True:
            changed = False if stopping else service.step()
            if service.is_g and resource.getrusage(resource.RUSAGE_SELF).ru_maxrss >= 4 * 1024**2:
                raise MemoryError("RSS guard reached 4 GiB")
            active = service.outbox.deliver(sink, service.batch_size * 4)
            now = time.monotonic()
            if service.is_g and config.get("health") and now - health_time >= health_interval:
                status = service.metrics(recent=True)
                count = service.counters["scored"]
                clock = service.pipeline.engine.watermark
                errors, = service.outbox.db.execute(
                    "SELECT count(*) FROM outbox WHERE last_error IS NOT NULL OR attempts>1").fetchone()
                status.update(alerts_per_s=(count - health_count) / (now - health_time),
                              event_lag_s=max(0, time.time() - clock) if clock != -float("inf") else None,
                              bulk_documents_with_errors=errors)
                atomic_write(Path(config["health"]), json.dumps(status, indent=2).encode())
                if status["outbox"].get("pending", 0) > config.get("backlog_warning", 10000):
                    logging.warning("outbox backlog: %d pending", status["outbox"]["pending"])
                health_time, health_count = now, count
            if service.sequence % 16 == 0:
                peak_pending = max(peak_pending, service.outbox.counts().get("pending", 0))
            reached_end = stopping or (done and done.exists() and not changed)
            if reached_end:
                service.step(drain=True)
                peak_pending = max(peak_pending, service.outbox.counts().get("pending", 0))
                if end_retry is None:
                    end_retry = time.monotonic() + float(config.get("shutdown_grace_s", 15))
                if not service.outbox.counts().get("pending") or time.monotonic() >= end_retry:
                    break
            if isinstance(sink, FileSink) and time.monotonic() >= next_export:
                sink.publish(service.outbox)
                next_export = time.monotonic() + float(config.get("file_publish_interval_s", 30))
            if not changed and not active:
                time.sleep(service.flush_interval)
        if service.last_snapshot is not None:
            publish(service.checkpoint_file, service._snapshot(full=True))
        if isinstance(sink, FileSink):
            sink.publish(service.outbox)
        report = service.metrics(recent=service.is_g and done is None)
        elapsed = time.monotonic() - started
        report.update(seconds=elapsed, recovery_s=recovery, peak_pending_observed=peak_pending,
                      process_elapsed_alerts_per_s=report["counters"].get("scored", 0) / elapsed)
        if config.get("metrics"):
            atomic_write(Path(config["metrics"]), json.dumps(report, indent=2).encode())
        return report
    finally:
        service.close()


def main(argv=None):
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--config", type=Path, required=True)
    parser.add_argument("--insecure-lab", action="store_true")
    args = parser.parse_args(argv)
    with threadpool_limits(limits=1):
        run(read_json(args.config), insecure_lab=args.insecure_lab)


if __name__ == "__main__":
    main()
