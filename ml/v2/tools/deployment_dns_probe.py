"""Read-only DNS inventory, wire schema and frozen resolver-context comparison."""
import argparse
from collections import Counter, defaultdict
from datetime import datetime, timezone
import gzip
from hashlib import sha256
import json
from pathlib import Path
from time import perf_counter_ns

from siem_priority.behavior import DNS, BehavioralHistory, columns, vector
from siem_priority.collection import digest, write_json
from siem_priority.domain_forest import load_scorer
from siem_priority.eve_dns import contract, parse, query_event, raw_context_projection
from siem_priority.if_evaluation import percentiles

DNS_MARKER = (b'"event_type":"dns"', b'"event_type": "dns"')
MAX_LINE = 1 << 20
MAX_IDENTITIES = 200_000


def records(path, *, targeted=True):
    """Bound a read of an append-only EVE file at the open inode's current size."""
    from os import fstat
    with path.open("rb") as stream:
        start = fstat(stream.fileno())
        for ordinal, line in enumerate(iter(lambda: stream.readline(MAX_LINE + 1), b""), 1):
            if len(line) > MAX_LINE:
                raise ValueError(f"EVE line exceeded byte limit: {path}:{ordinal}")
            if stream.tell() > start.st_size or not line.endswith(b"\n"):
                break
            if targeted and not any(marker in line for marker in DNS_MARKER):
                continue
            try:
                obj = json.loads(line)
            except ValueError:
                yield ordinal, None
                continue
            yield ordinal, obj
        if fstat(stream.fileno()).st_size < start.st_size:
            raise ValueError(f"EVE source truncated while reading {path}")


def accumulate(projection, summary):
    if projection is None:
        return
    summary["rows"] += 1
    summary.update(key for key, value in projection.items() if key.startswith("qtype_") and value)
    summary["qname_length_milli_sum"] += round(projection["qname_length"] * 1000)
    summary["peer_ipv6"] += projection["peer_ipv6"]
    summary["peer_missing"] += projection["peer_missing"]


def probe(sources, *, count_all=False):
    seen, clients, resolvers, pairs = set(), set(), set(), set()
    counters, layouts, fields, projection, histories, states, days = (Counter() for _ in range(7))
    history_by_day = Counter()
    late_deltas = []
    request_tx, response_tx = Counter(), Counter()
    minima, maxima = {}, {}
    sources_counts = {}
    for path in sources:
        counts = Counter()
        history_partitions = defaultdict(BehavioralHistory)
        for _, record in records(path, targeted=not count_all):
            if record is None:
                counts["invalid_json"] += 1
                continue
            kind = record.get("event_type") if isinstance(record, dict) else None
            if count_all:
                counts[f"event:{kind}"] += 1
            if kind != "dns":
                continue
            counts["dns_physical"] += 1
            wire = parse(record)
            event = query_event(wire, "saved-local-sensor")
            if event:
                history = history_partitions[event.scope]
                before = history.watermark
                _, quality = history.observe(event)
            key = sha256(json.dumps(record, sort_keys=True, separators=(",", ":")).encode()).digest()
            if key in seen:
                counts["dns_exact_duplicate"] += 1
                continue
            if len(seen) >= MAX_IDENTITIES:
                raise ValueError("DNS identity bound reached; split capture by documented source")
            seen.add(key)
            if wire is None:
                continue
            schema = f"v{wire.version}:{wire.kind}"
            layouts[schema] += 1
            fields.update(f"{schema}:{key}" for key in record.get("dns", {}))
            for label, present in (("timestamp", wire.event_time is not None), ("client", bool(wire.client)),
                                   ("resolver", bool(wire.resolver)), ("flow", wire.flow is not None),
                                   ("tx_id", wire.tx_id is not None), ("dns_id", wire.message_id is not None),
                                   ("questions", bool(wire.questions)), ("response_rcode", wire.rcode is not None),
                                   ("answer_array", wire.answers is not None)):
                if present:
                    counters[f"{schema}:{label}"] += 1
            counters[f"{schema}:questions_{len(wire.questions)}"] += 1
            if wire.kind == "response" and wire.rcode:
                counters[f"{schema}:rcode_{wire.rcode}"] += 1
            if wire.client and wire.resolver:
                clients.add(wire.client)
                resolvers.add(wire.resolver)
                pairs.add((wire.client, wire.resolver))
            if wire.event_time is not None:
                date = datetime.fromtimestamp(wire.event_time, timezone.utc).date().isoformat()
                days[f"{date}:{schema}"] += 1
                minima[schema] = min(minima.get(schema, wire.event_time), wire.event_time)
                maxima[schema] = max(maxima.get(schema, wire.event_time), wire.event_time)
            if wire.protocol and wire.message_id is not None and wire.client_port is not None and wire.flow is not None and wire.questions:
                # DNS message ID is short. Count this as a diagnostic key and exclude ambiguous copies.
                transaction = (wire.version, wire.flow, wire.protocol, wire.client, wire.client_port,
                               wire.resolver, wire.resolver_port, wire.message_id, wire.questions)
                if wire.kind == "request":
                    request_tx[transaction] += 1
                elif wire.kind == "response":
                    response_tx[transaction] += 1
            if event:
                histories[f"{schema}:{quality}"] += 1
                history_by_day[f"{date}:{schema}:{quality}"] += 1
                if quality == "late":
                    late_deltas.append((before - event.event_time) * 1000)
                states.update(name for name, value in event.context.items() if value == 1)
            accumulate(raw_context_projection(wire), projection)
        sources_counts[str(path)] = dict(counts)
    return {"sources": sources_counts, "schema_rows": dict(layouts), "field_counts": dict(fields),
            "coverage": dict(counters), "utc_days": dict(days), "epoch_min": minima, "epoch_max": maxima,
            "client_ips": len(clients), "resolver_ips": len(resolvers), "client_resolver_pairs": len(pairs),
            "unique_dns_rows": len(seen), "causal_query_history": dict(histories), "wire_context_ones": dict(states),
            "causal_query_history_by_utc_day": dict(history_by_day),
            "late_regression_ms": percentiles(late_deltas), "max_late_regression_ms": max(late_deltas, default=None),
            "raw_context_projection": dict(projection),
            "diagnostic_exact_unique_transaction_keys": sum(left == 1 and response_tx[key] == 1 for key, left in request_tx.items()),
            "transaction_key_semantics": "same normalized wire tuple, flow ID, message ID and question; requires unique key in both directions"}


def fit_context_summary(path):
    counts = Counter()
    with gzip.open(path, "rt", encoding="utf-8") as stream:
        for line in stream:
            row = json.loads(line)
            accumulate(dict(zip(columns(DNS, "context"), row["vectors"]["context"])), counts)
    return dict(counts)


def inference_timing(previous):
    """Measure actual single-row Isolation Forest score_samples and ECDF on frozen fit vectors."""
    results = {}
    model_root = previous / "models" / DNS
    with gzip.open(previous / "prepared" / f"{DNS}.fit.jsonl.gz", "rt", encoding="utf-8") as stream:
        sample = [json.loads(line)["vectors"] for i, line in enumerate(stream) if i % 37 == 0][:128]
    for name in ("context", "context_history"):
        model, _ = load_scorer(model_root / name, trust=True)
        for row in sample[:10]:
            model.score_rows([row[name]])
        timings = []
        for row in sample:
            start = perf_counter_ns()
            model.score_rows([row[name]])
            timings.append((perf_counter_ns() - start) / 1e6)
        results[name] = {"rows_timed": len(timings), "model_plus_ecdf_ms": percentiles(timings),
                         "bundle_manifest_sha256": digest(model_root / name / "sha256.json")}
    return results


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--raw", type=Path, required=True)
    parser.add_argument("--snapshots", type=Path, required=True)
    parser.add_argument("--live", type=Path)
    parser.add_argument("--frozen", type=Path, required=True)
    parser.add_argument("--output", type=Path, required=True)
    args = parser.parse_args()
    raw = sorted(args.raw.glob("*/eve.json"))
    snapshots = sorted(args.snapshots.glob("*/eve.snapshot.jsonl"))
    snapshot_profile = probe(snapshots + raw)
    raw_profile = probe(raw)
    result = {"wire_feature_contract": contract(), "cropped_historical": raw_profile,
              "snapshot_plus_cropped_deduplicated": snapshot_profile,
              "frozen_fit_context_profile": fit_context_summary(args.frozen / "prepared" / f"{DNS}.fit.jsonl.gz"),
              "frozen_raw_dns_model_inference": inference_timing(args.frozen),
              "inference_scope": "actual 100-tree inference plus ECDF, one row at a time, on stored raw DNS fit vectors; excludes loading and parsing",
              "real_cross_collector_parity": "unmeasured: no paired local dnsmasq writer and EVE DNS capture"}
    if args.live is not None:
        result["live_eve_prefix"] = probe([args.live], count_all=True)
    write_json(args.output, result)


if __name__ == "__main__":
    main()
