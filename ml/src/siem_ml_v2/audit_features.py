"""G2 feature audit for the Behavioral Feature Engine on ONE train scenario.

Diagnostic only: attack-window labels are used to DESCRIBE separability, never to
select features or parameters. Must not be run on validation/test scenarios.

Usage (repo root):
  python -m siem_ml_v2.audit_features --scenario shaw \
      --data-root datasets/public/AIT-ADS --out ml/artifacts/v2/g2-shaw-audit-002
"""
import argparse
from collections import Counter, defaultdict
import json
from pathlib import Path
import resource
import time
from statistics import median

from siem_ml.common import read_json
from siem_ml.datasets import verify_file
from .behavior.baseline import Z_CLIP
from .behavior.engine import BehaviorEngine
from .behavior.entities import is_internal
from .behavior.features import (BASIC_CAT, BASIC_NUM, CONFIDENCE_NUM, EXTENDED_NUM,
                                FEATURE_SETS, NEUTRAL, flatten)
from .episodes_ait import Episodes
from .load_ait import load_ait

NUMERIC = BASIC_NUM + EXTENDED_NUM + CONFIDENCE_NUM
RANKS = ("host_rank5", "host_rank60", "src_rank5")
BINARY = ("host_rule_novel", "host_family_novel", "src_rule_novel", "env_rule_novel")
NOVELTY = (*BINARY[:3], "host_rule_rarity")


def rss_mib():
    return resource.getrusage(resource.RUSAGE_SELF).ru_maxrss / 1024


def quantiles(values, qs=(0.01, 0.25, 0.5, 0.75, 0.99)):
    import numpy as np
    return {f"p{int(q * 100)}": float(np.quantile(values, q)) for q in qs} if values else {}


def auc(pos, neg):
    """Mann-Whitney AUC with average ranks for ties. 0.5 = no separation."""
    import numpy as np
    from scipy.stats import rankdata
    if not pos or not neg:
        return None
    ranks = rankdata(np.concatenate([pos, neg]))
    return float((ranks[:len(pos)].sum() - len(pos) * (len(pos) + 1) / 2) / (len(pos) * len(neg)))


def distribution(raw, neutral):
    present = [float(v) for v in raw if v is not None]
    filled = [float(v) if v is not None else float(neutral) for v in raw]
    distinct = len(set(filled))
    return dict(n=len(raw), present=len(present), none_rate=1 - len(present) / len(raw) if raw else None,
                distinct=distinct, constant=distinct == 1,
                nonzero_rate=sum(v != 0 for v in filled) / len(raw) if raw else None,
                **quantiles(present))


def markdown_table(headers, rows):
    return "\n".join("| " + " | ".join(map(str, row)) + " |"
                     for row in (headers, ["---"] * len(headers), *rows))


def write_summary(path, report):
    def number(value):
        return "—" if value is None else f"{value:.4g}"

    sections = [
        "# Kiểm toán đặc trưng G2",
        f"Kịch bản **{report['scenario']}** (train), {report['alerts']:,} cảnh báo. "
        f"Bộ đặc trưng ghi trong metadata là `{report['feature_set']}`. Bảng bao gồm toàn bộ đặc trưng.",
        "## Tổng quan",
        markdown_table(("Chỉ số", "Giá trị"), [
            ("Host trước / sau D4", f"{report['hosts']['before_d4']} / {report['hosts']['after_d4']}"),
            ("Host ngoài mạng cấu hình", report["hosts"]["non_internal"]),
            ("host_conf ≥ 0,5 sau 24 giờ", number(report["confidence"]["host_conf"]["share_ge_0_5_after_24h"])),
            ("Tỷ lệ host_zc5 chạm trần", number(report["host_zc5_clip_rate"])),
            ("Thời gian audit (giây)", number(report["elapsed_s"])),
            ("RSS đỉnh (MiB)", number(report["peak_rss_mib"])),
        ]),
        "## Host theo hướng",
        markdown_table(("Hướng", "Host duy nhất", "Cảnh báo"),
                       [(key, count, report["categorical"]["direction"].get(key, 0))
                        for key, count in report["hosts"]["by_direction"].items()]),
        "## Phân bố số trước khi điền trung tính",
        markdown_table(("Đặc trưng", "Tỷ lệ None", "Hằng số sau điền", "p1", "p25", "p50", "p75", "p99"),
                       [(name, number(d["none_rate"]), "Có" if d["constant"] else "Không",
                         *(number(d.get(p)) for p in ("p1", "p25", "p50", "p75", "p99")))
                        for name, d in report["numeric"].items()]),
        "## Phân bố rank theo nguồn",
        markdown_table(("Đặc trưng", "Nguồn", "Số dòng", "Tỷ lệ", "p1", "p25", "p50", "p75", "p99"),
                       [(name, source, d["n"], number(d["share"]),
                         *(number(d.get(p)) for p in ("p1", "p25", "p50", "p75", "p99")))
                        for name, sources in report["rank_by_source"].items() for source, d in sources.items()]),
        "## Novelty và rarity theo trạng thái",
        markdown_table(("Đặc trưng", "Trạng thái", "Số dòng", "Tỷ lệ None", "Trung bình", "p50", "p99"),
                       [(name, status, d["n"], number(d["none_rate"]), number(d["mean"]),
                         number(d.get("p50")), number(d.get("p99")))
                        for status, features in report["novelty_by_status"].items() for name, d in features.items()]),
        "## Khả năng phân tách mô tả",
        "Nhãn chỉ dùng để mô tả. Các cảnh báo ngoài cửa sổ chưa được xác nhận là lành tính.",
        markdown_table(("Phase", "Đặc trưng", "AUC", "Tỷ lệ dương phase", "Tỷ lệ dương ngoài",
                        "Số cảnh báo ngoài > p50 phase"),
                       [(phase, name, number(d.get("auc")), number(d.get("phase_positive_rate")),
                         number(d.get("outside_positive_rate")), d.get("outside_above_phase_p50", "—"))
                        for phase, data in report["separability_diagnostic"].items()
                        for name, d in data["features"].items()]),
    ]
    path.write_text("\n\n".join(sections) + "\n", encoding="utf-8")


def main(argv=None):
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--scenario", required=True)
    parser.add_argument("--data-root", type=Path, required=True)
    parser.add_argument("--out", type=Path, required=True)
    parser.add_argument("--feature-set", choices=FEATURE_SETS, default="basic+ext")
    args = parser.parse_args(argv)
    split = read_json(Path("ml/configs/training.json"))["split"]
    if args.scenario not in split["train"]:
        parser.error("G2 audit is restricted to TRAIN scenarios; never validation/test")
    if args.out.exists():
        parser.error("output exists; artifacts are immutable")
    started = time.perf_counter()
    files = read_json(Path("ml/configs/datasets.json"))["ait_ads_v1"]["files"]
    members = (f"ait_ads/{args.scenario}_wazuh.json", "labels.csv")
    manifest = {"files": {name: verify_file(args.data_root, name, files[name]) for name in members}}

    engine, seen = BehaviorEngine(), set()
    load_stats = Counter()
    rows, event_times, times, flags_late = [], [], [], []
    rank_sources = {name: [] for name in RANKS}
    old_hosts = set()
    hosts_by_direction = {name: set() for name in ("inbound", "outbound", "internal", "external", "n/a")}
    replay_started = time.perf_counter()
    for status, _, alert in load_ait(args.data_root, args.scenario, manifest, stats=load_stats, scopes=("wazuh",)):
        if status != "ok":
            continue
        key = alert.dedup_key
        if key in seen:
            load_stats["canonical_duplicate"] += 1
            continue
        seen.add(key)
        ent, blocks, flags = engine.process(alert)
        rows.append(flatten(ent, blocks))
        event_times.append(alert.available_at)
        times.append(flags["clock"])
        flags_late.append(flags["lateness_s"])
        for name in RANKS:
            rank_sources[name].append(flags[f"{name}_source"])
        old_host = alert.dst if ent.source_kind == "suricata_eve" else ent.host
        if old_host is not None:
            old_hosts.add(old_host)
        if ent.host is not None:
            hosts_by_direction[ent.direction].add(ent.host)
    replay_elapsed = time.perf_counter() - replay_started
    n = len(rows)
    if not n:
        parser.error("no canonical Wazuh alerts")
    t0, t_end = times[0], times[-1]

    # ---- feature distributions (all alerts, before neutral fill) ----
    dist = {name: distribution([r[name] for r in rows], NEUTRAL[name]) for name in NUMERIC}
    cats = {name: dict(Counter(r[name] for r in rows)) for name in BASIC_CAT}
    src_available = {name: distribution([r[name] for r in rows if r["src_status"] != "unknown"], NEUTRAL[name])
                     for name in NUMERIC if name.startswith("src_")}
    rank_by_source = {}
    for name, sources in rank_sources.items():
        grouped = defaultdict(list)
        for row, source in zip(rows, sources):
            grouped[source].append(row[name])
        rank_by_source[name] = {
            source: distribution(grouped[source], NEUTRAL[name]) | {"share": len(grouped[source]) / n}
            for source in ("own", "prior", "none")
        }

    # ---- history confidence ----
    after24 = [i for i in range(n) if times[i] - t0 >= 86400]
    conf = {}
    for name in CONFIDENCE_NUM:
        values = [rows[i][name] for i in range(n)]
        late_values = [rows[i][name] for i in after24]
        conf[name] = dict(all=quantiles(values), after_first_24h=quantiles(late_values),
                          share_ge_0_5_after_24h=(sum(v >= .5 for v in late_values) / len(late_values)) if late_values else None)
    by_status = defaultdict(lambda: defaultdict(list))
    for r in rows:
        for name in NOVELTY:
            kind = name.split("_", 1)[0]
            by_status[r[f"{kind}_status"]][name].append(r[name])
    novelty_by_status = {}
    for status, features in by_status.items():
        novelty_by_status[status] = {}
        for name, raw in features.items():
            present = [v for v in raw if v is not None]
            novelty_by_status[status][name] = distribution(raw, NEUTRAL[name]) | {
                "mean": sum(present) / len(present) if present else None}

    # ---- diagnostic separability (describes, never selects) ----
    episodes = Episodes(args.data_root / "labels.csv")
    phases = [episodes.at(args.scenario, timestamp) for timestamp in event_times]
    outside = [i for i in range(n) if phases[i] == "outside_window"]
    phase_ids = sorted(set(phases) - {"outside_window"})
    separability = {}
    for phase in phase_ids:
        idx = [i for i in range(n) if phases[i] == phase]
        per = {}
        for name in NUMERIC:
            pos = [float(rows[i][name]) if rows[i][name] is not None else float(NEUTRAL[name]) for i in idx]
            neg = [float(rows[i][name]) if rows[i][name] is not None else float(NEUTRAL[name]) for i in outside]
            per[name] = dict(auc=auc(pos, neg))
            if name in BINARY:
                per[name].update(phase_positive_rate=sum(pos) / len(pos),
                                 outside_positive_rate=sum(neg) / len(neg) if neg else None)
            else:
                p50 = median(pos)
                per[name]["outside_above_phase_p50"] = sum(v > p50 for v in neg)
        separability[phase] = dict(alerts=len(idx), features=per)
    gt = sorted(p for (s, p) in episodes.ids({args.scenario}))
    limits = dict(gt_phases=gt, phases_without_wazuh_alerts=sorted(set(gt) - set(phase_ids)),
                  src_unknown_rate=cats["src_status"].get("unknown", 0) / n,
                  host_unknown_rate=cats["host_status"].get("unknown", 0) / n,
                  outside_window_is_unannotated_not_verified_benign=True)
    lateness = [v for v in flags_late if v > 0]
    guard = Counter()
    for table in engine.profiles.values():
        for _, (_, prof) in table.items.items():
            base = getattr(prof, "baseline", None)
            if base:
                for ring in (base.r5, base.r60):
                    guard.update(ring.guard_stats)
    unique_hosts = set().union(*hosts_by_direction.values())
    outside_ranks = [rows[i]["host_rank5"] for i in outside]
    clipped = sum(r["host_zc5"] in (-Z_CLIP, Z_CLIP) for r in rows)
    report = dict(
        scenario=args.scenario, engine=BehaviorEngine.VERSION, feature_set=args.feature_set, alerts=n, load=dict(load_stats),
        span_hours=(t_end - t0) / 3600, alerts_after_first_24h=len(after24),
        throughput_alerts_per_s=n / replay_elapsed, replay_elapsed_s=replay_elapsed,
        engine_stats=dict(engine.stats), memory=engine.memory_stats(), guard=dict(guard),
        late=dict(count=len(lateness), **quantiles(lateness)) if lateness else dict(count=0),
        categorical=cats, numeric=dist, confidence=conf, novelty_by_status=novelty_by_status,
        src_numeric_excluding_unknown=src_available, rank_by_source=rank_by_source,
        outside_host_rank5=distribution(outside_ranks, NEUTRAL["host_rank5"]),
        outside_host_rank5_filled=quantiles([NEUTRAL["host_rank5"] if v is None else v for v in outside_ranks]),
        host_zc5_clip_count=clipped, host_zc5_clip_rate=clipped / n,
        hosts=dict(before_d4=len(old_hosts), after_d4=len(unique_hosts),
                   non_internal=sum(not is_internal(host, engine.internal_networks) for host in unique_hosts),
                   by_direction={key: len(hosts) for key, hosts in hosts_by_direction.items()},
                   internal_networks=list(map(str, engine.internal_networks))),
        separability_diagnostic=separability, data_limits=limits,
        caveat="Labels used only to describe separability on a TRAIN scenario; not for selection.")
    args.out.mkdir(parents=True)
    report.update(elapsed_s=time.perf_counter() - started, peak_rss_mib=rss_mib())
    (args.out / "g2_audit.json").write_text(json.dumps(report, indent=2), encoding="utf-8")
    write_summary(args.out / "g2_audit.md", report)
    print(json.dumps({k: report[k] for k in ("alerts", "span_hours", "elapsed_s", "peak_rss_mib", "memory")}, indent=1))


if __name__ == "__main__":
    main()
