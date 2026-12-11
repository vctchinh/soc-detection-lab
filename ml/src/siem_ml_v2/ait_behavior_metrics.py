"""Evaluation of sealed campaign scores under the AIT development protocol."""
from bisect import bisect_left, bisect_right
from collections import defaultdict
import csv
from dataclasses import dataclass
from math import ceil, isfinite

import numpy as np

RECALL_K = (10, 20, 50, 100)
FRACTIONS = (.01, .05, .10)
COVERAGE = (.50, .80, 1.0)
BOOTSTRAP_REPEATS = 2000
SEED = 1729


@dataclass(frozen=True)
class Phase:
    scenario: str
    name: str
    start: float
    end: float


def read_phases(path, scenarios):
    """Parse intervals only for the released scenarios in the shared labels CSV."""
    result = defaultdict(list)
    with path.open(newline="", encoding="utf-8") as stream:
        reader = csv.DictReader(stream)
        if reader.fieldnames != ["scenario", "attack", "start", "end"]:
            raise ValueError("unexpected labels.csv schema")
        for row in reader:
            if row["scenario"] not in scenarios:
                continue
            phase = Phase(row["scenario"], row["attack"], float(row["start"]), float(row["end"]))
            if not isfinite(phase.start) or not isfinite(phase.end) or phase.start >= phase.end:
                raise ValueError("invalid phase interval")
            result[phase.scenario].append(phase)
    for scenario in scenarios:
        result[scenario].sort(key=lambda p: p.start)
        if any(a.end > b.start for a, b in zip(result[scenario], result[scenario][1:])):
            raise ValueError(f"overlapping phase intervals: {scenario}")
    return dict(result)


class Evaluation:
    """One scope's campaign membership, time windows, and processing latency."""

    def __init__(self, phases, alerts):
        self.phases = [phase for group in phases.values() for phase in group]
        self.by_campaign = defaultdict(dict)
        self.windows = defaultdict(set)
        self.observable = set()
        self.alerts = self.outside_missing_host = 0
        self.latencies = []
        timelines = {}
        offset = 0
        for scenario, group in phases.items():
            timelines[scenario] = (group, [p.start for p in group], offset)
            offset += len(group)
        seen_windows = {}
        for scenario, campaign, timestamp, host, latency_ns in alerts:
            self.alerts += 1
            self.latencies.append(latency_ns)
            group, starts, offset = timelines[scenario]
            index = bisect_right(starts, timestamp) - 1
            if index >= 0 and timestamp < group[index].end:
                phase = offset + index
                delay = timestamp - group[index].start
                before = self.by_campaign[campaign].get(phase, delay)
                self.by_campaign[campaign][phase] = min(delay, before)
                self.observable.add(phase)
            elif host is not None:
                # A minute that intersects any attack interval is excluded in full.
                minute = int(timestamp // 60)
                prior = bisect_left(starts, (minute + 1) * 60) - 1
                if prior >= 0 and group[prior].start < (minute + 1) * 60 and group[prior].end > minute * 60:
                    continue
                key = scenario, host, minute
                self.windows[campaign].add(seen_windows.setdefault(key, len(seen_windows)))
            else:
                self.outside_missing_host += 1
        self.window_count = len(seen_windows)

    def summary(self):
        return dict(alerts=self.alerts, phases=[vars(phase) for phase in self.phases],
                    siem_coverage=ratio(len(self.observable), len(self.phases)),
                    phases_without_alerts=[i for i in range(len(self.phases)) if i not in self.observable],
                    outside_missing_host_alerts=self.outside_missing_host, outside_host_windows=self.window_count,
                    processing_latency_ms=dict(zip(("p50", "p95", "p99"),
                                                  map(float, np.percentile(self.latencies, [50, 95, 99]) / 1e6)))
                    if self.latencies else {})

    def metrics(self, ordered, critical):
        n = len(ordered)
        targets = {f"K{k}": k for k in RECALL_K}
        targets.update({f"P{int(f * 100)}": ceil(n * f) for f in FRACTIONS})
        budgets = defaultdict(list)
        for key, target in targets.items():
            budgets[min(n, max(target, critical))].append((key, target))
        windows, delays = set(), {}
        workload, metrics = {str(f): None for f in COVERAGE}, {}

        def capture(reviewed):
            for name, target in budgets.get(reviewed, ()):
                dr = ratio(len(delays), len(self.observable))
                metrics[name] = dict(requested_campaigns=target, reviewed_campaigns=reviewed,
                                     recall=dr, detection_rate=dr,
                                     fpr=ratio(len(windows), self.window_count),
                                     false_positive_windows=len(windows),
                                     true_negative_windows=self.window_count - len(windows),
                                     alert_reduction=ratio(self.alerts - reviewed, self.alerts),
                                     time_to_review_s=[delays.get(i) for i in range(len(self.phases))])

        capture(0)
        for position, campaign in enumerate(ordered, start=1):
            for phase, delay in self.by_campaign.get(campaign, {}).items():
                delays[phase] = min(delays.get(phase, delay), delay)
            windows.update(self.windows.get(campaign, ()))
            for fraction in COVERAGE:
                key = str(fraction)
                if workload[key] is None and self.observable and len(delays) >= ceil(fraction * len(self.observable)):
                    workload[key] = max(position, critical)
            capture(position)
        return dict(campaigns=n, critical=critical, budgets=metrics, workload_at_coverage=workload,
                    workload_phase_denominator=len(self.observable))


def ratio(num, den):
    return dict(numerator=num, denominator=den, value=num / den if den else None)


def bootstrap(differences):
    if not differences:
        return dict(mean=None, low=None, high=None, phases=0, claim="không chứng minh được khác biệt")
    data = np.asarray(differences)
    rng = np.random.default_rng(SEED)
    estimates = data[rng.integers(len(data), size=(BOOTSTRAP_REPEATS, len(data)))].mean(axis=1)
    lo, hi = map(float, np.percentile(estimates, [2.5, 97.5]))
    claim = ("cải thiện" if lo > 0 else "thấp hơn" if hi < 0 else "không chứng minh được khác biệt")
    return dict(mean=float(data.mean()), low=lo, high=hi, phases=len(data), claim=claim)


def comparisons(candidates, selected):
    result = {}
    for left, right in (("D", "B"), ("D", "A"), ("C", "A"), ("B", "A")):
        a, b = (candidates[selected[key]]["budgets"] for key in (left, right))
        result[f"{left} vs {right}"] = {
            budget: bootstrap([int(x is not None) - int(y is not None) for x, y in
                               zip(metrics["time_to_review_s"], b[budget]["time_to_review_s"])])
            for budget, metrics in a.items()
        }
    return result
