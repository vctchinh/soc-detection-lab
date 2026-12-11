"""Ranking policies and workload with a mandatory critical lane."""
from dataclasses import dataclass
from itertools import groupby
from math import ceil

FUSIONS = ("noisy_or", "rank_fusion")
RRF_K = 60


def rank_key(campaign):
    """Shared order; unrounded model output refines a calibrated priority tie."""
    return (not campaign["critical"], -campaign["priority"], -campaign.get("raw", 0),
            -campaign["n_signals"], -campaign["rule_severity"],
            campaign["first_seen"], campaign["campaign_id"])


def boundary_ties(ordered, scores, budgets=(10, 20, 50, 100)):
    counts = {}
    for k in budgets:
        if 0 < k <= len(ordered):
            priority = scores[ordered[k - 1]]
            group = sum(value == priority for value in scores.values())
            inside = sum(scores[key] == priority for key in ordered[:k])
            counts[k] = dict(count=group, inside_top_k=inside, fraction=inside / k,
                             crosses_boundary=inside < group)
    return counts


def noisy_or(severity, evidence):
    """Bounded fusion of two scores. This is not an attack probability."""
    return 100 * (1 - (1 - severity / 100) * (1 - evidence / 100))


def rank_fusion(severity, evidence):
    """Normalized RRF over campaign maxima. Equal scores use mean ranks."""
    def ranks(scores):
        pos = 1
        for _, group in groupby(sorted(scores, key=scores.get, reverse=True), key=scores.get):
            ids = list(group)
            rank = pos + (len(ids) - 1) / 2
            for key in ids:
                yield key, rank
            pos += len(ids)

    severity_ranks, evidence_ranks = dict(ranks(severity)), dict(ranks(evidence))
    return {key: 50 * (RRF_K + 1) * (1 / (RRF_K + a) + 1 / (RRF_K + evidence_ranks[key]))
            for key, a in severity_ranks.items()}


@dataclass(frozen=True)
class CriticalLane:
    minimum_level: int = 12

    def must_review(self, level):
        return level >= self.minimum_level

    @staticmethod
    def order(scores, critical, metadata=None, raw=None):
        metadata, raw = metadata or {}, raw or {}
        return sorted(scores, key=lambda key: rank_key(
            {"n_signals": 0, "rule_severity": 0, "first_seen": 0} | metadata.get(key, {})
            | dict(campaign_id=key, critical=key in critical, priority=scores[key], raw=raw.get(key, 0))))

    def workload(self, scores, critical, phases, observable, metadata=None, raw=None):
        ordered = self.order(scores, critical, metadata, raw)
        coverage = set()
        thresholds = {q: None for q in (50, 80, 100)}
        recall = {}
        budgets = (10, 20, 50, 100)
        # Review the whole mandatory lane even when it exceeds K.
        effective = {k: min(len(ordered), max(k, len(critical))) for k in budgets}
        for reviewed, key in enumerate(ordered, start=1):
            coverage.update(phases.get(key, ()))
            for q in thresholds:
                if observable and thresholds[q] is None and len(coverage) >= ceil(len(observable) * q / 100):
                    thresholds[q] = max(reviewed, len(critical))
            for k, actual in effective.items():
                if reviewed == actual:
                    recall[k] = len(coverage) / len(observable) if observable else None
        return dict(campaigns=len(ordered), critical=len(critical), recall=recall,
                    reviewed_at_budget=effective, workload_at_coverage=thresholds,
                    boundary_ties=boundary_ties(ordered, scores))
