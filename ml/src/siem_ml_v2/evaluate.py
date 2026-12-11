"""Ranking metrics on explicit episode GT; no fabricated benign denominator."""
from .priority import prioritize, rank_key, missing_level


def recall_at_k(ranked_ids, positive_episode_ids, k):
    if type(k) is not int or k < 1 or len(ranked_ids) != len(set(ranked_ids)):
        raise ValueError("invalid K or duplicate episodes")
    if positive_episode_ids is None or not set(positive_episode_ids):
        return "N/A"
    positives = set(positive_episode_ids)
    # Include missed GT episodes in denominator, including absent alert episodes.
    return len(set(ranked_ids[:k]) & positives) / len(positives)


def alert_reduction_rate(raw_alerts, review_items):
    if raw_alerts < 0 or not 0 <= review_items <= raw_alerts:
        raise ValueError("invalid workload counts")
    return 1 - review_items / raw_alerts if raw_alerts else "N/A"


def compare_models(episodes, *, raw_alerts, positives=None, k=10):
    """Same aggregation and population for all three models; supplied scores only.

    Episode inputs carry frequency_anomaly and anomaly already frozen on validation.
    Missing scores retain insufficient_evidence and stay in review workload.
    Model 0 uses severity alone; aggregation ARR is reported separately.
    """
    result = {}
    for model, field in (("Model 0", None), ("Model 1", "frequency_anomaly"), ("Model 2", "anomaly")):
        ranked = []
        for episode in episodes:
            level = episode.get("rule_level")
            if missing_level(level):
                policy = prioritize(level)
            elif field is None:
                # Validate even severity-only inputs; never emit a negative score.
                prioritize(level)
                policy = dict(priority=level * 100 / 16, must_review=True, route="review")
            else:
                policy = prioritize(level, episode.get(field), cold=episode.get("cold", True),
                                    mature=episode.get("baseline_mature", False))
            ranked.append(episode | policy)
        ranked.sort(key=rank_key)
        reviewed = sum(row["must_review"] for row in ranked)
        result[model] = {"Recall@K": recall_at_k([r["episode_id"] for r in ranked], positives, k),
                         "Alert Reduction Rate": alert_reduction_rate(raw_alerts, reviewed),
                         "aggregation_only_reduction": alert_reduction_rate(raw_alerts, len(episodes)),
                         "precision": "N/A", "recall": "N/A", "FPR": "N/A",
                         "reason": "No independent complete alert-level GT/TN provided",
                         "ranked_episode_ids": [r["episode_id"] for r in ranked]}
        result[model]["routes"] = {r["episode_id"]: r["route"] for r in ranked}
    return result
