"""Severity-preserving priority; cold entities cannot become routine by ML."""
import math


def missing_level(level):
    return level is None or (type(level) is int and level < 0)


def prioritize(level, anomaly=None, *, cold=False, mature=True, w1=0.7, w2=0.3):
    if missing_level(level):
        return dict(priority=None, severity=None, route="unmapped_event", must_review=True)
    if type(level) is not int or not 0 <= level <= 16:
        raise ValueError("invalid severity type or range")
    if not all(math.isfinite(w) and w >= 0 for w in (w1, w2)) or not math.isclose(w1 + w2, 1):
        raise ValueError("weights must sum to one")
    if anomaly is not None and (not math.isfinite(anomaly) or not 0 <= anomaly <= 100):
        raise ValueError("invalid anomaly")
    severity = level * 100 / 16
    insufficient = cold or not mature or anomaly is None
    weighted = severity if insufficient else w1 * severity + w2 * anomaly
    # max protects the original severity; hard floor also marks must_review.
    priority = max(severity, weighted, 75 if level >= 12 else 0)
    route = "insufficient_evidence" if insufficient else "review" if priority >= 50 else "routine_candidate"
    return dict(priority=priority, severity=severity, route=route,
                must_review=level >= 12 or route in {"review", "insufficient_evidence"})


def rank_key(row):
    """Hard-severity queue first, then score, deterministic identifier tie-break."""
    level = row.get("rule_level")
    unknown = missing_level(level)
    return (-int(not unknown and level >= 12), -int(unknown),
            -row["priority"] if row["priority"] is not None else 0, str(row["episode_id"]))
