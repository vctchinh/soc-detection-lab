"""Fixed availability-time windows, max anomaly, original member IDs retained."""
import math
from .priority import missing_level, prioritize


def aggregate(rows, *, window=300):
    if not math.isfinite(window) or window <= 0:
        raise ValueError("invalid window")
    episodes = {}
    for row in rows:
        keys = row["keys"]
        # run scope avoids joining independent captures with overlapping clocks.
        key = (keys["run_id"], keys["observer"], keys["src"], keys["family"],
               math.floor(keys["available_at"] / window))
        ep = episodes.setdefault(key, dict(episode_id=repr(key), members=[], anomaly=None,
                                          rule_level=-1, cold=False, baseline_mature=True))
        ep["members"].append(keys["dedup_key"])
        value = row.get("anomaly")
        if value is not None:
            if not math.isfinite(value) or not 0 <= value <= 100:
                raise ValueError("invalid anomaly")
            ep["anomaly"] = value if ep["anomaly"] is None else max(value, ep["anomaly"])
        features = row["features"]
        level = features.get("rule_level")
        if not missing_level(level):
            prioritize(level)  # reject malformed types/ranges without dropping the row
            ep["rule_level"] = max(ep["rule_level"], level)
        ep["cold"] |= features.get("cold", 1) != 0
        ep["baseline_mature"] &= features.get("baseline_mature", 0) == 1
    return list(episodes.values())
