"""Behavioral feature contract (Basic / Extended / Confidence).

No IP, agent id, rule id, rule level, signature or ground truth enters a feature
value. Identifiers are only state keys inside the engine. Absent entities are
expressed through *_status categories plus neutral fill values, so a missing
source never fabricates an anomaly by itself.
"""
import math

STATUS_VALUES = ("known", "new", "evicted", "unknown")

BASIC_CAT = ("source_kind", "direction", "host_status", "src_status", "pair_status")
BASIC_NUM = ("host_rank5", "host_rank60", "host_ewma_1m", "host_rule_novel", "host_rule_rarity",
             "host_family_novel", "host_hour_typ", "src_rank5", "src_ewma_1m", "src_rule_novel",
             "pair_events_before", "env_rule_novel")
EXTENDED_NUM = ("src_fanout_hosts_10m", "src_fanout_ports_10m", "src_families_1h",
                "host_distinct_src_10m", "src_auth_fail_5m", "host_burst_ratio",
                "pair_ewma_10m", "host_count_60s", "host_zc5", "src_zc5", "host_activity_ratio")
CONFIDENCE_NUM = ("host_conf", "src_conf")

FEATURE_SETS = {
    "basic": (BASIC_CAT, BASIC_NUM),
    "basic+ext": (BASIC_CAT, BASIC_NUM + EXTENDED_NUM),
    "basic+ext+conf": (BASIC_CAT, BASIC_NUM + EXTENDED_NUM + CONFIDENCE_NUM),
}

# Neutral fill when the entity is unknown/absent: "no evidence", not "anomalous".
NEUTRAL = dict(host_rank5=0.5, host_rank60=0.5, host_ewma_1m=0.0, host_rule_novel=0, host_rule_rarity=0.0,
               host_family_novel=0, host_hour_typ=1.0, src_rank5=0.5, src_ewma_1m=0.0, src_rule_novel=0,
               pair_events_before=0, src_fanout_hosts_10m=0, src_fanout_ports_10m=0, src_families_1h=0,
               host_distinct_src_10m=0, src_auth_fail_5m=0, host_burst_ratio=0.0, pair_ewma_10m=0.0,
               host_count_60s=0, host_conf=0.0, src_conf=0.0, env_rule_novel=0,
               host_zc5=0.0, src_zc5=0.0, host_activity_ratio=0.0)

SIGNED_LOG = {"host_zc5", "src_zc5"}
LOG_COUNTS = {"host_ewma_1m", "src_ewma_1m", "pair_events_before", "src_fanout_hosts_10m",
              "src_fanout_ports_10m", "src_families_1h", "host_distinct_src_10m", "src_auth_fail_5m",
              "host_burst_ratio", "pair_ewma_10m", "host_count_60s", "host_rule_rarity"}


def flatten(ent, blocks):
    """Raw feature dict (pre-transform) from engine blocks. Values may be None."""
    h, s, p, e = blocks["host"], blocks["src"], blocks["pair"], blocks["env"]
    burst = None
    if h["ewma_1m"] is not None:
        burst = h["ewma_1m"] * 60.0 / (h["ewma_1h"] + 1.0)
    return dict(
        source_kind=ent.source_kind, host_status=h["status"], src_status=s["status"],
        pair_status=p["status"], direction=ent.direction,
        host_rank5=h["rank5"], host_rank60=h["rank60"], host_ewma_1m=h["ewma_1m"], host_rule_novel=h["rule_novel"],
        host_rule_rarity=h["rule_rarity"], host_family_novel=h["family_novel"], host_hour_typ=h["hour_typ"],
        src_rank5=s["rank5"], src_ewma_1m=s["ewma_1m"], src_rule_novel=s["rule_novel"],
        pair_events_before=p["events_before"], env_rule_novel=e["rule_novel"],
        src_fanout_hosts_10m=s["peers_10m"], src_fanout_ports_10m=s["ports_10m"],
        src_families_1h=s["fam_1h"], host_distinct_src_10m=h["peers_10m"],
        src_auth_fail_5m=s["auth_fail_5m"], host_burst_ratio=burst, pair_ewma_10m=p["ewma_10m"],
        host_count_60s=h["count_60s"], host_conf=h["conf"], src_conf=s["conf"],
        host_zc5=h["zc5"], src_zc5=s["zc5"], host_activity_ratio=h["activity_ratio"])


def vectorize(raw, feature_set="basic+ext"):
    """Model input dict for DictVectorizer. Finite by construction or raises."""
    cats, nums = FEATURE_SETS[feature_set]
    out = {}
    for name in cats:
        value = raw[name]
        if not isinstance(value, str) or not value:
            raise ValueError("invalid category " + name)
        out[name] = value
    for name in nums:
        value = raw[name]
        if value is None:
            value = NEUTRAL[name]
        value = float(value)
        if not math.isfinite(value):
            raise ValueError("nonfinite feature " + name)
        if name in SIGNED_LOG:
            value = math.copysign(math.log1p(abs(value)), value)
        elif name in LOG_COUNTS:
            if value < 0:
                raise ValueError("negative count " + name)
            value = math.log1p(value)
        out[name] = value
    return out
