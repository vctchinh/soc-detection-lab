"""Combine bounded evidence so no single signal saturates the score."""
from math import expm1, prod

MAX_COMPONENT = 0.95
NOVELTY = 0.6
SIGNAL_THRESHOLD = 0.5
RANKS = ("host_rank5", "host_rank60", "src_rank5")
NOVELTIES = ("host_rule_novel", "host_family_novel", "env_rule_novel")
DECAY_SCALES = {"src_fanout_hosts_10m": 5, "src_fanout_ports_10m": 5,
                "src_auth_fail_5m": 3, "host_rule_rarity": 2}


def behavior_heuristic(raw_features):
    """Combine independent contributions with diminishing returns on multiple signals."""
    components = [(name, raw_features.get(name) or 0) for name in RANKS]
    components.extend((name, NOVELTY if raw_features.get(name) == 1 else 0) for name in NOVELTIES)
    components.extend((name, -expm1(-(raw_features.get(name) or 0) / scale))
                      for name, scale in DECAY_SCALES.items())
    evidence = sorted(((name, min(MAX_COMPONENT, value)) for name, value in components if value > 0),
                      key=lambda item: (-item[1], item[0]))
    score = 100 * (1 - prod(1 - value for _, value in evidence))
    reasons = [(name, 100 * value) for name, value in evidence[:3]]
    return score, reasons, sum(value >= SIGNAL_THRESHOLD for _, value in evidence)
