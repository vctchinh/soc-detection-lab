"""Numeric allowlist for a current-inclusive actor-session prefix."""
from math import log1p, log2

SESSION_FEATURES = (
    "s_alerts", "s_duration_min", "s_rate_per_min", "s_families", "s_rule_keys", "s_hosts", "s_ports",
    "s_family_entropy", "s_family_switches", "s_stage_max", "s_stage_span", "s_stage_ups",
    "s_auth_fail_frac", "s_novel_frac", "s_max_rank5", "s_burst", "s_internal_targets",
)


def session_vector(state, now):
    """Log-transform counts only. A partial first minute uses one minute of exposure."""
    if state is None:
        return dict.fromkeys(SESSION_FEATURES, 0.0)
    n = state.alerts
    duration = (now - state.first) / 60
    rate = n / max(1.0, duration)
    stage_max = state.stage_max
    return dict(s_alerts=log1p(n), s_duration_min=duration, s_rate_per_min=rate,
                s_families=log1p(len(state.families)), s_rule_keys=log1p(len(state.rules)),
                s_hosts=log1p(len(state.hosts)), s_ports=log1p(len(state.ports)),
                s_family_entropy=max(0.0, log2(n) - state.family_log_sum / n),
                s_family_switches=log1p(state.family_switches), s_stage_max=stage_max or 0,
                s_stage_span=stage_max - state.stage_min if stage_max is not None else 0,
                s_stage_ups=log1p(state.stage_ups), s_auth_fail_frac=state.auth_failures / n,
                s_novel_frac=state.novel / n, s_max_rank5=state.max_rank5,
                s_burst=state.max_count_60s / rate, s_internal_targets=log1p(len(state.internal_targets)))
