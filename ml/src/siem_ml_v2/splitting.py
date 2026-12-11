"""Group temporal split proposals and validation; never split individual alerts."""
import math


def temporal_split(groups):
    """Input: {group_id: (first_available_at, last_available_at)}.

    Owner supplies independent run/session components (merge dependent captures).
    Ties crossing boundaries fail; do not silently randomize or use names as time.
    """
    if len(groups) < 5:
        raise ValueError("need at least five independent groups")
    ordered = sorted(groups, key=lambda g: (groups[g][0], g))
    n = len(ordered)
    a, b = max(1, int(.6 * n)), max(2, int(.8 * n))
    proposal = {g: "train" if i < a else "validation" if i < b else "test"
                for i, g in enumerate(ordered)}
    validate_split(proposal, groups)
    return proposal


def validate_split(split, groups):
    names = ("train", "validation", "test")
    if set(split) != set(groups) or set(split.values()) != set(names):
        raise ValueError("incomplete or invalid group split")
    intervals = {name: [] for name in names}
    for group_id, (start, end) in groups.items():
        if not all(math.isfinite(t) for t in (start, end)) or end < start:
            raise ValueError("invalid group clocks")
        intervals[split[group_id]].append((start, end))
    for left, right in zip(names, names[1:]):
        if max(end for _, end in intervals[left]) >= min(start for start, _ in intervals[right]):
            raise ValueError("temporal overlap across splits")
