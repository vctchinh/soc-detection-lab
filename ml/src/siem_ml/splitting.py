"""Scenario isolation, support gates and seeded train-only sampling."""
from collections import Counter
import heapq

import numpy as np


def validate_split(scenarios, split):
    if set(split) != {"train", "validation", "test"} or any(not v for v in split.values()):
        raise ValueError("Expected three nonempty scenario partitions")
    flat = sum(split.values(), [])
    if set(flat) != set(scenarios) or len(flat) != len(set(flat)):
        raise ValueError("Scenario overlap or incomplete split")


class Taxonomy:
    def __init__(self, cache, kind, policy, *, class_order=None):
        if kind not in {"interval", "annotation"}:
            raise ValueError("Unknown label policy")
        self.kind, self.policy = kind, policy
        self.classes = tuple(policy["groups"] if class_order is None else class_order)
        if len(self.classes) != len(policy["groups"]) or set(self.classes) != set(policy["groups"]):
            raise ValueError("Taxonomy class order must cover the policy classes exactly")
        reverse = {raw: i for i, name in enumerate(self.classes) for raw in policy["groups"][name]}
        if len(self.classes) < 2 or len(reverse) != sum(map(len, policy["groups"].values())) or "-" in reverse:
            raise ValueError("Overlapping or invalid multiclass taxonomy")
        if kind == "interval":
            raw_names = [row["attack"] for row in cache.info["episodes"].values()]
            max_id = max(map(int, cache.info["episodes"]))
            self.mapping = np.full(max_id + 1, -1, dtype=np.int16)
            for ident, entry in cache.info["episodes"].items():
                self.mapping[int(ident)] = reverse.get(entry["attack"], -1)
            self.column = "episode"
        else:
            raw_names = cache.vocab["annotation"].tolist()
            self.mapping = np.asarray([reverse.get(x, -1) for x in raw_names], dtype=np.int16)
            self.column = "annotation"
        self.unmapped = sorted(set(raw_names) - reverse.keys())

    def labels(self, rows):
        return self.mapping[rows[self.column]]


def split_support(cache, taxonomy, split):
    result = {}
    for role, scenarios in split.items():
        per_scenario = {}
        for scenario in scenarios:
            rows = cache.rows(scenario)
            labels = taxonomy.labels(rows)
            summary = {}
            for pos, name in enumerate(taxonomy.classes):
                mask = labels == pos
                summary[name] = {"rows": int(mask.sum()), "types": int(np.unique(rows["template"][mask]).size),
                                 "episodes": np.unique(rows["episode"][mask]).tolist()}
            per_scenario[scenario] = summary
        result[role] = per_scenario
    return result


def gate_support(summary, classes):
    requirements = {"train": (3, 15), "validation": (1, 2), "test": (2, 4)}
    for role, (min_scenarios, min_rows) in requirements.items():
        for name in classes:
            counts = [v[name]["rows"] for v in summary[role].values()]
            if sum(v > 0 for v in counts) < min_scenarios or sum(counts) < min_rows:
                raise ValueError(f"Insufficient post-dedup support for {name} in {role}: {counts}")


def check_overlap(cache, scenarios):
    sizes = [len(cache.rows(s)) for s in scenarios]
    keys = np.empty(sum(sizes), dtype=[("key", "S16"), ("scenario", "u1")])
    start = 0
    for i, (s, size) in enumerate(zip(scenarios, sizes, strict=True)):
        keys["key"][start:start + size] = cache.rows(s)["key"].view("S16")
        keys["scenario"][start:start + size] = i
        start += size
    keys.sort(order="key")
    same = keys["key"][1:] == keys["key"][:-1]
    overlap = int(np.count_nonzero(same & (keys["scenario"][1:] != keys["scenario"][:-1])))
    if overlap:
        raise ValueError("Canonical overlap across scenarios")
    return overlap


def sample(cache, taxonomy, scenarios, seed, budget):
    """Random priorities within scenario/phase/source-template/time strata."""
    rng = np.random.default_rng(seed)
    groups = {}
    for scenario in scenarios:
        rows = cache.rows(scenario)
        labels = taxonomy.labels(rows)
        selected = np.flatnonzero(labels >= 0)
        strata = np.rec.fromarrays([labels[selected], rows["episode"][selected],
                                   rows["template"][selected], rows["time_bin"][selected]],
                                  names="class_id,episode,template,time")
        order = np.argsort(strata, kind="stable")
        sorted_strata = strata[order]
        bounds = np.r_[0, np.flatnonzero(sorted_strata[1:] != sorted_strata[:-1]) + 1, len(order)]
        for a, b in zip(bounds[:-1], bounds[1:]):
            if a != b:
                key = (int(sorted_strata[a]["class_id"]), scenario, *map(int, sorted_strata[a].tolist()[1:]))
                groups[key] = rng.permutation(selected[order[a:b]])
    # Water-fill across classes. Within each class give every stratum one draw
    # per pass, with denser strata capped automatically by the class allocation.
    heaps = [[] for _ in taxonomy.classes]
    for key, indices in groups.items():
        heapq.heappush(heaps[key[0]], (0, rng.random(), key))
    picks = {s: [] for s in scenarios}
    detail = Counter()
    remaining = min(budget, sum(map(len, groups.values())))
    while remaining:
        for heap in heaps:
            if remaining and heap:
                i, tie, key = heapq.heappop(heap)
                label, scenario, *_ = key
                picks[scenario].append(int(groups[key][i]))
                detail[(label, scenario)] += 1
                if i + 1 < len(groups[key]):
                    heapq.heappush(heap, (i + 1, tie, key))
                remaining -= 1
    return {s: sorted(indices) for s, indices in picks.items()}, {
        f"{taxonomy.classes[k]}|{s}": n for (k, s), n in sorted(detail.items())}


def template_overlap(cache, split):
    sets = {}
    for role, scenarios in split.items():
        sets[role] = set().union(*(set(np.unique(cache.rows(s)["template"]).tolist()) for s in scenarios))
    return {f"{a}|{b}": {"shared": len(x & y), "union": len(x | y)}
            for i, (a, x) in enumerate(sets.items()) for b, y in list(sets.items())[i + 1:]}
