"""Label-free reservoir sampling with stable per-stratum random streams."""
from collections import Counter, defaultdict
from hashlib import sha256
import json
from math import floor, sqrt
from random import Random

FAMILY_CAP = 0.35


def family_quotas(counts, cap, share):
    """Allocate feasible integer seats with sqrt weights and capped redistribution."""
    total = min(cap, sum(counts.values()))
    while total:
        ceiling = int(total * share)
        capacity = {key: min(count, ceiling) for key, count in counts.items()}
        feasible = sum(capacity.values())
        if feasible >= total:
            break
        total = feasible
    allocated = Counter()
    if not total:
        return allocated
    remaining = total
    weights = {key: sqrt(count) for key, count in counts.items() if capacity[key]}
    while remaining:
        denominator = sum(weights.values())
        targets = {key: remaining * weight / denominator for key, weight in weights.items()}
        limited = [key for key, target in targets.items() if target >= capacity[key] - allocated[key]]
        if not limited:
            for key, target in targets.items():
                allocated[key] += int(target)
            spare = total - sum(allocated.values())
            for key in sorted(targets, key=lambda key: (-(targets[key] % 1), key))[:spare]:
                allocated[key] += 1
            break
        for key in limited:
            remaining -= capacity[key] - allocated[key]
            allocated[key] = capacity[key]
            del weights[key]
    return allocated


def _round_robin(groups):
    active = list(groups)
    while active:
        remaining = []
        for group in active:
            item = next(group, None)
            if item is not None:
                yield item
                remaining.append(group)
        active = remaining


class StratifiedReservoir:
    def __init__(self, per_stratum=20, cap=40000, seed=1729, family_cap=None):
        if min(per_stratum, cap) < 1:
            raise ValueError("reservoir limits must be positive")
        if family_cap is not None and not 0 < family_cap <= 1:
            raise ValueError("family cap must be in (0, 1]")
        self.config = dict(per_stratum=per_stratum, cap=cap, seed=seed, family_cap=family_cap)
        self.buckets = {}
        self.counts = Counter()

    def offer(self, value, *, scenario, host_status, direction, family, clock):
        key = scenario, host_status, direction, family, floor(clock / 3600)
        if key not in self.buckets:
            digest = sha256(json.dumps([self.config["seed"], key]).encode()).digest()
            self.buckets[key] = [], Random(int.from_bytes(digest, "big"))
        bucket, rng = self.buckets[key]
        self.counts[key] += 1
        bound = self.config["per_stratum"]
        if len(bucket) < bound:
            bucket.append(value)
        else:
            index = rng.randrange(self.counts[key])
            if index < bound:
                bucket[index] = value

    def sample(self):
        """Return (stratum, value) pairs in deterministic, balanced order."""
        from itertools import islice

        def entries(key, values):
            for value in values:
                yield key, value

        groups = defaultdict(list)
        for key, (values, _) in sorted(self.buckets.items()):
            groups[key[0]].append(entries(key, values))
        stream = _round_robin(map(_round_robin, groups.values()))
        if self.config["family_cap"] is None:
            return list(islice(stream, self.config["cap"]))
        counts = Counter()
        for key, (values, _) in self.buckets.items():
            counts[key[3]] += len(values)
        quota = family_quotas(counts, self.config["cap"], self.config["family_cap"])
        sample = []
        for key, value in stream:
            family = key[3]
            if quota[family]:
                sample.append((key, value))
                quota[family] -= 1
        return sample

    def statistics(self, sample):
        def summarize(counts):
            scenario = Counter()
            family = Counter()
            scenario_family = defaultdict(Counter)
            for (name, _, _, group, _), count in counts.items():
                scenario[name] += count
                family[group] += count
                scenario_family[name][group] += count
            total = sum(family.values())
            return dict(total=total, strata=len(counts), scenario=dict(scenario), family=dict(family),
                        scenario_family={name: dict(groups) for name, groups in scenario_family.items()},
                        family_share={key: count / total for key, count in family.items()})

        reservoir = Counter({key: len(values) for key, (values, _) in self.buckets.items()})
        selected = Counter(key for key, _ in sample)
        return dict(config=self.config, before=summarize(self.counts), reservoir=summarize(reservoir),
                    after=summarize(selected), strata_cut=sum(selected[k] < n for k, n in reservoir.items()))
