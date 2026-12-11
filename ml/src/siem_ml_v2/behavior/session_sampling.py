"""Sample one uniform prefix per actor session, then stratify across sessions."""
from collections import Counter
from hashlib import sha256
import json
from random import Random

from .sampling import _round_robin, family_quotas
from .session_features import session_vector

SETTINGS = dict(per_stratum=20, cap=40000, family_cap=.35, seed=1729)
STRATA = ("scenario", "log2_alert_count", "family_count", "stage_max")


class SessionSampler:
    def __init__(self):
        self.buckets = {}
        self.counts = Counter()

    def offer(self, scenario, prefix):
        alerts, families, stage, vector = prefix
        key = scenario, alerts.bit_length() - 1, families, stage if stage is not None else -1
        if key not in self.buckets:
            digest = sha256(json.dumps([SETTINGS["seed"], key]).encode()).digest()
            self.buckets[key] = [], Random(int.from_bytes(digest, "big"))
        bucket, rng = self.buckets[key]
        self.counts[key] += 1
        if len(bucket) < SETTINGS["per_stratum"]:
            bucket.append(vector)
        else:
            index = rng.randrange(self.counts[key])
            if index < len(bucket):
                bucket[index] = vector

    def sample(self):
        available = Counter()
        sources = []
        # Each generator binds its own stratum before interleaving.
        def entries(key, bucket):
            yield from ((key, vector) for vector in bucket)
        for key, (bucket, _) in sorted(self.buckets.items()):
            available[key[2]] += len(bucket)
            sources.append(entries(key, bucket))
        quota = family_quotas(available, SETTINGS["cap"], SETTINGS["family_cap"])
        selected = []
        for key, vector in _round_robin(sources):
            if quota[key[2]]:
                selected.append((key, vector))
                quota[key[2]] -= 1
        return selected

    def statistics(self, selected):
        before, after = Counter(), Counter()
        for key, count in self.counts.items():
            before[key[2]] += count
        for key, _ in selected:
            after[key[2]] += 1
        return dict(sessions=sum(before.values()), strata=len(self.counts),
                    family_bucket_before=dict(before), family_bucket_after=dict(after), selected=len(selected))


class SessionPrefixes:
    """One O(1)-space reservoir per active session; forget it when the session closes."""
    def __init__(self, scenario, sampler):
        self.scenario = scenario
        self.sampler = sampler
        digest = sha256(f"{SETTINGS['seed']}:{scenario}".encode()).digest()
        self.rng = Random(int.from_bytes(digest, "big"))
        self.pending = {}

    def observe(self, state):
        if state is not None and self.rng.randrange(state.alerts) == 0:
            self.pending[state.session_id] = (state.alerts, len(state.families), state.stage_max,
                                              session_vector(state, state.last))

    def close(self, state):
        self.sampler.offer(self.scenario, self.pending.pop(state.session_id))
