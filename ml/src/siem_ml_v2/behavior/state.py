"""Bounded primitives. Eviction only forgets; it never sets a permanent flag."""
from collections import Counter, OrderedDict
import math


class TTLMap:
    """Key -> value with idle TTL and LRU cap. `expire(now)` is O(evicted).

    Entries are ordered by last touch, so the oldest is always first.
    """

    def __init__(self, ttl, max_keys, *, on_evict=None):
        if not ttl > 0 or max_keys < 1:
            raise ValueError("invalid TTLMap bounds")
        self.ttl, self.max_keys = float(ttl), int(max_keys)
        self.items = OrderedDict()  # key -> [last_touch, value]
        self.on_evict = on_evict
        self.stats = Counter()

    def __len__(self):
        return len(self.items)

    def __contains__(self, key):
        return key in self.items

    def expire(self, now):
        while self.items:
            key, (last, value) = next(iter(self.items.items()))
            if last > now - self.ttl:
                break
            self.items.popitem(last=False)
            self.stats["ttl_evicted"] += 1
            if self.on_evict:
                self.on_evict(key, value, now, "ttl")

    def get(self, key, default=None):
        entry = self.items.get(key)
        return default if entry is None else entry[1]

    def put(self, key, value, now):
        """Insert or replace and mark as most recently used."""
        if key in self.items:
            self.items.pop(key)
        elif len(self.items) >= self.max_keys:
            old, (_, old_value) = self.items.popitem(last=False)
            self.stats["cap_evicted"] += 1
            if self.on_evict:
                self.on_evict(old, old_value, now, "cap")
        self.items[key] = [now, value]
        return value

    def touch(self, key, now):
        entry = self.items.pop(key)
        entry[0] = max(entry[0], now)
        self.items[key] = entry
        return entry[1]


class DecayCounter:
    """Exponentially decayed event counts for several half-lives (seconds).

    value(t) includes every event added at time <= t; clocks never go backwards
    because the engine feeds a monotone processing clock.
    """
    __slots__ = ("halflives", "values", "last")

    def __init__(self, halflives):
        self.halflives = tuple(halflives)
        self.values = [0.0] * len(self.halflives)
        self.last = None

    def _advance(self, now):
        if self.last is not None and now > self.last:
            dt = now - self.last
            self.values = [v * math.exp(-math.log(2) * dt / h) for v, h in zip(self.values, self.halflives)]
        self.last = now if self.last is None else max(self.last, now)

    def add(self, now, weight=1.0):
        self._advance(now)
        self.values = [v + weight for v in self.values]

    def value(self, now):
        self._advance(now)
        return list(self.values)


class SlotWindow:
    """Exact count over a trailing window using fixed slots (bounded memory)."""
    __slots__ = ("slot", "slots", "counts", "index")

    def __init__(self, window, slot):
        if window % slot:
            raise ValueError("window must be a multiple of slot")
        self.slot, self.slots = slot, int(window // slot)
        self.counts = [0] * self.slots
        self.index = None  # absolute slot index of newest slot

    def _advance(self, now):
        current = math.floor(now / self.slot)
        if self.index is None:
            self.index = current
            return
        gap = current - self.index
        if gap <= 0:
            return
        for i in range(1, min(gap, self.slots) + 1):
            self.counts[(self.index + i) % self.slots] = 0
        self.index = current

    def add(self, now, weight=1):
        self._advance(now)
        self.counts[self.index % self.slots] += weight

    def total(self, now):
        self._advance(now)
        return sum(self.counts)


def robust_stats(values):
    """(median, MAD) of a non-empty sequence."""
    ordered = sorted(values)
    n = len(ordered)
    median = ordered[n // 2] if n % 2 else (ordered[n // 2 - 1] + ordered[n // 2]) / 2
    deviations = sorted(abs(v - median) for v in ordered)
    mad = deviations[n // 2] if n % 2 else (deviations[n // 2 - 1] + deviations[n // 2]) / 2
    return float(median), float(mad)


def robust_scale(median, mad):
    """Noise scale that stays positive when MAD == 0 or median == 0.

    Poisson floor sqrt(median + 1) keeps a count of 1 above an all-zero baseline
    from exploding to infinity while still registering as a deviation.
    """
    return max(1.4826 * mad, math.sqrt(median + 1.0))
