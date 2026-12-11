"""Recent Behavior State vs Normal Behavior Baseline.

Recent state always includes the current event. The baseline only contains CLOSED
past bins admitted through a deterministic, model-free poisoning guard, so offline
extraction and realtime inference behave identically even before any model exists.
"""
from bisect import bisect_left, bisect_right
from collections import deque
import math

from .state import DecayCounter, SlotWindow, TTLMap, robust_scale, robust_stats

HALFLIVES = (60.0, 600.0, 3600.0)
MIN_BINS = 6           # fewer active bins => baseline "insufficient", use env prior
GUARD_K = 3.0          # admit at most median + K * scale
FREEZE_AFTER = 1800.0  # sustained excess longer than this freezes baseline growth
Z_CLIP = 20.0


def _mid_rank(ordered, value):
    if len(ordered) < MIN_BINS:
        return None
    return (bisect_left(ordered, value) + bisect_right(ordered, value)) / (2 * len(ordered))


class RecentState:
    __slots__ = ("decay", "w60", "w300")

    def __init__(self):
        self.decay = DecayCounter(HALFLIVES)
        self.w60 = SlotWindow(60, 5)
        self.w300 = SlotWindow(300, 10)

    def add(self, now):
        self.decay.add(now)
        self.w60.add(now)
        self.w300.add(now)

    def snapshot(self, now):
        d1, d10, d60 = self.decay.value(now)
        return dict(ewma_1m=d1, ewma_10m=d10, ewma_1h=d60,
                    count_60s=self.w60.total(now), count_300s=self.w300.total(now))


class GuardedRing:
    """Fixed-resolution ring of closed bins with a winsorize/freeze guard."""
    __slots__ = ("width", "bins", "active_bins", "ordered", "open_index", "open_count",
                 "streak", "stats_cache", "guard_stats")

    def __init__(self, width, length):
        self.width = float(width)
        self.bins = deque(maxlen=int(length))
        self.active_bins = deque(maxlen=int(length))
        self.ordered = []
        self.open_index = None
        self.open_count = 0
        self.streak = 0
        self.stats_cache = None
        self.guard_stats = {"winsorized": 0, "frozen": 0}

    def _admit(self, value):
        self.bins.append(value)
        if value <= 0:
            return None
        if len(self.active_bins) >= MIN_BINS:
            median, mad = self.stats_cache
            limit = median + GUARD_K * robust_scale(median, mad)
            if value > limit:
                self.streak += 1
                if self.streak * self.width > FREEZE_AFTER:
                    self.guard_stats["frozen"] += 1
                    return None
                else:
                    self.guard_stats["winsorized"] += 1
                    value = limit
            else:
                self.streak = 0
        self.active_bins.append(value)
        self.ordered = sorted(self.active_bins)
        self.stats_cache = robust_stats(self.ordered)
        return value

    def advance(self, now):
        """Close every bin strictly before the bin containing `now` (zeros included).

        Returns positive samples admitted to the intensity baseline.
        """
        index = math.floor(now / self.width)
        if self.open_index is None:
            self.open_index = index
            return []
        closed = []
        if index > self.open_index:
            admitted = self._admit(self.open_count)
            if admitted is not None:
                closed.append(admitted)
            gap = min(index - self.open_index - 1, self.bins.maxlen)
            self.bins.extend([0] * gap)
            self.open_index, self.open_count = index, 0
        return closed

    def add(self, now):
        self.advance(now)
        self.open_count += 1

    def baseline(self):
        """(median, mad, n_bins) from admitted active bins."""
        if not self.active_bins:
            return None, None, 0
        median, mad = self.stats_cache
        return median, mad, len(self.active_bins)

    def percentile_rank(self, value):
        return _mid_rank(self.ordered, value)

    def activity_ratio(self):
        return sum(value > 0 for value in self.bins) / len(self.bins) if self.bins else None

    @property
    def frozen(self):
        return self.streak * self.width > FREEZE_AFTER


class NormalBaseline:
    """Multi-resolution baseline: 5 min x 24 h and 1 h x 7 d, plus hour-of-day profile."""
    __slots__ = ("r5", "r60", "hours", "first_seen")

    def __init__(self, now):
        self.r5 = GuardedRing(300, 288)
        self.r60 = GuardedRing(3600, 168)
        self.hours = [0.0] * 24
        self.first_seen = now

    def advance(self, now):
        """Close past bins; returns (closed5, closed60) admitted values."""
        before = self.r60.open_index
        closed5 = self.r5.advance(now)
        closed60 = self.r60.advance(now)
        # hour-of-day profile learns from admitted (guarded) hourly bins only
        if closed60:
            hour = int(before % 24)
            self.hours = [0.98 * h for h in self.hours]
            self.hours[hour] += closed60[0]
        return closed5, closed60

    def add(self, now):
        """Count the current event in the open bins (call after advance)."""
        self.r5.add(now)
        self.r60.add(now)

    def confidence(self, now):
        """History confidence in [0, 1]: observed span and populated bins."""
        span = min(1.0, max(0.0, now - self.first_seen) / 86400.0)
        populated = min(1.0, len(self.r5.bins) / 12.0)
        return span * populated

    def hour_typicality(self, now):
        total = sum(self.hours)
        if total <= 0:
            return None
        hour = int((now // 3600) % 24)
        return 24.0 * self.hours[hour] / total  # 1.0 == average hour

    @property
    def frozen(self):
        return self.r5.frozen or self.r60.frozen


class EnvPrior:
    """Environment-local prior for entities whose own baseline is insufficient.

    Learns from bins admitted by entity baselines (already guarded). Bounded ring.
    """
    def __init__(self):
        self.bins = {width: deque(maxlen=4096) for width in (5, 60)}
        self.ordered = {width: [] for width in self.bins}
        self.cached_stats = {}

    def observe(self, closed5, closed60):
        for width, closed in ((5, closed5), (60, closed60)):
            active = [value for value in closed if value > 0]
            if active:
                self.bins[width].extend(active)
                self.ordered.pop(width, None)
                self.cached_stats.pop(width, None)

    def _ordered(self, which):
        if which not in self.ordered:
            self.ordered[which] = sorted(self.bins[which])
        return self.ordered[which]

    def stats(self, which):
        if len(self.bins[which]) < MIN_BINS:
            return None
        if which not in self.cached_stats:
            self.cached_stats[which] = robust_stats(self._ordered(which))
        return self.cached_stats[which]

    def percentile_rank(self, which, value):
        return _mid_rank(self._ordered(which), value)


def robust_z(value, median, mad):
    return (value - median) / robust_scale(median, mad)


class SeenRegistry:
    """Per-entity familiarity of keys (rule id, family, peer).

    A key becomes *familiar* only after it was seen in >= 2 distinct hours, so a
    single attack burst cannot make itself normal. Bounded by TTL and LRU.
    """

    def __init__(self, ttl, max_keys):
        self.map = TTLMap(ttl, max_keys)
        self.total = 0

    def lookup(self, key, now):
        """Past-only view: (familiar, count_before)."""
        self.map.expire(now)
        entry = self.map.get(key)
        if entry is None:
            return False, 0
        return len(entry[1]) >= 2, entry[0]

    def observe(self, key, now, *, frozen=False):
        entry = self.map.get(key)
        hour = math.floor(now / 3600)
        if entry is None:
            entry = [0, set()]
        entry[0] += 1
        if not frozen and len(entry[1]) < 2:
            entry[1].add(hour)
        self.map.put(key, entry, now)
        self.total += 1
