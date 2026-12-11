"""BehaviorEngine: causal, bounded, model-free feature extraction.

Time policy (explicit):
  * Events are processed in ARRIVAL order; nothing is buffered by default.
  * The engine clock is monotone: clock = max(event_time, watermark). A late event
    (event_time < watermark) is scored and counted at the watermark, flagged with
    its lateness; state never rewinds, so no future information leaks backwards.
  * Optional reordering (short buffer) lives outside the engine (see ReorderBuffer)
    so its latency cost can be measured separately.

Order of operations per event: advance(close past bins) -> read past-only baseline
and familiarity -> update state with the current event -> read recent state (which
includes the current event) -> emit features.
"""
from collections import Counter
from ipaddress import ip_network
import math
import pickle

from .baseline import EnvPrior, NormalBaseline, RecentState, SeenRegistry, Z_CLIP, robust_z
from .entities import DEFAULT_INTERNAL_NETWORKS, resolve
from .state import DecayCounter, SlotWindow, TTLMap

DAY = 86400.0

KNOWN, NEW, EVICTED, UNKNOWN = "known", "new", "evicted", "unknown"


class FullProfile:
    """Host or source profile: recent state + guarded baseline + familiarity."""

    def __init__(self, now):
        self.baseline = NormalBaseline(now)
        self.recent = RecentState()
        self.rules = SeenRegistry(7 * DAY, 512)
        self.families = SeenRegistry(7 * DAY, 64)
        self.peers = TTLMap(600, 1024)     # distinct counterpart entities, 10 min
        self.ports = TTLMap(600, 1024)     # distinct destination ports, 10 min
        self.fam1h = TTLMap(3600, 64)      # distinct families, 1 h
        self.auth_fail = SlotWindow(300, 10)
        self.events = 0


class PairProfile:
    """Light profile for (src, host): recency and volume only (memory bound)."""
    __slots__ = ("decay", "events", "first")

    def __init__(self, now):
        self.decay = DecayCounter((600.0, 3600.0))
        self.events = 0
        self.first = now


class BehaviorEngine:
    VERSION = "behavior-engine-002"

    def __init__(self, *, host_cap=4096, src_cap=8192, pair_cap=65536,
                 host_ttl=7 * DAY, src_ttl=3 * DAY, pair_ttl=3 * DAY,
                 internal_networks=DEFAULT_INTERNAL_NETWORKS):
        self.internal_networks = tuple(map(ip_network, internal_networks))
        self.stats = Counter()
        self.tombstones = {kind: TTLMap(30 * DAY, 200000) for kind in ("host", "src", "pair")}
        self.profiles = {
            "host": TTLMap(host_ttl, host_cap, on_evict=self._evicted("host")),
            "src": TTLMap(src_ttl, src_cap, on_evict=self._evicted("src")),
            "pair": TTLMap(pair_ttl, pair_cap, on_evict=self._evicted("pair")),
        }
        self.prior = {"host": EnvPrior(), "src": EnvPrior()}
        self.env_rules = SeenRegistry(30 * DAY, 65536)
        self.watermark = -math.inf
        self.processed = 0

    # ---- bounded state management -------------------------------------------------
    def _evicted(self, kind):
        return _EvictHook(self, kind)

    def _profile(self, kind, key, now, factory):
        """Return (status, profile). Status is decided BEFORE creating state."""
        if key is None:
            return UNKNOWN, None
        table = self.profiles[kind]
        table.expire(now)
        self.tombstones[kind].expire(now)
        if key in table:
            return KNOWN, table.touch(key, now)
        status = EVICTED if key in self.tombstones[kind] else NEW
        self.stats[f"{kind}_{status}"] += 1
        return status, table.put(key, factory(now), now)

    # ---- per-entity feature blocks --------------------------------------------------
    def _full_block(self, kind, status, profile, ent, now, peer, port):
        if profile is None:
            return dict(status=status, rank5=None, rank60=None, zc5=None, activity_ratio=None,
                        rank5_source="none", rank60_source="none", ewma_1m=None, ewma_1h=None,
                        rule_novel=None, rule_rarity=None, family_novel=None, hour_typ=None,
                        conf=0.0, count_60s=None, peers_10m=None, ports_10m=None,
                        fam_1h=None, auth_fail_5m=None, frozen=None)
        base = profile.baseline
        closed5, closed60 = base.advance(now)
        self.prior[kind].observe(closed5, closed60)
        # ---- past-only reads ----
        rule_novel = family_novel = rarity = None
        if status == KNOWN:
            familiar_rule, rule_before = profile.rules.lookup(ent.rule_key, now)
            familiar_family, _ = profile.families.lookup(ent.family, now)
            rule_novel, family_novel = int(not familiar_rule), int(not familiar_family)
            rarity = -math.log((rule_before + 1.0) / (profile.rules.total + 2.0))
        hour_typ = base.hour_typicality(now)
        conf = base.confidence(now)
        # ---- update with current event ----
        frozen = base.frozen
        base.add(now)
        profile.recent.add(now)
        profile.rules.observe(ent.rule_key, now, frozen=frozen)
        profile.families.observe(ent.family, now, frozen=frozen)
        profile.events += 1
        for table, value in ((profile.peers, peer), (profile.ports, port), (profile.fam1h, ent.family)):
            table.expire(now)
            if value is not None:
                table.put(value, True, now)
        if ent.auth == "failure":
            profile.auth_fail.add(now)
        # ---- current-inclusive recent vs past-only baseline ----
        recent = profile.recent.snapshot(now)
        prior = self.prior[kind]
        rank5, source5 = self._rank(base.r5, prior, 5)
        rank60, source60 = self._rank(base.r60, prior, 60) if kind == "host" else (None, "none")
        stats5 = base.r5.baseline()[:2] if source5 == "own" else prior.stats(5)
        zc5 = None if stats5 is None else max(-Z_CLIP, min(Z_CLIP, robust_z(base.r5.open_count, *stats5)))
        return dict(status=status, rank5=rank5, rank60=rank60, zc5=zc5,
                    rank5_source=source5, rank60_source=source60, activity_ratio=base.r5.activity_ratio(),
                    ewma_1m=recent["ewma_1m"], ewma_1h=recent["ewma_1h"], rule_novel=rule_novel,
                    rule_rarity=rarity, family_novel=family_novel, hour_typ=hour_typ,
                    conf=conf, count_60s=recent["count_60s"], peers_10m=len(profile.peers),
                    ports_10m=len(profile.ports), fam_1h=len(profile.fam1h),
                    auth_fail_5m=profile.auth_fail.total(now), frozen=int(base.frozen))

    @staticmethod
    def _rank(ring, prior, width):
        rank = ring.percentile_rank(ring.open_count)
        if rank is not None:
            return rank, "own"
        rank = prior.percentile_rank(width, ring.open_count)
        return rank, "prior" if rank is not None else "none"

    def _pair_block(self, status, profile, now):
        if profile is None:
            return dict(status=status, events_before=None, ewma_10m=None)
        before = profile.events
        profile.decay.add(now)
        profile.events += 1
        return dict(status=status, events_before=before, ewma_10m=profile.decay.value(now)[0])

    # ---- public API -----------------------------------------------------------------
    def process(self, alert):
        """Return (entities, raw feature blocks, flags) for one alert, then update state."""
        t = alert.available_at
        lateness = max(0.0, self.watermark - t)
        now = max(t, self.watermark)
        self.watermark = now
        if lateness > 0:
            self.stats["late"] += 1
        ent = resolve(alert, self.internal_networks)
        env_familiar, _ = self.env_rules.lookup(ent.rule_key, now)
        self.env_rules.observe(ent.rule_key, now)
        hs, hp = self._profile("host", ent.host, now, FullProfile)
        ss, sp = self._profile("src", ent.src, now, FullProfile)
        ps, pp = self._profile("pair", ent.pair, now, PairProfile)
        port = ent.dst_port
        blocks = dict(
            host=self._full_block("host", hs, hp, ent, now, ent.src, port),
            src=self._full_block("src", ss, sp, ent, now, ent.host, port),
            pair=self._pair_block(ps, pp, now),
            env=dict(rule_novel=int(not env_familiar)),
        )
        self.processed += 1
        flags = dict(late=int(lateness > 0), lateness_s=lateness, clock=now)
        for name in ("host_rank5", "host_rank60", "src_rank5"):
            kind, rank = name.split("_")
            flags[f"{name}_source"] = blocks[kind].pop(f"{rank}_source")
        blocks["src"].pop("rank60_source")
        return ent, blocks, flags

    def memory_stats(self):
        return {kind: len(table) for kind, table in self.profiles.items()} | {
            "tombstones": sum(len(t) for t in self.tombstones.values())}

    def snapshot(self):
        return pickle.dumps(self, protocol=pickle.HIGHEST_PROTOCOL)

    @staticmethod
    def restore(blob):
        engine = pickle.loads(blob)
        if not isinstance(engine, BehaviorEngine):
            raise TypeError("not a BehaviorEngine snapshot")
        return engine


class _EvictHook:
    """Picklable eviction callback (closures cannot be pickled)."""

    def __init__(self, engine, kind):
        self.engine, self.kind = engine, kind

    def __call__(self, key, _value, now, reason):
        self.engine.stats[f"{self.kind}_evicted_{reason}"] += 1
        self.engine.tombstones[self.kind].put(key, True, now)
