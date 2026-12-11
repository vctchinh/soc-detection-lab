"""G1 unit tests for the Behavioral Feature Engine. Synthetic fixtures only."""
from dataclasses import replace
import math
import random
import unittest

from siem_ml.alerts import adapt
from siem_ml_v2.behavior.baseline import (EnvPrior, GUARD_K, GuardedRing, MIN_BINS, SeenRegistry,
                                          Z_CLIP, robust_z)
from siem_ml_v2.behavior.engine import BehaviorEngine
from siem_ml_v2.behavior.entities import DEFAULT_INTERNAL_NETWORKS, is_internal
from siem_ml_v2.behavior.features import (BASIC_NUM, EXTENDED_NUM, CONFIDENCE_NUM, FEATURE_SETS,
                                          NEUTRAL, flatten, vectorize)
from siem_ml_v2.behavior.state import DecayCounter, SlotWindow, TTLMap, robust_scale


def native(t, seq, host="10.0.0.5", src="198.51.100.7", rule="5710", groups=("authentication_failed",)):
    record = dict(timestamp="2026-01-01T00:00:00Z", location="journald", id=f"n{seq}",
                  rule=dict(id=rule, level=5, groups=list(groups)), agent=dict(id="001", ip=host),
                  decoder=dict(name="sshd"), data=dict(srcip=src) if src else dict(),
                  full_log=f"log {seq}")
    return replace(adapt(record, domain="local", partition="t", ordinal=seq), available_at=float(t))


def eve(t, seq, sensor="10.0.0.2", src="203.0.113.9", dst="10.0.0.5", port=80, sid=2013504):
    record = dict(timestamp="2026-01-01T00:00:00Z", location="/var/log/suricata/eve.json", id=f"e{seq}",
                  rule=dict(id="86601", level=3, groups=["ids", "suricata"]), agent=dict(id="002", ip=sensor),
                  decoder=dict(name="json"),
                  data=dict(event_type="alert", src_ip=src, dest_ip=dst, dest_port=str(port), proto="TCP",
                            alert=dict(signature_id=str(sid), signature="x"), seq=seq))
    return replace(adapt(record, domain="local", partition="t", ordinal=seq), available_at=float(t))


def stream(n=400, seed=7, start=0.0):
    rng = random.Random(seed)
    events, t = [], start
    for i in range(n):
        t += rng.expovariate(1 / 30)
        if rng.random() < 0.5:
            events.append(native(t, i, host=rng.choice(["10.0.0.5", "10.0.0.6"]),
                                 src=rng.choice(["198.51.100.7", "198.51.100.8", None]),
                                 rule=rng.choice(["5710", "5501", "5402"])))
        else:
            events.append(eve(t, i, src=rng.choice(["203.0.113.9", "203.0.113.10"]),
                              dst=rng.choice(["10.0.0.5", "10.0.0.6"]), port=rng.choice([80, 443, 22])))
    return events


def run(engine, events):
    return [flatten(*engine.process(a)[:2]) for a in events]


class StateTests(unittest.TestCase):
    def test_ttlmap_bounds_and_forgets_without_flags(self):
        evicted = []
        m = TTLMap(10, 3, on_evict=lambda k, v, now, why: evicted.append((k, why)))
        for i in range(5):
            m.put(i, i, i)
        self.assertEqual(len(m), 3)
        self.assertEqual([k for k, _ in evicted], [0, 1])
        m.expire(100)
        self.assertEqual(len(m), 0)
        m.put(0, "again", 101)  # re-insert after eviction works normally
        self.assertEqual(m.get(0), "again")

    def test_decay_and_slot_window(self):
        d = DecayCounter((60.0,))
        d.add(0)
        self.assertAlmostEqual(d.value(60)[0], 0.5, places=6)
        w = SlotWindow(60, 5)
        for t in (0, 10, 59):
            w.add(t)
        self.assertEqual(w.total(59), 3)
        self.assertEqual(w.total(200), 0)

    def test_robust_scale_handles_zero_median_and_mad(self):
        self.assertEqual(robust_scale(0.0, 0.0), 1.0)
        self.assertGreater(robust_scale(4.0, 0.0), 0)


class BaselineTests(unittest.TestCase):
    def test_guard_winsorizes_then_freezes_and_recovers(self):
        ring = GuardedRing(300, 288)
        t = 0.0
        for _ in range(MIN_BINS + 4):      # normal: 2 events per bin
            ring.add(t); ring.add(t + 1)
            t += 300
        median_before = ring.baseline()[0]
        for _ in range(20):                 # flood: 500 events per bin for 100 min
            for k in range(500):
                ring.add(t + k * 0.1)
            t += 300
        ring.advance(t)
        median_after, _, _ = ring.baseline()
        self.assertLessEqual(median_after, median_before + 3 * robust_scale(median_before, 0) + 1e-9)
        self.assertGreater(ring.guard_stats["frozen"], 0)
        self.assertLessEqual(max(ring.active_bins), median_before + 3 * robust_scale(median_before, 0) + 1e-9)
        for _ in range(3):                  # normal again: unfreezes
            ring.add(t); ring.add(t + 1)
            t += 300
        ring.advance(t)
        self.assertFalse(ring.frozen)

    def test_rank_bounded_and_none_when_insufficient(self):
        ring, prior = GuardedRing(300, 288), EnvPrior()
        self.assertIsNone(ring.activity_ratio())
        for i in range(MIN_BINS):
            prior.observe(ring.advance(i * 3600), [0])
            ring.add(i * 3600)
        self.assertIsNone(ring.percentile_rank(1))
        self.assertIsNone(prior.percentile_rank(5, 1))
        self.assertIsNone(prior.stats(5))
        self.assertIsNone(prior.stats(60))
        prior.observe(ring.advance(MIN_BINS * 3600), [])
        self.assertAlmostEqual(ring.activity_ratio(), 1 / 12)
        for value, expected in ((0, 0.0), (1, 0.5), (1000, 1.0)):
            self.assertEqual(ring.percentile_rank(value), expected)
            self.assertEqual(prior.percentile_rank(5, value), expected)
        self.assertEqual(prior.stats(5), (1.0, 0.0))

    def test_poisoning_guard_on_active_bins(self):
        ring = GuardedRing(300, 288)
        for i in range(24):
            for _ in range(50):
                ring.add(i * 3600)
        start = 24 * 3600
        ring.advance(start)
        median, mad, _ = ring.baseline()
        for i in range(12):
            for _ in range(500):
                ring.add(start + i * 300)
        ring.advance(start + 3600)
        self.assertTrue(ring.frozen)
        self.assertLessEqual(ring.baseline()[0], median + GUARD_K * robust_scale(median, mad))
        for _ in range(50):
            ring.add(start + 3600)
        ring.advance(start + 3900)
        self.assertFalse(ring.frozen)

    def test_single_burst_cannot_become_familiar(self):
        seen = SeenRegistry(86400, 16)
        for k in range(50):
            seen.observe("r:attack", 1000 + k)
        self.assertFalse(seen.lookup("r:attack", 2000)[0])
        seen.observe("r:attack", 1000 + 7200)
        self.assertTrue(seen.lookup("r:attack", 9000)[0])


class EngineTests(unittest.TestCase):
    def test_bursty_but_regular_host_ranks_mid_not_high(self):
        engine = BehaviorEngine()
        for hour in range(48):
            for i in range(50):
                engine.process(native(hour * 3600 + i, hour * 500 + i))
        for i in range(500):
            ent, blocks, flags = engine.process(native(48 * 3600 + i / 2, 24000 + i))
            if i == 49:
                row = flatten(ent, blocks)
                self.assertEqual(flags["host_rank5_source"], "own")
                self.assertAlmostEqual(row["host_rank5"], 0.5)
                self.assertLess(abs(row["host_zc5"]), 3)
        self.assertGreaterEqual(flatten(ent, blocks)["host_rank5"], 0.95)

    def test_median_zero_mad_zero_no_explosion(self):
        self.assertTrue(math.isfinite(robust_z(500, 0.0, 0.0)))
        engine = BehaviorEngine()
        ent, blocks, flags = engine.process(native(0, 0))
        row = flatten(ent, blocks)
        self.assertEqual(flags["host_rank5_source"], "none")
        self.assertEqual(vectorize(row)["host_rank5"], 0.5)
        self.assertEqual(vectorize(row)["host_zc5"], 0.0)
        observed = []
        for i in range(1, MIN_BINS + 1):
            engine.process(native(i * 300, i))
        ent, blocks, flags = engine.process(native(MIN_BINS * 300, 100, host="10.0.0.6"))
        self.assertEqual(flags["host_rank5_source"], "prior")
        for i in range(500):
            raw = flatten(*engine.process(native(MIN_BINS * 300 + 1, 200 + i))[:2])
            observed.extend((raw["host_zc5"], raw["src_zc5"]))
        self.assertTrue(all(math.isfinite(z) and abs(z) <= Z_CLIP for z in observed))
        self.assertIn(Z_CLIP, observed)

    def test_new_entity_novelty_is_neutral(self):
        engine = BehaviorEngine(host_cap=1, src_cap=1)
        first = native(0, 0)
        new = flatten(*engine.process(first)[:2])
        engine.process(native(1, 1, host="10.0.0.6", src="198.51.100.8"))
        evicted = flatten(*engine.process(replace(first, available_at=2))[:2])
        unknown = flatten(*engine.process(eve(3, 3, src=None, dst="203.0.113.7"))[:2])
        for row, status in ((new, "new"), (evicted, "evicted"), (unknown, "unknown")):
            self.assertEqual(row["host_status"], status)
            self.assertEqual(row["src_status"], status)
            for name in ("host_rule_novel", "host_family_novel", "host_rule_rarity", "src_rule_novel"):
                self.assertIsNone(row[name])
                self.assertEqual(vectorize(row)[name], NEUTRAL[name])

    def test_internal_networks_host_resolution(self):
        engine = BehaviorEngine(internal_networks=("2001:db8:1::/48",))
        engine = BehaviorEngine.restore(engine.snapshot())
        inside, outside = "2001:db8:1::2", "203.0.113.5"
        for direction, src, dst, host, peer in (
            ("inbound", outside, inside, inside, outside),
            ("outbound", inside, outside, inside, outside),
            ("internal", "2001:db8:1::3", inside, inside, "2001:db8:1::3"),
            ("external", outside, "10.0.0.5", None, outside),
        ):
            ent, blocks, _ = engine.process(eve(0, 1, src=src, dst=dst))
            self.assertEqual((ent.direction, ent.host, ent.src), (direction, host, peer))
            self.assertEqual(blocks["host"]["status"] == "unknown", host is None)
            self.assertNotIn(ent.sensor, engine.profiles["host"])
        ent, _, _ = engine.process(native(1, 2))
        self.assertEqual((ent.host, ent.direction), ("10.0.0.5", "n/a"))

    def test_cold_start_always_scores_and_confidence_grows(self):
        engine = BehaviorEngine()
        rows = run(engine, [native(t, i) for i, t in enumerate(range(0, 2 * 86400, 600))])
        self.assertEqual(rows[0]["host_status"], "new")
        self.assertEqual(rows[1]["host_status"], "known")
        confs = [r["host_conf"] for r in rows]
        self.assertEqual(confs[0], 0.0)
        self.assertGreater(confs[-1], 0.9)
        self.assertTrue(all(b >= a - 1e-12 for a, b in zip(confs, confs[1:])))
        for r in rows:
            vectorize(r, "basic+ext+conf")  # finite for every event, including the first

    def test_status_new_evicted_unknown(self):
        engine = BehaviorEngine(host_cap=1)
        a = flatten(*engine.process(native(0, 1, host="10.0.0.5"))[:2])
        flatten(*engine.process(native(1, 2, host="10.0.0.6"))[:2])      # evicts .5
        c = flatten(*engine.process(native(2, 3, host="10.0.0.5"))[:2])
        d = flatten(*engine.process(native(3, 4, src=None))[:2])
        self.assertEqual(a["host_status"], "new")
        self.assertEqual(c["host_status"], "evicted")
        self.assertEqual(d["src_status"], "unknown")

    def test_suricata_host_is_destination_not_sensor(self):
        engine = BehaviorEngine()
        ent, _, _ = engine.process(eve(0, 1, sensor="10.0.0.2", dst="10.0.0.9"))
        self.assertEqual(ent.host, "10.0.0.9")
        self.assertEqual(ent.sensor, "10.0.0.2")
        self.assertNotIn("10.0.0.2", engine.profiles["host"])

    def test_causality_future_events_do_not_change_past_features(self):
        events = stream(300)
        base = run(BehaviorEngine(), events)
        altered = events[:150] + stream(150, seed=99, start=events[149].available_at)
        other = run(BehaviorEngine(), altered)
        self.assertEqual(base[:150], other[:150])

    def test_ip_generalization_consistent_relabel_gives_identical_features(self):
        events = stream(300)
        mapping = {}
        def relabel(v):
            if v is None:
                return None
            prefix = "172.16" if is_internal(v, DEFAULT_INTERNAL_NETWORKS) else "198.19"
            return mapping.setdefault(v, f"{prefix}.{len(mapping)}.1")
        moved = [replace(a, observer=relabel(a.observer), src=relabel(a.src), dst=relabel(a.dst))
                 for a in events]
        self.assertEqual(run(BehaviorEngine(), events), run(BehaviorEngine(), moved))

    def test_feature_sensitivity_single_extra_event_is_local(self):
        events = stream(300)
        base = run(BehaviorEngine(), events)
        extra = list(events)
        extra.insert(100, native(events[99].available_at, 9999, host="10.0.0.77", src="192.0.2.200"))
        other = run(BehaviorEngine(), extra)
        self.assertEqual(base[:100], other[:100])
        # an unrelated new host/source must not change features of later unrelated events
        changed = sum(a != b for a, b in zip(base[100:], other[101:]))
        self.assertLessEqual(changed, 0.05 * (len(base) - 100))

    def test_flood_memory_bounded_and_baseline_not_poisoned(self):
        engine = BehaviorEngine(src_cap=64, pair_cap=128)
        t = 0.0
        for i in range(2000):  # 2 days quiet history, ~1 event / 90 s
            t += 90
            engine.process(native(t, i))
        quiet = engine.profiles["host"].get("10.0.0.5").baseline.r5.baseline()[0]
        rng = random.Random(1)
        for i in range(60000):  # dirb-like flood, rotating attacker IPs, ~1 h
            t += 0.06
            engine.process(eve(t, 10000 + i, src=f"198.18.{rng.randrange(256)}.{rng.randrange(256)}",
                               dst="10.0.0.5"))
        prof = engine.profiles["host"].get("10.0.0.5")
        median_after = prof.baseline.r5.baseline()[0]
        self.assertLessEqual(len(engine.profiles["src"]), 64)
        self.assertLessEqual(len(engine.profiles["pair"]), 128)
        self.assertLess(median_after, quiet + 10)
        self.assertGreater(prof.baseline.r5.guard_stats["frozen"] + prof.baseline.r5.guard_stats["winsorized"], 0)

    def test_crash_recovery_and_offline_realtime_parity(self):
        events = stream(400)
        offline = run(BehaviorEngine(), events)
        engine = BehaviorEngine()
        online = run(engine, events[:173])
        engine = BehaviorEngine.restore(engine.snapshot())   # simulated restart
        online += run(engine, events[173:])
        self.assertEqual(offline, online)

    def test_late_event_flagged_clock_monotone(self):
        engine = BehaviorEngine()
        engine.process(native(1000, 1))
        _, _, flags = engine.process(native(900, 2))
        self.assertEqual(flags["late"], 1)
        self.assertEqual(flags["lateness_s"], 100)
        self.assertEqual(flags["clock"], 1000)

    def test_contract_has_no_identifiers_or_level(self):
        names = set(BASIC_NUM + EXTENDED_NUM + CONFIDENCE_NUM)
        for cats, nums in FEATURE_SETS.values():
            names |= set(cats) | set(nums)
        forbidden = ("ip", "agent", "rule_id", "level", "signature", "phase", "label", "run")
        self.assertFalse([n for n in names if any(f == part for part in n.split("_") for f in forbidden)])
        row = vectorize(run(BehaviorEngine(), stream(5))[-1], "basic+ext+conf")
        for value in row.values():
            self.assertFalse(isinstance(value, str) and any(c.isdigit() for c in value))


if __name__ == "__main__":
    unittest.main()
