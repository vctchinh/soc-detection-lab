"""G3 contract tests with synthetic alerts and scores."""
from dataclasses import replace
import math
import unittest

from siem_ml_v2.behavior.calibration import AnomalyScale
from siem_ml_v2.behavior.correlate import OnlineCampaignizer
from siem_ml_v2.behavior.engine import BehaviorEngine
from siem_ml_v2.behavior.entities import resolve
from siem_ml_v2.behavior.features import flatten, vectorize
from siem_ml_v2.behavior.fusion import CriticalLane, noisy_or, rank_fusion
from siem_ml_v2.behavior.heuristic import behavior_heuristic
from siem_ml_v2.behavior.model import SingleAlertScorer, fit_behavior, raw_anomaly
from siem_ml_v2.behavior.sampling import StratifiedReservoir
from test_behavior import eve, run, stream


class BehaviorG3Tests(unittest.TestCase):
    def test_sampler_label_free_and_flood_bounded(self):
        def sample(seed, phase):
            sampler = StratifiedReservoir(seed=seed)
            for i in range(100_000):
                sampler.offer((i, phase), scenario="s", host_status="known", direction="inbound",
                              family="flood", clock=(i % 4) * 3600)
            rows = sampler.sample()
            self.assertEqual(len(rows), 4 * 20)
            self.assertEqual(sampler.statistics(rows)["before"]["strata"], 4)
            return [i for _, (i, _) in rows]

        first = sample(1729, "outside_window")
        self.assertEqual(first, sample(1729, "other"))
        self.assertNotEqual(first, sample(1730, "outside_window"))

        capped = StratifiedReservoir(per_stratum=20, cap=8)
        for scenario in ("a", "b"):
            for family in ("one", "two"):
                for i in range(20):
                    capped.offer(i, scenario=scenario, host_status="known", direction="n/a",
                                 family=family, clock=0)
        stats = capped.statistics(capped.sample())["after"]
        self.assertEqual(stats["scenario"], {"a": 4, "b": 4})
        self.assertEqual(stats["scenario_family"], {"a": {"one": 2, "two": 2}, "b": {"one": 2, "two": 2}})

    def test_fit_input_has_no_level_or_identifiers(self):
        vectors = [vectorize(row, "basic") for row in run(BehaviorEngine(), stream(30))]
        bundle = fit_behavior(vectors, feature_set="basic")
        forbidden = {"level", "ip", "id", "signature", "label", "phase", "timestamp"}
        for column in bundle["columns"]:
            self.assertFalse(forbidden.intersection(column.split("=")[0].split("_")))
            self.assertNotIn("rule_id", column)
        with self.assertRaises(ValueError):
            fit_behavior([vectors[0] | {"rule_level": 16}], feature_set="basic")
        with self.assertRaises(ValueError):
            fit_behavior([vectors[0] | {"host_status": "10.0.0.2"}], feature_set="basic")
        single = SingleAlertScorer(bundle)
        for expected, vector in zip(raw_anomaly(bundle, vectors), vectors):
            self.assertAlmostEqual(single(vector), expected, places=13)

    def test_scale_refuses_test_split_and_is_bounded(self):
        with self.assertRaises(ValueError):
            AnomalyScale.fit([1, 2], split="test", population="invalid")
        scale = AnomalyScale.fit([1, 2, 2, 5], split="train", population="fixture", smoke_only=True)
        scores = scale.transform([-2, 2, 8])
        self.assertEqual(scores, [0, 50, 100])
        self.assertTrue(all(math.isfinite(x) and 0 <= x <= 100 for x in scores))
        with self.assertRaises(ValueError):
            scale.score(float("nan"))

    def test_heuristic_none_is_no_evidence(self):
        self.assertEqual(behavior_heuristic({"host_rank5": None, "host_rule_novel": None}), (0, [], 0))
        score, reasons, signals = behavior_heuristic(dict(host_rank5=.8, host_rule_novel=1, host_rule_rarity=2,
                                                         src_fanout_ports_10m=4, src_auth_fail_5m=1))
        self.assertGreater(score, 80)
        self.assertLess(score, 100)
        self.assertEqual([name for name, _ in reasons], ["host_rank5", "host_rule_rarity", "host_rule_novel"])
        self.assertEqual(signals, 4)

    def test_campaignizer_online_gap_and_parity(self):
        entity = resolve(eve(0, 0))
        distinct = replace(entity, family="other")
        campaignizer = OnlineCampaignizer(gap=10, ttl=20, max_keys=2)
        self.assertEqual(campaignizer.assign(entity, 0), 1)
        self.assertEqual(campaignizer.assign(entity, 9), 1)
        restored = OnlineCampaignizer.restore(campaignizer.snapshot())
        for ent, clock, expected in ((distinct, 10, 2), (entity, 19, 3), (entity, 20, 3), (distinct, 60, 4)):
            self.assertEqual(campaignizer.assign(ent, clock), expected)
            self.assertEqual(restored.assign(ent, clock), expected)
        self.assertLessEqual(len(restored.active), 2)
        with self.assertRaises(ValueError):
            restored.assign(entity, 59)

    def test_fusion_either_signal_can_raise(self):
        self.assertGreater(noisy_or(5, 95), 95)
        self.assertGreater(noisy_or(95, 5), 95)
        lane = CriticalLane()
        self.assertTrue(lane.must_review(12))
        self.assertFalse(lane.must_review(11))
        scores = {key: 100 - key for key in range(30)}
        critical = set(range(15, 30))
        result = lane.workload(scores, critical, {0: {"phase"}}, {"phase"})
        self.assertEqual(result["critical"], 15)
        self.assertEqual(result["reviewed_at_budget"][10], 15)
        self.assertEqual(result["recall"][10], 0)
        self.assertEqual(result["workload_at_coverage"][100], 16)
        fused = rank_fusion({1: 100, 2: 100, 3: 10}, {1: 0, 2: 0, 3: 100})
        self.assertEqual(fused[1], fused[2])
        self.assertTrue(all(0 <= value <= 100 for value in fused.values()))

    def test_engine_independent_of_model(self):
        events = stream(60)
        before = run(BehaviorEngine(), events)
        engine = BehaviorEngine()
        first = run(engine, events[:30])
        saved = engine.snapshot()
        fit_behavior([vectorize(row) for row in first], feature_set="basic+ext")
        self.assertEqual(saved, engine.snapshot())
        after = first + [flatten(*engine.process(alert)[:2]) for alert in events[30:]]
        self.assertEqual(before, after)
