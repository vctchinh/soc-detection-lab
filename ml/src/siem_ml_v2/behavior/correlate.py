"""Causal grouping with a bounded active-key registry."""
import math
import pickle

from .state import TTLMap


class OnlineCampaignizer:
    def __init__(self, gap=1800, ttl=3600, max_keys=65536):
        if not 0 < gap <= ttl:
            raise ValueError("campaign TTL must cover the gap")
        self.gap = gap
        self.active = TTLMap(ttl, max_keys)
        self.next_id = 1
        self.watermark = -math.inf

    def assign(self, ent, clock):
        if not math.isfinite(clock) or clock < self.watermark:
            raise ValueError("campaignizer requires a monotone finite clock")
        self.watermark = clock
        key = (ent.src or "<none>", ent.host or "<none>", ent.family)
        self.active.expire(clock)
        last = self.active.items.get(key)
        if last is not None and clock - last[0] < self.gap:
            return self.active.touch(key, clock)
        campaign_id = self.next_id
        self.next_id += 1
        return self.active.put(key, campaign_id, clock)

    def snapshot(self):
        return pickle.dumps(self, protocol=pickle.HIGHEST_PROTOCOL)

    @staticmethod
    def restore(blob):
        campaignizer = pickle.loads(blob)
        if not isinstance(campaignizer, OnlineCampaignizer):
            raise TypeError("invalid campaignizer snapshot")
        return campaignizer
