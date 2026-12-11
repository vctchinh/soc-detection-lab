"""Bounded alert deduplication keyed by Wazuh identity when available."""
import pickle

from ..behavior.state import TTLMap


class Deduplicator:
    def __init__(self, ttl=86400, cap=1_000_000):
        self.table = TTLMap(ttl, cap)
        self.clock = float("-inf")

    def admit(self, alert, now):
        self.clock = max(self.clock, now)
        self.table.expire(self.clock)
        key = alert.alert_id or alert.dedup_key.hex()
        if key in self.table:
            self.table.touch(key, self.clock)
            return False
        self.table.put(key, True, self.clock)
        return True

    def snapshot(self):
        return pickle.dumps(self, protocol=pickle.HIGHEST_PROTOCOL)

    @staticmethod
    def restore(blob):
        state = pickle.loads(blob)
        if not isinstance(state, Deduplicator):
            raise TypeError("invalid deduplicator snapshot")
        return state
