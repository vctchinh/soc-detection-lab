import asyncio
from collections import OrderedDict
from time import monotonic


class QueryCache:
    def __init__(self, limit=128):
        self.limit = limit
        self.entries = OrderedDict()
        self.lock = asyncio.Lock()

    async def get(self, key, ttl, fetch):
        async with self.lock:
            if key in self.entries:
                expires, value = self.entries[key]
                if expires > monotonic():
                    self.entries.move_to_end(key)
                    return value
                del self.entries[key]
            value = await fetch()
            self.entries[key] = (monotonic() + ttl, value)
            if len(self.entries) > self.limit:
                self.entries.popitem(last=False)
            return value
