"""Bounded event-time ordering with wall-clock expiry during idle input."""
from collections import deque
import heapq
import math


class ReorderBuffer:
    def __init__(self, max_delay_s, max_pending=65536):
        if not math.isfinite(max_delay_s) or max_delay_s < 0 or max_pending < 1:
            raise ValueError("invalid reorder bounds")
        self.delay = max_delay_s
        self.cap = max_pending
        self.max_event_time = -math.inf
        self.queue = []
        self.deadlines = deque()
        self.live = set()
        self.sequence = 0
        self.forced = 0

    def push(self, item, event_time, now):
        if self.delay == 0:
            return [item]
        self.sequence += 1
        seq = self.sequence
        self.max_event_time = max(event_time, self.max_event_time)
        self.live.add(seq)
        self.deadlines.append((now + self.delay, event_time, seq))
        heapq.heappush(self.queue, (event_time, seq, item))
        ready = self.ready(now)
        if len(self.queue) >= self.cap:
            self.forced += 1
            ready.append(self._pop())
        return ready

    def _pop(self):
        _, seq, item = heapq.heappop(self.queue)
        self.live.remove(seq)
        return item

    def ready(self, now):
        watermark = self.max_event_time - self.delay
        while self.deadlines:
            deadline, timestamp, seq = self.deadlines[0]
            if seq in self.live and deadline > now:
                break
            self.deadlines.popleft()
            if seq in self.live:
                watermark = max(watermark, timestamp)
        output = []
        while self.queue and self.queue[0][0] <= watermark:
            output.append(self._pop())
        # A long-lived head deadline can otherwise retain already released entries.
        if len(self.deadlines) > 2 * self.cap:
            self.deadlines = deque(entry for entry in self.deadlines if entry[2] in self.live)
        return output

    def flush(self):
        output = [self._pop() for _ in range(len(self.queue))]
        self.deadlines.clear()
        return output
