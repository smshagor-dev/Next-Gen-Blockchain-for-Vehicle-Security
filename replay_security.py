"""Fail-closed replay state with atomic nonce admission and ordered expiry."""

from __future__ import annotations

import heapq
import threading
from typing import Any


def nonce_retention_seconds(window_sec: int, timestamp_offset_sec: float = 0.0) -> float:
    """Retain through the inclusive freshness deadline under a stable wall clock.

    A future-dated envelope can remain admissible for up to twice the skew
    window. Preserve the original minimum retention for nonfuture envelopes.
    """
    window = max(1, int(window_sec))
    return max(float(window), window + timestamp_offset_sec) + 1e-6


class BoundedReplayCache(dict):
    """Bounded live nonce state; use claim() for atomic protocol admission.

    Legacy membership tests still fail closed at capacity. Direct dictionary
    mutations are supported for compatibility; they invalidate the expiry index.
    """

    def __init__(self, *args: Any, max_entries: int = 4096, **kwargs: Any):
        self.max_entries = max(16, int(max_entries))
        self.saturation_rejections = 0
        self.duplicate_rejections = 0
        self._lock = threading.RLock()
        self._expiry_heap = []
        self._index_dirty = True
        super().__init__(*args, **kwargs)
        if len(self) > self.max_entries:
            raise ValueError("initial replay cache exceeds configured capacity")

    def __contains__(self, key: object) -> bool:
        with self._lock:
            if dict.__contains__(self, key):
                return True
            if len(self) >= self.max_entries:
                self.saturation_rejections += 1
                return True
            return False

    def _mutate(self, method, *args, **kwargs):
        with self._lock:
            self._index_dirty = True
            return method(self, *args, **kwargs)

    def __setitem__(self, key, value):
        return self._mutate(dict.__setitem__, key, value)

    def __delitem__(self, key):
        return self._mutate(dict.__delitem__, key)

    def clear(self):
        return self._mutate(dict.clear)

    def pop(self, *args):
        return self._mutate(dict.pop, *args)

    def popitem(self):
        return self._mutate(dict.popitem)

    def setdefault(self, *args):
        return self._mutate(dict.setdefault, *args)

    def update(self, *args, **kwargs):
        return self._mutate(dict.update, *args, **kwargs)

    def __ior__(self, other):
        self.update(other)
        return self

    def claim(self, nonce: str, now: float, retention_sec: float) -> bool:
        """Prune, test and insert as one operation; never evict a live entry."""
        with self._lock:
            if self._index_dirty:
                self._expiry_heap = [(expiry, key) for key, expiry in dict.items(self)]
                heapq.heapify(self._expiry_heap)
                self._index_dirty = False
            while self._expiry_heap and self._expiry_heap[0][0] <= now:
                _, expired = heapq.heappop(self._expiry_heap)
                dict.__delitem__(self, expired)
            if dict.__contains__(self, nonce):
                self.duplicate_rejections += 1
                return False
            if len(self) >= self.max_entries:
                self.saturation_rejections += 1
                return False
            expiry = now + retention_sec
            dict.__setitem__(self, nonce, expiry)
            heapq.heappush(self._expiry_heap, (expiry, nonce))
            return True

    def metadata(self) -> dict:
        with self._lock:
            return {
                "policy": "OMNIGUARD_BOUNDED_REPLAY_CACHE_V1",
                "entries": len(self),
                "max_entries": self.max_entries,
                "saturation_rejections": self.saturation_rejections,
                "duplicate_rejections": self.duplicate_rejections,
                "evicts_live_nonces": False,
                "fail_closed_on_saturation": True,
            }
