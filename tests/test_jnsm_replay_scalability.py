"""Controlled-clock replay regression tests; no sleeps or live network required."""
import concurrent.futures
import hashlib
import hmac
import unittest
from datetime import datetime, timedelta, timezone
from unittest.mock import patch

import sync_protocol as sp
import sync_protocol_legacy as legacy
from replay_security import BoundedReplayCache, nonce_retention_seconds

KEY = "R" * 48
ORIGIN = datetime(2026, 1, 1, tzinfo=timezone.utc)


class Clock:
    def __init__(self):
        self.elapsed = 0.0

    def now(self, tz=None):
        value = ORIGIN + timedelta(seconds=self.elapsed)
        return value if tz is None else value.astimezone(tz)


def envelope(offset):
    msg = {"type": sp.MessageType.PING, "payload": {},
           "timestamp": (ORIGIN + timedelta(seconds=offset)).isoformat(),
           "nonce": "a" * 32}
    msg["mac"] = hmac.new(KEY.encode(), sp._canonical_json(msg).encode(),
                          hashlib.sha256).hexdigest()
    return sp._canonical_json(msg)


class ReplayScalabilityTests(unittest.TestCase):
    def test_future_envelope_retained_until_freshness_ends(self):
        clock = Clock()
        raw = envelope(14)
        cache = BoundedReplayCache(max_entries=64)
        with patch.object(legacy, "datetime", wraps=datetime) as wall, \
             patch.object(legacy.time, "monotonic", side_effect=lambda: clock.elapsed):
            wall.now.side_effect = clock.now
            self.assertIsNotNone(sp.verify_message(raw, KEY, replay_cache=cache, max_skew_sec=15))
            for elapsed in (15.1, 28.9, 29.0, 29.1):
                clock.elapsed = elapsed
                self.assertIsNone(sp.verify_message(raw, KEY, replay_cache=cache, max_skew_sec=15))
            self.assertGreaterEqual(cache.duplicate_rejections, 3)

    def test_future_handshake_retained_until_freshness_ends(self):
        clock = Clock()
        with patch.dict("os.environ", {"SMARTCAR_SYNC_REPLAY_WINDOW_SEC": "15"}):
            server = sp.SyncServer(shared_key=KEY, vehicle_key_registry={"CAR1": KEY})
        msg = {"type": sp.MessageType.HANDSHAKE,
               "payload": {"vehicle_id": "CAR1", "client_version": "2.0"},
               "timestamp": (ORIGIN + timedelta(seconds=14)).isoformat(),
               "nonce": "b" * 32}
        msg["handshake_mac"] = sp._handshake_mac(KEY, msg)
        with patch.object(legacy, "datetime", wraps=datetime) as wall, \
             patch.object(legacy.time, "monotonic", side_effect=lambda: clock.elapsed):
            wall.now.side_effect = clock.now
            self.assertEqual(server._verify_handshake(msg), "CAR1")
            clock.elapsed = 16
            self.assertIsNone(server._verify_handshake(msg))
            clock.elapsed = 29
            self.assertIsNone(server._verify_handshake(msg))

    def test_atomic_duplicate_claim(self):
        cache = BoundedReplayCache(max_entries=64)
        with concurrent.futures.ThreadPoolExecutor(max_workers=16) as pool:
            outcomes = list(pool.map(lambda _: cache.claim("same", 0, 15), range(128)))
        self.assertEqual(sum(outcomes), 1)
        self.assertEqual(cache.duplicate_rejections, 127)

    def test_atomic_capacity(self):
        cache = BoundedReplayCache(max_entries=64)
        with concurrent.futures.ThreadPoolExecutor(max_workers=16) as pool:
            outcomes = list(pool.map(lambda i: cache.claim(str(i), 0, 15), range(256)))
        self.assertEqual(sum(outcomes), 64)
        self.assertEqual(cache.saturation_rejections, 192)
        self.assertEqual(len(cache), 64)

    def test_expiry_order_and_direct_mutation_compatibility(self):
        cache = BoundedReplayCache(max_entries=16)
        self.assertTrue(cache.claim("late", 0, 30))
        self.assertTrue(cache.claim("early", 0, 10))
        cache["extra"] = 5
        self.assertTrue(cache.claim("new", 11, 15))
        self.assertEqual(set(cache), {"late", "new"})
        cache.update({"new": 50})
        self.assertTrue(cache.claim("later", 31, 15))
        self.assertEqual(set(cache), {"new", "later"})
        self.assertEqual(len(cache._expiry_heap), len(cache))

    def test_retention_and_inclusive_boundary(self):
        self.assertGreater(nonce_retention_seconds(15, 15), 30)
        self.assertGreater(nonce_retention_seconds(15, -5), 15)
        cache = BoundedReplayCache(max_entries=16)
        self.assertTrue(cache.claim("edge", 0, nonce_retention_seconds(15, 15)))
        self.assertFalse(cache.claim("edge", 30, 15))
        self.assertTrue(cache.claim("edge", 30.001, 15))


if __name__ == "__main__":
    unittest.main()
