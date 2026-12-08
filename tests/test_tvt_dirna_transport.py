"""Real OmniGuard handshake and authenticated TCP integration for opt-in DIRNA."""
import hashlib
import hmac
import json
import os
import tempfile
import unittest
from contextlib import contextmanager
from datetime import datetime, timezone
from pathlib import Path
from unittest.mock import patch

from dirna import IdentityReplayCache, DurableIdentityReplayCache
from sync_protocol import SyncServer, MessageType, create_message
from experiments.jnsm.network_coordination import make_client, vehicle_secret, SHARED
from experiments.jnsm.authorized_validators import keys_for, EPOCH, HASH

KEYS = keys_for(3)
IDS = sorted(KEYS)

@contextmanager
def server_context(cache):
    settings = {"SMARTCAR_CONSENSUS_EPOCH": str(EPOCH),
                "SMARTCAR_SYNC_REPLAY_WINDOW_SEC": "15",
                "SMARTCAR_SYNC_QUORUM_STATE_DB": "",
                "SMARTCAR_CONSENSUS_QUORUM_NUMERATOR": "2",
                "SMARTCAR_CONSENSUS_QUORUM_DENOMINATOR": "3"}
    with patch.dict(os.environ, settings):
        server = SyncServer(host="127.0.0.1", shared_key=SHARED,
                            authority_registry=KEYS, validator_ids=IDS,
                            vehicle_key_registry={v: vehicle_secret(v) for v in IDS},
                            dirna_cache=cache)
        server.port = 0
        server.start()
        try:
            yield server, server._sock.getsockname()[1]
        finally:
            server.stop()

@contextmanager
def connection(port, index):
    client = make_client(port, IDS[index], KEYS[IDS[index]])
    try:
        if not client.connect():
            raise AssertionError("actual handshake failed")
        yield client
    finally:
        client.disconnect()

def envelope(client, nonce, timestamp=None, valid=True):
    msg = json.loads(create_message(MessageType.PING, {}, client.session_key))
    msg.pop("mac")
    msg["nonce"] = nonce
    if timestamp is not None:
        msg["timestamp"] = timestamp
    canonical = json.dumps(msg, sort_keys=True, separators=(",", ":"), ensure_ascii=False)
    msg["mac"] = hmac.new(client.session_key.encode(), canonical.encode(), hashlib.sha256).hexdigest() if valid else "0"*64
    return (json.dumps(msg, sort_keys=True, separators=(",", ":"), ensure_ascii=False)+"\n").encode()

def send(client, nonce, timestamp=None, valid=True):
    return client._send_recv(envelope(client, nonce, timestamp, valid))

class DirnaTransportTests(unittest.TestCase):
    def assert_rejected(self, reply):
        self.assertEqual(reply["payload"]["reason"], "AUTHENTICATION_FAILED")

    def test_cross_session_nonce_and_identity_isolation(self):
        cache = IdentityReplayCache(IDS, 24, 15, 4)
        stamp = datetime.now(timezone.utc).isoformat()
        nonce = "a"*32
        with server_context(cache) as (server, port):
            with connection(port, 0) as c:
                self.assertEqual(send(c, nonce, stamp)["type"], MessageType.PONG)
                self.assert_rejected(send(c, nonce, stamp))
            with connection(port, 0) as c:
                self.assert_rejected(send(c, nonce, stamp))
            with connection(port, 1) as c:
                self.assertEqual(send(c, nonce, stamp)["type"], MessageType.PONG)
            self.assertEqual(cache.metadata()["entries"], 2)

    def test_reserved_capacity_under_authenticated_load(self):
        cache = IdentityReplayCache(IDS, 16, 15, 4)
        with server_context(cache) as (_, port):
            with connection(port, 0) as c:
                for k in range(8):
                    self.assertEqual(send(c, f"{k:032x}")["type"], MessageType.PONG)
                self.assert_rejected(send(c, f"{8:032x}"))
            for i in (1, 2):
                with connection(port, i) as c:
                    for k in range(4):
                        self.assertEqual(send(c, f"{k:032x}")["type"], MessageType.PONG)
            self.assertEqual(cache.metadata()["entries"], 16)

    def test_bad_mac_does_not_consume_storage(self):
        cache = IdentityReplayCache(IDS, 24, 15, 4)
        with server_context(cache) as (_, port), connection(port, 0) as c:
            self.assert_rejected(send(c, "b"*32, valid=False))
            self.assertEqual(cache.metadata()["entries"], 0)
            self.assertEqual(send(c, "b"*32)["type"], MessageType.PONG)

    def test_vote_quorum_compatibility(self):
        cache = IdentityReplayCache(IDS, 24, 15, 4)
        stamp = datetime.now(timezone.utc).isoformat()
        with server_context(cache) as (_, port):
            for i, status in ((0,"PENDING"),(1,"ACCEPTED")):
                with connection(port, i) as c:
                    reply = c.submit_vote("DIRNA-Q", c.vehicle_id, True, proposal_hash=HASH, proposal_timestamp=stamp)
                    self.assertEqual(reply["payload"]["status"], status)
            with connection(port, 2) as c:
                self.assertEqual(c.request_vote_tally("DIRNA-Q")["payload"]["total_votes"], 2)

    def test_persistent_nonce_survives_server_restart(self):
        stamp = datetime.now(timezone.utc).isoformat()
        nonce = "d"*32
        with tempfile.TemporaryDirectory() as root:
            path = Path(root) / "dirna.db"
            for provision in (True, False):
                cache = DurableIdentityReplayCache(path, IDS, 24, 15, 4, provision=provision)
                try:
                    with server_context(cache) as (_, port), connection(port, 0) as c:
                        reply = send(c, nonce, stamp)
                        if provision:
                            self.assertEqual(reply["type"], MessageType.PONG)
                        else:
                            self.assert_rejected(reply)
                finally:
                    cache.close()

if __name__ == "__main__":
    unittest.main()
