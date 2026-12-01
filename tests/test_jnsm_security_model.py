"""JNSM Phase 2: executable checks of the coordination trust boundary."""
import unittest
from datetime import datetime, timezone, timedelta
from unittest.mock import patch

import sync_protocol as sp
from permissioned_consensus import (
    ConsensusError, PermissionedConsensusEngine, sign_vote, verify_vote_signature,
)

KEYS = {f"VAL{i}": str(i) * 40 for i in range(1, 4)}
HASH = "a" * 64


def signed(engine, voter, vote=True, proposal="P1", digest=HASH, timestamp=None):
    ts = timestamp or datetime.now(timezone.utc).isoformat()
    return dict(proposal_id=proposal, proposal_hash=digest, voter_id=voter,
                vote=vote, epoch=engine.epoch, proposal_timestamp=ts,
                vote_signature=sign_vote(proposal, digest, voter, vote,
                                         engine.epoch, ts, KEYS[voter]))


class JNSMSecurityModel(unittest.TestCase):
    def test_vote_encoding_known_answer(self):
        ts = "2026-01-01T00:00:00+00:00"
        tag = "ee62c63e29594f52a2d306338b5979ab07ebcdb440471205474f2430f0ba36ac"
        self.assertEqual(sign_vote("P1", HASH, "VAL1", True, 7, ts, "k" * 32), tag)
        self.assertTrue(verify_vote_signature("P1", HASH.upper(), "VAL1", True,
                                              7, ts, tag, "k" * 32))
        self.assertFalse(verify_vote_signature("P1", HASH, "VAL1", False,
                                               7, ts, tag, "k" * 32))

    def test_non_boolean_vote_cannot_enter_state(self):
        for value in (None, "false", "true", 0, 1, [], {}):
            with self.subTest(value=value):
                engine = PermissionedConsensusEngine(KEYS, epoch=7)
                vote = signed(engine, "VAL1", bool(value))
                vote["vote"] = value
                with self.assertRaisesRegex(ConsensusError, "INVALID_VOTE_VALUE"):
                    engine.submit_vote(**vote)
                self.assertEqual(engine.tally("P1")["status"], "UNKNOWN")
                with self.assertRaises(ValueError):
                    sign_vote("P1", HASH, "VAL1", value, 7,
                              vote["proposal_timestamp"], KEYS["VAL1"])

    def test_transport_does_not_coerce_vote_value(self):
        with patch.dict("os.environ", {"SMARTCAR_CONSENSUS_EPOCH": "7"}):
            server = sp.SyncServer(shared_key="k" * 48, authority_registry=KEYS,
                                   validator_ids=list(KEYS))
        session = "s" * 64
        server.clients["c"] = {"vehicle_id": "VAL1", "session_key": session,
                               "replay_cache": {}}
        engine = server._consensus_engine()
        for value in ("false", None, 1):
            payload = signed(engine, "VAL1", bool(value))
            payload.update(vehicle_id="VAL1", vote=value)
            msg = {"type": sp.MessageType.VOTE_SUBMIT, "payload": payload}
            reply = sp.verify_message(server._process_message(msg, "c", session).decode(), session)
            self.assertEqual(reply["payload"]["reason"], "INVALID_VOTE_VALUE")
            self.assertEqual(engine.tally("P1")["status"], "UNKNOWN")
        self.assertEqual(server.vote_registry, {})

    def test_rejection_finalizes_and_freezes(self):
        engine = PermissionedConsensusEngine(KEYS, epoch=7)
        self.assertEqual(engine.submit_vote(**signed(engine, "VAL1", False))["status"], "PENDING")
        result = engine.submit_vote(**signed(engine, "VAL2", False))
        self.assertEqual(result["status"], "REJECTED")
        with self.assertRaisesRegex(ConsensusError, "PROPOSAL_FINALIZED"):
            engine.submit_vote(**signed(engine, "VAL3"))
        self.assertEqual(engine.tally("P1"), result)

    def test_independent_coordinators_do_not_replicate_state(self):
        # Expected limitation, not evidence of distributed agreement.
        first = PermissionedConsensusEngine(KEYS, epoch=7)
        second = PermissionedConsensusEngine(KEYS, epoch=7)
        first.submit_vote(**signed(first, "VAL1"))
        first.submit_vote(**signed(first, "VAL2"))
        self.assertEqual(first.tally("P1")["status"], "ACCEPTED")
        self.assertEqual(second.tally("P1")["status"], "UNKNOWN")
        second.submit_vote(**signed(second, "VAL1", False))
        second.submit_vote(**signed(second, "VAL2", False))
        self.assertEqual(second.tally("P1")["status"], "REJECTED")
        self.assertEqual(first.tally("P1")["status"], "ACCEPTED")

    def test_future_and_past_proposal_ttl(self):
        engine = PermissionedConsensusEngine(KEYS, epoch=7, proposal_ttl_sec=30)
        for offset in (-60, 60):
            ts = (datetime.now(timezone.utc) + timedelta(seconds=offset)).isoformat()
            with self.assertRaisesRegex(ConsensusError, "STALE_PROPOSAL"):
                engine.submit_vote(**signed(engine, "VAL1", timestamp=ts))
        self.assertEqual(engine.tally("P1")["status"], "UNKNOWN")


if __name__ == "__main__":
    unittest.main()
