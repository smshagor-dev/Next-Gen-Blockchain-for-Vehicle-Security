"""Local state and restart tests with synthetic credentials."""
import json
import sqlite3
import tempfile
import unittest
from datetime import datetime, timezone
from pathlib import Path
from unittest.mock import patch

import sync_protocol as sp
from durable_quorum import DurableQuorumEngine
from permissioned_consensus import ConsensusError, sign_vote
from experiments.jnsm.authorized_validators import keys_for, submit, EPOCH, HASH


class DurableQuorumTests(unittest.TestCase):
    def setUp(self):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.path = Path(tmp.name) / "quorum.sqlite"
        self.keys = keys_for(3)
        self.ids = sorted(self.keys)
        self.store = DurableQuorumEngine.provision(self.path, self.keys, epoch=EPOCH)
        self.ts = datetime.now(timezone.utc).isoformat()

    def reopen(self, **kw):
        return DurableQuorumEngine(self.path, self.keys, epoch=EPOCH, **kw)

    def test_partial_votes_recover_and_finalize(self):
        submit(self.store, self.keys, self.ids[0], True, ts=self.ts)
        recovered = self.reopen()
        self.assertEqual(recovered.tally("P1")["yes_votes"], 1)
        with self.assertRaisesRegex(ConsensusError, "DUPLICATE_VOTE"):
            submit(recovered, self.keys, self.ids[0], True, ts=self.ts)
        self.assertEqual(submit(recovered, self.keys, self.ids[1], True,
                                ts=self.ts)["status"], "ACCEPTED")

    def test_both_terminal_states_remain_immutable(self):
        for proposal, value, status in (("P1", True, "ACCEPTED"), ("P2", False, "REJECTED")):
            for v in self.ids[:2]:
                submit(self.store, self.keys, v, value, proposal=proposal, ts=self.ts)
            recovered = self.reopen()
            self.assertEqual(recovered.tally(proposal)["status"], status)
            with self.assertRaisesRegex(ConsensusError, "PROPOSAL_FINALIZED"):
                submit(recovered, self.keys, self.ids[2], value,
                       proposal=proposal, ts=self.ts)

    def test_missing_database_does_not_reinitialize(self):
        missing = self.path.parent / "missing.sqlite"
        with self.assertRaises(ConsensusError):
            DurableQuorumEngine(missing, self.keys, epoch=EPOCH)
        self.assertFalse(missing.exists())

    def test_provision_never_overwrites(self):
        with self.assertRaises(FileExistsError):
            DurableQuorumEngine.provision(self.path, self.keys, epoch=EPOCH)

    def test_corrupted_decision_fails_closed(self):
        submit(self.store, self.keys, self.ids[0], True, ts=self.ts)
        with sqlite3.connect(self.path) as db:
            data = json.loads(db.execute("SELECT payload FROM quorum_state").fetchone()[0])
            data["proposals"]["P1"]["status"] = "ACCEPTED"
            db.execute("UPDATE quorum_state SET payload=?", (json.dumps(data),))
        with self.assertRaisesRegex(ConsensusError, "DURABLE_STATE_INVALID"):
            self.reopen()

    def test_configuration_mismatch_rejected(self):
        with self.assertRaisesRegex(ConsensusError, "DURABLE_CONFIG_MISMATCH"):
            DurableQuorumEngine(self.path, self.keys, epoch=EPOCH + 1)
        with self.assertRaisesRegex(ConsensusError, "DURABLE_CONFIG_MISMATCH"):
            self.reopen(handshake_window=30)

    def test_epoch_rotation_requires_current_configuration_on_reopen(self):
        new = keys_for(4)
        self.store.rotate_epoch(EPOCH + 1, new)
        with self.assertRaisesRegex(ConsensusError, "DURABLE_CONFIG_MISMATCH"):
            self.reopen()
        restored = DurableQuorumEngine(self.path, new, epoch=EPOCH + 1)
        self.assertEqual(restored.tally("P1")["epoch"], EPOCH + 1)
        self.assertEqual(restored.tally("P1")["status"], "UNKNOWN")

    def test_independent_store_handles_see_committed_state(self):
        second = self.reopen()
        submit(self.store, self.keys, self.ids[0], True, ts=self.ts)
        self.assertEqual(submit(second, self.keys, self.ids[1], True,
                                ts=self.ts)["status"], "ACCEPTED")
        self.assertEqual(self.store.tally("P1")["status"], "ACCEPTED")

    def test_handshake_restart_and_server_mirror(self):
        vehicle = self.ids[0]
        secret = "v" * 48
        def server():
            with patch.dict("os.environ", {"SMARTCAR_CONSENSUS_EPOCH": str(EPOCH),
                                             "SMARTCAR_SYNC_REPLAY_WINDOW_SEC": "15",
                                             "SMARTCAR_SYNC_HANDSHAKE_REPLAY_CACHE_MAX_ENTRIES": "4096"}):
                return sp.SyncServer(shared_key="k" * 48, authority_registry=self.keys,
                                     validator_ids=self.ids, vehicle_key_registry={vehicle: secret},
                                     quorum_state_path=str(self.path))
        def handshake(nonce):
            msg = {"type": sp.MessageType.HANDSHAKE,
                   "payload": {"vehicle_id": vehicle, "client_version": "2.0"},
                   "timestamp": datetime.now(timezone.utc).isoformat(), "nonce": nonce}
            msg["handshake_mac"] = sp._handshake_mac(secret, msg)
            return msg
        original = server()
        msg = handshake("a" * 32)
        self.assertIsNotNone(original._process_message(msg, "old-client", ""))
        submit(original._consensus_engine(), self.keys, vehicle, True, ts=self.ts)
        restarted = server()
        self.assertIn(vehicle, restarted.vote_registry["P1"])
        self.assertIsNone(restarted._process_message(msg, "new-client", ""))
        self.assertIsNotNone(restarted._process_message(handshake("b" * 32), "new-client", ""))


if __name__ == "__main__":
    unittest.main()
