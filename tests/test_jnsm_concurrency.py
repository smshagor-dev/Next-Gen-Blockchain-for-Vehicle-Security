import threading
import unittest
from concurrent.futures import ThreadPoolExecutor
from datetime import datetime, timezone
from unittest.mock import patch

import permissioned_consensus as pc
import sync_protocol as sp
from experiments.jnsm.authorized_validators import keys_for, submit, HASH, EPOCH
from experiments.jnsm.concurrent_voting import MODES, run_case


class ConcurrencyTests(unittest.TestCase):
    def setUp(self):
        self.keys = keys_for(3)
        self.voters = sorted(self.keys)
        self.ts = datetime.now(timezone.utc).isoformat()

    def test_signature_verification_holds_epoch_lock(self):
        engine = pc.PermissionedConsensusEngine(self.keys, epoch=EPOCH)
        verify = pc.verify_vote_signature
        entered, release = threading.Event(), threading.Event()

        def checked(*args, **kwargs):
            entered.set()
            if not release.wait(5):
                raise AssertionError("test release timed out")
            return verify(*args, **kwargs)

        with patch.object(pc, "verify_vote_signature", side_effect=checked):
            with ThreadPoolExecutor(max_workers=2) as pool:
                future = pool.submit(submit, engine, self.keys, self.voters[0], True, ts=self.ts)
                try:
                    self.assertTrue(entered.wait(5))
                    acquired = engine._lock.acquire(blocking=False)
                    if acquired:
                        engine._lock.release()
                    self.assertFalse(acquired)
                finally:
                    release.set()
                self.assertEqual(future.result(timeout=5)["epoch"], EPOCH)
        engine.rotate_epoch(EPOCH + 1, self.keys)
        self.assertEqual(engine.tally("P1")["status"], "UNKNOWN")

    def make_server(self):
        with patch.dict("os.environ", {"SMARTCAR_CONSENSUS_EPOCH": str(EPOCH)}):
            return sp.SyncServer(shared_key="k" * 48, authority_registry=self.keys,
                                 validator_ids=self.voters)

    def test_single_lazy_engine(self):
        server = self.make_server()
        barrier = threading.Barrier(12, timeout=5)

        def get(_):
            barrier.wait()
            return server._consensus_engine()

        with ThreadPoolExecutor(max_workers=12) as pool:
            engines = list(pool.map(get, range(12)))
        self.assertTrue(all(e is engines[0] for e in engines))

    def test_server_mirror_matches_tally(self):
        server = self.make_server()
        session = "s" * 64
        for i, v in enumerate(self.voters):
            server.clients[str(i)] = {"vehicle_id": v, "session_key": session, "replay_cache": {}}
        barrier = threading.Barrier(3, timeout=5)

        def cast(pair):
            i, voter = pair
            tag = pc.sign_vote("P1", HASH, voter, True, EPOCH, self.ts, self.keys[voter])
            payload = dict(proposal_id="P1", proposal_hash=HASH, vehicle_id=voter,
                           voter_id=voter, vote=True, epoch=EPOCH,
                           proposal_timestamp=self.ts, vote_signature=tag)
            barrier.wait()
            raw = server._process_message({"type": sp.MessageType.VOTE_SUBMIT, "payload": payload},
                                          str(i), session)
            return sp.verify_message(raw.decode(), session)["payload"]

        with ThreadPoolExecutor(max_workers=3) as pool:
            replies = list(pool.map(cast, enumerate(self.voters)))
        tally = server._consensus_engine().tally("P1")
        self.assertEqual(tally["status"], "ACCEPTED")
        self.assertEqual(server.vote_registry["P1"], tally["votes"])
        self.assertEqual(sum(r.get("reason") == "PROPOSAL_FINALIZED" for r in replies), 1)
        server.rotate_consensus_epoch(EPOCH + 1, self.keys)
        self.assertEqual(server.vote_registry, {})
        self.assertEqual(server._consensus_engine().tally("P1")["status"], "UNKNOWN")

    def test_threaded_experiment_smoke(self):
        for mode in MODES:
            with self.subTest(mode=mode):
                self.assertTrue(run_case(7, mode, 0)["oracle_match"])


if __name__ == "__main__":
    unittest.main()
