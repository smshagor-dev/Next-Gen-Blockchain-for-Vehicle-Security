"""Authorized-participant boundaries and deliberate adverse-outcome controls."""
import unittest
from datetime import datetime
from unittest.mock import patch

from permissioned_consensus import ConsensusError, PermissionedConsensusEngine
from experiments.jnsm.authorized_validators import (
    EPOCH, HASH, TS, keys_for, run_case, submit,
)


class AuthorizedValidatorTests(unittest.TestCase):
    def setUp(self):
        clock = patch("permissioned_consensus.datetime", wraps=datetime)
        self.clock = clock.start()
        self.addCleanup(clock.stop)
        self.clock.now.return_value = datetime.fromisoformat(TS)
        self.keys = keys_for(3)
        self.voters = sorted(self.keys)
        self.engine = PermissionedConsensusEngine(self.keys, epoch=EPOCH)

    def test_compromised_minority_cannot_finalize_yes_alone(self):
        result = submit(self.engine, self.keys, self.voters[0], True)
        self.assertEqual(result["status"], "PENDING")
        self.assertEqual(result["yes_votes"], 1)

    def test_quorum_coalition_can_approve_fixture_designated_unacceptable(self):
        for voter in self.voters[:2]:
            result = submit(self.engine, self.keys, voter, True)
        self.assertEqual(result["status"], "ACCEPTED")

    def test_withholding_is_pending_not_rejection(self):
        self.assertEqual(submit(self.engine, self.keys, self.voters[0], True)["status"], "PENDING")
        self.assertEqual(self.engine.tally("P1")["status"], "PENDING")
        self.assertEqual(self.engine.tally("P1")["no_votes"], 0)

    def test_explicit_no_coalition_finalizes_rejection(self):
        for voter in self.voters[:2]:
            result = submit(self.engine, self.keys, voter, False)
        self.assertEqual(result["status"], "REJECTED")

    def test_compromised_key_does_not_authenticate_another_validator(self):
        with self.assertRaisesRegex(ConsensusError, "INVALID_VOTE_SIGNATURE"):
            submit(self.engine, self.keys, self.voters[1], True, key=self.keys[self.voters[0]])
        self.assertEqual(self.engine.tally("P1")["status"], "UNKNOWN")

    def test_first_hash_binding_blocks_valid_conflicting_vote(self):
        submit(self.engine, self.keys, self.voters[0], True)
        with self.assertRaisesRegex(ConsensusError, "PROPOSAL_HASH_MISMATCH"):
            submit(self.engine, self.keys, self.voters[1], True, digest="f" * 64)
        self.assertEqual(self.engine.tally("P1")["total_votes"], 1)

    def test_different_proposal_ids_do_not_share_conflict_state(self):
        # Expected limitation: no semantic conflict detection across identifiers.
        for proposal, digest in (("P1", HASH), ("P2", "f" * 64)):
            for voter in self.voters[:2]:
                result = submit(self.engine, self.keys, voter, True, proposal=proposal, digest=digest)
            self.assertEqual(result["status"], "ACCEPTED")

    def test_valid_signed_equivocation_cannot_double_count(self):
        voter = self.voters[0]
        submit(self.engine, self.keys, voter, True)
        with self.assertRaisesRegex(ConsensusError, "DUPLICATE_VOTE"):
            submit(self.engine, self.keys, voter, False)
        self.assertEqual(self.engine.tally("P1")["total_votes"], 1)

    def test_rotation_revokes_old_key_and_epoch(self):
        new = {self.voters[0]: "x" * 48, self.voters[1]: "y" * 48}
        submit(self.engine, self.keys, self.voters[0], True)
        self.engine.rotate_epoch(EPOCH + 1, new)
        self.assertEqual(self.engine.tally("P1")["status"], "UNKNOWN")
        with self.assertRaisesRegex(ConsensusError, "VALIDATOR_NOT_AUTHORIZED"):
            submit(self.engine, self.keys, self.voters[2], True, epoch=EPOCH + 1)
        with self.assertRaisesRegex(ConsensusError, "CONSENSUS_EPOCH_MISMATCH"):
            submit(self.engine, self.keys, self.voters[0], True)
        with self.assertRaisesRegex(ConsensusError, "INVALID_VOTE_SIGNATURE"):
            submit(self.engine, self.keys, self.voters[0], True, epoch=EPOCH + 1)
        self.assertEqual(submit(self.engine, new, self.voters[0], True,
                                epoch=EPOCH + 1)["status"], "PENDING")

    def test_authorized_proposal_capacity_exhaustion_is_availability_limit(self):
        engine = PermissionedConsensusEngine(self.keys, epoch=EPOCH, max_proposals=16)
        for i in range(16):
            submit(engine, self.keys, self.voters[0], True, proposal=f"P{i}")
        with self.assertRaisesRegex(ConsensusError, "PROPOSAL_CAPACITY_EXCEEDED"):
            submit(engine, self.keys, self.voters[1], True, proposal="FRESH")
        self.assertEqual(len(engine.proposals), 16)
        self.assertEqual(engine.tally("FRESH")["status"], "UNKNOWN")
        # Existing proposals can still finish; a new epoch clears state.
        self.assertEqual(submit(engine, self.keys, self.voters[1], True,
                                proposal="P0")["status"], "ACCEPTED")
        engine.rotate_epoch(EPOCH + 1, self.keys)
        self.assertEqual(submit(engine, self.keys, self.voters[1], True,
                                proposal="FRESH", epoch=EPOCH + 1)["status"], "PENDING")

    def test_coalition_sweep_boundary_examples(self):
        for n in (3, 4, 7, 10, 20, 30):
            q = (2 * n + 2) // 3
            block = n - q + 1
            for c, mode, expected in ((q-1, "malicious_yes_only", "PENDING"),
                                      (q, "malicious_yes_only", "ACCEPTED"),
                                      (block-1, "withholding", "ACCEPTED"),
                                      (block, "withholding", "PENDING"),
                                      (block, "malicious_no_honest_yes", "REJECTED")):
                with self.subTest(n=n, c=c, mode=mode):
                    row = run_case(n, c, mode, "coalition_first")
                    self.assertTrue(row["oracle_match"])
                    self.assertEqual(row["observed_status"], expected)


if __name__ == "__main__":
    unittest.main()
