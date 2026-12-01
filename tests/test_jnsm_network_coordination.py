"""Actual local TCP regression tests, no external endpoints."""
import unittest
from datetime import datetime, timezone

from sync_protocol import MessageType, create_message
from experiments.jnsm.authorized_validators import keys_for, HASH
from experiments.jnsm.network_coordination import local_server, make_client


class NetworkCoordinationTests(unittest.TestCase):
    def setUp(self):
        self.keys = keys_for(3)
        self.ids = sorted(self.keys)
        context = local_server(3)
        self.server, self.port = context.__enter__()
        self.addCleanup(context.__exit__, None, None, None)

    def connect(self, index):
        voter = self.ids[index]
        client = make_client(self.port, voter, self.keys[voter])
        self.addCleanup(client.disconnect)
        self.assertTrue(client.connect())
        return client

    def vote(self, client, proposal="P1"):
        return client.submit_vote(proposal, client.vehicle_id, True,
                                  proposal_hash=HASH,
                                  proposal_timestamp=datetime.now(timezone.utc).isoformat())["payload"]

    def test_quorum_over_actual_tcp(self):
        a, b, c = [self.connect(i) for i in range(3)]
        self.assertEqual(self.vote(a)["status"], "PENDING")
        self.assertEqual(self.vote(b)["status"], "ACCEPTED")
        self.assertEqual(self.vote(c)["reason"], "PROPOSAL_FINALIZED")
        tally = a.request_vote_tally("P1")["payload"]
        self.assertEqual(tally["total_votes"], 2)

    def test_same_authenticated_envelope_is_rejected(self):
        client = self.connect(0)
        raw = create_message(MessageType.PING, {}, client.session_key)
        self.assertEqual(client._send_recv(raw)["type"], MessageType.PONG)
        reply = client._send_recv(raw)
        self.assertEqual(reply["payload"]["reason"], "AUTHENTICATION_FAILED")
        self.assertTrue(client.ping())

    def test_duplicate_after_reconnect_is_rejected(self):
        client = self.connect(0)
        self.assertEqual(self.vote(client)["status"], "PENDING")
        client.disconnect()
        self.assertTrue(client.connect())
        self.assertEqual(self.vote(client)["reason"], "DUPLICATE_VOTE")
        self.assertEqual(client.request_vote_tally("P1")["payload"]["total_votes"], 1)

    def test_disconnect_without_vote_does_not_count(self):
        a, b = self.connect(0), self.connect(1)
        b.disconnect()
        self.assertEqual(self.vote(a)["status"], "PENDING")
        self.assertEqual(a.request_vote_tally("P1")["payload"]["total_votes"], 1)


if __name__ == "__main__":
    unittest.main()
