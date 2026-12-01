"""Authenticated IPv4 loopback experiment using actual OmniGuard SyncServer/SyncClient.

All endpoints are local, all credentials are synthetic. Controlled delays and
omissions act at the application layer, not at the IP packet layer.
"""
import argparse
import csv
import hashlib
import json
import multiprocessing as mp
import os
import platform
import statistics
import time
from concurrent.futures import ProcessPoolExecutor
from contextlib import contextmanager
from datetime import datetime, timezone
from pathlib import Path
from unittest.mock import patch

from sync_protocol import SyncServer, SyncClient, MessageType
from experiments.jnsm.authorized_validators import keys_for, EPOCH, HASH

SIZES = (3, 7, 10)
MODES = ("baseline", "delay_10ms", "delay_50ms", "omit_20pct",
         "withhold_blocking", "reconnect", "ack_discard")
SHARED = "fixture-server-" + "S" * 48


def vehicle_secret(voter):
    return hashlib.sha256(("jnsm-local-vehicle-" + voter).encode()).hexdigest()


@contextmanager
def local_server(n):
    keys = keys_for(n)
    settings = {"SMARTCAR_CONSENSUS_EPOCH": str(EPOCH),
                "SMARTCAR_CONSENSUS_QUORUM_NUMERATOR": "2",
                "SMARTCAR_CONSENSUS_QUORUM_DENOMINATOR": "3",
                "SMARTCAR_CONSENSUS_PROPOSAL_TTL_SEC": "30",
                "SMARTCAR_SYNC_REPLAY_WINDOW_SEC": "15",
                "SMARTCAR_SYNC_QUORUM_STATE_DB": ""}
    with patch.dict(os.environ, settings):
        server = SyncServer(host="127.0.0.1", shared_key=SHARED,
                            authority_registry=keys, validator_ids=sorted(keys),
                            vehicle_key_registry={v: vehicle_secret(v) for v in keys})
        # The legacy constructor treats port=0 as a default; use an ephemeral
        # port explicitly before binding, avoiding a reserve/release race.
        server.port = 0
        server.start()
        try:
            yield server, server._sock.getsockname()[1]
        finally:
            server.stop()


def make_client(port, voter, key):
    return SyncClient(host="127.0.0.1", port=port, vehicle_id=voter,
                      shared_key=vehicle_secret(voter), validator_key=key,
                      consensus_epoch=EPOCH)


def worker(task):
    port, voter, key, proposal, stamp, mode, omitted = task
    client = make_client(port, voter, key)
    row = dict(voter=voter, pid=os.getpid(), connected=False, omitted=omitted,
               reconnect_ok=None, ack_discarded=False, retry_reason="",
               result="", handshake_ms=None, vote_ms=None)
    try:
        start = time.perf_counter_ns()
        row["connected"] = client.connect()
        row["handshake_ms"] = (time.perf_counter_ns() - start) / 1e6
        if not row["connected"]:
            row["result"] = "HANDSHAKE_FAILED"
            return row
        if omitted:
            row["result"] = "NOT_SENT"
            return row
        if mode == "reconnect":
            client.disconnect()
            row["reconnect_ok"] = client.connect()
            if not row["reconnect_ok"]:
                row["result"] = "RECONNECT_FAILED"
                return row
        delay = {"delay_10ms": 0.01, "delay_50ms": 0.05}.get(mode, 0)
        start = time.perf_counter_ns()
        if delay:
            time.sleep(delay)
        reply = client.submit_vote(proposal, voter, True, proposal_hash=HASH,
                                   proposal_timestamp=stamp)
        row["vote_ms"] = (time.perf_counter_ns() - start) / 1e6
        payload = (reply or {}).get("payload", {})
        row["result"] = ("PROCESSED" if payload.get("acknowledged") is True
                         else payload.get("reason", "NO_VALID_RESPONSE"))
        if mode == "ack_discard" and row["result"] == "PROCESSED":
            # Simulate the application losing knowledge of a received reply.
            # The first response was actually authenticated by SyncClient.
            row["ack_discarded"] = True
            client.disconnect()
            row["reconnect_ok"] = client.connect()
            if row["reconnect_ok"]:
                retry = client.submit_vote(proposal, voter, True, proposal_hash=HASH,
                                           proposal_timestamp=stamp)
                row["retry_reason"] = (retry or {}).get("payload", {}).get("reason", "NO_VALID_RESPONSE")
        return row
    finally:
        client.disconnect()


def run_case(server, port, pool, n, mode, repetition):
    keys = keys_for(n)
    voters = sorted(keys)
    q = (2 * n + 2) // 3
    count = n - q + 1 if mode == "withhold_blocking" else n // 5 if mode == "omit_20pct" else 0
    # Rotate which fixture identities omit votes across repetitions.
    omitted = {voters[(repetition + i) % n] for i in range(count)}
    proposal = "N%d-%s-%d" % (n, mode, repetition)
    stamp = datetime.now(timezone.utc).isoformat()
    tasks = [(port, v, keys[v], proposal, stamp, mode, v in omitted) for v in voters]
    started = time.perf_counter_ns()
    rows = list(pool.map(worker, tasks))
    wall_ms = (time.perf_counter_ns() - started) / 1e6
    # Query the real TCP interface independently of worker acknowledgements.
    observer = make_client(port, voters[0], keys[voters[0]])
    try:
        if not observer.connect():
            raise AssertionError("observer failed to connect")
        reply = observer.request_vote_tally(proposal)
        tally = (reply or {}).get("payload", {})
    finally:
        observer.disconnect()
    expected_votes = min(n - count, q)
    expected_status = "ACCEPTED" if n - count >= q else "PENDING"
    successes = sum(x["result"] == "PROCESSED" for x in rows)
    late = sum(x["result"] == "PROPOSAL_FINALIZED" for x in rows)
    retry_ok = all(not x["ack_discarded"] or
                   (x["reconnect_ok"] and x["retry_reason"] in ("DUPLICATE_VOTE", "PROPOSAL_FINALIZED"))
                   for x in rows)
    ok = (all(x["connected"] for x in rows)
          and all(x["result"] == "NOT_SENT" for x in rows if x["omitted"])
          and successes == expected_votes and late == n - count - expected_votes
          and tally.get("status") == expected_status
          and tally.get("epoch") == EPOCH
          and tally.get("total_votes") == expected_votes
          and tally.get("yes_votes") == expected_votes
          and tally.get("no_votes") == 0
          and len(tally.get("votes", {})) == expected_votes
          and set(tally.get("votes", {})).issubset(set(voters) - omitted)
          and (mode != "reconnect" or all(x["reconnect_ok"] for x in rows))
          and retry_ok)
    timings = [x["vote_ms"] for x in rows if x["vote_ms"] is not None]
    row = dict(validators=n, mode=mode, repetition=repetition, proposal=proposal,
               offered_votes=n, omitted_votes=count, sent_votes=n-count,
               processed_votes=successes, finalized_rejections=late,
               observed_status=tally.get("status", "NO_TALLY"),
               expected_status=expected_status, observed_votes=tally.get("total_votes"),
               worker_processes=len({x["pid"] for x in rows}),
               batch_elapsed_ms=wall_ms, median_vote_ms=statistics.median(timings),
               max_vote_ms=max(timings), oracle_match=bool(ok))
    return row, rows


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--output", type=Path, required=True)
    parser.add_argument("--events", type=Path, required=True)
    parser.add_argument("--summary", type=Path, required=True)
    parser.add_argument("--repeats", type=int, default=10)
    args = parser.parse_args()
    if not 1 <= args.repeats <= 30:
        parser.error("repeats must be 1..30")
    for path in (args.output, args.events, args.summary):
        path.parent.mkdir(parents=True, exist_ok=True)
    rows = []
    with args.output.open("w", newline="", encoding="utf-8") as fh, \
         args.events.open("w", newline="", encoding="utf-8") as events:
        writer = event_writer = None
        for n in SIZES:
            with local_server(n) as (server, port), ProcessPoolExecutor(
                    max_workers=n, mp_context=mp.get_context("spawn")) as pool:
                for mode in MODES:
                    for rep in range(args.repeats):
                        row, details = run_case(server, port, pool, n, mode, rep)
                        if writer is None:
                            writer = csv.DictWriter(fh, fieldnames=list(row))
                            writer.writeheader()
                            event_writer = csv.DictWriter(events, fieldnames=["proposal", *details[0]])
                            event_writer.writeheader()
                        writer.writerow(row)
                        event_writer.writerows(dict(proposal=row["proposal"], **x) for x in details)
                        fh.flush()
                        events.flush()
                        rows.append(row)
    summary = dict(configurations=len(rows), repetitions_per_cell=args.repeats,
                   offered_votes=sum(x["offered_votes"] for x in rows),
                   omitted_votes=sum(x["omitted_votes"] for x in rows),
                   sent_votes=sum(x["sent_votes"] for x in rows),
                   processed_votes=sum(x["processed_votes"] for x in rows),
                   finalized_rejections=sum(x["finalized_rejections"] for x in rows),
                   accepted_trials=sum(x["observed_status"] == "ACCEPTED" for x in rows),
                   pending_trials=sum(x["observed_status"] == "PENDING" for x in rows),
                   oracle_mismatches=sum(not x["oracle_match"] for x in rows),
                   python=platform.python_version(), platform=platform.platform(),
                   scope="real authenticated IPv4 loopback; separate worker processes; application delay/omission, not IP packet loss")
    args.summary.write_text(json.dumps(summary, indent=2) + "\n", encoding="utf-8")
    print(json.dumps(summary, indent=2))
    return int(summary["oracle_mismatches"] != 0)


if __name__ == "__main__":
    raise SystemExit(main())
