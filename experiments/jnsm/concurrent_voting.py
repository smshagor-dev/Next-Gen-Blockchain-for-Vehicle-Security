"""Repeated local thread-level tests of the permissioned quorum engine."""
import argparse
import csv
import json
import random
import threading
import time
from collections import Counter
from concurrent.futures import ThreadPoolExecutor
from datetime import datetime, timezone
from pathlib import Path

from experiments.jnsm.authorized_validators import keys_for, submit, HASH, EPOCH
from permissioned_consensus import ConsensusError, PermissionedConsensusEngine

SIZES = (3, 4, 7, 10, 20, 30)
MODES = ("all_yes", "duplicate_yes", "same_voter_mixed", "mixed_votes",
         "different_hashes", "epoch_rotation")


def run_case(n, mode, repetition):
    keys = keys_for(n)
    voters = sorted(keys)
    engine = PermissionedConsensusEngine(keys, epoch=EPOCH)
    ts = datetime.now(timezone.utc).isoformat()
    q = (2 * n + 2) // 3
    block = n - q + 1
    tasks = [(v, True, HASH) for v in voters]
    if mode == "duplicate_yes":
        tasks = [(voters[0], True, HASH)] * n
    elif mode == "same_voter_mixed":
        tasks = [(voters[0], i % 2 == 0, HASH) for i in range(n)]
    elif mode == "mixed_votes":
        tasks = [(v, i < q - 1, HASH) for i, v in enumerate(voters)]
    elif mode == "different_hashes":
        tasks = [(v, True, HASH if i < q else "f" * 64) for i, v in enumerate(voters)]
    seed = 260501 + n * 10000 + MODES.index(mode) * 100 + repetition
    random.Random(seed).shuffle(tasks)
    workers = n + int(mode == "epoch_rotation")
    barrier = threading.Barrier(workers, timeout=15)

    def cast(task):
        voter, vote, digest = task
        barrier.wait()
        started = time.perf_counter_ns()
        try:
            result = submit(engine, keys, voter, vote, digest=digest, ts=ts)
            outcome = ("processed", result["epoch"])
        except ConsensusError as exc:
            outcome = (exc.reason, None)
        return outcome + (time.perf_counter_ns() - started,)

    def rotate():
        barrier.wait()
        return engine.rotate_epoch(EPOCH + 1, keys)

    with ThreadPoolExecutor(max_workers=workers) as pool:
        futures = [pool.submit(cast, task) for task in tasks]
        rotation = pool.submit(rotate) if mode == "epoch_rotation" else None
        outcomes = [f.result(timeout=30) for f in futures]
        if rotation:
            rotation.result(timeout=30)
    tally = engine.tally("P1")
    counts = Counter(o[0] for o in outcomes)
    processed = counts["processed"]
    errors = set(counts) - {"processed"}
    status = tally["status"]
    consistent = (tally["total_votes"] == len(tally["votes"])
                  == tally["yes_votes"] + tally["no_votes"]
                  and set(tally["votes"]).issubset(keys)
                  and all(v["epoch"] == tally["epoch"] and
                          v["proposal_hash"] == tally["proposal_hash"]
                          for v in tally["votes"].values()))
    if mode == "all_yes":
        ok = status == "ACCEPTED" and processed == q and errors <= {"PROPOSAL_FINALIZED"}
    elif mode in ("duplicate_yes", "same_voter_mixed"):
        ok = status == "PENDING" and processed == 1 and errors == {"DUPLICATE_VOTE"}
    elif mode == "mixed_votes":
        ok = (status == "REJECTED" and tally["no_votes"] == block
              and processed == tally["total_votes"] and errors <= {"PROPOSAL_FINALIZED"})
    elif mode == "different_hashes":
        expected_count = q if tally["proposal_hash"] == HASH else n - q
        expected_status = "ACCEPTED" if expected_count >= q else "PENDING"
        ok = (status == expected_status and processed == expected_count
              and errors <= {"PROPOSAL_HASH_MISMATCH", "PROPOSAL_FINALIZED"})
    else:
        ok = (status == "UNKNOWN" and tally["epoch"] == EPOCH + 1
              and tally["total_votes"] == 0 and
              all(o[1] == EPOCH for o in outcomes if o[0] == "processed")
              and errors <= {"CONSENSUS_EPOCH_MISMATCH", "PROPOSAL_FINALIZED"})
    return dict(validators=n, mode=mode, repetition=repetition, seed=seed,
                submissions=len(tasks), processed=processed, status=status,
                final_epoch=tally["epoch"], final_yes=tally["yes_votes"],
                final_no=tally["no_votes"], final_votes=tally["total_votes"],
                outcome_counts=json.dumps(dict(counts), sort_keys=True),
                maximum_call_ns=max(o[2] for o in outcomes),
                oracle_match=bool(ok and consistent))


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--output", type=Path, required=True)
    parser.add_argument("--summary", type=Path, required=True)
    parser.add_argument("--repeats", type=int, default=30)
    args = parser.parse_args()
    if args.repeats < 1:
        parser.error("repeats must be positive")
    args.output.parent.mkdir(parents=True, exist_ok=True)
    args.summary.parent.mkdir(parents=True, exist_ok=True)
    rows = []
    with args.output.open("w", newline="", encoding="utf-8") as handle:
        writer = None
        for n in SIZES:
            for mode in MODES:
                for rep in range(args.repeats):
                    row = run_case(n, mode, rep)
                    if writer is None:
                        writer = csv.DictWriter(handle, fieldnames=list(row))
                        writer.writeheader()
                    writer.writerow(row)
                    rows.append(row)
    summary = {"configurations": len(rows),
               "repetitions_per_cell": args.repeats,
               "signed_submissions": sum(r["submissions"] for r in rows),
               "oracle_mismatches": sum(not r["oracle_match"] for r in rows),
               "status_counts": dict(Counter(r["status"] for r in rows)),
               "scope": "thread-level engine evaluation; scheduling is OS-dependent"}
    args.summary.write_text(json.dumps(summary, indent=2) + "\n", encoding="utf-8")
    print(json.dumps(summary, indent=2))
    return int(summary["oracle_mismatches"] != 0)


if __name__ == "__main__":
    raise SystemExit(main())
