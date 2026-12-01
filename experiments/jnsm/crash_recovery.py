"""Local subprocess crash-boundary experiment for SQLite-backed quorum state."""
import argparse
import csv
import json
import os
import subprocess
import sys
import tempfile
from datetime import datetime, timezone
from pathlib import Path

from durable_quorum import DurableQuorumEngine
from permissioned_consensus import ConsensusError
from experiments.jnsm.authorized_validators import keys_for, submit, EPOCH

SIZES = (3, 7, 10)
MODES = ("before_commit", "after_commit")


def worker(path, n, mode):
    keys = keys_for(n)
    store = DurableQuorumEngine(path, keys, epoch=EPOCH)
    ts = datetime.now(timezone.utc).isoformat()
    q = (2 * n + 2) // 3
    if mode == "before_commit":
        original = store._write_state
        def finish_write(db, engine):
            original(db, engine)
            os._exit(73)
        store._write_state = finish_write
    submit(store, keys, sorted(keys)[q-1], True, ts=ts)
    os._exit(74)


def run_case(n, mode, repetition):
    keys = keys_for(n)
    q = (2 * n + 2) // 3
    ts = datetime.now(timezone.utc).isoformat()
    with tempfile.TemporaryDirectory() as tmp:
        path = Path(tmp) / "quorum.sqlite"
        store = DurableQuorumEngine.provision(path, keys, epoch=EPOCH)
        for voter in sorted(keys)[:q-1]:
            submit(store, keys, voter, True, ts=ts)
        proc = subprocess.run([sys.executable, str(Path(__file__).resolve()),
                               "--worker", str(path), str(n), mode],
                              capture_output=True, text=True, timeout=30)
        restored = DurableQuorumEngine(path, keys, epoch=EPOCH)
        observed = restored.tally("P1")
        expected = "PENDING" if mode == "before_commit" else "ACCEPTED"
        expected_votes = q - 1 if mode == "before_commit" else q
        expected_code = 73 if mode == "before_commit" else 74
        ts = datetime.now(timezone.utc).isoformat()
        try:
            retry = submit(restored, keys, sorted(keys)[q-1], True, ts=ts)["status"]
        except ConsensusError as exc:
            retry = exc.reason
        expected_retry = "ACCEPTED" if mode == "before_commit" else "PROPOSAL_FINALIZED"
        ok = (proc.returncode == expected_code and observed["status"] == expected
              and observed["total_votes"] == expected_votes and retry == expected_retry
              and restored.tally("P1")["status"] == "ACCEPTED")
        return dict(validators=n, mode=mode, repetition=repetition,
                    exit_code=proc.returncode, expected_state=expected,
                    recovered_state=observed["status"], recovered_votes=observed["total_votes"],
                    retry_result=retry, oracle_match=ok,
                    worker_stderr=proc.stderr[-1000:] if not ok else "")


def main():
    if len(sys.argv) > 1 and sys.argv[1] == "--worker":
        worker(Path(sys.argv[2]), int(sys.argv[3]), sys.argv[4])
        return 2
    p = argparse.ArgumentParser(description=__doc__)
    p.add_argument("--output", type=Path, required=True)
    p.add_argument("--summary", type=Path, required=True)
    p.add_argument("--repeats", type=int, default=20)
    args = p.parse_args()
    if args.repeats < 1:
        p.error("repeats must be positive")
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
                    handle.flush()
                    rows.append(row)
    summary = dict(configurations=len(rows), repetitions_per_cell=args.repeats,
                   pre_commit_cases=sum(x["mode"] == "before_commit" for x in rows),
                   post_commit_cases=sum(x["mode"] == "after_commit" for x in rows),
                   oracle_mismatches=sum(not x["oracle_match"] for x in rows),
                   scope="local abrupt subprocess exits; SQLite WAL FULL; not power-loss or distributed recovery")
    args.summary.write_text(json.dumps(summary, indent=2) + "\n", encoding="utf-8")
    print(json.dumps(summary, indent=2))
    return int(summary["oracle_mismatches"] != 0)


if __name__ == "__main__":
    raise SystemExit(main())
