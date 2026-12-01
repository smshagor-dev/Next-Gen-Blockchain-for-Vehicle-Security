"""Deterministic signed-vote experiments against the actual quorum engine.

All credentials and proposals are synthetic, local fixtures. Expected adverse
outcomes are recorded as limitations, not mislabeled as security successes.
"""
import argparse
import csv
import hashlib
import itertools
import json
import platform
import sys
from collections import Counter
from datetime import datetime, timezone
from pathlib import Path
from unittest.mock import patch

from permissioned_consensus import ConsensusError, PermissionedConsensusEngine, sign_vote

SIZES = (3, 4, 7, 10, 20, 30)
MODES = ("malicious_yes_only", "malicious_no_only", "withholding",
         "malicious_yes_honest_no", "malicious_no_honest_yes")
ORDERS = ("coalition_first", "honest_first", "interleaved")
TS = "2026-01-01T00:00:00+00:00"
EPOCH = 7
HASH = hashlib.sha256(b"synthetic proposal fixture").hexdigest()
NOW = datetime.fromisoformat(TS)


def keys_for(n):
    return {f"VAL{i:02d}": hashlib.sha256(f"jnsm-fixture-key-{i}".encode()).hexdigest()
            for i in range(n)}


def submit(engine, keys, voter, vote, proposal="P1", digest=HASH, epoch=EPOCH, key=None, ts=TS):
    tag = sign_vote(proposal, digest, voter, vote, epoch, ts, key or keys[voter])
    return engine.submit_vote(proposal_id=proposal, proposal_hash=digest, voter_id=voter,
                              vote=vote, epoch=epoch, proposal_timestamp=ts,
                              vote_signature=tag)


def schedule(coalition, honest, mode, order):
    if mode == "malicious_yes_only":
        a, b = [(v, True) for v in coalition], []
    elif mode == "malicious_no_only":
        a, b = [(v, False) for v in coalition], []
    elif mode == "withholding":
        a, b = [], [(v, True) for v in honest]
    elif mode == "malicious_yes_honest_no":
        a, b = [(v, True) for v in coalition], [(v, False) for v in honest]
    elif mode == "malicious_no_honest_yes":
        a, b = [(v, False) for v in coalition], [(v, True) for v in honest]
    else:
        raise ValueError(mode)
    if order == "coalition_first":
        return a + b
    if order == "honest_first":
        return b + a
    return [v for pair in itertools.zip_longest(a, b) for v in pair if v is not None]


def run_case(n, compromised, mode, order):
    keys = keys_for(n)
    voters = sorted(keys)
    coalition, honest = voters[:compromised], voters[compromised:]
    engine = PermissionedConsensusEngine(keys, epoch=EPOCH)
    q = (2 * n + 2) // 3
    block = n - q + 1
    planned = schedule(coalition, honest, mode, order)
    if engine.quorum_threshold != q:
        raise AssertionError("configured quorum differs from integer oracle")
    # Independent oracle based only on the proposed sequence and threshold.
    yes = no = 0
    expected_status = "UNKNOWN"
    expected_processed = expected_late = 0
    for _, vote in planned:
        if expected_status in ("ACCEPTED", "REJECTED"):
            expected_late += 1
            continue
        expected_processed += 1
        yes += int(vote)
        no += int(not vote)
        expected_status = "ACCEPTED" if yes >= q else "REJECTED" if no >= block else "PENDING"

    observed_late = 0
    errors = Counter()
    final_at = None
    with patch("permissioned_consensus.datetime", wraps=datetime) as clock:
        clock.now.return_value = NOW
        for index, (voter, vote) in enumerate(planned, 1):
            try:
                result = submit(engine, keys, voter, vote)
                if result["status"] in ("ACCEPTED", "REJECTED") and final_at is None:
                    final_at = index
            except ConsensusError as exc:
                errors[exc.reason] += 1
                if exc.reason == "PROPOSAL_FINALIZED":
                    observed_late += 1
        observed = engine.tally("P1")
    match = (observed["status"] == expected_status
             and observed["yes_votes"] == yes and observed["no_votes"] == no
             and observed["total_votes"] == expected_processed
             and observed_late == expected_late
             and sum(errors.values()) == expected_late)
    # A proposal is designated unacceptable by the fixture when only the
    # compromised set votes yes and honest validators vote no or abstain.
    unauthorized_semantic_acceptance = (mode in ("malicious_yes_only", "malicious_yes_honest_no")
                                        and observed["status"] == "ACCEPTED")
    availability_blocked = (mode in ("withholding", "malicious_no_honest_yes")
                            and observed["status"] != "ACCEPTED")
    return dict(validators=n, quorum=q, blocking_threshold=block,
                compromised=compromised, mode=mode, order=order,
                planned_votes=len(planned), observed_processed=observed["total_votes"],
                yes_votes=observed["yes_votes"], no_votes=observed["no_votes"],
                expected_status=expected_status, observed_status=observed["status"],
                expected_late_rejections=expected_late, observed_late_rejections=observed_late,
                error_counts=json.dumps(dict(errors), sort_keys=True),
                finalized_at_submission=final_at, oracle_match=match,
                adverse_semantic_acceptance=unauthorized_semantic_acceptance,
                availability_blocked=availability_blocked)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--output", type=Path, required=True)
    parser.add_argument("--summary", type=Path, required=True)
    args = parser.parse_args()
    args.output.parent.mkdir(parents=True, exist_ok=True)
    args.summary.parent.mkdir(parents=True, exist_ok=True)
    rows = []
    with args.output.open("w", newline="", encoding="utf-8") as handle:
        writer = None
        for n in SIZES:
            for c, mode, order in itertools.product(range(n + 1), MODES, ORDERS):
                row = run_case(n, c, mode, order)
                if writer is None:
                    writer = csv.DictWriter(handle, fieldnames=list(row))
                    writer.writeheader()
                writer.writerow(row)
                rows.append(row)
    summary = {
        "configurations": len(rows),
        "planned_signed_submissions": sum(r["planned_votes"] for r in rows),
        "processed_votes": sum(r["observed_processed"] for r in rows),
        "post_finalization_rejections": sum(r["observed_late_rejections"] for r in rows),
        "oracle_mismatches": sum(not r["oracle_match"] for r in rows),
        "adverse_semantic_acceptance_cases": sum(r["adverse_semantic_acceptance"] for r in rows),
        "availability_blocked_cases": sum(r["availability_blocked"] for r in rows),
        "status_counts": dict(Counter(r["observed_status"] for r in rows)),
        "python": sys.version, "platform": platform.platform(),
        "scope": "deterministic engine-level fixtures; no distributed agreement or semantic validation claim",
    }
    args.summary.write_text(json.dumps(summary, indent=2) + "\n", encoding="utf-8")
    print(json.dumps(summary, indent=2))
    return int(summary["oracle_mismatches"] != 0)


if __name__ == "__main__":
    raise SystemExit(main())
