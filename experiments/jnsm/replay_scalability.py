"""Deterministic software cache-load sweep; virtual arrivals, real cache code.

No physical traffic, socket throughput, or statistical independence is claimed.
"""
import argparse
import csv
import itertools
import json
import platform
import sys
import time
from pathlib import Path

from replay_security import BoundedReplayCache, nonce_retention_seconds

CAPACITIES = (64, 256, 1024, 4096, 16384)
WINDOWS = (5, 15, 30, 60)
RATES = (10, 50, 100, 250, 500, 1000)
MODES = ("legitimate", "mixed_replay", "authenticated_flood", "future_skew_flood")


def run_case(capacity, window, rate, mode):
    cache = BoundedReplayCache(max_entries=capacity)
    counts = dict(legitimate_attempted=0, legitimate_accepted=0,
                  flood_attempted=0, flood_accepted=0,
                  replay_attempted=0, replay_accepted=0)
    duration = 2 * window
    peak = 0
    latest_accepted = None
    latest_accepted_at = None
    first_legitimate_rejection = None
    last_expiry = 0.0
    start = time.perf_counter()
    for i in range(rate * duration):
        now = i / rate
        replay = (mode == "mixed_replay" and i % 5 == 4
                  and latest_accepted is not None
                  and now - latest_accepted_at <= window)
        flood = mode in ("authenticated_flood", "future_skew_flood") and i % 10 != 0
        if replay:
            kind, nonce = "replay", latest_accepted
        else:
            kind, nonce = ("flood" if flood else "legitimate"), str(i)
        retention = nonce_retention_seconds(window, window if flood and mode == "future_skew_flood" else 0)
        counts[kind + "_attempted"] += 1
        accepted = cache.claim(nonce, now, retention)
        if accepted:
            counts[kind + "_accepted"] += 1
            if not replay:
                latest_accepted = nonce
                latest_accepted_at = now
            last_expiry = max(last_expiry, now + retention)
        elif kind == "legitimate" and first_legitimate_rejection is None:
            first_legitimate_rejection = now
        peak = max(peak, len(cache))
    elapsed = time.perf_counter() - start
    saturation = cache.saturation_rejections
    duplicates = cache.duplicate_rejections
    # Explicit recovery probe after all retained entries have expired.
    probe_time = max(float(duration), last_expiry + 0.001)
    recovery = cache.claim("recovery", probe_time, nonce_retention_seconds(window))
    if peak > capacity or not recovery or len(cache) != 1:
        raise AssertionError("cache bound or recovery invariant failed")
    # The mixed workload submits only replays within their freshness interval.
    if counts["replay_accepted"]:
        raise AssertionError("live replay unexpectedly admitted")
    return dict(capacity=capacity, window_sec=window, offered_rate_per_sec=rate,
                mode=mode, virtual_duration_sec=duration, **counts,
                legitimate_acceptance=counts["legitimate_accepted"] / counts["legitimate_attempted"],
                peak_entries=peak, saturation_rejections=saturation,
                duplicate_rejections=duplicates,
                first_legitimate_rejection_sec=first_legitimate_rejection,
                recovery_probe_sec=probe_time, recovered=recovery,
                host_loop_elapsed_sec=elapsed)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--output", type=Path, required=True)
    parser.add_argument("--summary", type=Path, required=True)
    args = parser.parse_args()
    args.output.parent.mkdir(parents=True, exist_ok=True)
    rows = []
    with args.output.open("w", newline="", encoding="utf-8") as handle:
        writer = None
        for config in itertools.product(CAPACITIES, WINDOWS, RATES, MODES):
            row = run_case(*config)
            if writer is None:
                writer = csv.DictWriter(handle, fieldnames=list(row))
                writer.writeheader()
            writer.writerow(row)
            handle.flush()
            rows.append(row)
    summary = {"configuration_count": len(rows), "virtual_arrivals": sum(
        x["legitimate_attempted"] + x["flood_attempted"] + x["replay_attempted"] for x in rows),
        "replay_accepted": sum(x["replay_accepted"] for x in rows),
        "recovery_successes": sum(x["recovered"] for x in rows),
        "scenarios_with_legitimate_rejection": sum(x["legitimate_acceptance"] < 1 for x in rows),
        "python": sys.version, "platform": platform.platform(),
        "scope": "deterministic virtual traffic; actual cache claim; not socket or vehicle throughput"}
    args.summary.write_text(json.dumps(summary, indent=2) + "\n", encoding="utf-8")
    print(json.dumps(summary, indent=2))


if __name__ == "__main__":
    main()
