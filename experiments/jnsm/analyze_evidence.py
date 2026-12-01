"""Audit JNSM raw experimental evidence and produce descriptive publication outputs."""
import argparse
import csv
import hashlib
import itertools
import json
import math
import random
import statistics
import sys
from collections import Counter, defaultdict
from pathlib import Path


def require(condition, message):
    if not condition:
        raise ValueError(message)


def read_csv(path):
    with path.open(newline="", encoding="utf-8") as handle:
        return list(csv.DictReader(handle))


def integer(row, key):
    return int(row[key])


def truth(value):
    require(value in ("True", "False"), "invalid Boolean: " + value)
    return value == "True"


def total(rows, key):
    return sum(integer(row, key) for row in rows)


def count(rows, key):
    return sum(truth(row[key]) for row in rows)


def grid(rows, fields, expected):
    actual = [tuple(row[k] for k in fields) for row in rows]
    require(len(actual) == len(set(actual)), "duplicate design cell: " + str(fields))
    require(set(actual) == set(expected), "missing or unexpected design cell: " + str(fields))


def equal_summary(root, name, actual):
    reported = json.loads((root / (name + ".json")).read_text())
    for k, v in actual.items():
        require(reported[k] == v, f"{name}: {k} raw={v}, summary={reported[k]}")
    return actual


def percentile(values, p):
    require(bool(values) and 0 <= p <= 1, "invalid quantile")
    ordered = sorted(values)
    rank = (len(ordered) - 1) * p
    lo = int(rank)
    hi = min(lo + 1, len(ordered) - 1)
    return ordered[lo] + (ordered[hi] - ordered[lo]) * (rank - lo)


def describe(values, seed):
    require(bool(values) and all(math.isfinite(x) and x >= 0 for x in values),
            "invalid timing measurement")
    rng = random.Random(seed)
    boot = [statistics.median(rng.choices(values, k=len(values))) for _ in range(2000)]
    return dict(n=len(values), median=statistics.median(values),
                q1=percentile(values, .25), q3=percentile(values, .75),
                p95=percentile(values, .95), min=min(values), max=max(values),
                bootstrap_median_lo=percentile(boot, .025),
                bootstrap_median_hi=percentile(boot, .975))


def write_csv(path, rows):
    require(bool(rows), "empty table " + str(path))
    with path.open("w", newline="", encoding="utf-8") as handle:
        writer = csv.DictWriter(handle, fieldnames=list(rows[0]))
        writer.writeheader()
        writer.writerows(rows)


def analyze(root, out):
    out.mkdir(parents=True, exist_ok=True)
    names = ("replay-scalability", "authorized-validators", "concurrent-voting",
             "crash-recovery", "network-trials", "network-events")
    replay, auth, concurrent, crash, net, events = [read_csv(root / (n + ".csv")) for n in names]
    sizes = ("3", "4", "7", "10", "20", "30")
    modes = ("legitimate", "mixed_replay", "authenticated_flood", "future_skew_flood")
    grid(replay, ("capacity", "window_sec", "offered_rate_per_sec", "mode"),
         itertools.product(("64", "256", "1024", "4096", "16384"), ("5", "15", "30", "60"),
                           ("10", "50", "100", "250", "500", "1000"), modes))
    for row in replay:
        for kind in ("legitimate", "flood", "replay"):
            require(0 <= integer(row, kind + "_accepted") <= integer(row, kind + "_attempted"),
                    "invalid replay admission counts")
        require(integer(row, "peak_entries") <= integer(row, "capacity"), "capacity exceeded")
        require(integer(row, "replay_accepted") == 0 and truth(row["recovered"]),
                "replay or recovery invariant failed")
        require(math.isclose(float(row["legitimate_acceptance"]),
                             integer(row, "legitimate_accepted") / integer(row, "legitimate_attempted")),
                "legitimate acceptance mismatch")
    rs = equal_summary(root, "replay-scalability", dict(
        configuration_count=len(replay),
        virtual_arrivals=sum(total(replay, k + "_attempted") for k in ("legitimate", "flood", "replay")),
        replay_accepted=total(replay, "replay_accepted"), recovery_successes=count(replay, "recovered"),
        scenarios_with_legitimate_rejection=sum(float(x["legitimate_acceptance"]) < 1 for x in replay)))
    rs["replay_attempts"] = total(replay, "replay_attempted")
    auth_modes = ("malicious_yes_only", "malicious_no_only", "withholding",
                  "malicious_yes_honest_no", "malicious_no_honest_yes")
    grid(auth, ("validators", "compromised", "mode", "order"),
         ((n, str(c), m, o) for n in sizes for c in range(int(n) + 1)
          for m in auth_modes for o in ("coalition_first", "honest_first", "interleaved")))
    for row in auth:
        n = integer(row, "validators")
        q = (2 * n + 2) // 3
        require(integer(row, "quorum") == q and integer(row, "blocking_threshold") == n - q + 1,
                "coalition threshold mismatch")
        require(row["observed_status"] == row["expected_status"] and truth(row["oracle_match"]),
                "coalition outcome mismatch")
        require(integer(row, "observed_processed") + integer(row, "observed_late_rejections")
                == integer(row, "planned_votes"), "coalition vote conservation")
    aus = equal_summary(root, "authorized-validators", dict(configurations=len(auth),
        planned_signed_submissions=total(auth, "planned_votes"), processed_votes=total(auth, "observed_processed"),
        post_finalization_rejections=total(auth, "observed_late_rejections"),
        oracle_mismatches=len(auth)-count(auth, "oracle_match"),
        adverse_semantic_acceptance_cases=count(auth, "adverse_semantic_acceptance"),
        availability_blocked_cases=count(auth, "availability_blocked")))
    cmodes = ("all_yes", "duplicate_yes", "same_voter_mixed", "mixed_votes",
              "different_hashes", "epoch_rotation")
    grid(concurrent, ("validators", "mode", "repetition"),
         itertools.product(sizes, cmodes, map(str, range(30))))
    for row in concurrent:
        require(truth(row["oracle_match"]), "concurrency oracle mismatch")
        require(integer(row, "final_yes") + integer(row, "final_no") == integer(row, "final_votes"),
                "concurrency tally inconsistent")
        require(sum(json.loads(row["outcome_counts"]).values()) == integer(row, "submissions"),
                "concurrency submission conservation")
    cs = equal_summary(root, "concurrent-voting", dict(configurations=len(concurrent),
        signed_submissions=total(concurrent, "submissions"), oracle_mismatches=len(concurrent)-count(concurrent, "oracle_match")))
    grid(crash, ("validators", "mode", "repetition"),
         itertools.product(("3", "7", "10"), ("before_commit", "after_commit"), map(str, range(20))))
    for row in crash:
        require(truth(row["oracle_match"]) and row["recovered_state"] == row["expected_state"],
                "crash recovery mismatch")
    crs = equal_summary(root, "crash-recovery", dict(configurations=len(crash),
        pre_commit_cases=sum(x["mode"] == "before_commit" for x in crash),
        post_commit_cases=sum(x["mode"] == "after_commit" for x in crash),
        oracle_mismatches=len(crash)-count(crash, "oracle_match")))
    nmodes = ("baseline", "delay_10ms", "delay_50ms", "omit_20pct", "withhold_blocking",
              "reconnect", "ack_discard")
    grid(net, ("validators", "mode", "repetition"),
         itertools.product(("3", "7", "10"), nmodes, map(str, range(10))))
    by_proposal = defaultdict(list)
    for row in events:
        by_proposal[row["proposal"]].append(row)
    require(set(by_proposal) == {x["proposal"] for x in net}, "network proposal coverage mismatch")
    for row in net:
        e = by_proposal[row["proposal"]]
        counts = Counter(x["result"] for x in e)
        require(len(e) == integer(row, "offered_votes") == len({x["voter"] for x in e}),
                "network identity or event count mismatch")
        require(all(truth(x["connected"]) for x in e), "network handshake failure")
        require(count(e, "omitted") == integer(row, "omitted_votes") == counts["NOT_SENT"],
                "network omission mismatch")
        require(counts["PROCESSED"] == integer(row, "processed_votes") == integer(row, "observed_votes"),
                "network processed vote mismatch")
        require(counts["PROPOSAL_FINALIZED"] == integer(row, "finalized_rejections")
                and counts["PROCESSED"] + counts["PROPOSAL_FINALIZED"] == integer(row, "sent_votes"),
                "network outcome conservation")
        require(len({x["pid"] for x in e}) == integer(row, "worker_processes"), "PID count mismatch")
        timings = [float(x["vote_ms"]) for x in e if x["vote_ms"]]
        require(math.isclose(statistics.median(timings), float(row["median_vote_ms"]), abs_tol=1e-8)
                and math.isclose(max(timings), float(row["max_vote_ms"]), abs_tol=1e-8),
                "network timing aggregation mismatch")
        require(truth(row["oracle_match"]) and row["observed_status"] == row["expected_status"],
                "network oracle mismatch")
    ns = equal_summary(root, "network-summary", dict(configurations=len(net),
        **{k: total(net, k) for k in ("offered_votes", "omitted_votes", "sent_votes", "processed_votes",
                                     "finalized_rejections")},
        accepted_trials=sum(x["observed_status"] == "ACCEPTED" for x in net),
        pending_trials=sum(x["observed_status"] == "PENDING" for x in net),
        oracle_mismatches=len(net)-count(net, "oracle_match")))
    # Trial is the sampling unit. Descriptive quantiles and exploratory bootstrap
    # are not fleet-level confidence intervals; shared host/pool induces dependence.
    timing = []
    seed = 260801
    for dataset, rows, columns, scale in (
        ("network", net, ("median_vote_ms", "batch_elapsed_ms"), 1),
        ("concurrency", concurrent, ("maximum_call_ns",), 1e-6)):
        groups = defaultdict(list)
        for row in rows:
            groups[(int(row["validators"]), row["mode"])].append(row)
        for (n, mode), group in sorted(groups.items()):
            for metric in columns:
                timing.append(dict(dataset=dataset, validators=n, mode=mode, metric=metric,
                                   unit="ms", **describe([float(x[metric])*scale for x in group], seed)))
                seed += 1
    write_csv(out / "timing-by-cell.csv", timing)
    replay_table = [dict(capacity=x["capacity"], window_sec=x["window_sec"],
                         offered_rate_per_sec=x["offered_rate_per_sec"], mode=x["mode"],
                         legitimate_acceptance=float(x["legitimate_acceptance"]),
                         saturation_rejections=x["saturation_rejections"]) for x in replay]
    write_csv(out / "replay-by-cell.csv", replay_table)
    coal_table = [dict(validators=int(n), quorum=(2*int(n)+2)//3,
                       blocking_threshold=int(n)-(2*int(n)+2)//3+1) for n in sizes]
    write_csv(out / "quorum-thresholds.csv", coal_table)
    outcomes = [dict(mode=m, trials=len(g), accepted=sum(x["observed_status"]=="ACCEPTED" for x in g),
                     pending=sum(x["observed_status"]=="PENDING" for x in g))
                for m in nmodes for g in [[x for x in net if x["mode"]==m]]]
    write_csv(out / "network-outcomes.csv", outcomes)
    baseline = {}
    for name in ("manuscript-default", "release-config"):
        data = json.loads((root / (name+".json")).read_text())
        campaign = next(x for x in data["campaigns"] if x["name"]=="permissioned_consensus")
        require(data["passed"] and not campaign["unexpected_failures"], "baseline failed")
        baseline[name] = {k: campaign[k] for k in ("seed", "iterations", "accepted", "rejected")}
    result = dict(source_commit=(root/"commit.txt").read_text().strip(),
                  replay=rs, coalition=aus, concurrency=cs, crash=crs, network=ns, baseline=baseline,
                  raw_csv_rows=sum(map(len,(replay,auth,concurrent,crash,net,events))),
                  scope="descriptive software experiments; no pooled significance testing or physical V2X inference")
    (out/"validated-summary.json").write_text(json.dumps(result, indent=2)+"\n")
    return result, timing, replay_table, coal_table, outcomes


def plot_outputs(out, timing, replay, coal, outcomes):
    import matplotlib
    matplotlib.use("Agg")
    import matplotlib.pyplot as plt
    plt.rcParams.update({"font.size": 9, "axes.spines.top": False, "axes.spines.right": False,
                         "svg.fonttype": "none"})
    def save(fig, name):
        fig.tight_layout()
        fig.savefig(out/(name+".svg"))
        fig.savefig(out/(name+".png"), dpi=300)
        plt.close(fig)
    fig, ax = plt.subplots(figsize=(6.3, 3.5))
    for mode, marker, style in zip(("legitimate","mixed_replay","authenticated_flood","future_skew_flood"),
                                   ("o","s","^","D"), ("-","--","-.",":")):
        group = sorted((x for x in replay if x["capacity"]=="4096" and
                        x["window_sec"]=="15" and x["mode"]==mode),
                       key=lambda x:int(x["offered_rate_per_sec"]))
        ax.plot([int(x["offered_rate_per_sec"]) for x in group],
                [100*x["legitimate_acceptance"] for x in group], marker=marker, linestyle=style,
                label=mode.replace("_"," "))
    ax.set(xlabel="Offered virtual events/s", ylabel="Legitimate admissions (%)", ylim=(0,105))
    ax.set_xscale("log"); ax.legend(frameon=False, fontsize=8); ax.grid(alpha=.2)
    save(fig,"fig-replay-default")
    fig, ax = plt.subplots(figsize=(5.8,3.2))
    n = [x["validators"] for x in coal]
    ax.plot(n,[x["quorum"] for x in coal],"o-",label="Acceptance quorum")
    ax.plot(n,[x["blocking_threshold"] for x in coal],"s--",label="Blocking threshold")
    ax.set(xlabel="Configured validators", ylabel="Validator count", xticks=n)
    ax.legend(frameon=False); ax.grid(alpha=.2)
    save(fig,"fig-quorum-boundaries")
    fig, ax = plt.subplots(figsize=(7,3.7))
    modes = ("baseline","delay_10ms","delay_50ms","omit_20pct","withhold_blocking","reconnect","ack_discard")
    for i,n in enumerate((3,7,10)):
        g = [next(x for x in timing if x["dataset"]=="network" and x["metric"]=="median_vote_ms"
                  and x["validators"]==n and x["mode"]==m) for m in modes]
        y = [x["median"] for x in g]
        ax.errorbar([j+(i-1)*.15 for j in range(len(modes))], y,
                    yerr=[[v-x["q1"] for v,x in zip(y,g)],[x["q3"]-v for v,x in zip(y,g)]],
                    fmt=("o","s","^")[i], capsize=3, label=f"N={n}")
    ax.set_xticks(range(len(modes)), [m.replace("_"," ") for m in modes], rotation=30, ha="right")
    ax.set(yscale="log", ylabel="Trial-median vote elapsed time (ms)")
    ax.legend(frameon=False); ax.grid(alpha=.2)
    save(fig,"fig-network-latency")
    fig, ax = plt.subplots(figsize=(6.3,3.5))
    for mode in sorted({x["mode"] for x in timing if x["dataset"]=="concurrency"}):
        g = sorted((x for x in timing if x["dataset"]=="concurrency" and x["mode"]==mode),
                   key=lambda x:x["validators"])
        ax.plot([x["validators"] for x in g],[x["median"] for x in g],marker="o",
                label=mode.replace("_"," "))
    ax.set(xlabel="Configured validators", ylabel="Median trial-maximum call time (ms)")
    ax.legend(frameon=False,fontsize=7,ncol=2); ax.grid(alpha=.2)
    save(fig,"fig-concurrency-timing")


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--input", type=Path, required=True)
    parser.add_argument("--output", type=Path, required=True)
    args = parser.parse_args()
    result, timing, replay, coal, outcomes = analyze(args.input, args.output)
    plot_outputs(args.output, timing, replay, coal, outcomes)
    manifest = {str(p.relative_to(args.input)): hashlib.sha256(p.read_bytes()).hexdigest()
                for p in sorted(args.input.iterdir()) if p.is_file()}
    manifest.update({"publication/"+p.name: hashlib.sha256(p.read_bytes()).hexdigest()
                     for p in sorted(args.output.iterdir()) if p.is_file() and p.name!="sha256.json"})
    (args.output/"sha256.json").write_text(json.dumps(manifest,indent=2)+"\n")
    print(json.dumps(result,indent=2))


if __name__ == "__main__":
    main()
