# Phase 4: authorized-participant evaluation

This is an engine-level deterministic experiment with actual HMAC-tagged votes from synthetic configured validators. It does not involve external systems, real vehicle credentials, network faults, concurrent submissions, or a distributed consensus protocol.

## Design

For each N in {3,4,7,10,20,30}, vary the compromised count c from zero through N. Test five workloads: coalition yes votes alone; coalition no votes alone; coalition withholding while honest validators vote yes; coalition yes versus honest no; and coalition no versus honest yes. Use coalition-first, honest-first and interleaved orders. Orders are intentionally retained even when a workload has only one active group, so configurations are not independent replications. The oracle computes integer thresholds independently of the engine: q=ceil(2N/3), b=N-q+1. A fixed synthetic UTC timestamp removes wall-clock drift from the experiment.

For an unacceptable fixture proposal, honest no votes or abstention model refusal. The actual engine receives only a hash and has no semantic validity predicate. Acceptance with q authorized yes votes is therefore a known adverse outcome; the oracle must expect it. A withholding coalition of size b prevents acceptance and can leave the state pending rather than rejected; b explicit no votes finalize rejection. The order of submissions can affect how many valid votes are processed before finalization. A zero-vote scenario has UNKNOWN status, not PENDING. The CSV records each configuration, predicted and observed state, tally, rejection reasons, and adverse outcome labels. JSON summarizes all configurations and preserves mismatches rather than discarding them.

Separate regression tests validate cross-key impersonation resistance (assuming independent keys), local duplicate and conflicting hash rejection, epoch revocation and key replacement, and limitations: independently identified proposals are not checked for semantic conflicts, and one admitted validator can occupy a bounded proposal registry and obstruct new proposals until an epoch rotation. The capacity test uses 16 entries, not the default 4096. Rotation is an administrative recovery mechanism, not a DoS prevention guarantee; clearing proposal state changes the security context.

## Scope of changes

The engine is intentionally not redesigned into BFT. No new semantic validity or durable liveness guarantee is claimed. The phase adds empirical test coverage and a reproducible experiment against the current engine; later phases will evaluate concurrency, persistence, and network behavior. All results are deterministic fixtures, not independent samples for significance testing. Review the CI artifact before reporting any observed totals.

## Prior evidence

Phase 3 CI run 46598482129, revision job 142473441239, reported 480 configurations, 8,404,000 virtual arrivals, zero accepted replay events, 480 successful recovery probes and 305 configurations with legitimate rejection. These are cache-level simulated arrivals rather than physical traffic measurements. The original source snapshot is retained in the baseline matrix.
