# Phase 5: concurrent voting and atomic finalization

The engine now holds its reentrant lock through membership, epoch and freshness validation, HMAC verification, insertion, status transition and returned tally. Tally epoch validation and metadata snapshots are also under the lock. Quorum ceiling arithmetic uses integers. The server has a separate reentrant coordination lock covering lazy engine creation, vote handling, compatibility mirror publication, tally and rotation. Network delivery can still reorder responses; their epoch must be respected by clients.

The experiment runs six validator sizes, six workloads and 30 repetitions per cell (1080 runs), using the actual engine and synthetic signed votes. A thread barrier starts calls concurrently. Seeded input order is repeatable but thread scheduling is not controlled by the seed. Per-run CSV records final state, outcome counts, timing and invariant checks. The oracle checks duplicate rejection, unique-vote quorum, conflicting hash consistency, rejection quorum and absence of old-epoch state after rotation. The tests also check lock ownership during HMAC verification, single lazy-engine identity and server mirror consistency.

These are local thread experiments, not network throughput, physical V2X trials or formal linearizability proofs. The server remains a trusted centralized coordinator. Crash recovery and socket-level validation are separate phases.

Phase 4 CI run 46598763628 reported 1200 configurations, 16254 signed submissions, 11416 processed votes, 4838 post-finalization rejections, zero oracle mismatches, 174 adverse semantic acceptance cases and 306 availability-blocked cases. The final two are expected limitations, not evidence of BFT. Phase 5 results require its own CI evidence.
