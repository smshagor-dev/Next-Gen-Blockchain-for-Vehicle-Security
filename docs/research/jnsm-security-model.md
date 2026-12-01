# JNSM revision: architecture and security model

Source audit: manuscript commit edca843814da7567875c5248f0c67c8101f300d8; revision baseline a54ed8b38a7961fc35a2b8bad3d35ec6232d90c1. The revision is a separate evaluation snapshot, not a retroactive change to v4.0.0.

## Coordination and state ownership

The TCP synchronization server (sync_protocol_legacy.py, _handle_client) verifies authenticated JSON message envelopes before invoking the wrapper's _process_message. SyncServer in sync_protocol.py owns one lazily initialized PermissionedConsensusEngine. SyncClient authenticates and submits votes, and requests tallies; it does not independently execute a replicated agreement protocol. Proposal state is a dictionary in the engine, with a compatibility vote_registry mirror in the server. No independent validator commit protocol, leader election, view change, or replicated durable agreement is implemented. Multiple coordinator instances need not agree. Use **centralized permissioned quorum coordination**, not distributed consensus or BFT.

Admission requires enrolled vehicle secret material unless the explicit laboratory global-PSK option is enabled. Session identity binding and validator membership are separate gates; a missing claimed identity field is inferred from the session, while a conflicting one is rejected. The session MAC and vote HMAC are distinct authentication checks.

## Vote authentication and transition rules

The vote tag is HMAC-SHA-256 over UTF-8 bytes formed by joining seven fields with a single LF (no trailing LF): protocol domain OMNIGUARD_PERMISSIONED_VOTE_V1; decimal epoch; proposal identifier; lowercase 64-hex proposal hash; validator identity; 1 for true or 0 for false; timestamp string as supplied. The key is the configured validator's UTF-8 secret (at least 32 characters, not an entropy guarantee). Output is 64 hexadecimal characters, verified with hmac.compare_digest after lowercasing. The reason is not included in the vote tag; it is covered by the authenticated transport envelope when sent through the normal TCP path. HMAC is symmetric and does not establish public non-repudiation or protect against the trusted coordinator forging votes. The revision rejects non-Boolean values at the signer, engine and server/client path rather than allowing truthiness coercion. No change to canonical encoding for valid Boolean votes.

Proposal IDs match [A-Za-z0-9_.:@-]{1,128}. A proposal hash is bound on first observation; the current baseline does not require the timestamp string to remain identical across later votes. The timestamp is checked against current UTC using absolute skew. Default proposal TTL is 30 s; default transport replay window is 15 s, not 30 s. Transport has a bounded handshake cache and per-session caches (4096 entries by default each). Capacity is a per-cache entry bound, not a server-wide memory limit. Transport replay state expires using a monotonic clock.

For N configured validators, q=ceil(2N/3) by default. Each proposal counts a voter once. A yes tally >=q finalizes ACCEPTED, while no votes >N-q finalize REJECTED. Otherwise it remains PENDING. A finalized proposal rejects subsequent same-hash votes; checks of hash, membership, epoch and authentication can reject earlier. Distinguish blocking acceptance by withholding (which can leave PENDING) from explicit no votes reaching REJECTED. Proposal state has a default capacity of 4096 and is cleared by epoch rotation; no durable recovery or automatic expiry-based proposal removal is demonstrated.

## Claims and outstanding limitations

| Condition | Supported interpretation | Evidence / next phase |
|---|---|---|
| Unenrolled or nonvalidator identity | Registry/session/member gates, assuming trustworthy enrollment and uncompromised keys | baseline regression |
| Vote encoding, valid Boolean and local finalization | local checks and known-answer vector | Phase 2 tests |
| Independent coordinators | no replicated agreement guarantee | Phase 2 negative control |
| Freshness and saturation | bounded per-cache live state, not availability | Phase 3: traffic and expiry tests |
| Future-dated envelope | absolute skew may allow replay after nonce retention expires but before timestamp acceptance expires | Phase 3: controlled-clock reproducer and repair |
| Authorized coalition | q authenticated yes votes can approve arbitrary proposal hash; semantic validity not enforced | Phase 4 |
| Cold Sybil attack | external registry controls enrollment; no independent physical-identity scarcity proof | explicit non-goal |
| Withholding and resource exhaustion | no liveness/DoS guarantee; per-cache bound is not aggregate protection | Phases 3, 4, 7 |
| Concurrent epoch changes | membership and authentication precede engine lock in baseline; lazy engine construction and server mirror need audit | Phase 5 |
| Crash/restart | in-memory state; no demonstrated persistence | Phase 6 |
| Real V2X traffic | no physical experiment or automotive certification claimed | Phase 7 software network study |

The baseline workflow runs the default 192 mutation configuration and the historical release workflow's 256 configuration separately; their evidence must not be conflated. The runner offsets each campaign seed by 1009 (the permissioned-vote campaign is second). No new empirical outcomes are asserted in this document; use CI artifacts and later raw results for manuscript claims.
