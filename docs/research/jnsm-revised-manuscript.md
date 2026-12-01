# Replay-Resistant Admission and Permissioned Quorum Coordination in Connected Vehicle Networks: An Implementation-Based Security Evaluation

Md Shahanur Islam Shagor

Department of Computer Science and Microelectronics Engineering, Voronezh State University of Forestry and Technologies, Voronezh, Russia; Independent Researcher

Correspondence: shagormd.s.i@iunp.edu.rs

## Abstract

A valid message authentication tag does not establish that its sender is admitted to a vehicle coordination domain, that the message has not already been consumed, or that the sender is entitled to vote. We investigate these decisions in the centralized permissioned coordination subsystem of OmniGuard V2X. The original implementation and a revised implementation are distinguished by immutable source commits. The revision addresses an interval in which a future-dated envelope could outlive its nonce retention, and serializes vote authentication, membership checks and state transitions with epoch rotation. An optional SQLite mode preserves committed quorum state and handshake replay records across normal process restarts. The evaluated software rejected all 420,200 submitted replay attempts in a 480-cell deterministic cache workload comprising 8,404,000 virtual arrivals. Legitimate rejection nevertheless occurred in 305 configurations. A 1,200-configuration authorized-validator campaign matched the state-transition oracle, including 174 fixture-designated adverse acceptances and 306 availability-blocked cases. In 1,080 concurrent voting trials and 120 abrupt process-exit trials, observed outcomes matched their respective oracles. Authenticated TCP loopback experiments with separate client processes produced 180 accepted and 30 pending proposals in 210 trials; application-level withholding explained the latter. These findings support specific local safety properties under stated trust, storage and clock assumptions, not Byzantine agreement, physical vehicle safety or network-wide availability. The contribution is a traceable evaluation of the interaction between admission, freshness, authorization, finalization and recovery, including adverse outcomes rather than only successful rejection tests.

**Keywords:** V2X security; replay resistance; permissioned quorum; admission control; concurrent voting; crash consistency; reproducible evaluation

## 1. Introduction

A vehicle that can authenticate a telemetry message may still be ineligible to join a particular coordination domain. Even an admitted vehicle may have no authority to vote on a proposal. These distinctions are important in vehicle-to-everything (V2X) systems, where changing participants and repeated traffic make a single binary trust decision inadequate. IEEE 1609.2 and ETSI TS 103 097 specify security services and structures for vehicular messaging [1,2], while ISO/SAE 21434 and UN Regulation No. 155 address engineering and governance responsibilities [3,4]. Application-level authorization and state management remain separate concerns. Surveys of V2X security document persistent questions about identity, authentication and privacy [5].

This study examines a narrow subsystem of OmniGuard V2X rather than the security of an entire connected vehicle. A synchronization server authenticates and admits enrolled clients, checks message freshness, associates each session with an identity, and restricts votes to a fixed validator set. A single coordinator maintains proposal state. The voting rule is not a distributed consensus protocol: validators do not exchange prepare or commit messages, maintain replicated logs or elect a leader. The term permissioned quorum coordination is therefore used throughout.

The original v4.0.0 snapshot supplied deterministic mutation evidence but offered limited information about saturation, malicious authorized participants, concurrency and restart behavior. This revision treats those boundaries as experimental questions instead of assuming they follow from cryptographic authentication. In particular, future-dated messages expose a retention/freshness mismatch; valid malicious votes expose the distinction between syntactic integrity and semantic validity; concurrent rotation exposes the need for a common critical section; and volatile state exposes a restart boundary. Each is evaluated in the software mechanism to which the corresponding claim applies.

The research questions are:

- RQ1: Do enrollment, session identity, freshness and vote-authentication controls reject the specified invalid inputs, including replay under cache saturation?
- RQ2: How does the configured quorum constrain authorized coalitions, and when do acceptance or availability guarantees cease?
- RQ3: Do concurrent voting and epoch transitions preserve local state invariants, and does optional durable storage recover committed state across the tested crash boundaries?
- RQ4: What behavior and elapsed times are observed when admitted clients communicate over actual local TCP connections under controlled application delays, omissions and reconnects?

The contribution is the combination of explicit protocol rules, identified implementation defects and their revisions, independently specified outcome checks, and raw evidence for both successful controls and deliberate adverse cases. HMAC, nonce tracking, quorum arithmetic and SQLite transactions are established techniques; this work does not introduce new cryptographic primitives or a general consensus algorithm.

## 2. Related work and standards

### 2.1 Vehicle security and identity governance

IEEE 1609.2-2025 describes secured WAVE application and management message formats and processing [1]. ETSI TS 103 097 V2.2.1 specifies ITS security header and certificate formats [2]. The present Python synchronization protocol instead uses enrolled symmetric secrets and authenticated JSON envelopes over TCP. It neither implements those certificate formats nor demonstrates interoperability with an ITS station. Its local admission and voting decisions could be placed above a standards-based authentication layer, but that integration has not been evaluated. The distinction prevents a proof-of-possession experiment from being mistaken for a certificate-system compliance test.

Douceur's Sybil analysis [6] explains why unrestricted identities cannot be treated as independent participants without assumptions on identity issuance. Here, enrollment and validator membership are configured externally. The design restricts the logical identifiers eligible to vote; it does not demonstrate that each identifier corresponds to a unique physical vehicle. A compromised registrar, duplicated keys or fraudulent enrollment defeats the corresponding governance assumption.

### 2.2 Permissioned networks and replicated agreement

Hyperledger Fabric provides infrastructure for permissioned distributed applications [7]. BBNAC combines network access control with a Fabric-based architecture for IT/OT infrastructures [8]. Both illustrate the role of membership and policy in permissioned systems. The subsystem investigated here addresses a narrower question: a vehicle-oriented TCP session must be admitted and then separately authorized to influence a proposal at a trusted coordinator. It does not implement a Fabric ordering service or claim a replicated immutable ledger for its quorum state.

PBFT [9] and HotStuff [10] target replicated agreement with Byzantine participants under specified system assumptions. The mechanism evaluated here applies a threshold to signed votes at one authority; it has no replica agreement procedure or protocol for recovering from a malicious coordinator. Consequently, a numerical threshold similar to a BFT quorum is not evidence of BFT safety or liveness.

Table 1. Functional comparison; descriptive, not a head-to-head benchmark.

| Approach | Main scope | Distinction from this study |
|---|---|---|
| IEEE 1609.2 / ETSI TS 103 097 [1,2] | Secured vehicular messages and certificate structures | Local symmetric TCP coordination; no format-conformance claim |
| Hyperledger Fabric [7] | Permissioned distributed application infrastructure | No distributed ordering or replica agreement in the evaluated engine |
| BBNAC [8] | Blockchain-based IT/OT network access control | Separate session admission, per-proposal vote authority and replay-state experiments |
| PBFT / HotStuff [9,10] | Byzantine replicated agreement | Trusted single coordinator; no Byzantine agreement guarantee |
| Present study | Implementation-level admission and quorum boundaries | Explicit saturation, coalition, concurrency, restart and loopback evidence |

### 2.3 Relationship to earlier OmniGuard work

The broader OmniGuard prototype includes mechanisms beyond this subsystem. The original submitted article already separated its scope from the broader cross-layer work. The present revision retains that separation: post-quantum cryptography, federated learning, privacy mechanisms, blockchain throughput and vehicle actuation are not evaluated here. The original source snapshot is v4.0.0, commit edca843814da7567875c5248f0c67c8101f300d8 [12]. New results are from the revision snapshot c94ecd35d2df8fc9edd831138004b613e7988734 [13]. The revisions must not be attributed retroactively to the original release.

## 3. System and threat model

The entities are a synchronization service S, a registry R of enrolled vehicle identities and secrets, a configured validator set A_e for epoch e, and clients representing vehicles or roadside nodes. The server owns the session map, handshake replay cache and one permissioned quorum engine. Client connections use TCP; successful authentication binds a connection to one enrolled vehicle. Validator keys are separately configured. The coordinator is trusted to execute the protocol and protect its secrets, state and configuration. It is not assumed that every admitted vehicle or validator is honest.

An outsider can send malformed input, present an unenrolled identity, replay recorded traffic and alter fields without possessing the relevant keys. An authorized participant can submit correctly authenticated traffic, withhold votes, consume bounded resources or authenticate contradictory votes under its own key. The controlled experiments also consider a coalition with multiple configured credentials. Compromise of the coordinator, arbitrary storage modification, unrestricted registry issuance and physical tampering are outside the demonstrated guarantees.

Clock-dependent checks assume sufficiently stable wall time and monotonic progression. The optional durable mode assumes trusted local SQLite storage, externally managed current configuration and the operating system's documented transaction guarantees. No independent storage rollback anchor is provided. TCP does not itself establish confidentiality; the tested message MACs provide authentication and integrity, not encrypted transport.

Table 2. Claim boundaries.

| Threat or condition | Control | Remaining dependency |
|---|---|---|
| Unenrolled client | Per-identity registry, default deny | Correct enrollment and secret custody |
| Session identity substitution | Bound session and claimed identity checks | Authentic session establishment |
| Exact replay | Timestamp plus bounded nonce state | Stable clock, retained state |
| Cache saturation | No live eviction; reject at capacity | Availability not guaranteed |
| Outsider or mutated vote | Membership and canonical HMAC verification | Independent uncompromised keys |
| Duplicate vote or hash conflict | Single vote per identity; first hash binding | One trusted coordinator |
| Epoch race | Lock covers validation and mutation | Correct external epoch management |
| Process exit | Optional committed SQLite state | Trusted local storage and current configuration |
| Authorized coalition | Full-set quorum | No semantic validity or BFT guarantee |

## 4. Protocol design and revised implementation

### 4.1 Admission and authenticated session

The synchronization service looks up the claimed vehicle identifier in its configured per-identity secret registry. If a registry exists but the claimed identity is absent, admission fails. An absent registry also fails by default; the global PSK option is explicitly a laboratory migration mode, not the evaluated per-identity policy. Identity policy metadata in the broader repository is not evidence that external manufacturer or transport authority certification was performed.

The handshake MAC authenticates the handshake fields using the enrolled secret. The accepted nonce contributes to session derivation: the implementation computes HMAC-SHA-256 of UTF-8 "OMNIGUARD_SYNC_SESSION_V1|vehicle_id|nonce" with the vehicle secret. The service records the admitted identity in connection state. Subsequent JSON envelopes authenticate their canonical JSON representation (sorted keys, compact separators, UTF-8) with the session key; freshness and nonce claims are checked before application dispatch. A claimed vehicle or voter identity that conflicts with the session binding is rejected. An omitted claimed identity is inferred from that authenticated binding in the applicable path. Only an identity in the configured validator set can submit a vote.

### 4.2 Replay retention, capacity and atomic admission

Let W be the configured transport freshness window, t the authenticated timestamp and a the wall-clock arrival time. The transport accepts absolute skew |t-a| <= W. The historical nonce lifetime was W after arrival, even when t was in the future. If t>a, the timestamp remains admissible until t+W, after the historical retention deadline a+W. Thus a future timestamp and nonce expiry could disagree about whether the same message was still live.

The revised retention is max(W, W+(t-a)) plus a small boundary margin. It is stored relative to a monotonic clock for the volatile cache. Under stable wall and monotonic clock progression, retention extends through the inclusive freshness deadline while keeping the original minimum W for nonfuture messages. The same change applies to handshake and authenticated session processing. It is not a proof against arbitrary time rollback.

The bounded cache uses a lock and expiry heap for the protocol claim path. The operation removes expired entries, checks duplicate identity of the nonce, checks capacity and inserts the new expiry as one critical section. A full cache rejects an unknown nonce rather than evicting a live entry. The default C=4096 applies separately to the handshake cache and per-session caches; it is not a global memory budget. The transport default W=15 s differs from the proposal TTL of 30 s. The historical saturation regression uses C=64 and W=30 s; its expiry fixture uses C=16. Neither value should be described as the production default.

### 4.3 Canonical vote authentication

The vote tag is HMAC-SHA-256 [11] with the configured validator's UTF-8 secret (at least 32 characters). A minimum string length is not a measure of key entropy. The authenticated bytes are the following seven fields, in order, joined by one LF character without a trailing LF: domain OMNIGUARD_PERMISSIONED_VOTE_V1; decimal epoch; proposal identifier; lowercase 64-hex-character proposal hash; validator identity; 1 for true or 0 for false; proposal timestamp as supplied. The hexadecimal tag is compared using hmac.compare_digest after normalizing its case. A reason string is not part of this vote tag; the normal authenticated transport envelope covers it in transit. A vote reason is not independent proof of a validator decision.

The revised signer, transport path and engine require a Boolean vote rather than coercing values such as the string "false" to true. The engine validates identifier syntax, hash encoding, current epoch, timestamp and membership before counting a vote. Symmetric tags do not establish public-key non-repudiation: the coordinator also possesses the relevant keys. A compromised key enables votes for that identity. Cross-key impersonation resistance assumes independent keys.

### 4.4 Quorum and concurrent finalization

For N configured validators, the default acceptance threshold is q=ceil(2N/3), computed using exact integer arithmetic. For a yes votes and b no votes, ACCEPTED requires a>=q. REJECTED requires b>N-q. Otherwise an existing proposal is PENDING; a proposal with no processed votes is UNKNOWN. A validator contributes at most one vote per proposal and epoch. The first observed proposal hash is bound to the proposal identifier. The implementation checks later hashes and refuses conflicting hashes; it does not enforce a common timestamp string for all votes on a proposal. A valid vote under a distinct proposal identifier is not compared for semantic conflict with another proposal.

The historical engine verified membership, epoch and HMAC before acquiring the state mutation lock. Rotation could change the relevant context between those actions. The revision places authentication, membership, freshness, insertion, status update and tally inside one engine RLock. The server adds a coordination RLock spanning lazy initialization, vote dispatch, tally construction, compatibility mirror publication and epoch rotation. Tally epoch checks and metadata snapshots are serialized. This provides a concrete local synchronization boundary rather than a formal linearizability proof. An already constructed response may arrive after rotation, so clients must interpret its epoch.

Rotation requires a strictly increasing epoch, replaces membership and key configuration, and clears proposal state. The proposal registry is bounded (default 4096), without automatic expiry-based reclamation of proposal records. An authorized participant can consume this capacity even if no individual proposal reaches quorum.

### 4.5 Optional crash-consistent mode

Volatile operation remains the default. The optional DurableQuorumEngine wraps the same engine in SQLite transactions with WAL and synchronous FULL. An explicit provisioning action creates a new database; recovery opens an existing database in read/write mode, checks its state and verifies configuration binding. Missing state or configuration mismatch fails closed rather than silently resetting the quorum history. Key-binding tags, not raw validator secrets, are stored in the database.

Each accepted transition is committed before the server constructs an acknowledgement. Pending votes and terminal decisions are restored, and the server reconstructs its compatibility mirror. Epoch rotation persists the new epoch and requires the corresponding external configuration on restart. The implementation validates persisted vote fields and status consistency with the configured quorum, but it does not authenticate the entire database against a privileged writer. Full-state JSON serialization per transaction is a scalability limitation.

The same opt-in mode persists authenticated handshake nonce digests and checks a persisted wall-clock high-water mark. This prevents the tested live handshake from being reused after a normal server restart. Per-session message caches remain volatile. The mode is not identity-wide replay protection across distinct sessions, independent storage rollback resistance or distributed recovery.

## 5. Experimental methodology

### 5.1 Evidence and environment

The baseline workflow checks out the original pinned v4.0.0 snapshot and the revision independently. The final experimental evidence in this article is revision CI run 46600788618, job 142481195027, artifact 15463143890, source c94ecd35d2df8fc9edd831138004b613e7988734 [13]. The environment is Ubuntu-hosted GitHub Actions, Python 3.12; exact version, platform and source hashes are supplied with the artifact. The matrix preserves separate logs for both snapshots. The runners use synthetic identities, keys and proposals; there are no external vehicle devices, traffic captures or real credentials.

An oracle specifies the expected decision or invariant for a scenario. Oracle agreement does not mean every outcome is desirable: some scenarios intentionally expect acceptance of a fixture designated unacceptable or an inability to reach quorum. Each workload is analyzed at its own unit of observation. Counts across workloads are not a statistical sample from one population.

### 5.2 Deterministic mutation and focused regression

The default adversarial runner uses seed 168939047 (hexadecimal 0x0A11CE27), 192 mutation iterations and campaign-specific seed offsets of 1009. The permissioned campaign seed is 168940056. It uses three validators at epoch 9 and selects among eight mutation classes: hash substitution, epoch mismatch, unauthorized identity, tag corruption, stale timestamp, malformed proposal identifier, malformed hash and malformed tag. Two valid votes then establish quorum and one later vote is rejected. The separate historical release configuration uses base seed 168938023 and 256 mutations (permissioned seed 168939032). The two configurations are not independent replicates or interchangeable denominators.

The focused original suite and revised tests exercise identity, session, replay, canonical tag, membership and finalization boundaries. Additional tests cover the retention repair, atomic nonce claims, authorized coalition limits, concurrency locking, durable recovery, authenticated TCP and analysis functions. CI keeps individual test logs and outputs even when checks fail.

### 5.3 Replay cache sweep

The actual bounded cache claim operation is driven by virtual, regularly spaced arrivals for 2W seconds per cell. Capacities are 64, 256, 1024, 4096 and 16384; windows are 5, 15, 30 and 60 s; total offered rates are 10, 50, 100, 250, 500 and 1000 events/s. Four patterns produce 480 cells: legitimate unique traffic, mixed replay, authenticated unique-nonce flood, and authenticated flood at the positive timestamp skew boundary. In mixed traffic every fifth arrival is a replay when a still-fresh accepted nonce is available. Flood workloads reserve every tenth arrival for legitimate traffic. All target a single cache. The protocol is separately tested with controlled-clock authenticated envelopes and handshakes; the sweep itself does not include MAC parsing, sockets or physical traffic.

Per-cell records include arrivals by category, accepted counts, peak entries, duplicate and saturation rejection counts, legitimate acceptance, first legitimate rejection and a recovery probe after all retained entries expire. The recovery probe is sufficient evidence of regained capacity at that time, not a measurement of the earliest possible recovery.

### 5.4 Authorized coalition sweep

For N in {3,4,7,10,20,30}, vary the compromised count from zero to N. Five scenarios are coalition yes only, coalition no only, withholding while honest validators vote yes, coalition yes versus honest no, and coalition no versus honest yes. Three submission orders (coalition-first, honest-first, interleaved) generate 1200 configurations. Orders are retained even when only one group acts; these are not independent replicates. The engine receives valid HMAC-tagged votes under synthetic keys and a fixed synthetic UTC timestamp. An independent threshold oracle predicts the processed tally and rejection of post-finalization submissions. Adverse semantic acceptance is defined by the fixture when a proposal designated unacceptable is approved by malicious yes votes. The engine has no predicate for semantic validity.

### 5.5 Concurrency and crash trials

The concurrency campaign uses the same six validator sizes, six workloads and 30 repetitions per cell (1080 trials). A thread barrier starts actual engine calls. The workloads are unique yes votes, duplicate yes votes, contradictory votes from one identity, mixed yes/no, competing hashes under one identifier, and old-epoch submissions concurrent with epoch rotation. Seeded input permutations do not control operating-system scheduling. Each trial records the final tally, rejection counts, maximum call elapsed time and invariant result.

Crash trials exercise the optional durable mode: N=3,7,10, two commit boundaries, 20 repetitions per cell (120 trials). A parent persists q-1 affirmative votes. A subprocess submits the final vote and exits either after the update statement but before commit or after submit_vote returns. The parent reopens the database, reads the tally, retries the final vote and checks the result. Abrupt process exit is not a hardware power-cut test.

### 5.6 Authenticated TCP trials

Actual SyncServer and SyncClient instances communicate through IPv4 loopback on a dynamically assigned port. The coordinator runs in the parent process; a spawned process pool supplies separate client processes, each with a separate TCP connection and synthetic enrolled identity. Worker PIDs and distinct worker counts are recorded; a process pool does not guarantee simultaneous execution of every task. N=3,7,10, seven scenarios and 10 repetitions per cell produce 210 trials.

The scenarios are baseline; 10-ms and 50-ms client-side delay before vote submission; omission of floor(0.2N) requests; withholding by N-q+1 participants; reconnect before voting; and acknowledgement-discard followed by reconnect and retry. The acknowledgement-discard scenario consumes an authenticated response and deliberately ignores its information, modeling application uncertainty rather than a dropped packet. The 20% omission scenario omits zero requests at N=3; the blocking scenario is distinct. An independently connected client queries the final tally. The experiment is in-memory coordination, not durable-mode performance.

### 5.7 Statistical treatment and reproducibility

Deterministic grids are described by cell outcomes without significance testing across heterogeneous configurations. For repeated concurrency and TCP cells the trial is the unit of analysis. We report the median, first and third quartiles, empirical p95, minimum and maximum. The analysis pipeline also produces exploratory percentile limits from 2000 seeded resamples of the trial median. Shared hosts, process pools and scheduling induce dependence; these limits must not be presented as population-level confidence intervals. Network vote elapsed time includes the injected delay in the delay conditions. Concurrency maximum call time includes signing and lock contention. Neither measures isolated cryptographic latency.

The analysis checks completeness and uniqueness of design cells, vote conservation, cache bounds, oracle flags and raw-to-summary agreement. Per-client TCP rows are reconciled with per-trial aggregate timings and PID counts. The resulting evidence contains 4490 CSV rows, including 1400 client-event rows, a validated summary, timing tables and a SHA-256 manifest. Four figures are generated in SVG and 300-dpi PNG. All results below refer to the same pinned revision run, rather than combining timing observations across separate CI executions.

### 5.8 AI assistance

OpenAI ChatGPT was used for manuscript organization and drafting, and for assistance with revision code, test design, analysis scripts and interpretation. Numerical results are taken from the executed CI experiments and their raw artifacts, not generated as illustrative measurements. The author must independently inspect the implementation, verify interpretations and references, and approve the final manuscript and declarations before submission. No claim is made that the revised text was written without AI assistance.

## 6. Results

### 6.1 Mutation and regression results (RQ1)

Table 3. Permissioned-vote campaign outcomes at the revised evidence snapshot.

| Configuration | Mutations | Total checks | Processed | Rejected | Unexpected failures |
|---|---:|---:|---:|---:|---:|
| Manuscript-default | 192 | 195 | 2 | 193 | 0 |
| Historical release parameters | 256 | 259 | 2 | 257 | 0 |

For each campaign, the processed votes are the two valid quorum-forming votes. The rejected total includes the prohibited post-finalization vote. These aggregates do not provide mutation-class-specific success rates; the runner selects mutation classes pseudorandomly. The baseline regression reproduces the historical 64-entry saturation test and 16-entry expiry fixture. Revised controlled-clock tests check that a future-dated envelope and handshake remain rejected as duplicates after the previous nonce lifetime but before the authenticated timestamp expires. The complete revised CI passed 83 regression and analysis tests (39 focused baseline, 6 security model, 6 replay, 11 authorized-validator, 4 concurrency, 9 durable, 4 TCP, 4 analysis).

### 6.2 Replay safety and availability (RQ1)

Across 480 cells the cache workload generated 8,404,000 virtual arrivals. Of these, 420,200 were submitted replay attempts; none was accepted. All 480 recovery probes succeeded, and peak entries respected the configured cache bound. Legitimate rejection occurred in 305 cells; 175 cells did not show legitimate rejection. A zero replay count therefore coexists with degraded service.

Table 4. Legitimate admission percentage at C=4096, W=15 s. Each row is a deterministic configuration, not a network throughput estimate.

| Offered virtual events/s | Legitimate | Mixed replay | Authenticated flood | Future-skew flood |
|---:|---:|---:|---:|---:|
| 10 | 100.00 | 100.00 | 100.00 | 100.00 |
| 50 | 100.00 | 100.00 | 100.00 | 100.00 |
| 100 | 100.00 | 100.00 | 100.00 | 100.00 |
| 250 | 100.00 | 100.00 | 100.00 | 55.20 |
| 500 | 54.61 | 68.27 | 54.60 | 27.33 |
| 1000 | 27.31 | 34.13 | 27.30 | 13.67 |

Figure 1. Legitimate admission versus offered virtual rate at the default cache size and window. Source: publication/fig-replay-default.svg in evidence artifact [13].

The simple steady-state capacity estimate for current-dated unique arrivals is C/W, approximately 273 events/s at the default configuration. A future-boundary arrival can retain a nonce for almost 2W, reducing that nominal bound to about 137 events/s. These are analytical estimates under a single-cache, uniform-arrival model, not measured socket throughput. The higher legitimate fraction in the mixed replay condition does not mean the offered rate increased: duplicate arrivals do not consume new slots. Capacity is bounded by entries, not a measured bound on process RSS. A complete server also has per-session allocations, worker threads and connection overhead.

### 6.3 Authorized malicious participants (RQ2)

Across 1200 coalition configurations, 16254 signed submissions were planned. The engine processed 11416 and rejected 4838 after finalization. All cases matched the specified oracle, including 174 adverse semantic acceptances and 306 availability-blocked configurations. These latter numbers identify limits in the modeled decision policy, not failed oracle checks or estimates of real attack probability.

Table 5. Default thresholds for the tested memberships.

| N | Acceptance q | Blocking N-q+1 |
|---:|---:|---:|
| 3 | 2 | 2 |
| 4 | 3 | 2 |
| 7 | 5 | 3 |
| 10 | 7 | 4 |
| 20 | 14 | 7 |
| 30 | 20 | 11 |

Figure 2. Acceptance and blocking thresholds. Source: publication/fig-quorum-boundaries.svg [13].

An authorized coalition of size q can authenticate enough yes votes to approve a proposal, even when the fixture classifies it as unacceptable. A coalition of size N-q+1 can prevent acceptance by withholding; an existing proposal may remain pending. If that coalition casts explicit no votes, rejection finalizes. The tests distinguish these cases rather than interpreting abstention as a negative vote. A single compromised credential cannot count twice under one identifier, but can participate under distinct proposal identifiers and can consume proposal capacity. The coordinator's lack of a semantic conflict predicate is an intentional negative control.

### 6.4 Local concurrency and recovery (RQ3)

In 1080 concurrent trials with 13320 signed submissions, no oracle mismatch was observed. The invariant checks cover configured quorum, duplicate processing, conflicting hashes, exact vote counts and exclusion of old-epoch state after concurrent rotation. Different submission orders may produce different valid first-hash outcomes. The result supports the tested local lock boundaries, not all possible schedules or a distributed consistency theorem.

Figure 3. Median trial-maximum concurrent call time by validator count and workload. Source: publication/fig-concurrency-timing.svg [13]. The maximum per trial includes signing and lock contention; the plotted median summarizes repeated trials.

The durable mode recovered the expected state in all 60 pre-commit and 60 post-commit abrupt-exit trials. Before commit the previous pending state remained, and retry completed acceptance. After commit the accepted state survived, and retry was rejected as finalized. This is evidence of local crash consistency at the exercised boundaries. It does not establish that a database commit and an external physical action are atomic.

Table 6. Recovery results.

| Boundary | Trials | Expected recovered state | Expected retry | Oracle matches |
|---|---:|---|---|---:|
| Before commit | 60 | PENDING | ACCEPTED | 60 |
| After commit | 60 | ACCEPTED | PROPOSAL_FINALIZED | 60 |

### 6.5 Authenticated TCP behavior (RQ4)

The network workload contained 1400 offered client votes. Of these, 120 were intentionally omitted and 1280 were transmitted as original submissions. The server processed 950 and rejected 330 after finalization. Retry events are recorded separately and are not added to the 1280 original votes. All 210 trials matched the oracle: 180 accepted and 30 pending. The pending trials were the deliberate blocking-threshold withholding condition; they are not successful consensus outcomes.

Table 7. Trial outcomes by network scenario (30 trials per scenario across three memberships).

| Scenario | Accepted | Pending |
|---|---:|---:|
| Baseline | 30 | 0 |
| 10-ms application delay | 30 | 0 |
| 50-ms application delay | 30 | 0 |
| Floor(20% of N) omission | 30 | 0 |
| Blocking-threshold withholding | 0 | 30 |
| Reconnect | 30 | 0 |
| Acknowledgement discard and retry | 30 | 0 |

Table 8. Median of trial-median vote elapsed time in milliseconds, with Q1–Q3 across ten trials per cell, from the pinned final run.

| N | Baseline | 10-ms application delay | 50-ms application delay |
|---:|---:|---:|---:|
| 3 | 0.426 (0.369–0.462) | 10.485 (10.461–10.510) | 50.757 (50.713–50.788) |
| 7 | 0.668 (0.492–0.865) | 10.642 (10.571–10.693) | 50.794 (50.773–50.882) |
| 10 | 0.738 (0.558–0.798) | 10.646 (10.576–10.659) | 50.920 (50.822–51.007) |

Figure 4. Trial-median vote elapsed times by network scenario and validator count; markers show the median, error bars show the interquartile range. Source: publication/fig-network-latency.svg [13].

Baseline empirical p95 values for trial medians were 0.512, 1.982 and 2.052 ms for N=3,7,10 respectively. The delay conditions include deliberate client-side waiting; their values are not estimates of radio latency or TCP retransmission. The reconnect and acknowledgement uncertainty cases test application state rather than physical packet loss. Loopback measurements demonstrate that the actual transport, admission and vote paths can be exercised together, beyond direct engine function calls.

## 7. Discussion

The results distinguish three types of evidence. Mutation and regression results establish observed rejection of specified invalid inputs. Deterministic cache and coalition sweeps expose boundaries under systematically varied configurations. Repeated thread, process-exit and TCP trials exercise local integration and concurrency. The 3090 configurations and trials across these five extended workloads are a useful description of coverage, but combining them into a single success rate would erase different denominators, assumptions and expected adverse outcomes.

The central practical implication is that replay safety and availability must be reported separately. An authenticated peer can consume bounded nonce state without forging a message. The revision closes the specific retention gap under stable clocks, while potentially increasing retention for future timestamps. That change preserves the intended freshness invariant but can intensify saturation. A real deployment would require connection and rate budgets, appropriate per-identity controls, monitoring, and admission capacity planning. Such measures must be evaluated before claiming availability under denial of service.

The quorum results are equally conditional. A valid tag shows possession of a configured secret, not the truth of the proposal. A fixed quorum prevents an undersized participating subset from redefining the threshold but does not prevent sufficient authorized collusion. A replicated agreement mechanism would require a substantially different architecture. The centralized service should be described as a policy enforcement point with local quorum state, not as a fault-tolerant decentralized consensus system.

Table 9. Standards-oriented engineering mapping, not a conformity assessment.

| Reference | Relevant engineering concern | Evaluated evidence | Not demonstrated |
|---|---|---|---|
| ISO/SAE 21434:2021 [3] | Cybersecurity risk management and verification | Explicit assets/trust assumptions, test cases, limitations, reproducibility | Lifecycle work products, formal assessment or compliance |
| ETSI TS 103 097 V2.2.1 [2] | Secure ITS header and certificate structures | Application-level authenticated identity and freshness | Certificate format, ITS PKI interoperability |
| IEEE 1609.2-2025 [1] | Secured WAVE message processing | HMAC-protected local transport and vote encoding | WAVE format or service conformance |
| UN R155 [4] | Vehicle cybersecurity and management system approval | Software control evidence relevant to risk discussion | Type approval or management-system audit |

This mapping uses the published scope of each reference; no clause-by-clause verification has been performed. ISO/SAE 21434 does not prescribe that this particular quorum or replay-cache mechanism be used. The standards are relevant context rather than a substitute for testing the protocol.

## 8. Limitations and threats to validity

The experiments run on one software implementation and local CI environments, with synthetic fixtures and a trusted coordinator. A process pool is not a fleet, and localhost is not an ITS radio link. No physical vehicle, real-world mobility, cross-host delay, IP packet-loss injection, hardware power-loss test, or certification experiment is reported. The omission and delay conditions are application-level abstractions. Additional packet-level experiments, independent implementations and representative hardware would be required for those broader claims.

The deterministic grids do not represent random traffic distributions. The repeated trials share a host and scheduling environment, and bootstrap summaries are exploratory. A zero observed mismatch is not a proof that a defect cannot occur. No attack prevalence, fleet-wide reliability probability, or statistical significance is inferred from the aggregate counts. The memory evaluation records cache entries and the expiry design rather than total process RSS. Authenticated traffic exhaustion, a growing number of sessions and proposal capacity are unresolved availability concerns.

The key and identity assumptions are material. Symmetric HMAC does not provide non-repudiation, credential compromise allows that identity to act, and a compromised registry may authorize duplicate identities. The coordinator has access to validator secrets and can violate the model. The first-hash rule binds one proposal identifier, not the meaning of a command; separate identifiers can represent conflicting intents. The implementation also does not enforce identical proposal timestamps across all voters.

The default mode loses state on restart. Optional durable mode adds transaction consistency but not an independently authenticated storage history. A maliciously rolled-back or rewritten SQLite file, compromised coordinator, storage failure beyond SQLite's guarantees, or malicious clock change is outside the tested scope. Persistent epoch rotation depends on matching externally managed configuration. Transport message caches remain volatile. Full-state serialization may restrict performance, and durable-mode network latency is not measured. The study does not establish safe actuation or atomicity between a committed quorum decision and an external device.

## 9. Conclusion

In this implementation, admission, session binding, message freshness and voting authority are distinct checks. The revision repairs a specific future-timestamp retention gap and makes local authorization and finalization atomic with respect to epoch changes. Optional durable storage preserves the tested committed state across abrupt process exits. The extended validation shows both the usefulness and limits of these controls: exact replay rejection in the tested cache cells coexists with legitimate rejection at saturation; correct threshold behavior coexists with acceptance by sufficiently large malicious coalitions and blocked availability. Actual TCP loopback tests provide integration evidence without implying radio or fleet performance. These results support a reproducible centralized coordination subsystem under explicit assumptions. They do not establish Byzantine agreement, standards compliance or physical safety.

## Statements and declarations

**Funding:** No external funding is declared in the original submission; confirm before resubmission.

**Competing interests:** The original submission declared no competing financial or non-financial interests; confirm before resubmission.

**Ethics approval and consent to participate:** Not applicable to these software-only experiments using synthetic data and no human or animal participants.

**Consent for publication:** Not applicable.

**Author contributions:** The original submission identifies Md Shahanur Islam Shagor as the sole author. The author must confirm the final contribution statement and take responsibility for all claims, including AI-assisted revisions, before submission.

**Data and code availability:** Source code and deterministic runners are available in the OmniGuard V2X repository [12,13]. The original baseline is edca843814da7567875c5248f0c67c8101f300d8; the experimental revision is c94ecd35d2df8fc9edd831138004b613e7988734. The raw CI evidence and analysis outputs are in run 46600788618, revision artifact 15463143890. Archive the complete artifact as supplementary material or a durable public dataset before submission; CI artifacts have retention limits. No external proprietary dataset is used.

## References

[1] IEEE. IEEE Std 1609.2-2025: IEEE Standard for Wireless Access in Vehicular Environments—Security Services for Application and Management Messages. IEEE Standards Association (2026). https://standards.ieee.org/ieee/1609.2/12070/

[2] ETSI. ETSI TS 103 097 V2.2.1 (2026-03), Intelligent Transport Systems (ITS); Security; Security header and certificate formats; Release 2 (2026). https://portal.etsi.org/webapp/WorkProgram/Report_WorkItem.asp?WKI_ID=70062

[3] ISO/SAE. ISO/SAE 21434:2021, Road vehicles—Cybersecurity engineering (2021). https://doi.org/10.4271/ISO/SAE21434

[4] UNECE. UN Regulation No. 155: Uniform provisions concerning the approval of vehicles with regard to cyber security and of their cybersecurity management systems (2021). https://treaties.un.org/pages/ViewDetails.aspx?chapter=11&clang=_en&mtdsg_no=XI-B-16-155&src=TREATY

[5] Yoshizawa, T., Singelée, D., Mühlberg, J.T., Delbruel, S., Taherkordi, A., Hughes, D., Preneel, B.: A survey of security and privacy issues in V2X communication systems. ACM Computing Surveys 55(9), Article 185 (2023). https://doi.org/10.1145/3558052

[6] Douceur, J.R.: The Sybil attack. In: Peer-to-Peer Systems, LNCS 2429, pp. 251–260 (2002). https://doi.org/10.1007/3-540-45748-8_24

[7] Androulaki, E., Barger, A., Bortnikov, V., et al.: Hyperledger Fabric: A distributed operating system for permissioned blockchains. EuroSys, Article 30 (2018). https://doi.org/10.1145/3190508.3190538

[8] Korkuc, C., Genc, Y., Dogantuna, T., Afacan, E., Dener, M.: BBNAC: Blockchain based network access control for IT/OT infrastructures. Journal of Network and Systems Management 34, 60 (2026). https://doi.org/10.1007/s10922-026-10033-w

[9] Castro, M., Liskov, B.: Practical Byzantine fault tolerance. OSDI, pp. 173–186 (1999). https://www.usenix.org/conference/osdi-99/practical-byzantine-fault-tolerance

[10] Yin, M., Malkhi, D., Reiter, M.K., Gueta, G.G., Abraham, I.: HotStuff: BFT consensus with linearity and responsiveness. PODC, pp. 347–356 (2019). https://doi.org/10.1145/3293611.3331591

[11] Krawczyk, H., Bellare, M., Canetti, R.: HMAC: Keyed-hashing for message authentication. RFC 2104 (1997). https://doi.org/10.17487/RFC2104

[12] Shagor, M.S.I.: OmniGuard V2X / Next-Gen Blockchain for Vehicle Security, v4.0.0. https://github.com/smshagor-dev/Next-Gen-Blockchain-for-Vehicle-Security/tree/edca843814da7567875c5248f0c67c8101f300d8

[13] OmniGuard V2X JNSM revision, source c94ecd35d2df8fc9edd831138004b613e7988734; CI run 46600788618, job 142481195027, revision artifact 15463143890 (2026). https://github.com/smshagor-dev/Next-Gen-Blockchain-for-Vehicle-Security/actions/runs/46600788618
