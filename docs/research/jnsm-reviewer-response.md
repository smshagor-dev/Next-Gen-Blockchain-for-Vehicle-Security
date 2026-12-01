# Response to the reviewers — author-review draft

Manuscript: Replay-Resistant Admission and Permissioned Quorum Coordination in Connected Vehicle Networks: An Implementation-Based Security Evaluation

Dear Editor and Reviewers,

Thank you for the critical assessment of the original submission. The revision distinguishes the centralized coordination service from distributed Byzantine agreement and separates the original release from newly evaluated implementation changes. We report expected adverse outcomes as well as successful controls. The responses below identify the revised manuscript sections and the supporting evidence. Reviewer 2 and 3 concerns are paraphrased from the available review summary, not presented as verbatim quotations; the author must reconcile the wording and numbering against the original decision letter before submission.

## Reviewer 1

Comment: “This manuscript is completely AI written. Not suitable for a journal publication”

Response: We recognize the concern about manuscript authorship and scientific accountability. The revised manuscript explicitly discloses ChatGPT assistance in drafting, organization, revision code, tests, and analysis (Section 5.8). The experimental claims are traceable to executed code and archived raw data, and we have separated measured outcomes from theoretical thresholds and untested assumptions. We do not represent the text as human-only writing. Before submission, the author will independently verify the code, analysis, references, and final wording and approve the declarations. We understand that the editorial decision concerning suitability remains with the journal.

## Reviewer 2

### Comment 1 — Experimental conditions and omitted or negative test outcomes

Response: Sections 5 and 6 now specify the original three-validator, quorum-two, epoch-nine mutation campaign, including the 192 mutation trials, two valid votes and one subsequent rejected vote. A separate 256-mutation release configuration is identified, not conflated with the manuscript-default configuration. The extended validation includes 480 replay-cache cells, 1200 coalition configurations, 1080 concurrent voting trials, 120 abrupt process-exit trials and 210 authenticated TCP trials. We report 305 configurations with legitimate rejection, 174 adverse semantic acceptance cases, 306 availability-blocked coalition cases and 30 pending TCP trials. Raw CSV and JSON records are retained in the supplementary archive.

### Comment 2 — HMAC, replay buffering and double counting

Response: Sections 4.1–4.4 specify session derivation, HMAC-SHA-256 canonical vote encoding, Boolean validation, the configured quorum and one-vote-per-identity rule. We found a mismatch between the original nonce lifetime and the freshness interval for future-dated envelopes. The revision extends retention through the accepted timestamp interval under stable clocks and makes bounded cache claims atomic. Controlled-clock and concurrency regression tests cover the changed behavior. We distinguish the 4096-entry per-cache default, the 15-s transport window, the 30-s proposal TTL, and the 64-entry saturation and 16-entry expiry fixtures.

### Comment 3 — Threat coverage, authorized coalitions and denial of service

Response: Sections 3, 6.2–6.3, 7 and 8 explicitly distinguish outsider authentication, authorized malicious behavior, enrollment trust, coordinator compromise and resource exhaustion. The coalition campaign confirms that q configured malicious validators can approve a fixture-designated unacceptable proposal and that N-q+1 withholding validators can block acceptance. No semantic-validity or Sybil-resistance guarantee is inferred from membership checks. Cache saturation rejects new traffic without evicting live nonces, so replay rejection does not establish availability. Per-identity budgets, connection limits and deployment-level monitoring remain relevant unvalidated mitigations.

### Comment 4 — OmniGuard integration and real versus simulated execution

Response: Sections 2.3, 4 and 5 distinguish the actual synchronization service and quorum engine from broader OmniGuard mechanisms. The cache sweep uses virtual arrivals; coalition and thread tests use actual local engine calls; crash experiments use actual subprocess exits; the TCP experiments use actual SyncServer and SyncClient connections with separate processes. The latter are localhost software tests, not vehicle radio or physical experiments. Application delay, omitted requests and discarded acknowledgement information are explicitly distinguished from IP packet loss. Results are pinned to source c94ecd35d2df8fc9edd831138004b613e7988734 and CI run 46600788618.

### Required actions

1. Strengthen experimental validation: addressed in Sections 5–6 and supplementary raw tables, including negative outcomes.
2. Compare relevant standards: Sections 2 and 7 compare the published scopes of ISO/SAE 21434 and ETSI TS 103 097, alongside IEEE 1609.2 and UN R155. This is not a conformity assessment.
3. Clarify mitigated and unmitigated threats: Sections 3 and 8 and Table 2 identify trust dependencies and non-goals.
4. Improve limitations-first argumentation: Abstract, Introduction, Discussion and Conclusion explicitly condition claims on the tested software scope and distinguish local coordination from distributed agreement.

## Reviewer 3

### Comment 1 — Centralized synchronization versus distributed consensus

Response: The title and terminology now use “permissioned quorum coordination.” Sections 1, 2.2, 3 and 4.4 explain that one trusted server owns the proposal state, with no replicated log, leader election, view change or replica agreement. We do not claim Byzantine agreement, distributed finality or coordinator-fault tolerance. An independent-coordinator negative control is included in the security model regression suite.

### Comment 2 — Replay cache configuration and legitimate availability

Response: Sections 4.2, 5.3 and 6.2 distinguish the historical 64-entry fixture from the 4096-entry default. The transport freshness default is 15 s, whereas proposal TTL is 30 s; the historical saturation test uses a 30-s skew parameter. The sweep varies five capacities, four windows, six rates and four traffic patterns. Across 480 cells, none of 420200 submitted replay attempts was accepted, but legitimate rejection occurred in 305 configurations. The table and figure expose this availability cost rather than characterizing fail-closed behavior as DoS immunity.

### Comment 3 — Compromised authorized validators, concurrency and recovery

Response: Sections 4.4–4.5, 5.4–5.5 and 6.3–6.4 report 1200 coalition configurations, 1080 concurrent voting trials and 120 actual abrupt process-exit trials. The revised engine validates membership, epoch and HMAC within the same critical section as insertion and finalization. Optional SQLite durability preserves tested committed state. The results match the stated oracles, including adverse coalition outcomes. The default remains volatile; the optional mode does not establish storage rollback protection, distributed recovery or hardware power-loss resilience.

### Comment 4 — Relation to existing permissioned mechanisms and earlier OmniGuard work

Response: Sections 1, 2 and 7 distinguish the local coordination engine from Hyperledger Fabric, BBNAC and Byzantine replicated agreement protocols. The contribution is implementation-level evaluation of the interaction between admission, freshness, authorization, finalization and recovery, not a new HMAC primitive or a new general consensus algorithm. The original v4.0.0 snapshot and the new revision are explicitly identified. Broader OmniGuard mechanisms are not evaluated in this article. The exact bibliographic identifier of any earlier overlapping OmniGuard manuscript must be confirmed by the author and cited if applicable; this point is not considered fully closed until that comparison is checked.

## Evidence and outstanding author checks

The pinned experimental run is https://github.com/smshagor-dev/Next-Gen-Blockchain-for-Vehicle-Security/actions/runs/46600788618 (artifact 15463143890). The source is c94ecd35d2df8fc9edd831138004b613e7988734. The supplementary archive preserves raw records and generated outputs. This response is an author-review draft: confirm the original reviewer text, exact earlier-paper citation, author declarations and editorial instructions before uploading.
