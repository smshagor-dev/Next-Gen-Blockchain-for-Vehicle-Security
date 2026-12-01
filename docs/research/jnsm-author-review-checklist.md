# Phase 9 author-review checklist

Draft: jnsm-revised-manuscript.md. Source results pinned to CI run 46600788618 and artifact 15463143890, not the mutable branch head. The four figures are in the artifact publication/ directory, and must be embedded with their captions in Phase 10. The Markdown is the canonical revised draft, not a submitted journal document.

| Reviewer concern (paraphrased from revision plan) | Draft location | Evidence / remaining action |
|---|---|---|
| R1: AI-written manuscript | 5.8; declarations | Transparent expanded AI-use disclosure; author review and approval outstanding; no claim of human-only authorship |
| R2/R3: exact experimental conditions and negative results | 5, 6, 8 | Raw CSV and CI log; distinguish expected adverse cases from oracle mismatch |
| HMAC protocol, session binding, replay cache | 4.1–4.3 | Source implementation, known answer and controlled-clock regressions |
| Cache default 4096 vs test 64; freshness vs TTL | 4.2, 5.3, 6.2 | Distinct default and fixture values; virtual arrivals not network rate |
| Duplicate votes, authorized coalition, Sybil and DoS | 3, 4.4, 6.3, 7–8 | Coalition sweep and negative controls; no BFT or availability guarantee |
| Central coordinator vs distributed consensus | 1, 2.2, 4.4 | Explicit state ownership and trust boundary |
| Concurrency and restart | 4.4–4.5, 5.5, 6.4 | 1080 threaded and 120 subprocess trials; optional durable mode |
| Real vs simulated evidence | 5.6–5.7, 6.5, 8 | Real TCP loopback, application delays and omissions only |
| ISO/SAE 21434, ETSI and prior work differences | 2, 7 | Scope-based comparison, not compliance; no invented performance comparison |

The exact full reviewer 2/3 text was not recovered in this turn. This checklist covers the documented revision plan and must be checked against the original editorial letter before claiming every numbered point is resolved. No AI-detection evasion or human-only claim is appropriate.

Before submission: verify author name, affiliation, email, funding, competing interests, contribution statement, and AI disclosure; confirm bibliographic metadata and identify/cite the earlier OmniGuard preprint if applicable (exact identifier not available in the manuscript source); check the journal's final formatting requirements; archive raw evidence permanently; embed figures and verify captions; prepare a point-by-point response and cover letter based on the original reviewer text; perform author approval. No submission or main merge authorized in this phase.
