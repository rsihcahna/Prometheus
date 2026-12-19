# Assessment and evidence workflow

An assessment is an operator-confirmed, frozen scope and policy snapshot. A pasted URL or rules link alone does not authorize testing. In the URL-first workflow, the operator records the written permission source, scope review, identity and exclusions without choosing a vulnerability class. New guided profiles permit collection and local analysis; existing reviewed profiles retain their explicit testing permissions. The former activity prompt and `--authorized-check` option are removed. The profile defines hosts, paths, methods, activity classes, budgets, exclusions, and stop conditions. The active snapshot's hashes prevent a changed profile from silently expanding a running assessment.

```mermaid
flowchart TD
    A[Written rules and exact target] --> B[Validate profile and confirm hashes]
    B --> C[Active assessment in SQLite]
    C --> D[Scope-aware recon]
    D --> E[Immutable raw artifacts and request log]
    E --> F[Chunk, skill selection, optional RAG, Ollama]
    F --> G[Candidate hypothesis with cited evidence]
    G --> H{Supported validator and frozen policy allow it?}
    H -- No --> I[Skipped or unsupported reason]
    H -- Yes --> J[Recorded policy decision and bounded execution]
    J --> K[Response, negative result, or blocked result]
    K --> L[Human evidence review]
    L --> M[Local report draft, check, sign-off and export]
    C --> N[Pause, resume, or stop]
```

`assessment start`, `pause`, `resume`, and `stop` control the lifecycle. `recon run --plan-only` validates a route without a target request; a real crawl passes through `ScopeAwareClient` and records requests and artifact references. `analysis run` or `analyze` reads saved bytes, checks their hashes, selects the applicable skillfiles from the recorded page facts, asks Ollama for schema-bound candidate analysis, and records exact citations. The operator does not choose XSS, IDOR or SQLi before the scan; an explicit `--skill` is only an override for one artifact. All 48 local skillfiles have advisory mappings; saved HTML, API and JavaScript facts rank relevant matches and select only the top three per artifact for sequential analysis, bounded to two chunks and six jobs. Artifact-count limits remain unchanged. This does not automatically execute all 48 verification contracts. After successful analysis, the policy-selected workflow automatically considers only currently supported native contracts: security-header metadata observation, inert-marker XSS, and bounded three-response SQL syntax comparison on observed GET/form inputs. SQL error differences remain unverified signals for review. Other finding classes are skipped with reasons. MCP discovery and a registered tool do not make it eligible for execution. `PolicyEngine` independently checks the action class, tool, target and budget; `MCPGateway` adds schema and server checks. Routine actions already permitted by the frozen policy do not trigger repeated approvals.

`assessment sequence` defaults to an automatic policy-selected workflow using [NIST SP 800-115's planning, discovery, attack/testing, and reporting method](https://csrc.nist.gov/pubs/sp/800/115/final). Prometheus performs planning checks first, then discovery, saved-evidence analysis, supported policy-permitted validation, and a readable reporting summary in that order; the operator does not have to choose each next stage or testing area. Validation areas use the [OWASP WSTG web-testing categories](https://wstg.owasp.org/stable/4-Web_Application_Security_Testing/); inclusion is not a claim that all tests in that category exist. The currently implemented native contracts are security-header observation under Configuration/Deployment and source-grounded inert-marker XSS and bounded SQL syntax comparison under Input Validation. SQLi-only frozen policies do not require enabling XSS. Other areas are shown as unsupported/untested. A model failure stops the sequence before dependent validation. `--plan-only` shows the order and gaps without network traffic. Explicit stage or `--wstg` selections can narrow a workflow but cannot grant policy permission. Pause, resume and stop remain available through the existing lifecycle commands.

| State | Meaning | What it does **not** mean |
|---|---|---|
| Observed | A saved source range, HTTP exchange, or tool output has provenance. | The observation proves a vulnerability. |
| Hypothesis | A model or rule proposes a possible weakness tied to observations. | The weakness has been tested. |
| Attempted verification | A permitted validator ran and its request/response or failure was recorded. | The result is necessarily positive. |
| Negative result | A specific bounded test did not reproduce the expected behavior. | The entire application is safe. |
| Unsupported or untested | No implemented validator, prerequisite, scope allowance, or execution evidence exists. | A negative result. |
| Verified finding | Reproducible evidence and the required human confirmation support the claim. | Automatic report submission. |

A model timeout, malformed structured response, DNS failure, or absent Ollama is an analysis/collection failure. It must remain visible and cannot be counted as a negative vulnerability result. Synthetic fixtures establish expected behavior in an owned lab; they do not prove that the same weakness exists on an external target. Saved evidence and reports may contain sensitive material; see [privacy](PRIVACY_AND_DATA.md) before sharing them.

For the actual CLI path, see [USER_GUIDE.md](USER_GUIDE.md). For implementation details, see [ARCHITECTURE.md](ARCHITECTURE.md) and [CODEBASE_GUIDE.md](CODEBASE_GUIDE.md).

## v2.0 two-tier workflow — partial implementation (PRD Appendix K)

**Partially implemented, not generally live-verified.** The current repository
contains `action synthesize`, `PayloadSynthesizer`,
`custom_operator_probe_v1` and exact operator-approved workflow dispatch,
as well as `recon dossier` and `recon authz-diff`. The custom-payload
configuration switch defaults to false. Synthetic/mock-transport tests cover
the required Tier 2 approval boundary, but a general real-model, owned-app
Tier 2 acceptance is not established. A separate retained-ledger replay
currently fails closed on an old `ActionPreview` hash compatibility issue.
See [post-Phase 18 audit](POST_PHASE18_ALIGNMENT_REVIEW_2026-12-09.md).

Under `PRD.md` v2.0 (Appendix K), the two execution tiers are:

- **Tier 1 (Autonomous policy-permitted checks):** Fixed reviewed validators and policy-enabled recon/monitoring tools continue running without per-action prompts.
- **Tier 2 (Operator-approved custom payloads):** LLM-synthesized payloads or request mutations outside fixed contracts (tailored to distilled Target Intelligence Store observations) must pass deterministic scope/policy/budget preflight first and then prompt the operator with the exact redacted `ActionPreview` before dispatch.

A `false` switch in a sample profile means the sample did not request that capability. For the
mapping from each intended operation to the policy fields that enable it (and the small set of
genuine approval boundaries), see [policy as enabler](POLICY_AS_ENABLER.md). A capability that
lacks a contract is a recorded gap owned by a phase, not a policy prohibition.
