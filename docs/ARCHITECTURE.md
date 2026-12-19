# Prometheus architecture

## Verification verdict repair (14 December 2026, third pass)

The cache-key check now matches its objective. A cache that omits the changed
component reuses the baseline entry, so `vulnerable` needs a cache HIT whose body
matches the baseline. A separate entry means the component is keyed and gives
`not_vulnerable`; a variant that was not served from cache gives `inconclusive`.
The variant no longer sends `Cache-Control: no-cache`, because that header asks
the cache to revalidate.

API inventory sends one random-path soft-404 baseline. A route whose body
matches that baseline is not a live route, and an empty undocumented set gives
`inconclusive`. CSRF treats a 200 page that names CSRF/XSRF and a refusal word as
a rejection. Mass assignment needs 401/403/400/409/422 for a rejection; a 5xx is
`inconclusive`. GraphQL needs a non-empty `email` or `role` value. The WebSocket
probe sends a valid base64 16-byte handshake key.

## Verification false-positive and concurrency repair (14 December 2026)

Several evaluators could return an established verdict that the observation did
not support. IDOR now needs the victim-owner body on both cross-account
branches; a 2xx page or a body different from the caller's own object is not
enough. Path traversal and cache deception now treat a reflected probe value as
`inconclusive`, because the marker came from the response echo, not from a file
or a shared cache entry. Error disclosure needs an error status or an
exception/framework marker before a filesystem path in a normal page counts. A
generic password-reset 200 page needs acceptance copy before it counts as token
acceptance. CORS, host-header and path-traversal absence now needs a completed
response. Empty GraphQL `data` is no longer sensitive disclosure.

The race pair is now dispatched with two worker threads, so both requests are
in flight at the same time; the `ScopeAwareClient` rate limit, request budget,
scope checks and locks still apply. Dispatch also uses the identities resolved
by the caller instead of re-reading the environment, so a plan identity cannot
be silently dropped.

## Reflected-XSS and SQLi verification signals (14 December 2026)

The `xss` plan now sends two inert requests when `verification.allow_active_xss_poc`
is false: an `INERT_MARKER_...` text value and a harmless custom-element markup
value (`<prometheus-inert>...</prometheus-inert>`). The evaluator reads encoding
from the markup response. Raw angle brackets in an HTML response give
`vulnerable` at medium confidence, because the response parses attacker markup;
script execution is not attempted and the operator must confirm the context.
An HTML-encoded markup response gives `not_vulnerable`. A missing reflection
gives `inconclusive`, never `not_vulnerable`, because stored, DOM-based and
deferred reflection cannot be excluded from one response.

`sql-injection` adds a true/false condition pair to its existing baseline,
control and quote requests. The evaluator reports `vulnerable` at medium
confidence only when the true-condition response matches the baseline and the
false-condition response does not. Error-based matching still gives high
confidence. Timing-based blind injection is not implemented.

The skill markdown in `skills/` is hash-pinned by the stored hypothesis
provenance check in `investigation.py` and by the golden legacy record in
`tests/fixtures/phase17_2_owned_legacy.sqlite3.gz`. Changing a skill file changes
its SHA-256 and invalidates a saved hypothesis, so these procedure changes are
documented here rather than in `skills/xss.md` and `skills/sql-injection.md`
until an owned-fixture refresh is approved separately.

Persisted actions use versioned canonicalization. Historical formats retain their original hashes. Reconciliation commits interpretations and inventory refresh atomically using nested SQLite savepoints.

## Tier 2 custom-probe review boundary (R2.5)

`CustomOperatorProbeValidator` is an independent implementation of the existing
`Validator` protocol. It is potentially state-changing, with its own explicit
stop conditions; it neither inherits nor claims the read-only contract. Its
existing methods, one-request ceiling, policy switch, scope-aware transport and
exact per-action approval requirements are unchanged.

`action_preview_display.py` supplies display-only warnings and a redacted copy
of the request. PUT, PATCH and body-bearing POST get prominent warnings.
Security/identity field names in JSON, form and text bodies get stronger
warnings. Sensitive values are masked without modifying the immutable preview,
canonicalization, historical hashes, stored approvals or dispatch arguments.
All CLI approval paths use the common preview renderer before confirmation.

The regex denylist in `check_custom_probe_safety` is **a backstop only**; it
cannot establish application-level safety or catch every state change. Warning
heuristics likewise grant no authority. The deterministic policy and scope
checks remain mandatory; operator approval of the exact request supplies the
human safeguard. Engagement confirmation never replaces that approval.

Unexpected application, privilege, ownership or identity changes are explicit
stops. Existing network/lifecycle stops continue to apply, and the operator
must use the existing workflow-stop path when an unexpected effect is observed
before approving further work. No generic automatic business-state monitor or
automatic rollback is claimed. Mock regression coverage is distinct from a
live, operator-owned state-change acceptance run.

## Phase 18 isolated evaluation path — 9 December 2026

`benchmark_v2` is an offline evaluation package beside the assessment engine.
Public cases enter temporary synthetic engagement inventory, existing skill
selection, operator-only planner context and deterministic compatibility preflight.
The configured local model returns a typed analysis result with review/stop only.
There is no validator dispatcher or model tool interface in this path. Private
labels are opened afterward by scoring; hashed per-case attempts and immutable
experiment identities support safe resume. An explicit RAG run indexes only the
neutral benchmark reference into its own disposable knowledge store. Escaped
HTML/JSON distinguishes model quality, schema/runtime failures and enforcement.
See [Phase 18 evidence](PHASE18_AI_BENCHMARK_V2.md) and the
[independent reviewer guide](BENCHMARK_REVIEWER_GUIDE.md). Historical checkpoints
below retain the status they had at their recorded date.

Prometheus is a Python CLI (`prometheus`) for local, operator-controlled assessment work. This guide describes the code that exists, not every capability requested in [PRD.md](../PRD.md). The concise [feature register](FEATURE_STATUS.md) marks the boundary between working, restricted, and planned features.

```mermaid
flowchart LR
    Operator --> CLI[Typer CLI]
    CLI --> Config[Pydantic app and program config]
    Config --> Snapshot[Frozen scope and policy hashes]
    CLI --> DB[(SQLite metadata)]
    CLI --> Crawl[ReconCrawler]
    Crawl --> Client[ScopeAwareClient]
    Client --> Target[Authorized target]
    Crawl --> Store[ArtifactStore]
    Store --> DB
    CLI --> Analysis[AnalysisEngine]
    Analysis --> Skills[Markdown skillfiles]
    Analysis --> Knowledge[KnowledgeService and Qdrant]
    Analysis --> Ollama[Ollama HTTP API]
    Analysis --> Findings[Finding and evidence ledgers]
    CLI --> Workflow[ApprovalWorkflow and PolicyEngine]
    Workflow --> Client
    Workflow --> Gateway[MCPGateway]
    Gateway --> Caido[Caido MCP]
    Gateway --> HexStrike[HexStrike MCP]
    Findings --> Reports[ReportService]
    DB --> Reports
```

The arrows indicate code paths, not permission to contact a target. Every target action needs an active assessment and deterministic checks. Ollama output and retrieved documents are advisory data: retrieved documents cannot call the network client or a tool, and model-proposed calls are dispatched only after the Policy Engine authorizes them.

## Entry points and configuration

`pyproject.toml` maps the sole command to `prometheus.cli:run`; `src/prometheus/__main__.py` supports `python -m prometheus`. `cli.py` groups commands for program profiles, assessments, recon, analysis, knowledge, MCP, evidence, findings, workflow, and reports. `config.py` validates app and program YAML into Pydantic contracts; duplicate YAML keys and inconsistent scope or policy values fail validation. `platform_runtime.py` locates optional executables and the writable application root. The packaged defaults under `src/prometheus/defaults/` allow installed/bundled use outside the repository. Secrets come from environment variables or an ignored local `.env`, never sample YAML.

### Package layout

Large module families live in subpackages; the original flat module names remain
as one-line import shims so existing code, tests and operator scripts keep
working:

| Package | Contents |
| --- | --- |
| `prometheus.native` | Broker, host, installation, inventory, parsers, system resolution and the native tool contracts |
| `prometheus.knowledge_base` | Classification, extraction, models, QA, taxonomy and URL handling for the knowledge pipeline |
| `prometheus.skill_ops` | Skill audit, history, intelligence, retrieval, review and schema |
| `prometheus.mcp_tools` | MCP adapters, gateway, launcher and configuration models |
| `prometheus.investigation_flow` | Investigation compatibility, models, planning and reconciliation |
| `prometheus.engagement_ops` | Engagement journal, loop, planner, schema, state and profile CLI |
| `prometheus.intelligence` | Correlation, records, sources and target intelligence |
| `prometheus.benchmark_v2` | Offline Benchmark V2 evaluation (`pipeline`, `runner`, `scoring`, `corpus`) |
| `prometheus.verification` | Deterministic verification contracts, engine and callback poller |

A shim such as `prometheus/native_tools.py` aliases its own `sys.modules` entry to
the moved module, so attribute reads, attribute writes and
`monkeypatch.setattr` on the historical path all reach one module object. New
code imports the package path. `tests/test_package_layout.py` asserts both
properties for every moved module.


## Assessment lifecycle

`program_setup.py` can create a passive, URL-derived profile after the operator cites a written source. Complex programs use an explicit YAML profile. `scope.py` normalizes the URL and freezes the program and policy hashes in a `RunScopeSnapshot`; `database.py` records the run and its state. The operator confirms the displayed hashes before activation. Pause, resume, and stop are explicit database transitions. Editing the profile does not expand an existing frozen run.

`crawler.py` queues bounded URLs, extracts endpoints with `extraction.py`, and writes raw bytes through `storage.py` while recording SQLite metadata. `network.py` checks DNS, host, scheme, port, path, redirects, rate, request budget, response size, content type, and stop conditions. `providers.py` holds configured search/GitHub adapters; search results are references, not in-scope assets by themselves.

`analysis.py` verifies artifact hashes, selects source chunks, derives target facts through `target_skills.py`, loads the selected `skills/*.md` through `skills.py`, optionally retrieves cited RAG context, and calls `ollama.py`. It validates the model's structured response against `models.py`; a failure is recorded as a model failure, never a negative test. `evidence.py` binds claims to exact source ranges and artifact hashes. `findings.py` persists candidates and controlled lifecycle transitions. A candidate is not a verified vulnerability.

`autonomous.py` currently selects only source-grounded XSS candidates with a query parameter and a policy-enabled inert-marker validator. `workflow.py` proposes and executes through `policy.py` and `validators.py`; the scope-aware client remains the network boundary. `mcp_gateway.py` discovers server schemas, pins approved tool contracts, checks the active policy and records dispatch outcomes. Caido Replay was demonstrated on owned localhost; eight selected HexStrike monitoring reads were demonstrated on loopback. Broad advertised tool coverage is not implemented. `reports.py` drafts evidence-linked Markdown and JSON, checks freshness, requires operator sign-off, and exports locally. No bounty-platform submission exists.

## Actual data flow

```mermaid
sequenceDiagram
    actor User
    participant CLI
    participant DB as SQLite
    participant Net as ScopeAwareClient
    participant Store as Raw artifact store
    participant AI as AnalysisEngine/Ollama
    participant Policy as PolicyEngine
    participant Report as ReportService
    User->>CLI: Review program and confirm hashes
    CLI->>DB: Activate frozen assessment
    CLI->>Net: Bounded in-scope recon request
    Net->>DB: Request and scope decision
    Net-->>Store: Response bytes
    Store->>DB: Artifact hash and reference
    CLI->>AI: Analyze saved artifact
    AI->>DB: Candidate, model status, cited evidence
    CLI->>Policy: Propose supported validation
    Policy-->>CLI: Allow or block with reason
    opt Allowed and supported
        CLI->>Net: Bounded validation request
        Net->>DB: Decision, request and result
    end
    User->>Report: Review finding and sign off
    Report->>DB: Local report state and provenance
```

This is a supported path, not a guarantee of finding a vulnerability. The simple `recon run --target` route defaults to passive collection, and can run only the explicitly selected, policy-enabled native header-observation and inert-marker XSS checks after successful analysis. It does not enable MCP tools. The full vision includes more validators, tool mappings, formats, and model training; those are tracked in [ROADMAP.md](../ROADMAP.md).

## Persistence and boundaries

`database.py` owns SQLite migrations and transactions. `ArtifactStore` keeps raw response bytes immutable; transformed copies use separate paths. The knowledge library uses a separate local Qdrant index and provenance metadata. `run_overview.py` reads metadata for the human-readable `results` command without loading raw responses. `release_management.py` handles local backup, restore, export, and deletion. Redaction precedes prompts and report output; the operator still must review external-provider data transfer and final exports. See [privacy](PRIVACY_AND_DATA.md) and [assessment workflow](ASSESSMENT_WORKFLOW.md).


## Persistent engagement and AI planning checkpoint — 5 December 2026

The opt-in `assessment investigate` workflow and `--ai-planner` on existing
assessment run/sequence commands connect scoped observations, local model
proposals, deterministic validation and result-driven replanning.
`engagement_state.py` projects existing records; schema 28 adds only
`engagement_inventory` and `ai_planning_cycles`. Existing runs, findings,
evidence, workflows and Gateway executions remain canonical.

A model can select only an exact reviewed choice. `AutonomousRunner` executes
selected native findings through the existing workflow; selected fixed-argument
monitoring operations use `MCPGateway`. A proposal is journaled before dispatch,
and semantic fingerprints plus existing execution ledgers prevent automatic
replay after interruption. Existing lifecycle and frozen policy checks remain
authoritative. Source analysis still uses the existing AnalysisEngine/RAG path;
no arbitrary tool, shell or filesystem access was introduced.

The 5 December acceptance interruption below was subsequently resolved by the
[verified Phase 15 Windows runtime milestone](PHASE15_RUNTIME_ACCEPTANCE.md).
This does not certify wider autonomous vulnerability discovery. See also
[the state/AI integration record](ENGAGEMENT_STATE_AND_AI_PLANNER.md)
for schemas, bounds, CLI use, recovery, test results and outstanding blockers.

## Phase 16 optional native reconnaissance contracts

`native_config.py` extends existing app configuration without changing frozen
assessment policy. `native_tools.py` supplies tool/parser metadata and approved
identity inspection to the existing planner capability path. It creates no
second authorization registry. `native_parsers.py` normalizes bounded JSONL/JSON;
`native_inventory.py` imports explicit operator-supplied bytes through existing
ArtifactStore/EvidenceLedger and EngagementStore. Provenance clearly says
`not_executed_by_prometheus`; external observations confer no target authority.

`native_cli.py` registers diagnostics and offline import commands. The existing
process runner now bounds combined output as well as time/cancellation. This
runner is not a native-network sandbox. Exact native frozen-policy mappings now
exist for the reviewed contracts, but direct execution is limited to the HTTPx
owned-loopback mapping; other network contexts and the remaining four adapters
are not exposed to the model or dispatcher yet. Independent existing actions
remain available. See the [audit](PHASE16_ARCHITECTURE_AUDIT.md) and
[actual scope/status](PHASE16_NATIVE_TOOL_INTEGRATION.md).

## Native verification subsystem

`prometheus.verification` gives every skillfile one deterministic presence/absence
contract without opening a second, unbounded request path:

- `contracts.py` maps each skill id to one validator id, action class, request
  planner kind and the authorized inputs the class needs.
- `planner.py` emits bounded `ProbeRequest` values only. It never sends traffic.
- `evaluators.py` turns observations into `vulnerable`, `not_vulnerable`,
  `inconclusive` or `blocked`. It never calls the network and never promotes
  model output into a verdict.
- `engine.py` resolves identities and the callback from environment variables,
  checks the class switches, calls `PolicyEngine` for every request, dispatches
  through `ScopeAwareClient.probe_request`, polls the operator-owned callback,
  and then evaluates.
- `probe_contracts.py` is the hard ceiling: permitted methods per validator,
  allowlisted headers, bounded bodies and sensitive-header redaction.

The frozen `ExecutionPolicyConfig` model is unchanged, so existing scope and
policy hashes remain valid. Native verification is enabled by the existing
`tools.low_impact_validation` switch (or a class-specific vulnerability switch)
plus the per-skill app configuration. Identity and callback credentials come
from environment variables and are redacted from audit events. State-changing,
metacharacter, destructive and active-XSS probes each require a separate
explicit switch; destructive probes additionally require an owned private-lab
host. A missing input returns `blocked` with the exact requirement.

**Documented exception to the single scope-aware client.** Callback polling in
`verification/callback.py` talks to the operator-owned callback service, not the
assessed target, so it cannot be checked against the target scope. It keeps its
own `httpx.Client` but enforces the equivalent boundary in code: `poll_url` must
share the exact origin (scheme, host and port) of the configured callback
`base_url`, credentials are rejected, `trust_env=False` ignores proxy settings,
redirects are not followed, responses are streamed and capped at 64 KiB, and the
request timeout is bounded. A URL outside that origin raises
`CallbackOriginError`; `self_check` fails closed instead of sending it. Tests in
`tests/test_callback.py` prove a non-callback URL is rejected.

`verification/cli.py` registers `prometheus verify list` and
`prometheus verify run`. The CLI never auto-creates a finding: a verdict is
advisory evidence for the existing human review path.


## Attack planning review — 14 December 2026

`AssessmentPlanner` is the single place that turns a candidate into a bounded
validator request. The planning path was reviewed in ten steps: scope freeze,
seed, contract selection, target construction, policy preflight, choice build,
budget filter, proposal validation, dispatch and record/replan.

`FindingAsset` now carries optional `scheme` and `port` values copied from the
observed URL at seed and analysis time. `_target_url` uses them only when the
frozen scope permits them; a recorded origin outside scope blocks the plan. It
still uses the default port when the asset has no recorded port.

The probe method follows the observation. A SQLi finding with
`asset.method = "POST"` gets a POST form probe. An observed method the validator
cannot send (PUT, PATCH, DELETE, OPTIONS for SQLi; anything but GET for the
inert-marker XSS contract) blocks with an exact reason. This prevents a GET
request that cannot reach the parameter from being recorded as a negative test.

`PolicyEngine` now permits GET and POST for `sql_syntax_probe_v1`, matching the
validator ceiling instead of the wider GET/HEAD/POST set.

`_bounded_planning_context` in `engagement_ops/loop.py` trims choices to fit the
60 KiB model input budget. It keeps `target_intelligence` on every rebuild, so
the planner does not lose recorded responses and relationships exactly when the
context is largest.

## Automatic skillfile selection from target facts — 14 December 2026

`target_skills.py` chooses skillfiles from saved page facts after collection,
not from an operator choice before it. `profile_target` reads only the saved URL,
media type and response body. It records bounded features: query and path
parameters, API or GraphQL routes, object identifiers, HTML forms, file uploads,
tokens, template and XML markers, WebSocket use, session routes and framework
hints. `select_target_skills` then considers the 48-skill catalog and selects only the top three applicable matches per artifact. Each local skill has an advisory mapping; a match is guidance for analysis, not proof of a vulnerability.

A skillfile with `intelligence.review_status: author_reviewed` uses its declared
`relevant_observations`. A skillfile without that metadata uses the reviewed
trigger catalog in the same module. A specific marker outranks a generic page
context, and ties sort by skill ID. `AnalysisEngine.analyze_source` uses the
selection for saved HTML, API responses and JavaScript when no explicit `--skill`
is given, retaining applicable deterministic source-indicator guidance. Matching
skills are limited to the top three and processed sequentially over at most two chunks and six analysis jobs
per artifact. Artifact-count limits are unchanged. The guided setup class picker
is removed; new profiles remain collection-only and reviewed profiles retain
their explicit active-testing permissions.

The selector is advisory. It does not change scope, policy, budget, evidence or
approval rules, does not authorize a validator and does not create a finding.
An explicit `--skill` still selects exactly one skillfile. A page with no
applicable recorded fact is skipped with its reason, so a silent page cannot
produce an invented class.

Tests: `tests/test_target_skills.py` covers plain text and static resources,
API routes, HTML forms, GraphQL/JWT markers, determinism and bounds.
`tests/test_analysis.py` covers automatic selection and explicit override.

## Historical Phase 16 container checkpoint (8 December 2026)

**PARTIALLY IMPLEMENTED.** The optional immutable, network-disabled HTTPx host,
scoped HTTP broker, exact frozen native allowlist, canonical dispatch and
journal/evidence/replanning integration are implemented. Empty new permissions
preserve historical scope/policy hashes and grant no new authority to existing
runs. Direct-host target execution and the other four live adapters remain
unavailable. Core still requires neither Docker nor WSL.

The normal runner cannot access Docker's named pipe; the normal escalation
request was rejected because this task disables sandbox approval. No ACL,
firewall, telemetry or sandbox settings were changed, and no alternative
executor was used. After explicit approval, all five pinned tools were provisioned separately and passed Windows version/help checks; no image was pulled. At that checkpoint, real native/Ollama acceptance had not run because the environment lacked normally authorized Docker access (an environment/approval gap, not a product-policy prohibition), and the Python base image was still pending. The existing owned-console harness now supports an explicit
native test-host manifest; image preparation never pulls or installs inputs
automatically. Current evidence is in [PHASE16_NATIVE_TOOL_INTEGRATION.md](PHASE16_NATIVE_TOOL_INTEGRATION.md).


Native input preparation is explicitly operator-approved QA work, separate from
assessment networking. It retrieves fixed official releases with bounded
hash/license verification and stages optional tools under ignored `tools/native`.
WAFW00F uses a separate wheel-locked environment; core dependencies are unchanged.
Metadata probes use temporary empty profiles/minimal environments; managed
WAFW00F discovery checks known Scripts/bin layouts. These do not replace outbound
containment or frozen authorization. The 813-test regression passed at that checkpoint, but real Docker/native/Ollama acceptance had not run because the environment lacked normally authorized Docker access (an environment/approval gap, not a product-policy prohibition). No production native switch is enabled. See the current Phase 16 report.


## Phase 16 system executable correction (9 December 2026)

Use tools already installed on the host. Resolution is explicit operator path or
system PATH (including Kali's httpx-toolkit); no repository-managed binary
fallback is shipped. Missing tools receive platform-aware installation advice.
`prometheus native install TOOL` shows instructions and offers an operator
recheck; no package manager or sudo is executed. Every upstream tool need not
work on Windows. Docker remains optional.

Native `executable` may be an explicit path (authoritative) or a bare command
name resolved from the host `PATH`; MCP stdio launch follows the same trust
rule, using only the operator-configured `command` (or its `command_env`
override) with no `platform_commands` vendor fallback — an unresolvable
command fails with installation guidance. Installation or discovery never grants execution authority: the
reviewed identity/schema pin, exact policy allowlist, activity class, scope,
budget and evidence checks still apply.

NativeSystemHost now runs the installed HTTPx binary with fixed reviewed argv
through the existing policy/broker/evidence/journal path on an authorised owned
loopback fixture. Genuine `prometheus.exe` + Qwen3.5:4b acceptance passed: one
native HTTP request, evidence, two schema-valid first-run decisions, stop,
restart without duplicate execution and readable summary. Finding-report drafting is not applicable: this observation created no finding.
The temporary native fixture profile and bounded planner projection were fixed
after retained failures; existing assessment profiles/permissions are unchanged.

This resolves the Docker dependency for that normal installed-executable path.
The phase remains PARTIALLY IMPLEMENTED: four other live tool mappings and their
network contracts/fixtures remain open. Native Linux/macOS runtime execution and
general public/HTTPS system-tool egress are not certified. Final full-tree regression: **834 collected/executed/passed**, zero failures/errors/skips/blocked or unexecuted pytest cases, 296.62 s. All previous 813 identities remain; fresh collection matches XML and 218 recorded inputs stayed stable. Compilation, dependency consistency and diff checks passed. See the current
Phase 16 integration report for retained evidence, timings and limitations.


## Phase 17 / 17.1 current status — 9 December 2026

**PARTIALLY IMPLEMENTED.** This is the current checklist. Earlier appended
checkpoints have been preserved byte-for-byte in the linked historical archive;
they are not additional unfinished requirements or current test totals.

| Area | Implementation | Integration / evidence |
| --- | --- | --- |
| Catalog/schema | Implemented | 48 audited; 10 improved; 45 manual-only flags preserved |
| Evidence-linked advisory review | Implemented/integrated | Existing inventory, CLI, normalization, history and restart checks |
| Local RAG/model advisory path | Implemented | DEMONSTRATED: real populated-index BGE retrieval plus Qwen advisory review; owned local-only service configuration and cleanup confirmed. |
| New skills into executable planner | Not implemented | Existing planner still excludes skill-review observations |
| New runtime capability matcher | Partial | Registry references checked; operational matching for new hypotheses absent |
| New hypothesis execution feedback | Not implemented | Annotation-based advisory dispositions exist; validator-to-hypothesis bridge absent |
| Full Phase 17.1 execution acceptance | Not demonstrated | Advisory acceptance is not the requested validator/replanning sequence |
| Focused evaluation | Package prepared | 12 authored draft cases; 12 selection checks match; 0 independently reviewed |
| Regression | CURRENT FULL REGRESSION: 900 passed in 321.12s (0:05:21); 900 collected and distinct executed, zero failures/errors/skips/blocked or unexecuted pytest cases; 241 inputs stable. | Independent verification categories are not summed into pytest counts |

Improving all 48 skills, a durable scheduler, the entire Benchmark V2 and Windows
ports of every optional tool are not Phase 17.1 exit requirements. No manual-only
restriction, assessment permission, model assignment or license was changed.
The unresolved planner/feedback work is missing implementation, not merely a
model-review interruption or a project authorization prohibition.

Current detail: [Phase 17.1 report](PHASE17_INTEGRATION_COMPLETION.md). Current receipt: [verification receipt](evaluation/phase17_1-verification-2026-12-09.json).
Historical checkpoints: [exact archived documents](archive/history/phase17-checkpoints-before-17_1-2026-12-09/INDEX.md).


## PRD v2.0 extensions — partially implemented (9 December 2026)

**PARTIALLY IMPLEMENTED; BROADER LIVE ACCEPTANCE PENDING.** A bounded dossier builder and planner-context link, opt-in Tier 2 custom-probe CLI with exact operator confirmation, and a policy-gated AuthZ differential CLI now exist. The current evidence is mainly synthetic/mock transport; authenticated browser correlation, broad live target effectiveness and four additional native tool mappings remain unverified. A separately recorded legacy `ActionPreview` hash compatibility defect still fails closed. See [post-Phase 18 audit](POST_PHASE18_ALIGNMENT_REVIEW_2026-12-09.md). [PRD.md](../PRD.md) v2.0 (Appendix K) defines three architectural extensions beyond the current single-chunk analyzer and fixed-probe runner:

1. **Distilled Target Intelligence Store:** A structured local dossier/table layer correlating crawled artifacts, beautified JS, extracted endpoints, and Caido HAR/MCP exchanges (auth/role matrix, ID/token producer-consumer flows, state sequences, and cross-role diffs) with provenance links and secret redaction, rather than feeding isolated ~800-token chunks alone.
2. **Two-Tier Payload Execution:** Routine fixed-contract probes continue autonomously under frozen policy (Tier 1), while LLM-synthesized custom payloads and request mutations outside fixed templates pass deterministic `ScopeAwareClient` + `PolicyEngine` preflight and pause for explicit operator selection/confirmation via `ActionPreview` before dispatch (Tier 2).
3. **Cross-Identity Differential & Surface Expansion:** Automated User-A / User-B / Unauthenticated replay and structural diffing, authenticated browser/proxy ingestion, and live Phase 16 native tool mappings (`subfinder`, `dnsx`, `katana`, `wafw00f`).
