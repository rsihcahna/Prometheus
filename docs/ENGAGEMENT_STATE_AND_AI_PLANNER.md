# Engagement state and AI planning

Current runtime status (8 December 2026): **COMPLETE — VERIFIED** for the updated Windows runtime tree. All 651 tests passed through the normal runner in 275.38 s, with zero failures/skips/unexecuted/blocked cases. Runtime input hashes match the retained passing eight-scenario real-model and owned-console acceptance before and after testing. No protection or execution permission setting was changed during this regression resume. See [the current runtime report](PHASE15_RUNTIME_ACCEPTANCE.md) and [final regression evidence](evaluation/phase15-final-regression-2026-12-08.json).
The implementation/acceptance sections below preserve the earlier interrupted
checkpoint; their blocked-result counts are historical, not current totals.


Implementation checkpoint: 5 December 2026. **IMPLEMENTED — NOT FULLY VERIFIED.**
The mandatory real Ollama/localhost acceptance was blocked by automatic review;
this milestone is **not complete**. The separate stabilization full-suite blocker
also remains unresolved. No assessment permissions were changed.

## Stage A: verified implementation map

| Existing component | Verified integration | Required addition |
|---|---|---|
| `runs`, assessment events, frozen snapshot | Lifecycle and policy identity already persist | Reuse run as engagement; do not add competing lifecycle states |
| Crawler, artifacts/provenance, endpoints, requests | Scope-aware discovery persists observations | Normalize into a bounded inventory with stable identities and explicit gaps |
| Findings, evidence, reports | Candidate/review/verification and report provenance already work | Project them into engagement state; never duplicate or auto-verify findings |
| `AssessmentPlanner` | Maps observed candidate types to fixed native contracts | Present canonical proposals as bounded choices to local reasoning |
| `AutonomousRunner`, workflow, Policy Engine | Execute header, inert-marker XSS and fixed SQL syntax checks | Add selected-finding dispatch without bypassing final checks |
| `planner_steps` | Durable decisions and interruption-safe non-replay | Link model planning cycles to this existing execution ledger |
| `OllamaMCPAdapter` | Bounded conversation executes tools through Gateway | Its automatic dispatch does not provide a durable engagement checkpoint before each proposal; reuse Ollama schema chat plus Gateway registry/resolution/dispatch |
| MCP Gateway | Pins schemas and enforces policy before execution | Expose only explicitly reviewed, currently registered bounded capabilities; inventory is not availability |
| Ollama and RAG | Configured roles, source-grounded analysis and sequential residency | Reuse memory controls and bounded cited context; no new model/dependency |
| `assessment run` / `sequence` | Invoke existing deterministic runner | Add explicit AI-planner integration and readable saved engagement status |

The changes will be additive schema version 28, a small state/proposal/orchestration
layer, focused CLI wiring, deterministic safety tests and a real owned-loopback
Ollama acceptance demonstration. Risks are stale model proposals, duplicate
execution after crashes, foreign-run evidence, model/schema failures and missing
tool dependencies. Those cases must stop or produce an explicit gap, never
grant permission or imply a negative vulnerability result.

Existing `AGENTS.md`, PRD, implementation plan, feature register,
architecture, planner requirements and blinded benchmark specification were
reviewed. The loader confirms 48 skillfiles. The 45 `selection.manual_only`
flags are still present, but they no longer limit automatic analysis guidance:
`target_skills.py` selects the applicable skillfiles from saved page facts. A
catalog entry is not itself an executable tool; the separate
`prometheus.verification` registry and `prometheus verify` command hold the
deterministic presence/absence contracts.

## Components and persisted state

```mermaid
flowchart TD
    A["Scoped SQLite observations and evidence"] --> B["Bounded local Ollama proposal"]
    B --> C["Canonical choice and policy validation"]
    C --> D["Existing native workflow or MCP Gateway"]
    D --> A
```

`engagement_state.py` projects existing ledgers into stable asset, endpoint,
observation and processing-gap records. `engagement_planner.py` defines the strict
proposal and reviewed choice registry. `engagement_journal.py` checkpoints model
input/proposals and links to actual executions. `engagement_loop.py` implements
feedback and bounded dispatch. `engagement_cli.py` connects these components to
the application. `engagement_schema.py` contains the additive SQL.

| Canonical/persistent structure | Role |
|---|---|
| Existing `programs`, `runs`, snapshots and assessment events | Program, authorization/exclusions, policy identity, creation and lifecycle |
| Existing artifacts/provenance, requests, endpoints and Caido entries | Immutable/raw observations and discovery provenance |
| Existing findings, evidence and analysis results | Hypotheses, confidence/missing evidence, test results and human verification |
| Existing workflow actions, policy decisions, planner steps and MCP executions | Final authorization, actual operation state and execution evidence |
| New `engagement_inventory` | Rebuildable normalized assets/endpoints, append-only observations and explicit gaps, bound to `(run_id, scope_hash)` |
| New `ai_planning_cycles` | Bounded input, prompt/state hashes, configured model, response hash/runtime metadata, redacted proposal, semantic fingerprint, result and execution/evidence links |

Schema 28 creates both new tables and indexes without rewriting old records.
There is a foreign key to the originating run; cycle links to findings, planner
steps and MCP executions are checked against the same run/scope before binding.
Only one `planned`/`executing` model cycle can exist for a run. Semantic action
fingerprints are unique within that run/scope. Existing migration assertions now
expect version 28; old version numbers and migration fixtures were retained.

Back up before opening a production database with an upgraded application. For
recovery use the existing backup/restore commands and the matching application
version. Do not decrement `user_version` or drop ledgers to force a downgrade.
The old v27 application correctly refuses a v28 database. Tests used temporary
databases; no real assessment database was intentionally migrated in this work.

## Normalization and observation provenance

Inventory is derived from endpoints, requests, artifact provenance, Caido entry
metadata, evidence and findings. It also records MCP execution metadata and its
evidence reference. Unsupported/malformed metadata creates a processing gap;
original source rows/raw evidence remain canonical. A generic MCP result is not
interpreted as an asset or vulnerability: tool-specific parsers remain future
work and that absence is recorded explicitly.

Asset identity retains scheme, hostname and port. Literal IPs are recorded;
DNS IPs that the existing request ledger does not retain are marked unknown,
not re-resolved or invented. HTTP `Server`/`X-Powered-By` values are observations,
not verified technology fingerprints. Endpoint identities retain normalized URL
identity, method, input names, body format and source context. Exact URL identity
is hashed while displayed query values are redacted. Distinct values/methods are
not merged. Authentication not recorded by the source remains unknown and
source-specific; credentials are never reconstructed from inference. This
conservative approach can retain several contexts for the same visible route.

Observations include source/evidence references, available status/content-type
metadata, original observation time where recorded and first-normalized time.
Reprocessing the same source/fact is idempotent. Hypotheses stay in the existing
finding ledger; no parallel confidence or verification authority was introduced.
The state exposes historical actions and their current results without turning
an absent marker, failed HTTP call or incomplete SQL comparison into “target safe.”

Source normalization is bounded at 2,000 rows per supported source table;
overflow is an explicit gap. The existing native input-discovery contract still
examines at most 25 saved artifacts and seeds a bounded number of input candidates.
Form/token/unsupported-input gaps are retained. This is not complete discovery
or comprehensive testing coverage.

## Model contract, skills and knowledge

`PlannerProposal` accepts only `execute`, `stop` or `review`, plus a numbered
canonical choice, registered capability, hypothesis/reference IDs, arguments,
expected information gain, uncertainty and rationale. Extra fields, malformed
JSON, missing execution references, invented capabilities and changed arguments
are rejected. Stop/review cannot carry an executable action.

The model sees a bounded summary of assets, endpoint contexts, recent evidence,
open hypotheses, prior results, gaps, remaining budgets and available choices.
Default choice window is eight. Input is capped at 64 KiB and response content
at 20 KiB; a smaller choice window is used if needed. Descriptive excerpts are
clipped without changing the exact canonical executable choice. All source,
skill, result and RAG text is untrusted data. Proposal equality, source references,
freshness, active lifecycle and the final execution controls remain deterministic.

Non-manual skill guidance is selected by existing open hypothesis categories;
the existing native planner first handles observed parameters/methods and validator
availability. Available technology/endpoint observations are supplied as context.
The small automatic reference subset is XSS, IDOR/BOLA and SSRF. Guidance about
IDOR/SSRF does not make those unsupported validators executable. Manual-only
skillfiles are omitted from automatic guidance; the already-existing SQL syntax
validator remains independently governed by its frozen policy, not a skillfile.
The catalog audit records IDs, hashes, technologies, rules and body lengths;
it is not a claim of full editorial or detection-quality review.

The same owned Ollama client supplies RAG embeddings and reasoning. Its managed
session begins before retrieval, checks existing residency, then unloads the
embedding model before retaining the reasoning model. Active-index RAG is
obtained once per invocation.
The bounded cited passages preserve source hash, attribution/license, language,
location/offset and translation status. New evidence—not a fresh embedding call
for each iteration—supplies feedback. The configured primary model is used;
there is no new model, download, fine-tuning, cloud requirement or silent fallback
to deterministic action selection after model failure.

The existing scoped Ollama session retains only the reasoning model, preserves
foreign-residency checks, unloads on exit and uses the existing finite TTL. The
previous source-analysis retrieval batching is unchanged. This wiring has
deterministic session/order tests; no new real-model performance improvement is
claimed because live acceptance was interrupted.

## Capability registry and execution boundary

Registry entries declare identifier, implementation, supported target kind,
activity/permission requirements, exact argument schema, result/evidence
contract, availability, verification boundary and MCP schema pin where applicable.

| Capability | Dispatch and limits |
|---|---|
| Header observation | Existing `header_security_observation_v1` native workflow; one HEAD |
| Inert-marker XSS | Existing `inert_marker_xss_v1`; one source-grounded, non-executable GET marker |
| SQL syntax comparison | Existing `sql_syntax_probe_v1`; three fixed synthetic baseline/control/quote requests |
| Selected HexStrike monitoring | Only the eight historically reviewed monitoring names, configured/discovered/pinned, exact allowlisted policy, empty required-argument set and fixed `{}` arguments; dispatched through the existing Gateway |
| Other Caido/MCP tools and validator categories | Retained/inventoried or explicit gaps; no new autonomous mapping or permission |

`OllamaMCPAdapter.run` was inspected. Its automatic tool conversation cannot
provide this engagement journal's checkpoint before every dispatch. The new
planner therefore reuses schema chat and the Gateway's existing schema exposure,
name resolution, policy checks and dispatch; it does not add a second tool
executor, unrestricted shell, arbitrary paths or a direct network transport.

`AutonomousRunner.run` now optionally limits dispatch to the selected existing
finding and accepts a cooperative cancellation check. Its normal default path
is unchanged. Native policy is evaluated again and the existing workflow enforces
scope/DNS/redirect/method/payload/approval/budget controls. MCP dispatch likewise
rechecks the original Gateway gates. A planning selection grants no permission.
The model's arguments are never used to construct an arbitrary new request.

A related native SQL budget defect was confirmed while adding bounded execution:
an insufficient-budget branch tried to finish a step still in `planned` state.
It now begins and records the blocked step without a request. Cancellation is
checked between the SQL comparison requests; an incomplete batch has no SQL
conclusion. A focused regression covers both cases.

## Feedback, duplicate prevention and interruption

Each cycle is journaled before model inference. A valid action fingerprint is
claimed before dispatch, then linked to the existing step or MCP execution and
same-assessment evidence. State is refreshed after results, and the next model
turn sees the new observations/prior result. Invalid/denied proposals are recorded
as failed/review outcomes; model response content is hashed, not dumped verbatim.
Persisted proposal notes/arguments are privacy-redacted; exact execution
provenance stays in the existing request/workflow/evidence records.

Fingerprints describe the operation, not a model rationale or finding UUID.
Different inert-marker correlation suffixes do not justify repeating the same
fixed-transport input check. Identical operations across equivalent hypotheses
are skipped with a review gap. A failed or uncertain attempt also requires review;
there is no automatic “retry until positive” rule.

The existing run lifecycle remains canonical: `created`, active, paused, stopped,
completed and failed states are not duplicated in an engagement status machine.
An unresolved planned/executing cycle blocks a new loop. After inspecting actual
evidence, an operator may pause the assessment and explicitly acknowledge the
interruption; the cycle becomes `needs_review`, its fingerprint is retained, and
no completed/uncertain operation is replayed. Existing pause/resume/stop commands
still supply lifecycle authorization. A crash is never recorded as success.

Default planning limits are four model iterations, six tool/request calls,
three attempts per capability and a 300-second cooperative planning deadline.
The per-capability count persists across invocations. Remaining request capacity
is conservatively projected from requests and MCP costs, and final enforcement
remains in the existing executors. Deadlines/cancellation are checked before and
after reasoning and between SQL requests. An already in-flight call remains
bounded by its configured transport timeout; this is not a hard real-time kill
mechanism. Failed calls are not negative vulnerability results.

## CLI and reporting integration

The existing `assessment run` and `assessment sequence` accept `--ai-planner`.
Their default deterministic behavior remains available. Sequence mode narrows
AI choices to the selected supported WSTG areas. No frozen policy flag is enabled
by selecting this option.

New commands:

```text
prometheus assessment investigate --program PATH --database TEMP_DB --data-root TEMP_EVIDENCE
prometheus assessment state --database TEMP_DB
prometheus assessment recover-planning --database TEMP_DB --acknowledge-interruption
```

`investigate` selects the latest matching already-activated assessment, optionally
performs existing bounded discovery with `--target`, then normalizes, plans and
records supported operations. `--with-mcp` uses only the explicitly configured
profile; default MCP parents remain disabled. `--summary-file NEW_FILE.json`
exports a readable local summary and refuses to overwrite an existing file.
`state` shows the latest inventory, hypotheses, results and gaps without requiring
internal IDs. Recovery requires a paused assessment and explicit acknowledgement.

Source-analysis integration remains the existing sequence's analysis stage.
Existing analysis outcomes and model-call statuses are projected as metadata-only,
unverified observations. `NO_BUG_FOUND`, `INSUFFICIENT_EVIDENCE`, skipped analysis
and failed calls do not establish that a target is safe. Prompts, raw responses
and error strings are not copied into this projection. Validated analysis records
retain their source-chunk and skill provenance; malformed records produce gaps.
The simpler investigate route can seed evidence-grounded input hypotheses
deterministically; it does not pretend those observations are model-discovered
vulnerabilities. Existing report drafting/sign-off/export remains authoritative
and human-reviewed; no automatic severity, verification, bounty claim or submission
was introduced. The acceptance script includes a local unverified report draft.

## Verification and acceptance status

Focused tests cover inventory persistence/idempotency, schema 27 upgrade, foreign
snapshot rejection, strict proposals, source/target forgery, lifecycle checks,
Gateway-backed monitoring, unavailability/transport failures, cancelled SQL
batches, semantic duplicates, crash acknowledgement, privacy, RAG/session order,
skill restrictions and readable CLI behavior. Results and per-test coverage are
in [the validation artifact](evaluation/engagement-validation-2026-12-05.json).

Completed final runs on 5 December 2026:

| Test group | Passed | Failed | Skipped |
| --- | ---: | ---: | ---: |
| Engagement inventory, planning, journal/loop and CLI | 50 | 0 | 0 |
| Database and migrations | 19 | 0 | 0 |
| Existing CLI, URL-scoped runs and knowledge flow | 57 | 0 | 0 |
| Distinct tests in these completed runs | 126 | 0 | 0 |

Collection found 630 tests; 504 have no completed post-integration verification
in these runs. This is not a full-suite pass. The intermediate two-failure CLI
test run and its fixture correction remain recorded in the validation artifact.
Compilation and `git diff --check` passed. The protected-file comparison found
zero changes among 19 policy/configuration/model/evidence/benchmark files since
the integration checkpoint. Existing stabilization changes remain in the tree.

`tools/qa/engagement_e2e.py` is the real-console/Ollama/owned-loopback acceptance
implementation. It uses a fresh temporary application home, database, scope and
evidence root; performs public activation/investigation/status commands; checks
real model proposals, feedback, restart non-replay, out-of-scope rejection and a
report draft. It enables no MCP server and downloads no models.

**Its execution was blocked by automatic review.** Read-only inspection of the
retained synthetic database established only activation, three reconnaissance
requests, one candidate, one `planned` model cycle and zero native planner steps.
No completed model proposal, validation result, final summary or complete report
demonstration can be claimed. See [the blocked acceptance record](evaluation/engagement-acceptance-blocked-2026-12-05.json).
Do not retry that operation through another shell/entry point without resolution
through the normal review mechanism.

The broader compatibility run was also interrupted. Its partial progress does
not count as a completed pass. The previously blocked full suite was not retried.
Automatic review and system telemetry/network settings were not disabled or
changed. The new rejection did not provide a process, payload, transmission
receipt or exact endpoint; the earlier stabilization investigation named
`dc.services.visualstudio.com`, but this work does not establish that every
reported attempt has the same source or destination. Neither malicious activity
nor successful export is inferred.

## Remaining work and extension boundaries

- Resolve the execution-review blocker and complete the real owned acceptance;
  then complete the applicable regression suite through the normal mechanism.
- Verify primary-model proposal reliability with real local runs. Mock schema
  success is not proof that Qwen consistently selects an appropriate action.
- Add reviewed tool-specific normalization and explicit mappings for further
  Caido/MCP operations; inventory/discovery alone is not execution readiness.
- Add richer observed authentication contexts, DNS-IP retention and paging for
  very large inventories without merging distinct security contexts.
- Improve evidence-based selection/ranking beyond the bounded deterministic
  candidate window; do not replace safe validators with generated instructions.
- Provide a separately reviewed retry decision when evidence or authorization
  changes; current recovery is deliberately conservative and grants no replay.
- Cross-platform acceptance remains unrun here. No new platform dependency was
  added, but compilation and Windows fixtures do not certify every supported OS.

Extensions should consume `EngagementStore`, add reviewed `CapabilityChoice`
mappings, retain journal-before-dispatch, and dispatch through existing workflow
or Gateway contracts. New mappings need deterministic argument/evidence checks
and an owned fixture. Larger independent benchmark work remains governed by
`BENCHMARK_V2_SPEC.md`; historical benchmarks/results were not changed.


## Phase 15 interrupted follow-up — 8 December 2026 (historical)

The current follow-up is [PHASE15_RUNTIME_ACCEPTANCE.md](PHASE15_RUNTIME_ACCEPTANCE.md).
Status remains **IMPLEMENTED — NOT FULLY VERIFIED**. Five confirmed diagnostic/
runtime defects were corrected; schema 28, permissions, configured model roles
and the existing dispatch paths were preserved. Stage events remain local SQLite
metadata, not an external telemetry exporter.

The final focused run passed 18 runtime checks. Phase 15 collection found 648
cases; 68 distinct tests have completed passing latest results during the phase,
including 50 engagement cases run before the final diagnostic-event change.
580 have no completed Phase 15 result. Broader compatibility and synthetic
real-model runs were rejected by automatic review; the owned acceptance and full
suite remain pending. No completed real proposal or new performance improvement
is claimed. The rejection establishes neither its originating process nor an
actual socket attempt/completed transmission. Historical results above are intact.

## Verified 650-test checkpoint — 8 December 2026 (before later edits)

Final acceptance used the existing application entry point and configured models.
Eight real scenarios passed; the owned fixture recorded one authorized validator
request, HTTP evidence, refresh, a later real stop, restart without replay, readable
operator-review status and an unverified report draft. The normal runner's
approved pre-start telemetry opt-out was verified active; automatic review was
not disabled. The full final suite passed 650 distinct tests with zero failures
or skips.

The decoder now expresses existing canonical choices and non-executable
stop/review shapes, while independent Pydantic/canonical/policy checks remain.
No new schema version, capability, permission, model or dependency was added.
[The verified manifest](evaluation/phase15-runtime-verified-2026-12-08.json)
retains failures from earlier prompt/fixture revisions and final measurements.
This is local runtime acceptance, not blinded model accuracy or all-platform
certification; native Linux/macOS and broader effectiveness remain unverified.


## Phase 17.2 operator review and saved-result feedback

The existing context builder now accepts a typed operator-review projection with
no executable choices. Skill questions retain source evidence and reviewed skill
identity; read-only compatibility uses existing registry, preview and policy
contracts. The new investigations/link/reconcile CLI commands cannot dispatch a
validator. An operator links an existing preview before using the separate
authorised workflow. Reconciliation follows its saved request/evidence provenance,
appends a non-authoritative lifecycle interpretation and refreshes inventory.
Equivalent completed/interrupted actions are suppressed in later recommendations.
The original automatic loop has not gained skill-derived execution choices.
See [Phase 17.2 verification](PHASE17_2_INTEGRATION.md); independent review remains 0/12.
