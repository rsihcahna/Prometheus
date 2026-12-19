# Feature status and restrictions register

## Current v2.0 implementation boundaries — 9 December 2026

This top-level status supersedes older dated tables **where source has evolved**.
See [post-Phase 18 source audit](POST_PHASE18_ALIGNMENT_REVIEW_2026-12-09.md)
and the [normative PRD Appendix K](../PRD.md). The earlier table remains historical.

| Capability | Current source versus verification |
| --- | --- |
| Benchmark V2 | **IMPLEMENTED — INDEPENDENT VALIDATION PENDING**. 60 author-draft cases; 1,024/1,024 Windows tests; 0/60 new and 0/12 earlier reviews. Primary matched 22/60 provisional labels, 0/20 positives; real indexed RAG had 0/6 retrieved-chunk citations. No model-efficacy certification. |
| Historical ActionPreview compatibility | Verified for known v1/v2 records and explicit v3. Original hashes and approval provenance are preserved; unknown formats fail closed. |
| Target Intelligence dossier | **PARTIALLY IMPLEMENTED**. Builder, optional persisted file, bounded redacted summaries, identifier-flow/anomaly hints, recon CLI, and planner context exist; authenticated/role/workflow correlation and independent accuracy unverified. |
| Operator-approved Tier 2 probes | **IMPLEMENTED — LIMITED FIXTURE EVIDENCE**. `action synthesize`, custom validator and exact interactive approval boundary exist; enabled only in reviewed profiles (`custom_payload_validation` defaults false). Mock-model/mock-transport tests pass; no broad live success claim. |
| AuthZ differential | **IMPLEMENTED — LIMITED FIXTURE EVIDENCE**. `recon authz-diff`, environment-backed account headers and policy-gated comparisons exist; MockTransport tests and unverified candidates only, no broad multi-user live acceptance. |
| Native Phase 16 tool coverage | **PARTIALLY IMPLEMENTED** per its own current report: all five have inventory/parser support, but only HTTPx completed native owned-loopback execution. Other four live adapters/egress contracts still open. |
| Phase 17.2 operator workflow | **COMPLETE — VERIFIED** for its operator-controlled owned-lab scope (952-test checkpoint), not the original fully autonomous Phase 17 objective. |
| CLI/database/MCP/report modularisation | **PRESENT IN WORKING TREE**. Refactored modules and new command groups exist; final Phase 18 regression verified its frozen source checkpoint, not any subsequent uncommitted changes. |
| GitHub | The operator reports a repository push. Visibility/history and whether current uncommitted work was pushed are **not independently verified**; retain release audit requirements. |

**Next alignment gates:** Phase 19 legacy hash compatibility + independent
benchmark review; Phase 20 target intelligence; Phase 21 Tier 2/AuthZ owned
acceptance; Phase 22 remaining native/MCP contracts; Phase 23 reasoning/RAG
quality; Phase 24 cross-platform/release. See [ROADMAP](../ROADMAP.md).
A completed unit suite does not erase an independently reproduced legacy replay
failure or substitute for human-adjudicated labels.

## Phase 18 evaluation status — 9 December 2026

Benchmark V2 has a separate implemented analysis-only path, strict versioned
contracts, a balanced 60-case author-draft corpus, leakage/identity controls,
existing skill/planner/preflight adapters, optional isolated neutral-reference
RAG and escaped HTML/JSON reports. Independent review remains **0/60**, with
**0/12** for the preserved historical focused package. Local model results and
final regression accounting are in [the Phase 18 report](PHASE18_AI_BENCHMARK_V2.md).
This adds no assessment execution authority and does not complete the original
autonomous Phase 17 objective. Historical status tables below are preserved;
the dated report is authoritative for this benchmark's current evidence.

Verified checkpoint: **BENCHMARK IMPLEMENTED — INDEPENDENT VALIDATION PENDING**.
Windows regression: 1,024/1,024 passed; 87 real local model attempts were
schema-valid. Primary classification matched only 22/60 author labels, with zero
positive-case recall. RAG/index plumbing passed but no accuracy gain was measured
on six cases. A separate retained-ledger replay exposed a current-tree legacy
ActionPreview hash compatibility defect and remains failed/unverified. Passing
pytest results do not erase that supplemental failure. See the linked report.

Updated 5 December 2026. See [stabilization evidence and validation blockers](STABILISATION_REVIEW.md). Status describes evidence, not ambition. **COMPLETE — VERIFIED** means implementation plus recorded functional or relevant automated evidence; **IMPLEMENTED — NOT FULLY VERIFIED** lacks cross-platform or realistic acceptance evidence; **PARTIALLY IMPLEMENTED** is missing a required path; **EXPERIMENTAL** is research-use only; **RESTRICTED** exists but depends on a policy, platform, or external prerequisite; **PLANNED** has no working implementation; **UNSUPPORTED** cannot currently be used. See [phase evidence](../IMPLEMENTATION_PLAN.md) and [release readiness](release-readiness.md). A passed unit test is not proof of target effectiveness.

| Feature and intended behavior | Status and implementation | Verification and limitation | Restriction/prerequisite | Next task and acceptance |
|---|---|---|---|---|
| CLI/install: start on supported OS | **IMPLEMENTED — NOT FULLY VERIFIED.** `cli.py`, `pyproject.toml`, native bundle builder. | Kali/Debian is the primary target. Recorded evidence is currently Windows and Ubuntu WSL Python installs, 402-test suites, and native bundle starts; native Kali/Debian and macOS cells remain unrun. | Python 3.11–3.14 declared; native bundles built per host. | Record a clean Kali install, full suite and Linux bundle start first, then Debian/Ubuntu and secondary macOS smoke. |
| Guided scope and assessment: freeze authorization | **COMPLETE — VERIFIED** for local contracts. `program_setup.py`, `config.py`, `scope.py`, `database.py`. | Profile validation and lifecycle tests; only operator-reviewed written rules authorize a real target. | Exact scope, written source, hashes and active run required. | Improve user guidance without widening permissions; confirm first-use flow on Kali/Debian. |
| Passive recon: bounded collection | **COMPLETE — VERIFIED** on fixtures. `crawler.py`, `network.py`, `storage.py`, `extraction.py`. | Mock/owned local tests; an external demo-site attempt fetched zero pages due connectivity. | Target must be in active scope; budgets, DNS and redirects enforced. | Repeat acceptance on an owned isolated app; require real captured evidence. |
| Passive search/GitHub: external research | **RESTRICTED.** `providers.py` adapters exist. | Offline provider tests; live provider availability depends on credentials/service. | SearXNG disabled by default; GitHub token optional; results are references, not target authorization. | Verify configured provider with redacted provenance and error handling. |
| Ollama inference: structured local analysis | **IMPLEMENTED — NOT FULLY VERIFIED.** `ollama.py`, `analysis.py`, `models.py`. | Real three-case synthetic benchmark: primary valid 3/3; fallback 1/3, comparison 2/3. Answer-bearing comments/identifiers invalidate an independent quality claim; retained as historical smoke results. | Running Ollama and installed role models; timeouts/schema failures remain failures. | Expand independent positive/negative/ambiguous cases and measure model reliability. |
| Markdown vulnerability skillfiles: reusable references | **IMPLEMENTED — EXECUTABLE CONTRACTS.** `skills.py`, `target_skills.py` and cataloged `skills/*.md` (version 0.2.0). | Parsing and automatic target-based selection pass for saved HTML pages and API responses; the operator does not choose a class before the scan. Synthetic checks and the per-skill verification procedure pass. Each file states one bounded test, vulnerable/not-vulnerable/inconclusive observations, evidence to capture, and one registered validator id. All 48 map to `src/prometheus/verification/contracts.py`; 67 `tests/test_verification.py` cases cover registry completeness, planner ceilings, evaluator families and engine safety gating. A probe that lacks an authorized identity, callback, source, owned object or explicit switch returns `BLOCKED` with the missing input, never a guessed verdict. | Only selected, licensed references; no skillfile can override policy. Identity and callback values come from environment variables and are redacted. | Keep each skill's contract name synchronized with the registry; add an evaluator test for any new contract. |
| RAG: cited knowledge retrieval | **IMPLEMENTED — NOT FULLY VERIFIED.** `knowledge.py`, `vector_store.py`, extraction modules. | Local BGE-M3/Qdrant and synthetic evaluation recorded; concurrency and wider source quality unverified. | Ollama embedding tag, optional `.[rag]`, source rights, local index. | Test extraction/citation quality and index integrity on Kali/Debian. |
| Translation: multilingual knowledge | **EXPERIMENTAL.** `translation.py`, evaluation modules. | Google Cloud quality gate failed on held-out corpus; training eligibility blocked. | Provider account, explicit cloud-transfer confirmation and human source/translation review. | Correct errors and pass independent quality gate before training use. |
| Video transcription: subtitle-less media | **RESTRICTED.** `video_transcription.py`. | Optional Whisper path has tests; no general media-quality acceptance. | Optional dependency and source rights; `video` extra currently limited to Python <3.12. | Verify timestamps and language fidelity on licensed fixtures. |
| Autonomous workflow: select and execute candidates | **IMPLEMENTED — NARROW POLICY-SELECTED FLOW.** `autonomous.py`, `workflow.py`, `validators.py`, `assessment_sequence.py`. | Synthetic and owned-loopback fixtures cover policy-derived planning, crawl, candidate, inert-marker XSS, header observation, bounded SQL syntax fixtures and report-draft provenance. The URL-first and sequence workflows select the next supported step automatically after analysis. | Active policy must permit the exact check; current native contracts cover header observation, inert-marker XSS and bounded SQL syntax comparison. SQL differences require review and do not prove impact. No broad coverage is implied. | Add dedicated safe contracts and acceptance evidence for additional vulnerability classes and reviewed MCP tools. |
| Persistent engagement and AI feedback | **COMPLETE — VERIFIED** for Windows owned-runtime acceptance. Existing state/planner/journal/loop/CLI, schema 28. | Eight real-model scenarios and owned console/HTTP/evidence/replan/restart acceptance passed; final current-tree suite: 651 passed, no failures/skips. | Active frozen policy and narrow registered contracts remain mandatory; broad vulnerability discovery is not claimed. | Repeat owned acceptance on native Kali/Debian; wider effectiveness remains unverified. See [Phase 15 evidence](PHASE15_RUNTIME_ACCEPTANCE.md). |
| MCP Gateway: discover, pin and policy-route tools | **COMPLETE — VERIFIED** for gateway contracts. `mcp_gateway.py`. | Offline schema/policy tests and selected loopback integrations. | Disabled parent servers in general profile; exact schema and frozen policy. | Add reviewed tool mappings and owned-fixture acceptance per capability. |
| Caido: inspect traffic and Replay | **RESTRICTED.** HAR import/preview plus selected MCP read and bounded Replay route. | Actual owned-localhost Replay 404→200 with saved evidence; wider tools/public-program use not certified. | Running Caido/OAuth, reviewed adapter and enabled scoped profile; general MCP Replay disabled; app HAR preview enabled (offline). | Verify each additional tool and installed OS separately. |
| HexStrike: selected monitoring | **RESTRICTED.** Reviewed pinned adapter advertised 150; eight loopback monitoring reads verified. | Remaining 142 are inventory only; populated process-list behavior untested. | Separate backend/dependencies, selected tool registration and active policy. | Map side effects/arguments, install prerequisites and test one tool at a time. |
| Evidence/finding lifecycle | **COMPLETE — VERIFIED** for local contracts. `evidence.py`, `findings.py`, SQLite. | Hash/range/transition tests; human confirmation still necessary for verification. | Raw bytes remain local; model claim cannot set verified state. | Add realistic evidence fixtures and peer-review provenance. |
| Reports: draft, check, sign off, local export | **COMPLETE — VERIFIED** for local path. `reports.py`. | Synthetic report checks and local exports; no external submission. | Operator must review and sign off; stale drafts blocked. | Improve readability and format tests without weakening provenance. |
| Assessment backup/restore/deletion | **COMPLETE — VERIFIED** for local fixtures. `release_management.py`. | Integrity tests; no automatic retention or external deletion. | Explicit local command/confirmation for deletion. | Document recovery practice and platform paths. |
| Model fine-tuning/weight export | **PLANNED.** No `train` CLI, Unsloth environment, approved corpus or candidate weights. | No training run. | Per-run operator authorization, dataset rights, unchanged baseline and evaluation gate. | Phase 12 corpus/rights gate, then Phase 13 isolated pilot. |
| General GUI and broad validator/MCP ecosystem | **PARTIALLY IMPLEMENTED.** Standalone HTML workspace prototypes exist; the application remains CLI-based and broad paths are not mapped. | No acceptance evidence for these categories. | Each new execution path needs separate policy and fixture review. | Scope separate proposals with contracts and evidence. |
| Automatic bounty-platform submission | **UNSUPPORTED.** No external submission workflow. | No implementation or acceptance evidence. | External write workflow would need explicit operator authorization. | Design a separate reviewed export/submission proposal if requested. |

## Restriction categories

### A. Technical limitations

macOS and most Python-version cells have not been executed; the recorded Linux evidence is Ubuntu WSL2 x86_64, not native Kali/Debian or every distribution. Kali/Debian is the declared primary target and a native clean-install gate is still required. Optional Caido/HexStrike binaries and backends are not bundled or verified on Linux/macOS. Ollama model loading depends on local RAM/VRAM; an 8 GB GPU is not assumed adequate for Qwen3.5 training. Resolve by running the CI matrix, native Kali/Debian smoke checks and role-specific memory measurements.

### B. Incomplete implementations

The simple URL route defaults to passive collection; it can also run only the explicitly selected, policy-enabled header-observation, inert-marker XSS and bounded SQL syntax contracts after successful analysis. The separate `prometheus verify run` command exercises all 48 registered native contracts with the same scope, policy, budget and audit boundary. Neither path can find or verify every skillfile category automatically; a probe that lacks its authorized input fails closed. MCP capability inventory is much larger than mapped, tested tools. No general provider/validator plugin loader, GUI, fine-tuning pipeline or report submission exists. Each new path needs an explicit contract, local fixture, policy map and evidence acceptance.

### C. Assessment policy restrictions

The product requires exact written scope, frozen hashes, permitted activity/tool/method, DNS and redirect checks, budgets, and stop conditions. The general MCP profile disables both parent servers and active Replay. An operator can activate only the operations actually allowed by a reviewed program. A discovered executable, skillfile, or model suggestion grants no target authorization. These are execution boundaries, not installation bans.

Tool execution uses operator-installed host tools only. Native `executable` accepts an explicit path or a bare `PATH` name; MCP launch uses the configured operator command/path, with no repository-managed fallback in shipped profiles. A found binary still needs its reviewed SHA-256 pin, exact allowlist or schema/version pin, activity class, scoped target and evidence path. See [installed system tools](POLICY_AS_ENABLER.md#installed-system-tools-are-the-default).

Policy **enables** intended operation; it does not stand in for missing implementation. Every capability the PRD claims must have a deterministic, contract-backed path that runs without per-action approval once the frozen policy permits it. A capability that is unavailable because its switch is off in a synthetic sample, or because a validator/action contract is not yet mapped, is recorded as a capability gap and owned by a phase, never described as "blocked by policy". See [policy as enabler](POLICY_AS_ENABLER.md). Only genuine authorization boundaries still require explicit operator confirmation: Tier 2 LLM-synthesized custom payloads, policy exceptions/ambiguous authorization, and non-routine destructive classes.

### D. External service restrictions

Ollama, Google Cloud Translation, GitHub search, SearXNG, Caido OAuth/backend, and HexStrike backend have independent availability and account requirements. Provider authentication and data-transfer consent are separate from application capability. The project cannot bypass a third party's access control.

### E. Experimental functionality

Translation evaluation has a failed quality gate. Video transcription and broad skill catalog quality have limited fixtures. Treat outputs as review material; preserve original sources and timestamps.

### F. Planned functionality

Phase 13 model candidates, broad Caido/HexStrike tool execution, more validators, a GUI, and external report submission are future tracks. [ROADMAP.md](../ROADMAP.md) gives acceptance tasks. A zero-finding run or failed model call never proves a target safe.


## Stabilization checkpoint — 5 December 2026

Confirmed corrections cover ISO date/phone classification, SQLi-only dispatch,
explicit custom evidence roots, and bounded RAG model residency. The finding
review handler already had the required evidence import and delegated CLI;
subprocess checks use a temporary database. Historical benchmark fixtures/results
are preserved; [BENCHMARK_V2_SPEC.md](BENCHMARK_V2_SPEC.md) defines a blinded successor.
The isolated owned-loopback acceptance fixture passes. Full-suite validation is
blocked by automatic review of an unattributed telemetry attempt, so this
stabilization milestone is **not complete**. Exact executed tests, intermediate
failures and final limitations are in [STABILISATION_REVIEW.md](STABILISATION_REVIEW.md).


## Engagement integration checkpoint — 5 December 2026

New CLI: `assessment investigate`, `assessment state`, and explicit paused
`assessment recover-planning`. Existing run/sequence accept `--ai-planner` and
retain their default paths. The state reuses the run lifecycle and finding/
evidence ledgers. Model output cannot verify a vulnerability, invent a tool or
change arguments/permissions. Manual-only skill references still cannot
authorize a tool. A later change lets analysis guidance use those skillfiles
when recorded page facts justify them; selection is never execution.

The real acceptance attempt retained only activation, three localhost recon
requests, one input hypothesis and one planned cycle; there was no completed
model proposal or validation before automatic review stopped execution. This
milestone is **not complete**, and does not resolve the separate stabilization
full-suite blocker. [The detailed record](ENGAGEMENT_STATE_AND_AI_PLANNER.md)
separates verified contracts, implementation, blocked acceptance and future work.

Final completed checks: 126 distinct tests passed (50 engagement, 19 database,
57 existing CLI/URL-scope/knowledge). Compilation and whitespace checks passed.
The full 630-test suite has not completed after integration; 504 tests remain
unverified in completed runs. Source-analysis negatives and model failures are
visible as unverified observations, never a safe-target or verified-finding claim.


## Phase 15 runtime checkpoint — 8 December 2026

**COMPLETE — VERIFIED** for the updated Windows runtime tree. The complete final
suite passed all 651 tests in 275.38 s, with zero failures, skips, unexecuted or
blocked cases. All 202 runtime inputs matched the retained passing real-model
and owned-console acceptance before and after execution. The eight genuine
Ollama scenarios, policy-controlled validator/evidence/replan, restart recovery
and local unverified report draft remain applicable to this tree.

The normal Windows runner is working. No telemetry, firewall, sandbox protection,
assessment permission, model, dependency or application code was changed during
this final regression resume. Earlier incomplete/failed evaluations and all
source/skill edits were preserved. Linux/macOS and wider effectiveness remain
unverified. See [the runtime report](PHASE15_RUNTIME_ACCEPTANCE.md) and
[final manifest](evaluation/phase15-final-regression-2026-12-08.json).

## Phase 16 native reconnaissance — 8 December 2026

**PARTIALLY IMPLEMENTED.** Five optional metadata/parser adapters, SHA-256-aware
local discovery, bounded process capture and explicit offline imports integrate
with existing evidence, inventory and planner readiness. None of the selected
upstream tools was resolved in reviewed locations; versions/dependencies and
real-native operation remain unverified. The Python HTTPX console launcher is
not ProjectDiscovery HTTPx. All native execution availability remains false.

No policy switch, permission default, frozen hash field or schema-28 migration
was changed by the Phase 16 native patches; separately arriving verification/
policy/configuration changes were preserved and are not attributed to this phase.
Exact native permission mappings, enforceable outbound controls, inherited
configuration isolation, process-tree management and real native+AI owned
acceptance are **Class B/C gaps owned by Phase 16**, not completed functionality.
83 focused tests passed. The final combined-tree suite collected/executed/passed
769 tests with zero failures/errors/skips/blocked cases in 300.55 s; all 651
historical test identities remain present. See the
[integration report](PHASE16_NATIVE_TOOL_INTEGRATION.md). No native functional
or Linux/macOS execution claim follows from synthetic parser tests.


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
executor was used. After explicit approval, all five pinned tools were provisioned separately and passed Windows version/help checks; no image was pulled. Real native/Ollama acceptance remains blocked by normally authorized Docker access, and the Python base image is still pending. The existing owned-console harness now supports an explicit
native test-host manifest; image preparation never pulls or installs inputs
automatically. Current evidence is in [PHASE16_NATIVE_TOOL_INTEGRATION.md](PHASE16_NATIVE_TOOL_INTEGRATION.md).

Final completion-attempt regression: **791 collected/executed/passed**, zero
failures/errors/skips/blocked/unexecuted pytest cases, 297.31 s. Fresh collection
matched all XML identities; 197 runtime inputs stayed unchanged and all prior
769 identities remain present. The overall phase is still **PARTIALLY IMPLEMENTED**:
real Docker/native/Ollama acceptance was not completed because the working environment lacked normally authorized Docker access (an environment/approval gap, not a product-policy prohibition), the base image remains pending, and other runtime mappings remain open. Five approved tool inputs are now local and version/help verified. See
[the completion manifest](evaluation/phase16-execution-completion-2026-12-08.json) and
[the concrete provisioning request](PHASE16_PROVISIONING_REQUEST.md).


## Phase 16 approved-input verification checkpoint

**PARTIALLY IMPLEMENTED.** All five approved tools are provisioned separately:
Subfinder 2.17.0, DNSx 1.3.1, ProjectDiscovery HTTPx 1.9.0, Katana 1.8.0 and
WAFW00F 2.4.2. Official hashes/licenses and Windows version/help checks passed.
WAFW00F uses a separate locked environment. Discovery of that environment and
version/help profile/secret isolation were corrected with regressions. No
production native integration was enabled or existing permission broadened.

The complete current tree passed **813 collected/executed/passed**, zero
failures/errors/skips/blocked or unexecuted pytest cases, 166.01 s. Fresh
collection matches XML; all previous 791 identities remain and 215 inputs stayed
stable. Compilation, core dependency consistency and diff checks passed.

After the operator confirmed reconnection, the normal Docker version query
still returned named-pipe permission denied. No alternate executor or settings
change was attempted. The approved Python base image is not pulled; genuine
container/native/Ollama acceptance and the other four live runtime mappings
remain open. Tool metadata verification is not target execution. See
[the current report](PHASE16_NATIVE_TOOL_INTEGRATION.md) and [verification receipt](evaluation/phase16-provisioning-verification-2026-12-08.json).


## Phase 16 system executable correction (9 December 2026)

Use tools already installed on the host. Resolution is explicit operator path or
system PATH (including Kali's httpx-toolkit); no repository-managed binary
fallback is shipped. Missing tools receive platform-aware installation advice.
`prometheus native install TOOL` shows instructions and offers an operator
recheck; no package manager or sudo is executed. Every upstream tool need not
work on Windows. Docker remains optional.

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

**PARTIALLY IMPLEMENTED at that checkpoint.** The current operator-controlled Phase 17.2 work is recorded below. Earlier appended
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
| Regression | PHASE 17.1 HISTORICAL REGRESSION: 900 passed in 321.12s (0:05:21); 900 collected and distinct executed, zero failures/errors/skips/blocked or unexecuted pytest cases; 241 inputs stable. | Independent verification categories are not summed into pytest counts |

Improving all 48 skills, a durable scheduler, the entire Benchmark V2 and Windows
ports of every optional tool are not Phase 17.1 exit requirements. No manual-only
restriction, assessment permission, model assignment or license was changed.
The unresolved planner/feedback work is missing implementation, not merely a
model-review interruption or a project authorization prohibition.

Checkpoint detail: [Phase 17.1 report](PHASE17_INTEGRATION_COMPLETION.md). Checkpoint receipt: [verification receipt](evaluation/phase17_1-verification-2026-12-09.json).
Historical checkpoints: [exact archived documents](archive/history/phase17-checkpoints-before-17_1-2026-12-09/INDEX.md).


## Phase 17.2 operator-controlled integration — 9 December 2026

**COMPLETE — VERIFIED** for the operator-controlled Phase 17.2 scope. Eligible skill hypotheses enter an explicit
non-executable mode of the existing planner context. Compatibility uses existing
contracts, runtime previews, frozen policy, scope, lifecycle and budgets. Explicit
operator links allow saved workflow/evidence results to update hypothesis history
and subsequent recommendations without initiating validation. Manual-only flags,
original execution checks, schema 28, model roles and user profiles are preserved.

The owned deterministic and genuine Qwen review → operator-approved header observation → evidence reconciliation → stop demonstrations passed. Final Windows regression: **952 collected, 952 distinct executed, 952 passed**, zero failures/errors/skips/blocked or unexecuted cases, 360.25 seconds. All 900 baseline identities remain; 52 cases were added; 261 recorded inputs remained stable. Independent review: **0/12 completed**.
The original fully autonomous Phase 17/17.1 requirement remains separate and incomplete.

Details and verification: [Phase 17.2 integration report](PHASE17_2_INTEGRATION.md).
