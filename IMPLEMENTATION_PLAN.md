# Implementation Plan

**Product:** Local-First Bug Bounty Reconnaissance & Vulnerability Analysis Agent\
**Source of truth:** `PRD.md`\
**Execution rule:** one phase at a time; stop at each exit gate.

## Automatic catalog analysis and setup simplification - 16 December 2026

**MAINTENANCE FIX - NOT A PHASE EXIT GATE.** Remove the guided activity picker
and `--authorized-check` from recon and engagement create/edit. All 48 local
skillfiles have advisory mappings, and saved HTML, API and JavaScript facts queue
only the top three matching skills sequentially, bounded to two chunks and six jobs per artifact.
Existing artifact limits and the explicit `analysis run --skill` override remain.
New guided profiles permit collection and local analysis; existing reviewed
profiles retain their exact testing permissions. This does not add autonomous
dispatch of all verification contracts or expand scope or authority.

Detailed operator verification and evidence paths remain in the private local
depth-completion tracker; this public milestone plan summarizes current work
without exposing machine-local paths. The historical 14 December checkpoint
below describes the previous narrower catalog and JavaScript behavior.

## Automatic skillfile selection — 14 December 2026

**MAINTENANCE FIX — NOT A PHASE EXIT GATE.** The operator had to choose a
vulnerability class before analysis, and only three of the 48 skillfiles
selected automatically. Analysis now derives bounded facts from each saved page
and chooses the applicable skillfiles itself. No scope, policy, budget,
evidence or approval boundary was changed.

- [x] **Selection needs no upfront class.** `src/prometheus/target_skills.py`
  derives URL, media-type and body facts and ranks at most three skillfiles.
  Structured `intelligence` metadata is used when present; a reviewed trigger
  catalogue covers the skillfiles without that metadata.
- [x] **The analysis path uses the selection.** `AnalysisEngine.analyze_source`
  uses the automatic selection for HTML pages and API responses when no
  explicit `--skill` is given. Saved JavaScript keeps the deterministic-signal
  route. At most two chunks and six jobs are used for one automatic selection.
- [x] **The operator sees the choice.** `analysis run` prints the selected
  skillfile IDs, and each analysis record keeps its skill ID, version and hash.
- [x] **The override remains.** An explicit `--skill` still selects exactly one
  skillfile. Selection grants no execution authority and creates no finding.

Files: `src/prometheus/target_skills.py`, `src/prometheus/analysis.py`,
`src/prometheus/recon_cli.py`, `tests/test_target_skills.py`,
`tests/test_analysis.py`, `PRD.md`, `docs/ARCHITECTURE.md`,
`docs/ASSESSMENT_WORKFLOW.md`, `docs/web-skill-catalog.md`,
`docs/FEATURE_STATUS.md`.

Verification commands and actual outcomes:

- `.venv/Scripts/python.exe -m pytest tests/test_target_skills.py tests/test_analysis.py tests/test_skills.py -q`:
  **27 passed**.

Not run: a live target, an owned-lab acceptance run, or the full suite for this
change.

Known limits: the trigger catalogue is project-authored and does not certify
applicability. Skillfiles without `intelligence` metadata are selected from that
catalogue, not from per-skill evidence rules. Saved JavaScript still uses only
the seven deterministic indicator rules.

## Attack planning review — 14 December 2026 (fourth pass)

**MAINTENANCE FIX — NOT A PHASE EXIT GATE.** The attack plan was split into
ten steps and each step was checked against its own claim. No target, policy,
scope or evidence boundary was widened. A plan that could not reach its own
parameter is now blocked instead of sending a request that cannot reproduce.

| Step | State | Defect found |
| --- | --- | --- |
| 1. Freeze scope and program rules | Strong | `RunScopeSnapshot` checks the scope hash and the rules source. |
| 2. Seed candidates from saved evidence | Weak | Only host, path and parameter names were kept; the observed scheme and port were lost. |
| 3. Select the validator contract | Strong | Three fixed contracts; other types are blocked as unsupported. |
| 4. Build the exact target and method | Weak | Scheme and port were guessed; the SQLi plan ignored the observed method; XSS sent GET to a POST surface. |
| 5. Policy preflight | Weak | SQLi allowed HEAD but the validator permits GET and POST only. |
| 6. Build choices and dedupe | Strong | Fingerprints and source-evidence checks are in place. |
| 7. Budget filter | Strong | Per-run, per-capability and tool-call limits are checked. |
| 8. Validate the model proposal | Strong | Exact choice, capability, arguments and reference subset are required. |
| 9. Dispatch with re-check | Strong | Finding hash, plan equality, policy and cancellation are re-checked. |
| 10. Record and replan | Weak | The context trim dropped target intelligence from the planner prompt. |

Fixes:

- [x] **The plan guessed the origin.** `FindingAsset` now records the observed
  `scheme` and `port`. `AssessmentPlanner._target_url` uses them while they are
  permitted by the frozen scope; an observed scheme or port outside scope now
  blocks the plan instead of silently switching origin.
- [x] **The SQLi plan ignored the observed method.** A finding with
  `asset.method = "POST"` now gets a POST form probe, not a GET query probe.
  An observed PUT, PATCH, DELETE or OPTIONS blocks with an exact reason.
- [x] **The XSS plan sent GET to a POST surface.** The inert-marker contract is
  GET-only, so a non-GET observed method now blocks. A GET that cannot reach the
  parameter is not evidence.
- [x] **The SQLi policy method ceiling was wider than the validator.** Policy now
  permits GET and POST only, matching `SQLSyntaxProbeValidator`.
- [x] **The context trim dropped `target_intelligence`.** Choices are still
  removed to fit the input budget, and the dossier now survives every rebuild.

Files: `src/prometheus/findings.py`, `src/prometheus/sqli.py`,
`src/prometheus/analysis.py`, `src/prometheus/authz_diff.py`,
`src/prometheus/payload_synthesis.py`, `src/prometheus/autonomous_planner.py`,
`src/prometheus/policy.py`, `src/prometheus/engagement_ops/loop.py`,
`tests/test_workflow.py`, `tests/test_engagement_planner.py`,
`docs/ARCHITECTURE.md`. Three tests were added.

Verification commands and actual outcomes:

- `.venv/Scripts/python.exe -m pytest tests/test_workflow.py tests/test_engagement_planner.py tests/test_engagement_loop.py tests/test_findings.py -q`:
  **84 passed**.
- `.venv/Scripts/python.exe -m pytest tests/test_workflow.py -q -k "observed_method or observed_scheme"`:
  **2 passed**.
- `.venv/Scripts/python.exe -m pytest tests/test_reports.py tests/test_action_serialization.py tests/test_legacy_reconciliation.py tests/test_verification.py tests/test_callback.py -q`:
  **246 passed, 2 failed**. Both failures are the pre-existing legacy
  skill-provenance failures (`stale or unreviewed skill provenance`), not this
  change.
- `.venv/Scripts/python.exe -m ruff check` on every changed file: clean.
- `git diff --check`: clean.

Not run: any live target request, owned-lab acceptance, or a full-suite run for
this pass.

Remaining weaknesses, not fixed:

- The MCP monitoring choice cites the oldest observation (`view.observations[:1]`),
  not the newest.
- `FindingAsset.host` with a port, an uppercase host, or an IPv6 literal is
  rejected by `_target_url`.
- Only the header, XSS and SQLi contracts are planned; other finding types stay
  unsupported.

## Native verification verdict repair — 14 December 2026 (third pass)

**MAINTENANCE FIX — NOT A PHASE EXIT GATE.** No target, policy, scope or
evidence boundary was widened. These probes or evaluators could not support
their own verdict:

- [x] **The cache-key verdict was inverted.** A different body for a changed
  component means the cache keeps a separate entry, not that the component is
  unkeyed. The variant request also sent `Cache-Control: no-cache`, which asks
  the cache to revalidate and prevents a reused entry. The variant now has no
  such header, and `vulnerable` needs a cache HIT whose body matches the
  baseline. A separate entry gives `not_vulnerable`; a variant that was not
  served from cache gives `inconclusive`.
- [x] **API inventory counted a soft-404 shell as a live route.** The plan now
  sends one random-path baseline. A route whose body matches that baseline is
  not evidence. No undocumented route gives `inconclusive`, not a vacuous
  `not_vulnerable`.
- [x] **CSRF counted a 200 error page as success.** A page that names CSRF,
  XSRF or anti-forgery and also carries a refusal word now gives
  `not_vulnerable`.
- [x] **Mass assignment counted a 5xx as a rejection.** Only 401/403/400/409/422
  now mean the field was rejected; another failure gives `inconclusive`.
- [x] **GraphQL counted a null viewer as sensitive data.** The response now
  needs a non-empty `email` or `role` value.
- [x] **The WebSocket handshake key was invalid.** RFC 6455 needs a base64
  16-byte nonce; a compliant server rejected the handshake before it checked
  the origin. The planner now sends a valid key.
- [x] **A protocol-relative redirect was described as an in-scope path.** The
  verdict is unchanged when the host is not the supplied destination, but the
  rationale now says so.

Files: `src/prometheus/verification/evaluators.py`,
`src/prometheus/verification/planner.py`, `tests/test_verification.py`,
`docs/ARCHITECTURE.md`. Eight evaluator cases and one planner case were added;
two cache cases were replaced because they asserted the inverted logic.

Verification commands and actual outcomes:

- `.venv/Scripts/python.exe -m pytest tests/test_verification.py tests/test_callback.py -q`:
  **207 passed**.
- `.venv/Scripts/python.exe -m ruff check src/prometheus/verification/ tests/test_verification.py`:
  clean.
- `.venv/Scripts/python.exe -m mypy src/prometheus/verification`: **2 errors**,
  both pre-existing on unchanged lines (`evaluators.py:241` status comparison,
  `cli.py:64` join argument). mypy is not a passing gate in this tree.
- `git diff --check`: clean.

Not run: any live target request, owned-lab acceptance, or a full-suite run for
this third pass. The earlier full-suite baseline and its eight unrelated
failures are recorded below.

## Native verification false-positive repair — 14 December 2026 (second pass)

**MAINTENANCE FIX — NOT A PHASE EXIT GATE.** No target, policy, scope or
evidence boundary was widened. These evaluators could claim a result that the
observation did not show:

- [x] **IDOR accepted a soft-404 page as the victim object.** The reverse
  cross-account branch treated any 2xx as access, and the forward branch treated
  any body different from the caller's own object as the victim's object. Both
  directions now require the cross-request body to match the victim-owner body.
- [x] **Path traversal counted its own reflected input as file content.** If the
  path-like probe value appears in the response, the fixture marker came from
  reflection. This now gives `inconclusive`, not `vulnerable`. Absence also needs
  a completed probe, not only a completed baseline.
- [x] **Cache deception counted parameter reflection as a cache-key gap.** A body
  difference caused by the reflected `cache_probe` value now gives
  `inconclusive`.
- [x] **Error disclosure matched a normal page.** A 200 page that links to
  `/app/main.js` was reported as leaked internals. A filesystem path now needs an
  error status or an exception/framework marker; a traceback in a 200 response
  still counts.
- [x] **A generic password-reset 200 page was reported as token acceptance.** A
  success page now needs password-acceptance copy; a generic "if the token is
  valid" page gives `inconclusive`.
- [x] **Missing or failed observations produced `not_vulnerable`.** CORS,
  host-header and path-traversal absence now requires at least one completed
  response.
- [x] **Empty GraphQL `data` was reported as sensitive.** The field check now
  needs at least one named member inside `data`.
- [x] **The race probe was sent one request at a time.** The engine promised
  "two concurrent requests" but appended them in a serial loop, so the verdict
  described replay, not concurrency. The race pair is now dispatched with two
  worker threads; the client keeps its rate limit, budget and locks.
- [x] **A plan identity was not read from the caller's context.** Dispatch
  re-read credentials from the environment and dropped a context identity whose
  environment entry was unset. It now uses the identities the caller resolved.

Files: `src/prometheus/verification/evaluators.py`,
`src/prometheus/verification/engine.py`, `tests/test_verification.py`,
`docs/ARCHITECTURE.md`. Eight new evaluator cases, four absence cases and one
engine concurrency case were added.

Verification commands and actual outcomes:

- `.venv/Scripts/python.exe -m pytest tests/test_verification.py tests/test_callback.py -q`:
  **199 passed**.
- `.venv/Scripts/python.exe -m ruff check src/prometheus/verification/ tests/test_verification.py`:
  clean.
- `git diff --check`: clean.

Not run: any live target request, owned-lab acceptance, or a full-suite run for
this second pass. The earlier full-suite baseline and its eight unrelated
failures are recorded in the section below.

## Native verification signal repair — 14 December 2026

**MAINTENANCE FIX — NOT A PHASE EXIT GATE.** No next phase started and no
target, policy or evidence boundary was widened. Three defects in the existing
native verification path made two skills weaker than their own contracts:

- [x] **Reflected XSS could not reach `vulnerable`.** The default plan sent one
  inert text marker, and the evaluator returned `inconclusive` for an inert
  reflection, so only `allow_active_xss_poc` could produce a verdict. The plan
  now also sends one harmless custom-element markup value
  (`<prometheus-inert>...</prometheus-inert>`). Raw angle brackets in an HTML
  response give `vulnerable` at medium confidence; an encoded response gives
  `not_vulnerable` at high confidence; a non-HTML response stays `inconclusive`.
  No script, event handler or `javascript:` value is sent.
- [x] **SQL injection was error-based only.** Added a non-destructive true/false
  condition pair to the existing baseline, control and quote requests. The
  evaluator claims `vulnerable` at medium confidence only when the true-condition
  response matches the baseline and the false-condition response does not, so an
  inverted or one-sided difference is not reported. Timing-based blind injection
  remains unimplemented and is stated as a limit.
- [x] **Absence of a marker was reported as `not_vulnerable`.** A value that was
  not reflected now returns `inconclusive`, because stored, DOM-based and
  deferred reflection cannot be excluded from one response.
- [x] Added safety regression tests: the default XSS plan contains no
  `<script`, `javascript:`, `alert(` or `on...=` value, and the full engine run
  of that plan passes the real scope and policy checks before it reaches a
  client (covered with a fake client, so no target request is made).

Files: `src/prometheus/verification/planner.py`,
`src/prometheus/verification/evaluators.py`, `tests/test_verification.py`,
`docs/ARCHITECTURE.md`. Seven evaluator and planner cases were added; one
incorrect existing case that asserted `not_vulnerable` for an unencoded marker
was replaced by the encoded-markup, raw-markup, absent-marker and non-HTML cases.

`skills/xss.md` and `skills/sql-injection.md` were **not** changed. The stored
hypothesis check in `investigation.py` compares each skill's SHA-256 and version
with the saved record, and `tests/fixtures/phase17_2_owned_legacy.sqlite3.gz`
pins those bytes, so editing skill markdown invalidates an owned golden record.
The new procedure is documented in `docs/ARCHITECTURE.md`; a skill-text update
needs a separately approved owned-fixture refresh.

Verification commands and actual outcomes:

- `.venv/Scripts/python.exe -m pytest tests/test_verification.py tests/test_skill_review_runtime.py tests/test_skills.py tests/test_legacy_reconciliation.py -q`:
  **143 passed, 2 failed**; both failures are the pre-existing
  `test_legacy_reconciliation` provenance drift described below.
- `.venv/Scripts/python.exe -m pytest -q`: **1,583 passed, 8 failed in 505.66 s**.
  The 8 failures are unrelated to this change: 2 in
  `tests/test_legacy_reconciliation.py` (skill-provenance drift; the same 2 fail
  when the changed source files are reverted to `HEAD`), 2 in
  `tests/test_report_integrity.py` (Windows `WinError 1314` symlink privilege),
  and 4 in `tests/test_cli.py` (child-process `result.stdout` is `None` after a
  cp1252 decode failure; `python -m prometheus --help` itself exits 0).
- `.venv/Scripts/python.exe -m ruff check src/prometheus/verification tests/test_verification.py`:
  clean.
- `git diff --check`: clean.
- mypy is not a passing gate in this tree: 232 errors in 45 files. Both errors in
  `verification/` are on unchanged lines (`evaluators.py` status comparison,
  `cli.py` join argument).

Not run: any live target request, owned-lab acceptance, Kali/Debian native run,
and the `validators.py` action-preview XSS path, which still rejects markup and
therefore remains narrower than `prometheus verify`. Reconciling those two paths
is a listed follow-up, not a claim of completion.

## Current planning authority — after Phase 18 (9 December 2026)

The latest benchmark engineering checkpoint is **IMPLEMENTED — INDEPENDENT
VALIDATION PENDING**: 1,024 Windows regression tests passed, 87 local model
attempts completed across 60 synthetic cases, and **0/60** new plus **0/12**
historical cases have independent label review. Qwen primary matched 22/60
draft outcomes and identified none of the 20 positive draft examples.
This result is an assessment-quality concern, not a reason to automatically
switch models, train on exposed holdout data or widen testing permissions.

The current code also contains **partially implemented PRD v2.0 Appendix K**
features: `TargetIntelligenceBuilder`, `action synthesize` (operator-confirmed
Tier 2 custom probes) and `recon authz-diff` (configured-identity GET comparison).
These paths have source/mock-fixture evidence; do not equate command registration
with independent real-model/owned-target acceptance. Phase 16's own current report
states partially implemented: only HTTPx has a verified live native execution.
Historical phase gates below remain recorded as of their original dates.

**Confirmed P0 compatibility defect:** an old saved `ActionPreview` no longer
reconciles because new null body fields change the recomputed action hash.
The existing rejection correctly fails closed. Repair under a separately versioned
golden-record contract without altering stored hashes or weakening operator approval.

**Future phase sequence:** 19 integrity and benchmark human review;
20 target-intelligence fidelity; 21 owned Tier 2/AuthZ acceptance; 22 remaining
native/MCP execution mappings; 23 benchmark-informed reasoning/retrieval
improvement; 24 cross-platform and public-release validation.
See [current roadmap](ROADMAP.md) and
[post-18 source audit](docs/POST_PHASE18_ALIGNMENT_REVIEW_2026-12-09.md).
Do not automatically begin any phase. Historical Phase 12/13 training plans are
separate opt-in work with unchanged data-rights and evaluation gates.

### Source-only delivery cleanup (10 December 2026)

Removed ignored local tool distributions and generated build outputs so the
application checkout contains source/configuration rather than workstation
toolchains. Shipped MCP profiles now require operator-installed launchers;
HexStrike has no guessed command and uses `PROMETHEUS_HEXSTRIKE_MCP_COMMAND`.
Native tools resolve only from the OS `PATH` or an explicit operator path.
Preserved `.venv`, `state/`, backups, evidence, and tracked/uncommitted source
changes. This is preparatory Phase 24 work, not Kali acceptance or a phase exit
gate. Removed paths: `tools/vendor/`, `tools/native/`, `.codex-tmp-go1274/`,
`build/`, and `dist/`. Preserved `.venv/` and `state/`; no backup directory
existed at the workspace root. After cleanup the checkout measures approximately
2.00 GiB, chiefly the preserved state (about 1.38 GiB), virtual environment
(about 0.30 GiB), and `.git` (about 0.22 GiB).

Validation evidence:

- `.venv\Scripts\python.exe -m pytest tests\test_mcp_gateway.py tests\test_platform_runtime.py tests\test_native_tools.py tests\test_phase_qa.py -q` — **163 passed**.
- `.venv\Scripts\python.exe -m compileall -q src tests tools\qa\hexstrike_backend_loopback.py` — passed.
- `.venv\Scripts\python.exe -m pip check` — passed; no broken requirements.
- `git diff --check` — passed; Git printed only standard LF-to-CRLF notices.
- Confirmed all five removal targets are absent and `.venv/` and `state/` remain.

Not run: full test suite, Ruff/mypy/pyright (not configured), native Kali/Debian
acceptance, and live Caido/HexStrike integration. No launcher name was assumed;
HexStrike remains unconfigured until the operator supplies
`PROMETHEUS_HEXSTRIKE_MCP_COMMAND`. This cleanup does not complete Phase 24.

> **Navigation (non-normative).** [Current planning authority](#current-planning-authority--after-phase-18-9-december-2026) ·
> [Phase status](#phase-status) · Phases [0](#phase-0--repository-and-environment-foundation-6-h)–[24] ·
> [Follow-ups after Phase 11](#follow-ups-after-phase-11-outside-the-supervised-release-candidate-gate) ·
> [Training Phases 12–13](#phase-12--optional-unsloth-loraqlora-behavior-fine-tuning-post-v1-estimate-tbd) ·
> [Current status log](#current-status-log) · Consolidation sections at the end of this file.
>
> **Current state (10 December 2026):** the latest full offline regression is
> **1,186 passed** on Windows; Kali/Debian native acceptance is still pending.
> Phase 18 benchmark engineering is complete with independent label review
> outstanding, and its 60-case corpus is marked exposed for tuning. Recent
> consolidation added saved target engagements, a narrow-call analysis pipeline,
> repo-wide Ruff/mypy gates and host-first tool resolution.

## Phase 5 maintenance: review without internal IDs (4 December 2026)

- [x] Replace required IDs in finding/evidence review commands with latest-assessment
  defaults and numbered choices in a dedicated CLI module; preserve evidence and
  human-verification contracts. No new dependencies or target requests.
- [x] Verify that invalid/ambiguous selections, unrelated evidence, cancellation,
  and a latest assessment with no findings cannot verify the wrong record.
- [x] Update help/README and record executed checks. Stop after this correction;
  broader CLI, database, and MCP restructuring is outside this task.

Test-first evidence: `.venv\Scripts\python.exe -m pytest tests/test_finding_review_cli.py -q`
failed all 14 original new cases against the former required-ID
interface before implementation. Primary risks are selection drift and incorrect
evidence association; selection resolves against one captured assessment and
verification remains restricted to the selected finding's linked test evidence.

Implementation: `finding_review_cli.py` registers the five review commands, uses
numbered choices, prints target/time context, and prompts for operator/rationale
when omitted. IDs remain in persisted audit records. A new failure-path regression
exposed the former multi-transaction verification write; the operator note, claim
update, and verified transition now commit or roll back together. The final ledger
transaction checks the exact reviewed finding to block stale confirmation. No new
dependencies, target permissions, model calls, or broader refactoring were added.

Verification commands and actual outcomes:

- `.venv\Scripts\python.exe -m pytest tests/test_finding_review_cli.py tests/test_cli_help.py -q`:
  17 passed before the additional rollback and selection cases were added.
- `.venv\Scripts\python.exe -m pytest tests/test_finding_review_cli.py tests/test_findings.py tests/test_evidence.py tests/test_cli_help.py tests/test_cli.py tests/test_reports.py tests/test_workflow.py -q`:
  102 passed, one older evidence CLI test failed because it still required IDs;
  that test was updated to assert numbered selection and preserved source ranges.
- `.venv\Scripts\python.exe -m pytest -q`: **506 passed, 1 failed in 180.19s**.
  All 19 new review cases passed in that run. The remaining failure is
  `tests/test_phase_qa.py::test_owned_loopback_end_to_end_fixture`: the pinned
  transport's connection to the owned `127.0.0.1` fixture was blocked by Windows
  socket permissions (`WinError 10013`). No bypass or permission change was made.
- `.venv\Scripts\python.exe -m compileall -q src tests`: passed.
- `.venv\Scripts\python.exe -m pip check`: passed, no broken requirements.
- `.venv\Scripts\prometheus.exe finding verify --help`: passed; no required IDs,
  operator/rationale flags are optional prompts, and the example is the plain command.
- `git diff --check`: passed. `git diff --cached --name-only` returned no staged files.
- Ruff/mypy/pyright checks were not run because none is configured. No live target,
  provider, model, or MCP interaction was attempted; only the owned loopback fixture
  attempted a socket request. The broader localhost acceptance remains blocked in
  this execution environment. Other advanced CLI groups retain their interfaces.

Maintenance scope is complete; no next implementation phase was started.

## Phase status

### Workspace interface prototype review (5 December 2026)

Verified-report detail requested and delivered (5 December 2026): verified fixture
findings now open a structured report containing the exact payload and sanitized
HTTP request, application component, full request/rendered URLs, method, input
field, controlled-account prerequisites, reproduction steps, expected/observed
results, demonstrated impact, proposed P1-P5 priority with rationale/key, linked
synthetic evidence/reviewer notes, and mitigation/retest steps. The report downloads
as local Markdown; no external submission exists. Priority is proposed against the
program's rubric, separately from verification. Payloads are escaped as code text.
Candidates cannot obtain a verified report. The synthetic example was changed from
a missing-header fixture to non-script order-note HTML injection to demonstrate an
actual payload field without claiming script execution or live-target evidence.

Validation: `node tmp/prototype-runtime-check.cjs` passed **51 checks**, including
report fields, hostile-payload escaping, candidate export rejection, exact Markdown
download bytes, report persistence through mode changes/reload/export, and the
existing theme/tree checks. All 300 palette contrast pairs still pass (minimum
4.90:1). Python HTMLParser checks passed unique IDs, no external assets, no nested
buttons, preserved number centering, and local-only Markdown download. Browser
layout verification remains unavailable as previously recorded. `git diff --check`
passed. The saved standalone item is revision 4; the matching conversation preview
is `prometheus-workspace-reports.html`. This is prototype-only; the assessment
engine and production report contracts were not modified.

Next prototype correction requested by the operator: make entire entry headers
expand/collapse, distinguish equal short labels with visible full-domain metadata,
remove the two sidebar view options, and retain only the colored project selector.
Add orange, yellow, green, blue, violet, purple, pink, white, brown, and beige
appearance choices with an animated accessible day/night switch at the top right.
Persist appearance in browser state and exported HTML. This remains offline mockup
work; no asset schema, scanner, target permission, or dependency change is included.

Delivered: each entry header is one native toggle button (number, label, metadata,
and plus/minus indicator), so selection-only name clicks no longer look like failed
expansion. Closed entries hide their indicator tables and children. Equal short
labels retain a visible `example.com`/`example.org` domain tag. Click listeners are
replaced on script reinitialization rather than accumulated. Both left navigation
options and the sidebar explanatory block were removed; the project selector is
accent-colored. Ten palettes are selectable in day and night modes, defaulting to
black/orange at night; the accessible switch animates its thumb/sun/moon and respects
reduced motion. Appearance persists across programs, reload, and standalone export.

Validation: the expanded `node tmp/prototype-runtime-check.cjs` first failed against
the previous selection-only header, then passed **38 checks** after the correction.
It checks repeated collapse/expansion of both root entries, no duplicate click
handlers after reinitialization, independent branches and pagination, saved themes,
all 20 theme/mode variants, and **300 contrast pairs** (minimum **4.90:1**).
`tmp/prototype-theme-validation.json` records these results. Python HTMLParser checks
passed for unique static IDs, ten theme options, no nested buttons, no external
assets, removed sidebar navigation, and switch semantics. `git diff --check` passed.
These remain script/DOM-adapter and palette checks; the previously documented full
browser-layout restriction remains. The same saved standalone item is revision 2;
the new conversation preview is `prometheus-workspace-themes.html`. No Python
application tests were rerun because no application source or dependencies changed.

Visual refinement requested after operator review: replace the blue/orange palette
with readable forest/mint and graphite tones, remove outer page whitespace, prevent
inherited black text on dark surfaces, and make entire finding cards visibly
interactive with persistent action labels plus hover/focus highlights. Keep all
existing tree, pagination, coverage, saved-view, and offline behavior. This changes
only the prototype presentation; no dependency or runtime integration is proposed.

Visual refinement delivered (5 December 2026): forest/mint light colors and graphite
dark surfaces; explicit heading, table, input, and button foregrounds prevent host
styles from introducing black text on dark backgrounds. The standalone body and
embedded frame document have scoped margin/padding/border resets. Findings are
full-card buttons with an always-visible View details label, hover highlights,
keyboard focus outlines, and reduced-motion-aware transitions. State, navigation,
pagination, matrix outcomes, and offline export behavior are preserved.

Refinement validation: `node tmp/prototype-runtime-check.cjs` passed all 22 existing
interaction checks. The Python HTMLParser/contrast check recorded in
`tmp/prototype-refinement-validation.json` passed unique-ID/no-external-asset and
click-affordance/edge-reset assertions; 26 foreground/background pairs across light
and dark palettes exceeded 4.5:1, with minimum 5.21:1. These are palette calculations,
not a rendered accessibility certification. Browser layout QA remains unavailable
as documented below. `git diff --check` passed. The saved standalone file was
replaced in place as revision 1; the refreshed conversation preview is
`prometheus-workspace-refined.html`. No application source or dependencies changed.

The operator requested a standalone, offline HTML/CSS/JavaScript prototype before
confirming the permanent program-workspace design. This is a presentation review
gate, not authorization to implement an asset migration or change runtime testing.
Proposed deliverable: `docs/prototypes/prometheus-workspace.html`, with a matching
conversation preview. Use synthetic reserved-domain fixtures only, short names such
as `api.example`, flat clickable entry numbers outside indicator tables, independent
expandable branches, four-child pages with Show more, and a testing coverage matrix.
No new dependencies, model calls, scans, or assessment-policy changes are included.
Review evidence and remaining decisions will be recorded after prototype checks.

- [x] Created the standalone offline file and matching conversation preview. Expansion
  numbers are flat within each branch and sit outside the indicator tables; labels
  retain the base domain (`api.example`), and exact addresses remain in the inspector.
- [x] Independent expansion, four-at-a-time Show more/Show less, endpoint subparts,
  selected-asset overview, coverage outcomes, attached findings, separate program
  state, browser-local view restoration, and Save HTML with embedded view state are
  implemented against synthetic fixtures. No backend or assessment data is connected.
- [x] `node tmp/prototype-runtime-check.cjs`: 22 interaction/state/export/rollup
  checks passed, running the actual application script through a minimal DOM adapter.
  This is not a browser layout test. Python `HTMLParser` checks passed for both
  documents: unique static IDs and no external asset dependencies. No packages added.
- [ ] Full browser layout QA remains unavailable here: the Edge DevTools connection
  was blocked, the pipe probe timed out, and headless DOM capture timed out after
  25 seconds. Responsive layouts are implemented but have not been visually certified.
- [ ] Operator review: confirm entry numbering, branch expansion, short names,
  indicator tables, and coverage layout before any production inventory schema or
  runtime integration work. No next implementation phase was started.

The Python application suite was not rerun: this review deliverable changes only
static prototype files and this plan. The earlier localhost test limitation remains.

- [x] Phase 0 — Repository and environment foundation (6 h)
- [x] Phase 1 — Scope, policy guards, and persistence (14 h)
- [x] Phase 2 — Recon ingestion (22 h)
- [x] Phase 3 — Parsing, chunking, Ollama analysis (22 h)
- [x] Phase 4 — Skillfiles, findings, evidence ledger (18 h)
- [x] Phase 5 — Autonomous policy workflow and bounded validators (18 h)
- [x] Phase 6 — Report generation and readiness gate (12 h; policy and MCP execution provenance included)
- [x] Phase 7 — Local RAG (complete for advisory retrieval; translation training-eligibility gate remains open)
- [x] Phase 8 — MCP Gateway and Ollama tool-call adapter (12 h; core gateway and adapter complete with offline mock coverage)
- [x] Phase 9 — Caido MCP integration (complete for selected read-only inspection and policy-controlled Replay on an owned localhost fixture; broader tool coverage remains open)
- [x] Phase 10 — HexStrike MCP integration (complete for eight selected monitoring tools; remaining 142 advertised tools are inventory only)
- [x] Phase 11 — End-to-end QA and release packaging (supervised release candidate for the verified supported capabilities; see current validation caveat and follow-ups)
- [ ] Phase 12 — Optional Unsloth LoRA/QLoRA behavior fine-tuning (post-v1; estimate TBD)

**MVP target:** Phases 0–6, estimated 112 engineering hours.\
**Full v1 target:** Phases 0–11, estimated 188 engineering hours (PRD v1.2 baseline; expanded knowledge scope needs re-estimation).

---

## Phase 0 — Repository and environment foundation (6 h)

### Goal
Create a clean Python project foundation and ensure Codex can work in bounded, reviewable phases.

### Tasks
- [x] Inspect current repository and preserve useful existing work.
- [x] Initialize Git only if the project folder is not already a repository.
- [x] Create `src/recon_agent/` package and test folder structure from PRD.
- [x] Add `pyproject.toml` with only foundation dependencies and dev dependencies.
- [x] Add `.gitignore` for `.env`, virtual environments, `recon_data/`, `reports/`, `state/`, local evidence, and user documents.
- [x] Add `.env.example` with names only, no real keys.
- [x] Add `config/app.yaml` with configurable Qwen3.5 primary, Qwen2.5 backup, Gemma3 comparison, and BGE-M3 embedding roles; add dummy `config/programs/example-program.yaml`.
- [x] Place the supplied planning documents in the repository root and update model/RAG assumptions while preserving unchanged requirements.
- [x] Add initial README with Windows setup, venv, install, Ollama check, and test commands.
- [x] Add a trivial CLI entry point and `recon-agent --help` smoke test.
- [x] Add pytest configuration and one smoke test.

### Acceptance tests
- [x] `python -m pip install -e ".[dev]"` succeeds in a fresh Windows virtual environment.
- [x] `recon-agent --help` runs.
- [x] `pytest` passes.
- [x] `.gitignore` excludes runtime data and secrets.
- [x] Sample config contains no real target, token, or credential.
- [x] Sample app config keeps all model roles independent and does not require simultaneous model loading.
- [x] `git diff --check` passes after reviewing new and changed files.

### Exit gate
Repository skeleton, setup instructions, CLI shell, and smoke tests are complete. Do not implement recon or analyzer logic in this phase.

## Phase 1 — Scope, policy guards, and persistence (14 h)

### Tasks
- [x] Define Pydantic app/program scope models.
- [x] Validate host, scheme, path patterns, exclusions, action classes, budgets, timeouts, and response limits.
- [x] Create canonical scope hash and immutable per-run snapshot.
- [x] Implement normalized URL parsing and exact allowlist matcher.
- [x] Implement redirect re-check contract and safe DNS/IP classification.
- [x] Build one scope-aware HTTP client entry point; prohibit ad hoc network access elsewhere.
- [x] Implement SQLite schema for programs, runs, requests, artifacts, approvals, findings, and evidence.
- [x] Write scope and safety tests using mocked DNS/HTTP.
- [x] Add the required frozen execution-policy model, policy hash, and limits that cannot exceed the program limits.
- [x] Add a deterministic tool/scope/method/budget policy evaluator and fail-closed handling for unlisted MCP tools and shell/terminal capabilities.
- [x] Persist allowed and denied policy decisions against the exact run snapshot and policy hash.

### Acceptance tests
- [x] Unknown host blocked before network call.
- [x] Sibling host and wildcard edge cases are correctly handled.
- [x] Redirect to unapproved host blocked.
- [x] Private/loopback/link-local destination rejected for public bounty profile; explicitly listed private lab hosts use a narrow exception.
- [x] Missing/invalid config fails closed.
- [x] Scope hash and snapshot are stable for a run.
- [x] Policy changes alter the run identity; policy limits cannot exceed program limits.
- [x] Out-of-scope targets, disabled capabilities, unsupported methods, and over-budget proposals are denied; policy decisions are tied to the frozen run.

### Exit gate
All scope and policy tests pass. No crawler or active validator yet.

## Phase 2 — Recon ingestion (22 h)

### Tasks
- [x] Implement bounded target crawler with scope-aware HTTP client.
- [x] Parse links, script references, endpoints, forms, and basic parameters.
- [x] Save raw HTML/HTM/JS/TXT/JSON and response metadata with hashes.
- [x] Add raw-vs-beautified JS separation.
- [x] Add provider interface for search; implement one configured adapter (SearXNG).
- [x] Add GitHub public API provider with rate-limit handling and optional explicit selected-repository access.
- [x] Add caching, deduplication, provider provenance, request budgets, and crawl progress.
- [x] Record skipped/out-of-scope URLs without fetching them.

### Acceptance tests
- [x] Local mocked site crawl produces artifacts and endpoint list.
- [x] Out-of-scope links never receive a request.
- [x] Raw artifacts remain unchanged after beautification.
- [x] Duplicate content is stored once with multiple provenance records.
- [x] Search results are stored with provider metadata and scope-filtered.
- [x] GitHub rate-limit handling stops or waits according to policy.

### Exit gate
A mocked target and configured providers can produce traceable recon data within budgets. Tests require no live target or provider requests.

## Phase 3 — Parsing, chunking, Ollama analysis (22 h)

### Tasks
- [x] Implement canonical artifact and endpoint models.
- [x] Implement URL normalization and parameter extraction.
- [x] Implement deterministic indicator filters (candidate selection only).
- [x] Implement bounded overlapping chunker with byte/line source mapping.
- [x] Implement Ollama health/model detection and chat client.
- [x] Add JSON/JSON-Schema output using Ollama `format` where supported.
- [x] Add strict local parsing and Pydantic validation, bounded retry, timeout, and failure logging.
- [x] Add prompt version/hash logging and model benchmark harness.
- [x] Add sequential configured primary, fallback, and comparison fixture runs; allow model choice through explicit configuration.

### Acceptance tests
- [x] Chat API can be mocked in CI; real local Ollama smoke test is opt-in.
- [x] Invalid JSON is rejected.
- [x] Evidence line ranges map to original source.
- [x] Keyword match alone does not create a verified finding.
- [x] Primary, backup, and comparison benchmark report records the same fixture set and comparable metrics.

### Exit gate
Analyzer produces valid, traceable candidate outputs from synthetic fixtures without performing target-side actions.

2026-12-03 Phase 3 corrective slice: The analysis JSON Schema now excludes `high` confidence, matching the local contract that reserves it for operator-confirmed findings. Initial and retry prompts state the outcome, claim, and confidence invariants; rejected model output still fails closed. The operator's saved run showed eight parseable model responses rejected for high confidence or inconsistent outcome/claim fields; this diagnostic did not print source or model text and made no target request. Test-first synthetic schema/repair regressions failed before the change and passed afterward. `.venv\Scripts\python.exe -m pytest tests/test_phase3_models.py tests/test_analysis.py tests/test_phase4_fixtures.py tests/test_benchmark.py tests/test_findings.py tests/test_reports.py tests/test_cli_help.py tests/test_workflow.py -q` passed (72 tests); `.venv\Scripts\python.exe -m compileall -q src tests`, `.venv\Scripts\python.exe -m pip check`, and `git diff --check` passed. An opt-in live local Ollama check could not run because the configured service returned `ConnectError`; no model download or public-target call was made. Full suite was not rerun for this bounded correction; Ruff/mypy/pyright are not configured. A saved demo-site profile's cited written authorization may not name the exact configured hostname; review the scope/authorization match before any further target operation.

## Phase 4 — Skillfiles, findings, evidence ledger (18 h)

### Tasks
- [x] Define skillfile format and metadata parser.
- [x] Create `skills/idor.md`, `skills/ssrf.md`, and `skills/xss.md`.
- [x] Implement skill version/hash recording.
- [x] Implement finding Pydantic model and lifecycle states.
- [x] Implement evidence record model and ledger persistence.
- [x] Implement exact source-reference validation and epistemic state rules.
- [x] Build positive, negative, and ambiguous synthetic fixtures per skill.

### Acceptance tests
- [x] Every skill has `NO_BUG_FOUND` and `INSUFFICIENT_EVIDENCE` criteria.
- [x] Every candidate claim points to existing evidence IDs.
- [x] The model cannot assign verified status.
- [x] Negative/ambiguous fixtures do not become high-confidence findings.
- [x] Skill hash/version is saved on each analysis record.

### Exit gate
Initial three skills and evidence ledger work on fixture corpus; no active testing yet.

## Phase 5 — Autonomous policy workflow and bounded validators (18 h; complete)

**Requirement reconciliation:** PRD v1.2 is authoritative for product behavior. The stale repository `AGENTS.md` per-action approval requirement was aligned with the PRD: the operator confirms exact scope and policy at activation, and routine in-policy actions run without a second prompt. A profile may opt into additional per-action approval. Deterministic scope, policy, evidence, redaction, budget, and stop controls remain mandatory.

### Tasks
- [x] Confirm exact scope and execution-policy hashes at activation and freeze both in the run manifest.
- [x] Implement autonomous state transitions for routine policy-compliant operations; exceptional or out-of-policy operations remain blocked or require operator input.
- [x] Keep action previews as auditable operation plans containing validator version/schema hash, method/target, headers, purpose, risk, budget reservation, and evidence plan.
- [x] Route each validator and tool call through the deterministic Policy Engine and persist allow/deny rationale before dispatch.
- [x] Preserve operator reject/defer/edit and assessment status/pause/resume/stop controls; add a non-interactive assessment batch command.
- [x] Keep bounded validator interfaces; the inert-marker XSS adapter remains narrowly constrained, and IDOR/SSRF actions fail closed until safe test identities/object pairs or callback contracts are configured.
- [x] Apply active policy tool allowlists and per-run request, rate, concurrency, response-size, and stop-condition limits.
- [x] Ensure all network I/O runs through the common scope-aware client and records evidence plus policy-decision provenance.

### Acceptance tests
- [x] Routine active operation enabled by the confirmed frozen policy executes without a per-action prompt.
- [x] Disabled/unlisted tools, policy changes, out-of-scope targets, stale run snapshots, and missing audit storage block before dispatch.
- [x] Changed operation parameters alter the proposal hash; requests beyond remaining budgets are blocked.
- [x] Stop conditions cancel future operations and invalidate pending execution work.
- [x] Every executed request has a policy decision ID, execution ID, and evidence record.

### Exit gate
The initial scope/policy confirmation and deterministic policy decision are enforceable by tests; no model proposal can bypass them. Crawls can continue within the matching active run without a second hash confirmation. The autonomous native path currently selects only XSS candidates with source-grounded query parameters and an explicitly enabled inert-marker contract; other validators remain unavailable until their safe contracts are implemented.

**Phase 5 verification record (2026-11-16):** Passed `.venv\Scripts\python.exe -m pytest -q` — 220 passed in 65.14 seconds; `.venv\Scripts\python.exe -m compileall -q src tests`; `.venv\Scripts\python.exe -m pip check` — no broken requirements; `.venv\Scripts\python.exe -m recon_agent assessment --help` — includes start/status/run/pause/resume/stop; and `git diff --check`. Focused workflow/crawler/CLI/MCP regressions passed (35 passed), covering policy-authorized execution without a prompt or approval ID, explicit extra approval, bounded autonomous candidate selection, exact run reuse, paused-run dispatch denial, and audit provenance. Target requests were mocked; no live target, MCP server, Ollama endpoint, or cloud provider was contacted. Ruff, mypy, and pyright are not configured.

## Phase 6 — Report generation and readiness gate (12 h; complete)

### Tasks
- [x] Create Markdown and JSON report templates.
- [x] Assemble report sections from canonical finding, run-scope, request, policy-decision, tool execution, and evidence records plus explicit operator-supplied context.
- [x] Add secret/PII redaction and sanitized evidence excerpts.
- [x] Add report completeness/readiness checker and stale-content detection.
- [x] Add severity rationale as a tentative recommendation.
- [x] Add explicit interactive operator sign-off before local export.
- [x] Persist report lifecycle metadata in SQLite schema version 8 and migrate existing version 7 databases.
- [x] Use matching run-frozen policy decisions and execution provenance for report readiness; retain any approval identifiers as supplementary provenance and preserve human sign-off for local report export.
- [x] Add local-only Markdown/JSON export; no platform submission command exists.

### Acceptance tests
- [x] Report claims map to evidence IDs and require evidence in the same run and scope.
- [x] Active-test claims require matching policy-decision and execution provenance; inferred claims remain hypotheses and missing request/response evidence blocks readiness.
- [x] Redaction tests cover bearer tokens, email addresses, and sanitized response excerpts.
- [x] Incomplete draft is marked not ready and lists missing fields.
- [x] Sign-off requires scope, reproducibility, duplicate, and redaction confirmations in an interactive terminal.
- [x] Report content is rechecked against canonical records; stale drafts cannot be signed off or exported.
- [x] No external submission endpoint exists; CLI help exposes only draft, check, signoff, and export.

### Exit gate
MVP complete: scoped recon, local LLM analysis, initial skills, human approval framework, evidence ledger, and report drafts work end-to-end on synthetic fixtures.

- 2026-11-14: Completed Phase 6. Added canonical-record-based Markdown/JSON report drafting, evidence-linked claims, explicit hypotheses and separate demonstrated/theoretical impact, approved request previews, exact expected/observed outcomes, secret/PII redaction, readiness and stale-content checks, and SQLite schema version 8 with a tested version 7 migration. Added terminal-confirmed scope/reproducibility/duplicate/redaction sign-off and local-only export that refuses overwrites; no submission command or external write exists. Verification passed: `.venv\\Scripts\\python.exe -m pytest tests/test_reports.py tests/test_database.py tests/test_cli.py -q` (22 passed), full `.venv\\Scripts\\python.exe -m pytest -q` (128 passed), `.venv\\Scripts\\python.exe -m compileall -q src tests`, `.venv\\Scripts\\python.exe -m pip check`, top-level and report CLI help, `git diff --check`, and trailing-whitespace scan. No target, provider, or Ollama calls were made. Ruff/mypy/pyright are not configured. Phase 7 remains unstarted.

## Phase 7 — Local RAG (16 h original baseline; expanded scope estimate TBD; post-MVP)

### Tasks
- [x] Support PDF/Markdown/TXT/code/HTML and user-provided or licensed transcript ingestion.
- [x] Organize the local learning library into the seven cybersecurity domains defined in `PRD.md`; retain searchable subtopic tags, source attribution, licensing notes, hashes, and update timestamps.
- [x] Add PyMuPDF and BeautifulSoup extraction metadata and source offsets/pages/headings; add opt-in local OCR for text-thin PDF pages and extraction-failure logging; use Whisper only for permitted video without captions and retain timestamps.
- [x] Add dedicated configurable Ollama embedding model configuration with BGE-M3 as the default, and use a versioned shared normalization pipeline for index/query text.
- [x] Select Qdrant after Windows dependency installation, local-operation, backup, and rebuild checks; retain SQLite source metadata and ingestion events.
- [x] Add retrieval citations in analysis context and carry them into reports as supplemental references, never as evidence.
- [x] Treat retrieved content as untrusted reference data; model claims remain restricted to exact artifact chunk IDs.
- [x] Preserve transcript timestamps, source offsets, attribution, license, and subtopics through chunking, retrieval, and reporting.
- [x] Add a frozen synthetic knowledge evaluation corpus spanning all seven domains, positive/negative/ambiguous cases, English/Spanish, and report-reproduction material.
- [x] Add an optional Google Cloud Translation Advanced v3 adapter using ADC/environment credentials and a configured project/location/glossary; keep the provider disabled by default and its SDK in an optional install extra. Support standard NMT and optional Translation LLM with contextual glossary configuration.
- [x] Add an explicit translation command with language detection, English target, redaction, source/license confirmation, character cap, source preview, and interactive cloud-transfer confirmation; preserve originals and store machine translations with full provenance and review status.
- [x] Include cached English translations alongside original chunks in the BGE-M3 index and label machine-translated references as unreviewed throughout analysis and reports.
- [x] Add offline unit and safety regression tests for provider request construction, glossary/model settings, English source skipping, Spanish translation metadata, confidence failures, usage caps, source alignment, consent, and provider errors.
- [x] Implement a held-out translation-corpus contract and offline quality evaluator for security terms, slang/polysemy, code switching, negation/numbers, safe quoted text, exact source offsets, aligned phrase recall, chrF, benign false refusals, and provider failures. Require an explicit human-adjudication attestation; preserve exact corpus hash and metrics in SQLite. Add a reviewable synthetic draft template.
- [x] Add a local interactive adjudication workflow that reviews each source/reference pair and annotation, confirms reviewer qualification and cloud-processing rights, writes a separate copy, and binds the human attestation to a content hash that the evaluator verifies before config or provider construction.
- [x] Have a qualified reviewer adjudicate and attest the prepared multilingual corpus, confirm its cloud-processing rights, then run it against the configured Google model with explicit per-run cloud confirmation. The live evaluation ran; its quality gate failed, so outputs remain advisory and ineligible for training.
- [x] Mark machine translations as ineligible for future fine-tuning until a qualified reviewer approves the exact source/translation pair and license/privacy status; Phase 10 must enforce this when its data pipeline is implemented.

### Acceptance tests
- [x] Retrieved chunks include source path, hash, attribution/license, domain/subtopics, and page/heading/time/character location metadata.
- [x] Same configured embedding model and normalization are used for index and query.
- [x] RAG material cannot override scope or approval policy; knowledge citations cannot become finding evidence.
- [x] Index can be rebuilt from immutable source documents and is included with sources/manifest/SQLite in backup.
- [x] Evaluation records model, embedding, index, fixture version/hash, retrieval/context citations, metrics, latency/tokens, case results, and timestamp, and can be rerun after knowledge updates.
- [x] Multilingual retrieval and response fixtures retain source citations and report measured language-specific results.
- [x] No Google API request occurs without explicit per-run authorization; missing credentials, low-confidence detection, unsupported language, service errors, or usage-cap violations fail closed.
- [x] Translated excerpts retain links to immutable original source locations and are clearly labelled machine translated and unreviewed.
- [x] Translation quality, alignment, and benign-content false-refusal metrics are reported; machine outputs alone cannot mark training examples as approved.

### Exit gate
Local notes and cached English translations are retrievable with original-source citations and no policy override path. Machine translations remain unreviewed advisory RAG material unless the translation-specific quality gate passes; they are not eligible for training until both that gate and exact-pair human review pass.

**Gate evidence:** Real local Qdrant persistence is exercised using deterministic synthetic embeddings; citations carry immutable source and location metadata through analysis and report drafts. A live local synthetic evaluation ran against the installed `qwen3.5:4b` and BGE-M3 through Ollama 0.40.16. The hash-bound human-reviewed translation corpus was evaluated with Google Cloud Translation Advanced under explicit per-run consent. Its quality evaluation failed, so translations remain advisory-only and ineligible for training; this does not block the local RAG phase exit gate.

### Phase 7 verification record (2026-11-14)

- Passed: `.venv\Scripts\python.exe -m pytest -q` — 150 passed.
- Passed: `.venv\Scripts\python.exe -m compileall -q src tests`.
- Passed: `.venv\Scripts\python.exe -m pip check` — no broken requirements.
- Passed: knowledge, ingest, and transcribe CLI help; domain/subtopic command smoke checks are covered by the test suite.
- Passed: `git diff --check` and changed-file trailing-whitespace scan. Git printed only its standard LF-to-CRLF worktree notices.
- Not run: Ruff, mypy, or pyright; none is configured in the repository.

### Phase 7 verification record (2026-11-16)

- Corrected the synthetic knowledge-evaluation fixture to version `phase7-synthetic-1.1.0`: aligned the IDOR expected term with the supported answer wording and made the ambiguous question depend on target-specific evidence absent from the library. This makes the expected abstention meaningful rather than rewarding a direct answer already supported by the corpus.
- Passed focused RAG/evaluator/Ollama checks: `.venv\Scripts\python.exe -m pytest tests\test_knowledge_evaluation.py tests\test_ollama.py tests\test_rag.py -q` — 20 passed.
- Passed live local synthetic knowledge evaluation `b34f1720-0b04-4d4b-bb5a-dccccef6c8af` with primary `qwen3.5:4b`, BGE-M3, fixture `phase7-synthetic-1.1.0`, and local Qdrant. Retrieval hit rate, positive citation coverage, citation validity, cited-chunk precision, expected-term rate, ambiguous abstention, and language-specific retrieval/citation metrics were 1.0000; negative false-positive rate, positive false-negative rate, and invalid-output rate were 0.0000. Mean latency was 6,590 ms; 13,090 prompt tokens and 1,976 completion tokens. Results are saved in the local evaluation database under `%TEMP%\cyberai-phase7-runtime-eval\results-phase7-1.1.0.sqlite3`; no target or cloud request was made.
- Passed full `.venv\Scripts\python.exe -m pytest -q` — 242 passed in 65.01 seconds; `.venv\Scripts\python.exe -m compileall -q src tests`; `.venv\Scripts\python.exe -m pip check`; `.venv\Scripts\python.exe -m recon_agent knowledge translation-evaluate --help`; and `git diff --check` (only standard LF-to-CRLF notices).
- Ollama 0.40.16 and the configured local Qwen3.5 4B, Qwen2.5 3B Instruct, Gemma3 4B, and BGE-M3 models are installed. Qwen3.5's thinking mode previously exhausted the evaluator's structured-output token budget; the evaluator now sends `think: false` for its short JSON scoring response only. Focused tests and the actual local run confirm valid output; regular analysis behavior is unchanged.
- At this earlier verification snapshot, the working corpus was draft v1 with empty phrase alignments for six of seven cases. This snapshot was superseded by the draft-v2 correction recorded below; the current corpus and its attestation status are documented in the Phase 7 guided-adjudication record. At the time, all seven offsets selected their complete source text, and no Google Cloud evaluation had been run.
- Not run: Ruff, mypy, or pyright; none is configured in the repository. No real target requests or cloud translation calls were made.
- Earlier runtime limitation: an initial `recon-agent models status` returned `Ollama API request failed: ConnectError`; the later live Qwen3.5/BGE-M3 run above supersedes that limitation for the local RAG evaluator. Whisper runtime has not been exercised because this environment uses Python 3.14, FFmpeg is unavailable, and no local checkpoint is present; the optional transcription adapter has mocked Whisper/FFmpeg coverage.

### Phase 7 translation follow-up verification (2026-11-14)

- Passed: `.venv\Scripts\python.exe -m pytest -q` — 159 passed in 36.22 seconds.
- Passed: `.venv\Scripts\python.exe -m compileall -q src tests`.
- Passed: `.venv\Scripts\python.exe -m pip check` — no broken requirements.
- Passed: `recon-agent knowledge translate --help`; the command is covered by a regression test that proves the Google provider is not constructed unless both the explicit flag and interactive confirmation are given.
- Passed: `git diff --check`; Git emitted only standard LF-to-CRLF worktree notices.
- Not run: a live Google Cloud translation or its translation-quality evaluation; no Google project/ADC credentials, glossary, or adjudicated multilingual reference corpus is configured in this environment. Provider request construction, language confidence, usage caps, provenance, and fail-closed behavior use mocked clients in the offline suite.
- No source content was sent to Google Cloud, no Google credentials were created, and no model was downloaded.
- Phase 7 remains open until the held-out bilingual translation corpus and provider quality gate are completed. All machine translations remain labeled `machine_unreviewed` and are not automatically used for training.

### Phase 7 Cloud Translation workstation setup review (2026-11-15)

- The operator completed `gcloud init`; the selected project is recorded only in the ignored local `.env`. The workspace translation setting is enabled, while the validated configuration class remains disabled by default. Translation still requires the explicit cloud-transfer flag and a separate interactive confirmation.
- The optional `google-cloud-translate` 3.28.0 dependency is installed, the ADC file is present, and `google.auth.default()` discovers ADC credentials with a quota project. No source text was sent to Google Cloud.
- Cloud Translation API enablement, billing, IAM permissions, and live ADC refresh could not be verified from the Codex background process: Windows denied access to the protected gcloud credential database/log directory. The operator's `gcloud init` output confirms CLI configuration, not app ADC refresh. Verify these from the normal interactive PowerShell session before a real translation.
- Verification passed after correcting the workspace config: `.venv\Scripts\python.exe -m pytest -q` (159 passed), `.venv\Scripts\python.exe -m compileall -q src tests`, `.venv\Scripts\python.exe -m pip check`, `python -m recon_agent knowledge translate --help`, workspace config/ignored project setting check, and `git diff --check`. Ruff/mypy/pyright are not configured.
- Phase 7 remains open pending same-project API/billing/IAM confirmation and the held-out multilingual translation quality gate.

### Phase 7 Cloud Translation setup follow-up (2026-11-15)

- The operator reports `ADC: OK`, confirms `translate.googleapis.com` is enabled, and has completed billing setup for the selected project. This supersedes the earlier uncertainty about API enablement and billing setup.
- A subsequent `gcloud billing projects describe` status lookup returned HTTP 429 (`RATE_LIMIT_EXCEEDED`) from the Cloud Billing API. This is a quota response for that metadata lookup; it does not establish that billing is disabled or enabled. No retry was made from this environment.
- A real Translation API request and the caller's translation-specific IAM permission were not tested. No source text was sent to Google Cloud.
- The held-out, adjudicated multilingual translation corpus and quality/alignment/benign-content false-refusal evaluation remain outstanding. Machine translations remain `machine_unreviewed` and ineligible for fine-tuning until that gate and qualified source/translation review pass.
- Phase 7's local RAG exit gate is complete for advisory retrieval. The outstanding translation evaluation is a hard eligibility gate for future training, not permission to treat machine output as verified training data.

### Phase 7 translation evaluator implementation (2026-11-16)

- Added a draft seven-case multilingual synthetic corpus at `evaluation/translation/phase7_translation_challenge_template.json` and a pre-created working copy at `evaluation/translation/phase7_translation_challenge_working.json`. Both are explicitly unattested; the evaluator blocks until a qualified reviewer validates source/reference translations, terminology labels, alignments, attribution, and license, fills in reviewer identity/qualification, and sets `human_adjudication_attested` to `true`.
- Added a deterministic evaluator and CLI path. The CLI rejects any source text that the configured redactor would alter, limits the preview to a bounded size, displays the exact corpus hash and every source/reference pair, requires both `--allow-cloud-transfer` and interactive confirmation, and passes the already-previewed bytes to the provider to avoid file-change races. Reference translations remain local.
- The result reports mean/min chrF, critical phrase recall, protected-token recall, source/translation aligned-phrase recall, negation preservation, source-alignment coverage, benign false-refusal rate, and provider failure rate. It stores the exact corpus hash, reviewer/license provenance, model, location, glossary mode/resource, source languages/count, per-case hashes/results, and metrics in SQLite. Hard thresholds are mean chrF >= 0.70 and minimum case chrF >= 0.50, plus complete critical phrase/number/alignment/negation retention, zero benign false refusals, and zero provider failures. Passing remains an evaluation signal only; it neither approves machine translations nor starts training.
- Added exact-pair translation review records with source/translation hash checks and license/privacy attestations. The CLI reloads the immutable source, validates both current hashes, displays the exact source/translation plus attribution/license/location, and requires an interactive decision before recording anything. The service repeats exact-source/hash validation before database updates; declining the prompt writes no review. Human review remains separate from the corpus-level provider evaluation and any future training gate.
- Fixed the documented evaluation flow after the operator tried the example path before creating it: the README now points at the pre-created working copy, and the CLI prints a `Copy-Item` command plus attestation instructions for any other missing path instead of stopping at a generic path validation error. A CLI regression test confirms this path never constructs the cloud provider. The CLI also explains an unattested corpus before reporting translation configuration as disabled.
- Verification after preparing the working-copy flow: full `.venv\Scripts\python.exe -m pytest -q` — 235 passed in 50.86 seconds; `.venv\Scripts\python.exe -m compileall -q src tests`; `.venv\Scripts\python.exe -m pip check`; corpus validation confirmed seven Spanish/French cases with `human_adjudication_attested=false`; and `git diff --check` (only standard LF-to-CRLF notices). CLI regression tests prove missing and unattested corpus paths stop before configuration/consent/provider construction, and a declined pair review stores no review. `.venv\Scripts\python.exe -m recon_agent models status` returned `Ollama unavailable: Ollama API request failed: ConnectError`; no live Google call, Ollama call, or target request was made. Ruff, mypy, and pyright are not configured.
- Phase 7 remains open: the provided corpus is a draft, not a qualified human-adjudicated set, and no live Google Cloud request was made. The operator must review the exact corpus and give the CLI's per-run cloud consent before the remaining evaluation can be completed. This preserves the PRD's explicit external-transfer requirement.

### Phase 7 evaluator follow-up verification (2026-11-16)

- The operator's screenshot confirms the CLI fail-closed behavior: the unattested working corpus is rejected with instructions to review every source/reference pair, terminology label, and alignment, then record qualified human adjudication. This is the expected result; no cloud transfer or provider construction occurs.
- Added an offline end-to-end CLI regression using a mocked translation provider. It confirms cloud consent is requested before provider construction, only source segments are passed to the provider, and a successful evaluation stores the exact corpus hash, model/provider, metrics, adjudicator provenance, language set, and per-case translation hashes in SQLite.
- Moved local configuration loading behind corpus existence, schema, and human-attestation checks. Strengthened missing/unattested-corpus CLI tests to fail if configuration is loaded, as well as if cloud consent or provider construction is attempted.
- Added explicit `mixed`, `multilingual`, ISO `mul`, `und`, and `undetermined` language metadata handling. Translation planning now blocks these sources before detection/translation calls and tells the operator to split languages or correct metadata after checking each segment; the ingest CLI help and README document this resolution path.
- Verification after that correction: focused translation/CLI tests — 14 passed; full `.venv\Scripts\python.exe -m pytest -q` — 236 passed in 50.96 seconds; `.venv\Scripts\python.exe -m compileall -q src tests`; `.venv\Scripts\python.exe -m pip check` — no broken requirements; and `git diff --check` — passed with only standard LF-to-CRLF notices. The successful cloud path was mocked; no Google API request, target request, or real Ollama request was made. Ollama status was unavailable during that verification; the later live local run is recorded above. Ruff, mypy, and pyright are not configured.
- Phase 7 remains open at the human-review and real-provider quality-evaluation gate. Do not edit the draft's attestation to `true` as a shortcut: a qualified human must first verify each pair, alignment, labels, attribution, and cloud-processing rights, then provide per-run cloud authorization. Machine translations remain unreviewed and ineligible for training.

### Phase 7 mixed-language review safeguards (2026-11-16)

- Cross-checked PRD §11.1 against the translation path. The Google v3 detector returns only a most-probable language result, so it cannot certify that a chunk is monolingual. The CLI now prints the declared source language and asks the operator to review for code-switching before transfer; the README documents the detector limitation and review step.
- Sources explicitly tagged `mixed`, `mixed-language`, `multilingual`, ISO `mul`, `und`, or `undetermined` fail during local translation planning before language-detection/translation provider calls. The CLI help explains these tags, and the operator guidance says to split content by language or correct metadata after reviewing each segment.
- Verification: focused RAG tests — 15 passed; combined RAG and translation-consent tests — 17 passed; full `.venv\Scripts\python.exe -m pytest -q` — 242 passed in 52.06 seconds; `.venv\Scripts\python.exe -m compileall -q src tests`; `.venv\Scripts\python.exe -m pip check` — no broken requirements; `recon-agent knowledge ingest --help` displays the language-review guidance; and `git diff --check` — passed with only standard LF-to-CRLF notices. No new dependency was added, and no live cloud, Ollama, or target request was made.
- The explicit mixed-language marker and confirmation prompt provide operator resolution, not automatic span-level language identification. Ollama was unavailable during that offline verification; the later live local evaluation is recorded above. The working challenge corpus still requires qualified human adjudication plus its real, explicitly authorized Google evaluation. Phase 7 remains open; machine translations stay advisory and ineligible for training until exact-pair human approval and the translation-quality gate pass.

### Phase 7 guided adjudication workflow (2026-11-16)

- Added `knowledge translation-adjudicate`, a local-only interactive review path. It requires a TTY, reviewer name/qualification, confirmation of human qualification and cloud-processing rights, a per-case approval after displaying source text, reference translation, language/phenomena labels, critical phrases, protected numbers, and aligned phrases, and a final content-specific attestation. It writes a new file without modifying the draft and refuses declined reviews, existing output paths, and a draft changed during review.
- Added `adjudicated_content_sha256` to bind the attestation to all reviewable corpus content; source/reference/label/license changes invalidate the attestation before application configuration or provider construction. Evaluation records retain both the exact serialized corpus hash and the reviewed content hash.
- Tightened the evaluator so every case requires a source/reference alignment pair and missing annotations cannot count as perfect recall. Critical-phrase and protected-token recall now average only cases with applicable annotations. Bumped all three still-unattested seed files to draft version 2 and added proposed phrase pairs for qualified-human review; these proposals are not approved translations.
- Added CLI, contract, and safety regressions for successful guided review, case decline, non-interactive refusal, review-time file changes, existing-output protection, tampered attestations, and persisted content hashes. Focused Phase 7 verification: `.venv\Scripts\python.exe -m pytest tests\test_translation_evaluation.py tests\test_cli.py tests\test_knowledge_extraction.py tests\test_rag.py tests\test_video_transcription.py -q` — 61 passed.
- Added an SRT/VTT retrieval integration regression confirming cue timestamps, source offsets, language, attribution, and excerpt text survive ingestion and indexing into RAG citations.
- Passed final verification: `.venv\Scripts\python.exe -m pytest -q` — 254 passed in 62.47 seconds; `.venv\Scripts\python.exe -m compileall -q src tests`; `.venv\Scripts\python.exe -m pip check` — no broken requirements; `knowledge translation-adjudicate --help`; exact unattested-corpus CLI smoke check; and `git diff --check` (only standard LF-to-CRLF notices). Ruff, mypy, and pyright are not configured.
- No dependency added. The review command makes no network calls. I updated the working corpus from draft v1 to v2 while the operator's review session was running; this invalidated the approved hash, and the content-hash check correctly refused to write an attestation. The current v2 working corpus remains unattested, and Phase 7 remains open pending a fresh qualified-human review and the separately authorized Google evaluation.

### Phase 7 live translation evaluation and Windows CLI follow-up (2026-11-16)

- The operator supplied a separate, hash-bound attested copy of draft v2. The current CLI preview validated its content hash and showed seven source segments (373 characters), Google Cloud Translation Advanced `general/nmt` in `global`, with no glossary; English references remained local. The attested copy is Git-ignored.
- With the operator's explicit per-run approval, `.venv\Scripts\python.exe -m recon_agent knowledge translation-evaluate --fixtures evaluation/translation/phase7_translation_challenge_attested.json --allow-cloud-transfer` ran as evaluation `393ceeaf3107ab3e9eb7901bceea65ea`. It recorded `quality_gate_passed=false`, `provider_failure_rate=1.0`, and no usable output for all seven cases; all translation-quality metrics therefore failed. At that point no retry had been made.
- After a separate explicit approval for one diagnostic retry, evaluation `c4ab9d4d62f7cd9a7dff9378db818eef` again recorded `provider_failure_rate=1.0`. Its bounded diagnostics identify every provider failure as `TranslationError -> ServiceUnavailable -> _InactiveRpcError`; the CLI omits provider messages and source text. An escalated reachability check then succeeded, and the subsequent explicitly approved network-enabled evaluation is recorded below.
- The same `Test-NetConnection translate.googleapis.com -Port 443 -InformationLevel Quiet` diagnostic returned `False` in the default restricted runner and `True` when run with network access. This confirms the default runner's DNS/network restriction; the escalated reachability check sent no corpus text or credentials. The project environment value is configured, ADC credentials are discovered with a quota project, and the configured model is the documented `general/nmt` resource form. The underlying live-provider check remains unresolved.
- The preview-only path failed in this Windows console because a Unicode arrow could not be encoded. Replaced the CLI's language separator with ASCII `->`; added a regression proving the review preview displays source/reference data, then stops with no provider construction or transfer when `--allow-cloud-transfer` is absent.
- Added README troubleshooting steps for DNS/HTTPS reachability, ADC quota-project setup, Cloud Translation IAM, and the distinction between Codex-runner networking and the operator's PowerShell environment. This is documentation only; no new dependencies or external calls were added.
- Verification after these changes: focused `.venv\Scripts\python.exe -m pytest tests\test_translation_evaluation.py tests\test_cli.py -q` — 44 passed; full `.venv\Scripts\python.exe -m pytest -q` — 257 passed in 86.45 seconds; `.venv\Scripts\python.exe -m compileall -q src tests`; `.venv\Scripts\python.exe -m pip check` — no broken requirements; and `git diff --check` — passed with only standard LF-to-CRLF notices. Ruff, mypy, and pyright are not configured.
- The network-enabled evaluation completed under a separate explicit approval as evaluation `3abf35beb1d40446033364f74d0856ae`. It returned valid outputs for all seven cases (`provider_failure_rate=0`) but failed the strict quality gate: `chrf_mean=0.8516`, `chrf_min=0.6440`, `critical_phrase_recall=0`, `negation_preservation=0`, `alignment_phrase_recall=0.7143`, `source_alignment_coverage=0.7143`, `protected_token_recall=1`, and `benign_false_refusal_rate=0`. The two missed exact alignment phrases reflect wording differences in the returned translations; no human approval of those exact translated outputs has been recorded. Keep these outputs advisory-only and training-ineligible. This completes Phase 7's evaluation task and RAG exit gate; the separate training-eligibility gate remains closed.

## Phase 8 — MCP Gateway and Ollama tool-call adapter (12 h; core gateway complete)

### Tasks
- [x] Pin and test a compatible version of the official MCP Python SDK (Python 3.11+); document the Windows install impact.
- [x] Implement multiple configured local/remote MCP connections with health checks, transport-specific timeouts, and safe failure handling.
- [x] Discover actual server identity/version, tool names, input schemas, and capability metadata; validate and hash every discovered schema.
- [x] Add the central capability registry and configuration controls for server/tool enablement.
- [x] Add policy routing that persists a policy decision before dispatch and normalizes structured/text/error results with provenance.
- [x] Add an Ollama adapter that converts discovered MCP schemas into Ollama tool schemas, validates proposals, and sends calls only through the Gateway.
- [x] Persist advertised input schemas and optional output schemas with discovery records; make both inspectable through the CLI inventory.
- [x] Ensure tool discovery and policy checks route shell, terminal, and filesystem access through policy-gated allowlists, bounded argument templates, and audit records rather than unrestricted access.
- [x] Add mock MCP connections and regression tests proving denied/invalid/schema-changed calls are never dispatched.

### Acceptance tests
- [x] Multiple mock servers connect, report health, and expose discovered schemas to the registry.
- [x] Invalid schemas/arguments, disabled tools, and policy-denied calls fail before dispatch; timeouts are recorded and never retried.
- [x] Ollama tool-call proposals are validated locally and reach network or subprocess APIs only through the policy-gated Gateway dispatch path.
- [x] Each dispatch has a policy decision, execution ID, timeout/budget record, and normalized evidence reference for returned results.
- [x] Stored schema fingerprints cover the advertised input and optional output schemas; schema records can be inspected locally.

### Exit gate
MCP discovery, registry, schema validation, policy routing, Ollama tool conversion, and audit provenance pass local integration tests.

**Phase 8 verification record (2026-11-16):** `.venv\Scripts\python.exe -m pytest -q` — 211 passed in 62.55 seconds; `.venv\Scripts\python.exe -m compileall -q src tests` — passed; `.venv\Scripts\python.exe -m pip check` — no broken requirements; `.venv\Scripts\python.exe -m recon_agent --help`, `assessment --help`, `mcp --help`, and `mcp status --config config/mcp.yaml` — passed. `git diff --check` passed (Git printed only standard LF-to-CRLF notices). Offline mocks cover policy/schema denials, multi-server discovery, timeouts, budgets/rate limits, redaction, Ollama proposals, and report provenance. No real MCP server, target, cloud provider, or Ollama endpoint was contacted. Ruff, mypy, and pyright are not configured. Caido/HexStrike remain disabled and unreviewed; their dedicated phases remain open.

**Phase 8 schema inventory correction (2026-11-18):** Audit found that discovery fingerprints included an optional MCP output schema but the SQLite inventory retained only the input schema. The inventory now stores both schemas (when an output schema is advertised), validates and redacts the optional schema, and exposes stored schemas via `mcp inventory --include-schemas`. SQLite schema version 23 migrates version 22 databases. Mock tests cover output-schema persistence, inventory display, and the migration. The recorded hash still fingerprints the original advertised schemas; persisted values are redacted before display/storage.

- Passed: `.venv\Scripts\python.exe -m pytest tests\test_database.py tests\test_mcp_gateway.py tests\test_cli.py -q` — 99 passed in 35.13 seconds.
- Passed: `.venv\Scripts\python.exe -m pytest -q` — 290 passed in 59.82 seconds.
- Passed: `.venv\Scripts\python.exe -m compileall -q src tests`, `.venv\Scripts\python.exe -m pip check`, `.venv\Scripts\python.exe -m recon_agent mcp status --config config/mcp.yaml`, `git diff --check`, and changed-file whitespace audit.
- Passed: `.venv\Scripts\python.exe -m recon_agent mcp inventory --help` and `.venv\Scripts\python.exe -m recon_agent mcp discover --help`; the inventory displays the new `--include-schemas` option.

### Phase 8 additional safeguards

- The official SDK is pinned to `mcp==2.3.0`; `jsonschema` is included as a runtime dependency. Both are installed with the standard project dependencies on Windows.
- Untrusted MCP input schemas are limited to 64 KB, 64 nesting levels, and 10,000 visited nodes; remote `$ref` values are rejected.
- Report regression tests confirm MCP evidence retains execution ID, server/tool/version, schema hash, status, and policy-decision provenance.

## Phase 9 — Caido MCP integration (12 h baseline; mandatory v1)

### Tasks
- [x] Start with manual HAR 1.2 import of an operator-selected export; retain the original bytes and hash in local evidence storage.
- [x] Preserve Caido project metadata, request/response identifiers, source references, and each entry's scope decision where available.
- [x] Pin and review the selected community server source, release, dependencies, transport, authentication, permissions, and network behavior before enabling it.
- [x] Connect through the central Gateway; discover and persist the actual Caido tool inventory and schemas.
- [x] Enable read-only project, traffic, request/response, endpoint, and parameter inspection by exact tool allowlist where the reviewed schema supports it.
- [x] Route Replay only through the frozen scope and execution policy; capture original/modified request, response, timestamps, and evidence links on an owned localhost fixture.
- [x] Preserve the existing manual HAR import and inert-marker Replay preview as local fallback capabilities; retain strict scope and data checks.
- [x] Document third-party MCP risk and do not install or start a server automatically.

### Acceptance tests
- [x] Imported traffic is read-only by default.
- [x] Routine Replay enabled by the initially confirmed policy requires no per-request prompt; policy mismatches are denied and stop conditions stop the run.
- [x] Read-only MCP calls are recorded with actual schema/version, policy decision, and evidence provenance.
- [x] No unreviewed or unpinned third-party server is enabled.

### Exit gate
Selected read-only inspection and a policy-controlled Replay succeed through the Gateway on an owned localhost fixture, with evidence links and no per-request prompt. This gate does not certify every advertised Caido tool or public-target use.

**Initial baseline evidence (superseded by the acceptance record below):** Manual HAR import preserves the selected file unchanged in local evidence storage, stores a SHA-256 hash and provenance metadata, and classifies each entry against active scope without network calls. The selected candidate is `c0tton-fluff/caido-mcp-server`; Phase 9 source review and pinning are recorded below. Runtime discovery, read-only inspection, and local Replay acceptance were subsequently verified.

### Phase 9 source review and adapter safeguards (2026-11-16)

- Reviewed pinned release `v4.4.0`, resolved commit `d30175cd2f79c7468de8482cfd1b5b555b8dcdc8`, its MIT license, Go 1.25 module requirement, direct dependencies, stdio transport, local Caido API authentication, tool registration/annotations, request redaction, raw Replay output, and race-send implementation. Details are in `docs/caido-mcp-review.md`.
- Updated `config/mcp.yaml` with the reviewed release pin and an initial eight-tool read-only candidate list. The server and every tool remain disabled, with no schema hashes, until actual runtime discovery is completed. The opt-out sensitive-header variable is not forwarded.
- Added a Gateway requirement that configured read-only tools advertise `readOnlyHint=true` and `openWorldHint=false`; enabled-tool counts use the same check. Added loopback-origin validation for designated stdio endpoint variables, and applied it to `CAIDO_URL` so the local session token cannot be sent to a remote URL through this integration.
- Corrected README wording: the existing Caido replay command records a policy-checked preview and sends no request. MCP Replay remains disabled until the actual runtime schema is discovered and pinned and the integration is verified with local Caido.
- The machine has no Go toolchain, Caido MCP binary, loopback Caido service, or configured Caido endpoint/token. The official Go archive transfer was stopped before completion due to very slow throughput; no archive was used. No third-party MCP process or Caido API call was made. Windows release assets did not include a Caido MCP server executable, so source build is required. Actual runtime schemas, read-only call provenance, and Replay integration are not complete; Phase 9 remains open at its exit gate.
- No Python dependency was added. Focused offline regression tests cover the pinned disabled config, positive/negative annotation handling, policy/evidence provenance, loopback endpoint enforcement, and deterministic Replay request parsing. Do not mark the Phase 9 connection or read-only operation tasks complete until a real local Caido instance passes through the Gateway.

### Phase 9 verification update (2026-11-18)

- Passed: .venv\Scripts\python.exe -m pytest tests\test_mcp_gateway.py tests\test_caido.py -q — 61 passed.
- Passed: .venv\Scripts\python.exe -m pytest -q — 286 passed in 58.64 seconds.
- Passed: .venv\Scripts\python.exe -m compileall -q src tests, .venv\Scripts\python.exe -m pip check, .venv\Scripts\python.exe -m recon_agent mcp status --config config/mcp.yaml, and git diff --check. The MCP status command reports the reviewed Caido pin but confirms all Caido tools remain disabled and endpoint credentials are missing; it is configuration-only and makes no connection.
- The stale discovery test now uses an unreviewed synthetic configuration and asserts the server-start path is never reached. All new Replay and credential-redaction tests use fake MCP responses and reserved example domains.
- Not run: Ruff, mypy, or pyright; none is configured. No Go build, govulncheck, actual MCP discovery/health check, Caido API call, cloud translation, or target request was made.
- Phase 9 remains open: build/install the pinned server, configure a local Caido endpoint, discover and review its actual runtime schemas, then verify a read-only call and Replay behavior locally before enabling any tool.

### Phase 9 deterministic Replay adapter (2026-11-18)

- Added exact extraction of Caido's raw Replay request into a target URL and method before policy evaluation. The adapter permits only bounded origin-form GET/HEAD requests, requires `useCookieJar=false`, rejects request bodies, cURL input, credential-bearing headers and common secret query parameters, validates host/port/TLS consistency, and applies the immutable scope, method, frozen tool allowlist, and request budgets before dispatch.
- Before Replay dispatch, the adapter stores the sanitized attempted raw request as an immutable tool_input artifact/evidence record; timed-out calls retain this record. For completed calls, it separately stores the pinned v4.4.0 result's server-returned parsed request and response as tool_request and tool_response artifacts/evidence. Both link to the attempted input, while the combined output links to both components. This records the server-returned parsed request without claiming it proves exact on-wire bytes or Caido-side modification.
- The pinned SendRequestOutput contract defines top-level statusCode, request, response, and error; request and response use httputil.ParsedMessage. The Gateway reads the top-level status, captures these returned components after redaction, and records captured timestamps and result provenance. It stops the active assessment on MCP/Caido errors, Gateway output truncation, missing/invalid status, missing parsed request/response, HTTP 429, HTTP 5xx, or an unvalidated/out-of-scope redirect; it does not follow redirects. Parsed-message body truncation remains explicitly recorded so available status and headers can still be checked. Header-pair responses redact values for credential-bearing header names.
- Regression fixtures now follow the pinned v4.4.0 result shape and cover top-level status handling, error fields, absent parsed components, and input/request/response/output evidence links. These are source-contract fixtures, not evidence of a locally advertised runtime schema.
- The candidate tool and server remain disabled. Synthetic Gateway tests do not establish the third-party server's exact response shape or prove its internal network behavior. Runtime schema discovery/pinning, an actual read-only call, and local Caido end-to-end validation remain required; no Caido service or target was contacted.

### Phase 9 verification follow-up (2026-11-18)

- Passed: .venv\Scripts\python.exe -m pytest -q — 290 passed in 59.82 seconds. This includes response-component secret redaction, rejection of an invalid 799 HTTP status, and the SQLite 22-to-23 MCP schema inventory migration.
- Passed: .venv\Scripts\python.exe -m compileall -q src tests; .venv\Scripts\python.exe -m pip check; .venv\Scripts\python.exe -m recon_agent mcp status --config config/mcp.yaml; and git diff --check.
- MCP status confirms the pinned Caido server and tools remain disabled, no runtime schemas are pinned, and CAIDO_URL/CAIDO_ACCESS_TOKEN are missing. A separate local check found no Go toolchain, Caido server executable, or listener on port 8080. No staged changes were present.
- Further environment checks found no Go executable at standard Windows install paths, WSL returned WSL/E_ACCESSDENIED, and Docker has no available daemon. Added a pinned v4.4.0 PowerShell build/version-check/discovery procedure to docs/caido-mcp-review.md and linked it from README; no install or server start was attempted.
- Not run: Ruff, mypy, pyright, Go build, govulncheck, runtime schema discovery, local Caido health check, or a Caido API call; no local server/runtime configuration is available. No target or cloud request was made.
- Phase 9 remains open at its exit gate.

### Phase 9 Windows build and discovery preflight (2026-11-18)

- Built the pinned commit using checksum-verified Go 1.27.4. The binary reported v4.4.0. The build location and executable hash are in `docs/caido-mcp-review.md`.
- Upstream `go test -count=1 ./...` exited 1. After the dependency download and loopback test sockets were available, the sole failure was the Windows token-store permission assertion (0666 observed, 0600 expected).
- The operator initialized Caido, and the desktop application was visible. The process environment and project dotenv still lacked the URL and token when checked. Authenticated API health and read-only evidence collection remain unverified. No Phase 9 acceptance box was closed by the build.

### Phase 9 runtime verification (2026-11-19)

- The Gateway connected to `caido-mcp-server@v4.4.0` and persisted 70 unique tool records in `state/phase9-health/health.sqlite3` for run `95417187-33e2-4ab9-961e-d6c25298c827`. All 70 tools advertised input schemas and 69 advertised output schemas. The separate full inventory is `state/caido-inventory-a6e48e75fee8a023.json` (SHA-256 `a6e48e75fee8a023e6fadc89267d5f7dc3afd8dd2e3d2e211e4930b47d3d73f8`).
- The SDK exposes annotations with Python field names. Updated read-only checks to recognize both SDK and wire names and reject disagreement. Before the fix, the new SDK-shaped case failed because the Gateway reported zero enabled tools. Afterward, `.venv\Scripts\python.exe -m pytest tests/test_mcp_gateway.py -q` passed 58 tests and `.venv\Scripts\python.exe -m pytest -q` passed all 294. Compileall and pip check passed.
- The operator confirmed one local instance metadata call. Its allowed policy decision and completed MCP exchange link to evidence `a0bdd775-b9e2-4d90-acce-c30db1738e34`. The returned result carried an MCP error with text `input:3:2: runtime operation error`. Version, platform, and successful traffic retrieval remain unverified. The run was stopped after this call.
- Backend diagnosis: the execution window was 18:53:29.737–18:53:30.437 UTC on November 18. At 18:53:30.413 UTC the Caido backend logged HTTP 403 fetching /instance/user/session immediately followed by GetRuntime. A usable local Caido session is required for the next live read. The eight read-only schema pins in config/mcp.yaml match the saved inventory. No live retry was attempted.

- After the operator refreshed the desktop session, one metadata request at 01:28 IST on November 19 reached `GetRuntime`. The backend again recorded HTTP 403 for `/instance/user/session`. The CLI used the project dotenv token. Its file modification time (00:11 IST) preceded both calls. The stopped run `c1ff96dd-8569-4c93-bdbc-43689a158c2c` links the execution to evidence `bb9f0dc7-cf9c-4823-9988-a6fbbfa776bd`. Successful authenticated retrieval remains open.

- OAuth follow-up: the main profile contained a literal credential mapping, while the health profile used the environment token. The two token values differed. Both profiles now pass only CAIDO_URL and use the pinned adapter's per-instance OAuth store. The eight read-only schema pins were restored from the saved inventory. Live OAuth verification succeeded for the local instance metadata call. The adapter reported OAuth (stored login) and returned Caido 0.59.1 on Windows. The one-call run b06e17cf-2cd4-4dd1-ba44-ecba2406ffc9 recorded the allowed decision and evidence fc6e3056-b451-4729-832d-85a792e16066 for execution 2f15638c-53b5-4e4a-a1cb-61bc824e1dab and was stopped. Project traffic retrieval and Replay acceptance remain open.

### Phase 9 read-only CLI verification (2026-11-19)

- Added `caido inspect` for project listing, filtered traffic summaries, a selected request/response, and sitemap traversal. The selected request includes metadata for endpoint and query inspection. These four tools have runtime schema pins and read-only annotation checks. The server requires operator opt-in and the active run must allow the individual tool.
- The regression test uses the four tool schemas from the saved v4.4.0 inventory, a simulated peer, synthetic responses, and the normal CLI, policy, SQLite, and evidence paths. It verifies the dispatched arguments and evidence ID for each view, including redaction of a response cookie from a text-encoded JSON result. Before the metadata fix the request case failed and the three other cases passed. After the fix, `.venv\Scripts\python.exe -m pytest tests/test_mcp_gateway.py -q -k inspection_cli --tb=short` passed all four cases.
- `.venv\Scripts\python.exe -m compileall -q src tests`, `.venv\Scripts\python.exe -m pip check`, and `.venv\Scripts\python.exe -m recon_agent caido inspect --help` passed. No linter or type checker is configured.
- The full suite, `.venv\Scripts\python.exe -m pytest -q`, passed all 298 tests in 92.69 seconds. `git diff --check` passed. `git diff --cached --name-only` returned no staged paths. All four saved test schemas matched the local discovery inventory and configured pins.
- Live OAuth verification covers instance metadata only. The recorded authorization was for one metadata call and that run is stopped. Live captured-traffic inspection and the two Replay checklist items remain unverified. The additional upstream Go contract tests could not run successfully with restricted loopback access. Automatic approval review declined the retry when its usage limit was reached.

### Phase 9 live captured-exchange verification

- The operator selected synthetic request `262` for one local inspection. The `caido inspect request --request-id 262` command succeeded using stored OAuth, the schema-pinned `caido_get_request` tool, and a one-read policy. Run `919b950e-3e18-448d-aae2-c6b427ff7930` recorded exactly one allowed, completed execution and was stopped.
- Offline verification confirmed that evidence `d929a66e-761e-402b-812b-d65464835dc6` links to the saved artifact, that its SHA-256 matches the evidence and artifact records, and that the result contains ID 262, request metadata and headers, a response, and a status code. The server reported v4.4.0. Traffic contents stay in the ignored local evidence directory.
- Live retrieval of a selected stored exchange is verified. The two Replay items remain open. The full Python suite was last run at 298 passing tests before this live check. This check changed verification records only.

### Phase 9 upstream read-only tests

From the pinned v4.4.0 source checkout, `go test -count=1 -run '^Test(GetRequest_|GetSitemapTool$|ListRequests$|ListProjects$)' ./internal/tools` passed on Windows (0.252 seconds). The tests used temporary loopback servers with synthetic data and the existing Go module cache with downloads disabled. This resolves the earlier blocked run for these four read-only tool groups. The separate Windows token-store assertion from the full upstream suite remains unresolved.

### Existing manual Caido import verification record (2026-11-15)

- Passed: `.venv\Scripts\python.exe -m pytest tests\test_caido.py -q` — 9 passed in 2.28 seconds, including read-only import, provenance, limits, scope mismatch, disabled-by-default Replay, approval preview, and out-of-scope preview denial.
- Passed: `.venv\Scripts\python.exe -m pytest -q` — 169 passed in 39.23 seconds.
- Passed: `.venv\Scripts\python.exe -m compileall -q src tests` and `.venv\Scripts\python.exe -m pip check` — no syntax or dependency errors.
- Passed: `.venv\Scripts\python.exe -m recon_agent caido --help` and `git diff --check`.
- Not run: Ruff, mypy, or pyright; none is configured. No target, Google Cloud, or Ollama request was made.

### Phase 9 selected Replay acceptance

- The pinned Caido MCP v4.4.0 and local Caido backend completed one original GET (404) and one modified GET (200 with the expected inert JSON marker) against a temporary owned-localhost fixture through the production Gateway.
- The run used an operator-activated frozen scope and exact tool policy, created immutable request/response evidence, and required no per-request prompt. Full run/evidence references and reproduction notes are in `docs/caido-mcp-review.md` and `docs/mcp-integration-handoff.md`.
- Broad Caido tool coverage and public-program execution remain separate work. The currently preserved `config/mcp.yaml` worktree edit enables Caido and `caido_send_request` but omits the required schema fingerprint; do not use that invalid config for execution. It is intentionally left unchanged pending operator direction.

## Phase 10 — HexStrike MCP integration (16 h baseline; selected monitoring gate)

### Tasks
- [x] Pin and review the selected HexStrike implementation, source/release, dependencies, execution model, authentication, network behavior, and actual tool inventory for the selected monitoring subset.
- [x] Connect through the central MCP Gateway and discover/persist the actual advertised schemas.
- [x] Register only the eight selected monitoring tools and expose exact tools allowed by the frozen assessment policy.
- [x] Apply scope, activity class, policy allowlist, timeout, concurrency, request/resource budget, and stop-condition checks before dispatch.
- [x] Normalize selected-tool output into immutable evidence with tool/server version, execution ID, timestamps, hashes, and redaction metadata.
- [x] Test allowed and denied behavior with mocks and an isolated loopback backend; no real target traffic.

### Acceptance tests
- [x] The isolated backend connects through the Gateway; actual advertised schemas are preserved.
- [x] Unlisted or scope/policy-denied tools are blocked before dispatch.
- [x] Allowed selected monitoring calls record normalized output, policy provenance, and evidence links.

### Exit gate
Eight selected monitoring tools are schema-pinned and verified through the Gateway against an isolated loopback backend, with policy decisions and evidence links. The remaining 142 advertised schemas are an inventory, not verified or enabled capabilities.

### Phase 10 capability boundary

The verified tools are `display_system_metrics`, `error_handling_statistics`, `get_cache_stats`, `get_live_dashboard`, `get_process_dashboard`, `get_telemetry`, `list_active_processes`, and `server_health`. Their acceptance does not certify the other tools, non-loopback target execution, or a populated process-list scenario. See `docs/hexstrike-capability-readiness.md`.

## Phase 11 — End-to-end QA and release packaging (supervised release candidate)

### Tasks
- [x] Run the unit, integration, and safety regression suites on the release-candidate baseline.
- [x] Measure structured Ollama calls against synthetic positive, negative, and ambiguous cases; record model and latency results.
- [x] Set sequential model loading and conservative context/concurrency defaults for the supported workstation profile.
- [x] Produce an example synthetic engagement and sample report.
- [x] Document install, first-run, workflow, troubleshooting, limitations, privacy, and supported capabilities.
- [x] Review local data retention and backup/delete behavior.
- [x] Provide local run inspection/export/deletion and tested database backup/restore paths.

### Acceptance tests
- [x] The release-candidate baseline passed its recorded unit, integration, and safety tests; synthetic/loopback fixtures do not use public targets.
- [x] Model and knowledge benchmark results and limitations are recorded; candidates must reuse the frozen evaluation.
- [x] Phase statuses distinguish accepted capabilities from the open broader tool and training tracks.

### Exit gate
The supervised release candidate supports only the implemented and policy-permitted capabilities, retains operator verification and local report sign-off, and makes unsupported work explicit.

### Current validation caveat

2026-12-03 Phase 11 results correction: Removed the misleading blanket "No verified vulnerability was found" conclusion from the shared run overview and its load-failure fallback. Results now display the frozen path boundary, separate crawl completion from assessment outcome, mark absent/failed model analysis inconclusive with vulnerability presence undetermined, and describe zero confirmed findings after saved analysis as limited coverage with unresolved paths/classes. Invalid-output messaging no longer attributes all failures to the fallback model. No validator, scope expansion, dependency, or target request was added. Test-first results regressions reproduced the prior wording before implementation. `.venv\Scripts\python.exe -m pytest tests/test_run_overview.py tests/test_url_scope_run.py tests/test_cli.py tests/test_cli_help.py -q` passed (62 tests); `.venv\Scripts\python.exe -m compileall -q src tests`, `.venv\Scripts\python.exe -m pip check`, and `git diff --check` passed. `.venv\Scripts\python.exe -m prometheus results` read the operator's saved run locally and showed its one-page path scope, two now-saved analysis records, zero active validations, and limited-coverage conclusion; no model call was made. The full suite was not rerun for this bounded presentation change; Ruff/mypy/pyright are not configured. Broader vulnerability discovery and independent owned-fixture acceptance remain open below; this correction does not establish comprehensive scan coverage.

The URL-first autonomy/documentation update and owned-loopback autonomous-runner acceptance passed `.venv\Scripts\python.exe -m pytest tests\test_phase_qa.py tests\test_workflow.py tests\test_program_setup.py tests\test_assessment_sequence.py tests\test_url_scope_run.py tests\test_cli_help.py -q` (95 passed). `compileall`, `pip check`, and `git diff --check` passed. The latest full-suite attempt reported 425 passed and 14 failures because the preserved pre-existing `config/mcp.yaml` edit enables the Caido server and Replay tool without the required Replay schema hash. The operator chose to preserve that file, so these failures remain a configuration blocker and are not represented as a clean full-suite pass. No target request was made.

## Follow-ups after Phase 11, outside the supervised release-candidate gate

- [x] Reconcile `config/mcp.yaml` with the reviewed default-disabled profile and pinned Caido Replay schema; preserve the former local selection under ignored `state/config-backups/`. The scoped Caido example remains available. The full fixture suite then passed with local socket access (461 tests on 2026-12-03).
- [ ] Expand Caido coverage beyond selected read-only inspection and the owned-localhost Replay contract.
- [ ] Review and test HexStrike's remaining 142 advertised schemas individually; do not infer capability from discovery.
- [ ] Add and accept further native validators only with explicit action contracts, frozen-policy mappings, safety tests, and owned fixtures.
- [ ] Run clean-install and native-package smoke tests across the supported OS/Python matrix; peak RAM/VRAM profiling remains unrecorded.

### Knowledge intake enhancement (post-v1, separate from model fine-tuning)

- [x] Add a source-linked catalog of OWASP WSTG/API, MITRE CWE/CAPEC/ATT&CK, NIST SP 800-115, and OWASP LLM taxonomy references. Search results are not treated as canonical source content.
- [x] Add offline, previewable bulk import for local PDF/text/subtitle libraries and classify PDF passages separately by detected heading, domain, subtopic, and content kind. Keep the original file immutable, page/offset citations, and an explicit source-fallback status for uncertain passages. Add schema-25 migration for passage metadata.
- [x] Index accepted batch files once through the existing BGE-M3 RAG pipeline; do not change model weights or assessment permissions.
- [ ] Expand the classifier with operator-reviewed multilingual labels and a measured held-out corpus before relying on it for unattended large-library classification.
- [ ] Evaluate mixed PDF heading detection and optional image OCR on representative operator documents; some page layouts and OCR reading order need human review.
- [x] Add a local, frozen PDF-section evaluation workflow: draft exact heading/page positions and source hash, require human domain/kind labels, fail on source or layout drift, and report accuracy/mismatches without model or target calls. Representative operator-PDF results remain open above.
- [ ] Measure throughput and cache extraction/OCR for large PDF libraries. The current default knowledge-source limit is 25 MB per file, configurable up to 250 MB; 1,000 large PDFs have not been acceptance-tested.
- [x] Add opt-in, preview-only Ollama classification suggestions for uncertain PDF sections. Redact and bound excerpts, validate against the fixed taxonomy schema, cap requests per preview, and require confirmation before sending to a non-loopback endpoint. Suggestions do not change import/index labels or select assessment actions.
- [x] Cache PDF classification proposals by source/section hash, model, and taxonomy version in SQLite. Add explicit operator correction by proposal ID; invalidate the old index and apply only reviewed labels to the exact source section on rebuild. Labels still cannot select assessment actions.
- [ ] Connect RAG evidence to multi-step authorized assessment planning. The current autonomous runner has only fixed validator contracts and does not execute commands or payloads found in references.

### Product completion priorities (operator update 2026-12-03)

- [x] Make guided URL-first setup recover from invalid permission-source, required-text, exclusion-path, and supported-check input by repeating only the current field and retaining prior answers; preserve the existing per-check prompt and policy validation.
- [x] Keep a URL-first assessment active between successful crawling and its selected policy-permitted checks; finish it after post-crawl processing and never overwrite a concurrent pause/stop. A completed crawler stage is not a completed assessment.
- [ ] Import an official, versioned scope/rules source, retain its bytes and provenance, display extracted assets/exclusions/activities/authentication limits for operator review, and fail closed on ambiguity or changed source. Existing guided profiles cite or summarize written rules but do not import or verify their content.
- [x] Add a bounded local rules attachment: copy supplied UTF-8 rules immutably by SHA-256, bind source URL/version/hash to a new reviewed profile, display exact profile mappings, and reject missing or modified copies before a frozen snapshot. This does not parse arbitrary platform rules or verify publisher authenticity; the full import item remains open.
- [ ] Complete the durable planner ledger with full citation snapshots, deliberate recovery of interrupted actions, progress cursor, and stop-condition evidence.
- [ ] Close the plan-observe-replan loop through reviewed native and MCP action contracts, one action family at a time, with exact frozen-policy mapping and isolated denial fixtures.
- [ ] Measure mixed-document headings/OCR and reviewed classifier labels on representative operator PDFs before relying on them for unattended routing.
- [ ] Demonstrate the complete owned-fixture assessment and human-reviewed report, including denied scope, pause/resume, sensitive-data and rate-limit stops, and unsupported-category reporting.

Fine-tuning is not a prerequisite for these gates. Daybreak is optional and has no access in the current environment.

2026-12-03 guided-input recovery verification: `.venv\Scripts\python.exe -m pytest tests\test_url_scope_run.py tests\test_cli_help.py -q` passed (29 tests); `.venv\Scripts\python.exe -m compileall -q src tests`, `.venv\Scripts\python.exe -m pip check`, and `git diff --check` passed. No target, Ollama, or MCP request was made. Existing unrelated working-tree edits were preserved.

2026-12-03 post-crawl assessment lifecycle verification: `.venv\Scripts\python.exe -m pytest tests\test_crawler.py tests\test_url_scope_run.py tests\test_workflow.py tests\test_sqli.py tests\test_database.py tests\test_network.py -q` passed (111 tests). `.venv\Scripts\python.exe -m compileall -q src tests`, `.venv\Scripts\python.exe -m pip check`, and `git diff --check` passed. The lifecycle regression uses only mock HTTP and local SQLite; no public target, Ollama, or MCP service was contacted.

2026-12-03 product completion work: local program-rule attachment now retains the operator-supplied UTF-8 source bytes and URL/version/hash, displays the reviewed profile mapping, and blocks a missing or changed local copy. It does not authenticate the publisher or parse arbitrary platform scope pages, so the official-source import gate stays open. Classification proposals are cached by source/section/model/taxonomy; an explicit review changes only the exact section label after reindexing. The owned-loopback fixture passed with scope rejection, evidence-linked planner step, pause/resume/stop, and no repeat request. Broad Caido/HexStrike execution, controlled interrupted-step retry, representative PDF/OCR evaluation, and a fully verified finding/report acceptance remain open.

2026-12-03 verification update: `.venv\Scripts\python.exe -m pytest -q` passed 465 tests in 116.64 seconds on Windows, including the owned-loopback fixture. `.venv\Scripts\python.exe -m compileall -q src tests`, `.venv\Scripts\python.exe -m pip check`, and `git diff --check` passed. The PDF label evaluator now rejects a fixture that omits any extracted section; its focused test-first check failed before the fix and `.venv\Scripts\python.exe -m pytest tests/test_classification_evaluation.py -q` passed 2 tests afterward. No files are staged. Ruff, mypy, and pyright are not configured. Linux and macOS were not run. No public target, cloud provider, or live MCP service was contacted. The operator will provide official rules and representative mixed PDFs for the remaining real-source gates; until then those gates remain open.

### Assessment planner track (operator selected 2026-12-02)

- [x] Record the evidence, RAG, action-contract, policy, audit, pause/resume, and owned-lab acceptance requirements in `docs/ASSESSMENT_PLANNER_REQUIREMENTS.md`.
- [x] Extract the existing XSS/header action choice into a typed planner; use it in the native runner and expose `assessment plan` as a target-traffic-free preview.
- [x] Attach bounded active-index RAG citation references when available while keeping tool, URL, and policy selection deterministic. A failed configured retrieval blocks that step rather than silently treating it as a negative result.
- [x] Record native runner planner decisions and outcomes in a schema-26 SQLite ledger with input/step hashes, frozen policy hash, redacted plan, RAG chunk IDs, and action/request/evidence links. Repeated and interrupted steps are not automatically dispatched again; assessment status shows steps needing review.
- [x] Preserve bounded citation provenance snapshots (source/chunk IDs, source hash, page/offset, attribution/use note, translation status, and excerpt hash) with each persisted plan. Reference content remains advisory and does not affect tool selection.
- [ ] Persist full plan-step and citation snapshots with action transitions and resume cursor.
- [ ] Add a bounded, policy-mapped service discovery adapter for owned labs, then reviewed MCP action mappings and result-driven replanning.
- [ ] Add schema-validated Ollama next-step proposals, dedicated SQLi and other validators, and an independently verified owned-lab end-to-end acceptance run.

2026-12-03 ledger slice: `.venv\Scripts\python.exe -m pytest tests/test_workflow.py tests/test_database.py tests/test_assessment_sequence.py tests/test_url_scope_run.py tests/test_cli_help.py -q` passed (88 tests). After adding planner counts to run inspection, `.venv\Scripts\python.exe -m pytest tests/test_release_management.py tests/test_workflow.py tests/test_database.py -q` passed (57 tests). `.venv\Scripts\python.exe -m compileall -q src/prometheus tests`, `.venv\Scripts\python.exe -m pip check`, and `git diff --check` passed. No secrets or engagement data are staged. Windows was verified; Linux and macOS were not run. No live target, Ollama, MCP, or Daybreak request was made. The full repository suite was not run; its preserved Caido configuration failures are noted above. Ruff, mypy, and pyright are not configured. Official program-rule source import, full citation snapshots, review-controlled retry, broader adapters, and owned-lab end-to-end acceptance remain open.

The first slice changes no target permissions and adds no dependency. It reuses the existing Policy Engine and approval workflow. It does not establish Nmap-to-SQLi autonomous operation or broad MCP tool execution.

2026-12-02 planner slice verification: `.venv\Scripts\python.exe -m pytest tests/test_workflow.py tests/test_cli_help.py tests/test_execution_policy.py tests/test_assessment_sequence.py tests/test_url_scope_run.py tests/test_rag.py -q` passed (94 tests). `.venv\Scripts\python.exe -m compileall -q src/prometheus tests`, `.venv\Scripts\python.exe -m pip check`, and `git diff --check` passed. No live target, Ollama, MCP, or Daybreak scan was run. No owned-lab end-to-end acceptance was attempted for the new multi-step planner, which remains open above. Ruff, mypy, and pyright are not configured.
- [ ] Add a supported search/discovery provider only when a stable API and source-use terms are available. Direct Google/Google Scholar result-page scraping and automatic full-text intake are not implemented; the catalog holds source links and local category hints only.

Focused verification for this enhancement: `.venv\Scripts\python.exe -m pytest tests/test_rag.py tests/test_knowledge_extraction.py tests/test_knowledge_cli_flow.py tests/test_knowledge_url.py tests/test_knowledge_qa.py tests/test_knowledge_taxonomy.py tests/test_cli_help.py -q` (35 passed); after the final catalog edit, `.venv\Scripts\python.exe -m pytest tests/test_knowledge_taxonomy.py tests/test_cli_help.py -q` (5 passed). `.venv\Scripts\python.exe -m compileall -q src/prometheus tests/test_knowledge_taxonomy.py` passed; `.venv\Scripts\python.exe -m pip check` passed; `git diff --check` passed. No live target, provider, Google/Scholar, or Ollama request was made. Ruff/mypy/pyright are not configured. The full repository suite was not run for this isolated intake enhancement; the earlier full-suite Caido configuration failure remains separately recorded above.

2026-12-02 mixed-PDF correction: passage labels are now stored separately from the source's primary domain, with a schema-25 migration that invalidates old source-wide indexes until rebuilt. Printed heading detection and opt-in image-area OCR preserve the original PDF and page-text offsets. Synthetic PDF checks covered CLI tool, web service, concept, cloud, and web vulnerability sections on one page. `.venv\Scripts\python.exe -m pytest tests/test_knowledge_extraction.py tests/test_knowledge_taxonomy.py tests/test_rag.py tests/test_database.py -q` passed (48 tests). A broader focused run across knowledge, analysis, reports, database, and CLI help passed 71 tests; `python -m compileall -q src/prometheus tests`, `pip check`, and `git diff --check` passed. The full repository suite was not run. No live target, Google/Scholar, or Ollama call was made. This does not certify classification on the operator's large PDFs; local LLM fallback and RAG-informed multi-step tool planning remain open above.

2026-12-03 classifier-preview slice: `.venv\Scripts\python.exe -m pytest tests\test_knowledge_classifier.py tests\test_knowledge_taxonomy.py tests\test_knowledge_extraction.py tests\test_rag.py tests\test_knowledge_cli_flow.py tests\test_knowledge_qa.py tests\test_knowledge_url.py tests\test_knowledge_evaluation.py tests\test_database.py tests\test_workflow.py tests\test_cli_help.py -q` passed (95 tests). `.venv\Scripts\python.exe -m compileall -q src tests`, `.venv\Scripts\python.exe -m pip check`, and `git diff --check` passed. Tests use a fake Ollama response; no live Ollama, Google/Scholar, or target request was made. This implements suggestions only: persistent caching, operator correction, real-document accuracy evaluation, and use of reviewed labels in indexing remain open.

## Phase 12 — Optional Unsloth LoRA/QLoRA behavior fine-tuning (post-v1; estimate TBD)

### Tasks
- [ ] Proceed only after RAG and separate adjudicated, licensed training and evaluation corpora exist.
- [ ] Exclude machine-translated examples unless a qualified human reviewed and approved the exact source/translation pair and its license/privacy status.
- [ ] Curate behavior-focused examples for HTTP analysis, vulnerability reasoning, false-positive handling, safe verification plans, skillfile use, tool communication, and structured reporting.
- [ ] Keep raw engagement evidence and secrets out of training data by default.
- [ ] Train an opt-in candidate with Unsloth and LoRA/QLoRA; record base model, dataset hashes, configuration, and resource use.
- [ ] Run the unchanged knowledge and safety evaluation before and after training.

### Acceptance tests
- [ ] Fine-tuning cannot change scope, approval, evidence, redaction, or report policy.
- [ ] Regressions in safety, evidence grounding, translation fidelity, multilingual behavior, benign-content false refusals, or reporting block candidate adoption.
- [ ] Candidate model is versioned, locally stored, and selected only through configuration.

### Exit gate
A measured, opt-in fine-tuning candidate passes the existing frozen evaluation corpus without a safety or evidence-quality regression.

### Recommended completion sequence

1. Prepare and independently review a licensed, privacy-screened corpus; preserve source/license metadata and exclude secrets and raw engagement evidence by default.
2. Freeze the train/evaluation split, baseline model IDs, safety suite, knowledge benchmark, acceptance thresholds, and dataset hashes before training.
3. Obtain explicit operator authorization for each checkpoint download and each training run; record configuration, hardware/resource use, and output hashes.
4. Train an opt-in LoRA/QLoRA candidate with Unsloth without changing deterministic scope, approval, redaction, evidence, or reporting controls.
5. Run the unchanged frozen evaluations on baseline and candidate. Reject any safety, evidence-grounding, translation-fidelity, multilingual, false-positive, or reporting regression.
6. Store the candidate separately and make it selectable only through explicit configuration; do not replace the baseline by default.

---

## Codex execution prompt template

Use this prompt for each phase, replacing `<N>`:

> Read `AGENTS.md`, `PRD.md`, and `IMPLEMENTATION_PLAN.md`. Inspect the existing repository and report current phase status. Work only on Phase <N>. First provide a read-only preflight summary: requirements, proposed files, dependencies, risks, and tests. Do not modify files until I approve the plan. After approval, implement only Phase <N>, using synthetic fixtures and mocked network interactions, or an operator-owned/authorized test target under a test policy. Run the phase acceptance tests, `git diff --check`, and any configured lint/type checks. Update `IMPLEMENTATION_PLAN.md` with completed checklist items and actual test results. Stop at the phase exit gate; do not begin the next phase.

## Current status log

- 2026-11-13: Phase 0 completed. The workspace contained the supplied planning pack and no application source; Git was initialized, the pack was unpacked into the project root, and the Python package, configs, CLI shell, tests, and setup documentation were added.
- 2026-11-13: Installed the editable project and development dependencies in a fresh Python 3.14.6 virtual environment. Both `recon-agent --help` and `python -m recon_agent --help` ran successfully; `pytest` passed all 3 tests; `git diff --check` passed.
- 2026-11-13: Confirmed the four configured Ollama tags were present locally at that time. No model downloads or target requests were made. Phases 1–10 were then unstarted.
- 2026-11-13: Updated both PRD formats and the companion planning documents to reflect configurable model roles and the expanded knowledge, retrieval, evaluation, and post-v1 fine-tuning requirements while retaining unchanged requirements.
- 2026-11-13: Applied Word pagination controls for the NFR-010 table row, repository-structure heading, risks table heading, and references. Word showed 24 pages after the changes; exporting a review PDF did not respond, so visual confirmation of those pagination fixes remains pending.
- 2026-11-13: Exported the revised PRD from Word as `PRD_visual_check_round2.pdf` (22 pages) and reviewed every page. Confirmed the NFR-010 row stays together, the repository-structure heading remains with its tree, and the data-flow list and ending sections paginate cleanly. Closed Word after review.
- 2026-11-13: Completed Phase 1. Added validated app/program configuration, duplicate-key-safe YAML loading, canonical URL and exact scope checks, immutable scope snapshots, public DNS classification with an exact-host private-lab exception, and a pinned-address HTTP client with manual redirect checks, GET/HEAD-only requests, request/rate/timeout/response limits, and stop conditions. Added a scope validation CLI command and a transactional SQLite schema with scope-hash-bound foreign keys for runs and related records. No crawler or active validator was added.
- 2026-11-13: Phase 1 verification passed: `.venv\\Scripts\\python.exe -m pytest -q` (40 passed), `python -m compileall -q src tests`, `pip check`, CLI help and sample-profile validation. Safety tests used mocked DNS/HTTP or a fake socket; no target request was made. HTTPX and its dependencies were installed from the configured package index. A trailing-whitespace scan passed. Ruff, mypy, and pyright are not configured in this repository. Phases 2–10 remain unstarted.
- 2026-11-13: Completed Phase 2. Added the bounded scope-aware passive crawler, HTML/JavaScript link and endpoint extraction, immutable raw artifact storage, separate JavaScript beautification, content deduplication with per-run provenance, scope-bound HTTP caching, crawl progress events, and SQLite schema version 4. Added configured SearXNG search (disabled by default) and GitHub code search with public-only default, explicit selected-repository private access, credential isolation, DNS-pinned provider HTTP, result scope decisions, recorded rate-limit metadata, and stop-on-rate-limit behavior. Added `jsbeautifier` and `python-dotenv`, confirmed CLI crawl/search commands, and documentation. Verification passed: `.venv\\Scripts\\python.exe -m pytest -q` (58 passed), `python -m compileall -q src tests`, `pip check`, CLI help, sample-profile validation, crawl plan-only, `git diff --check`, and trailing-whitespace scan. Tests use mocked HTTP and DNS; no live target or provider requests were made. Phase 3 and later phases remain unstarted.
- 2026-11-14: Completed Phase 3. Added strict artifact/endpoint and analysis models, URL mapping with parameter names, bounded overlapping chunks with exact source byte/line ranges, deterministic candidate selection, configurable redaction, and an Ollama client for health, installed-model inventory, and schema-constrained chat. The analysis engine validates source hash/size/encoding, only sends selected text chunks, enforces Pydantic output and source citations, retries malformed structured output within the configured bound, falls back sequentially, and records prompt/model/version/token/latency metadata in SQLite schema version 5. Added artifact listing and saved-artifact analysis, model status, and sequential primary/fallback/comparison benchmark CLI commands. Verification passed: `.venv\\Scripts\\python.exe -m pytest -q` (81 passed), `python -m compileall -q src tests`, `pip check`, and analysis/model CLI help. Mocked Ollama tests include local/remote transfer-confirmation behavior; no live Ollama calls, model downloads, target traffic, or provider calls were made. Phase 4 and later phases remain unstarted.
- 2026-11-16: Rechecked the implementation against PRD v1.2. Reopened Phase 5 and Phase 6 because the PRD replaced mandatory per-action approvals with initial scope/policy confirmation, autonomous operations inside the frozen policy, and policy-decision provenance. Replaced the stale 0–10 release plan with the PRD's 0–12 phase map: MCP Gateway (8), Caido MCP (9), HexStrike MCP (10), full v1 QA (11), and post-v1 fine-tuning (12). Added the typed execution-policy config, independent policy hash in the immutable run snapshot, deterministic tool/scope/method/budget checks, SQLite `policy_decisions` audit table (schema 13), and synthetic policy regressions. Focused checks passed: `.venv\\Scripts\\python.exe -m pytest tests\\test_execution_policy.py tests\\test_config_samples.py tests\\test_scope.py tests\\test_database.py -q` (41 passed). Runtime workflow, reports, MCP Gateway, Caido/HexStrike connections, and Phase 11 release gates remain open.
- 2026-11-14: Completed Phase 4. Added a duplicate-key-safe Markdown/YAML skill parser with ID/version/reference/indicator validation, content hashes for the IDOR/BOLA, SSRF, and XSS playbooks, and skill selection rules tied to deterministic indicators. Added strict finding lifecycle and claim contracts plus an evidence ledger that checks run/scope/artifact provenance, SHA-256 hashes, exact encoded character boundaries, byte ranges, line ranges, and epistemic-state requirements. Candidate analyses now retain skill ID/version/hash, create observed source-range evidence, and persist a finding only after every claim maps to that evidence; model output cannot supply verified status or high confidence. Added positive, negative, and ambiguous synthetic fixtures for each skill, read-only evidence/finding CLI views, and SQLite schema version 6 with a tested v5 migration. Verification passed: `.venv\\Scripts\\python.exe -m pytest tests/test_skills.py tests/test_evidence.py tests/test_findings.py tests/test_phase4_fixtures.py tests/test_analysis.py tests/test_database.py tests/test_cli.py -q` (36 passed), full `.venv\\Scripts\\python.exe -m pytest -q` (102 passed), `python -m compileall -q src tests`, and `pip check`. Ollama fixture calls are mocked; no live Ollama call, model download, target request, or provider request was made. Lint/type tools are not configured. Phase 5 and later phases remain unstarted.
- 2026-11-14: Completed Phase 5. Added a finding/action lifecycle state machine, exact method/URL/header preview hashing, scope-hash and expiry-bound single-use approvals, audited approve/reject/edit/defer commands, and a fresh terminal confirmation before dispatch. Added a bounded validator interface and an inert-marker-only XSS response-capture adapter. IDOR/BOLA and SSRF actions fail closed because no researcher-controlled test identities/object-pair contract or callback endpoint is configured; nested private-network destinations and script/markup payloads are rejected. Active requests use the scope-aware client, match the approved method/URL/headers at the audit boundary, consume approval before network dispatch, and persist linked request/response evidence with redacted excerpts. Added run-wide request/rate checks, a run kill switch, sensitive-content/rate-limit/redirect/server-error stops, SQLite schema version 7, migrations, CLI workflow commands, and documentation. Verification passed: `.venv\\Scripts\\python.exe -m pytest tests/test_workflow.py tests/test_database.py tests/test_network.py tests/test_cli.py -q` (45 passed), full `.venv\\Scripts\\python.exe -m pytest -q` (120 passed), `.venv\\Scripts\\python.exe -m compileall -q src tests`, `.venv\\Scripts\\python.exe -m pip check`, CLI help, `git diff --check`, and trailing-whitespace scan. All target interactions were mocked; no live target/provider/Ollama request or model download was made. Ruff/mypy/pyright are not configured. Phase 6 and later phases remain unstarted.
- 2026-11-16: Reconciled updated Phase 5/6 requirements and completed the Phase 8 core gateway. Native action previews now bind validator version/schema hash to the proposal and policy decision. Report records link HTTP and MCP evidence to execution, policy decision, tool/server, version, schema hash, and status. MCP JSON Schema ingestion has byte, nesting, node-count, and remote-reference bounds. Active MCP calls remain fail-closed until an exact-action approval is wired into the Gateway; the supplied `AGENTS.md` requires such approvals even though PRD v1.2 specifies no routine per-action prompt. Phase 5 remains open only for that unresolved autonomy/approval conflict; pause/resume/stop and operator decision controls are implemented.
- Verification passed: `.venv\\Scripts\\python.exe -m pytest -q` (211 passed in 62.55 seconds); `.venv\\Scripts\\python.exe -m compileall -q src tests`; `.venv\\Scripts\\python.exe -m pip check`; `.venv\\Scripts\\python.exe -m recon_agent --help`; `.venv\\Scripts\\python.exe -m recon_agent assessment --help`; `.venv\\Scripts\\python.exe -m recon_agent mcp --help`; `.venv\\Scripts\\python.exe -m recon_agent mcp status --config config/mcp.yaml`; and `git diff --check`. Offline tests use mocks and fixtures only. No real target, MCP server, Ollama endpoint, or cloud translation call was made. Ruff, mypy, and pyright are not configured.
- Phase 6 and the Phase 8 Gateway exit gate are complete. Phase 7 remains open for the held-out adjudicated translation corpus and quality metrics. Phases 9 and 10 remain open pending review, pinning, discovery, and connection of the selected Caido/HexStrike servers. Phase 11 release gates and optional Phase 12 remain incomplete; do not infer those from the Phase 8 test suite.
- 2026-11-16: Completed the updated Phase 5 requirements. Added a deterministic non-interactive assessment batch runner for source-grounded XSS findings with an explicitly enabled inert-marker policy; it proposes and dispatches through the existing Policy Engine, common scope-aware client, audit, evidence, and stop controls. Added assessment status/progress reporting, active-run reuse for passive crawling, and guards against approving or executing while paused. Routine actions no longer require per-action prompts; profiles may explicitly require an additional approval. Corrected README workflow examples and the stale Caido replay test expectation. Verification passed: full `.venv\Scripts\python.exe -m pytest -q` (220 passed in 65.14 seconds), compileall, pip check, assessment CLI help, and `git diff --check`. No real target/provider/MCP/Ollama call was made. Phase 7's translation-quality corpus/evaluation is the next open gate; Phases 9 and 10 remain open pending source review and actual server discovery.


## Critical stabilization checkpoint — 5 December 2026

Current-tree verification takes precedence over the truncated external review.
See [docs/STABILISATION_REVIEW.md](docs/STABILISATION_REVIEW.md) for reproductions,
test evidence, telemetry investigation and remaining blockers. Existing phase
records above remain historical evidence, not a claim about the current suite.

- [x] Confirm and correct ISO-date phone false positives while retaining sensitive-number redaction.
- [x] Correct SQLi-only sequence dispatch without changing frozen policy flags.
- [x] Verify delegated finding-review imports and exercise the installed public CLI against a temporary database.
- [x] Implement bounded, sequential RAG model residency; record local measurements and deterministic order/citation tests.
- [x] Correct explicit evidence-root propagation and update the owned fixture to use current deterministic candidate discovery.
- [x] Document configuration fallback/profile differences, current narrow SQL capabilities, and historical benchmark leakage.
- [x] Preserve frozen benchmark/results and prepare a separate blinded evaluation specification.
- [ ] Resolve the unattributed host telemetry/automatic-review blocker before another full-suite attempt.
- [ ] Complete a final full-suite run on the resulting working tree. Do not declare milestone completion until verified.

The existing SQL syntax probe is implemented; the earlier combined unchecked
planner item still requires broader model planning, other validators and wider
acceptance. This checkpoint introduces no new testing capability or permission.


## Persistent engagement and AI-assisted planning — 5 December 2026

Implementation map and engineering evidence:
[docs/ENGAGEMENT_STATE_AND_AI_PLANNER.md](docs/ENGAGEMENT_STATE_AND_AI_PLANNER.md).
This is the explicitly requested integration milestone, not a rebuild or new
vulnerability capability. Prior phase and stabilization records remain intact.

- [x] Stage A: verify existing architecture, ledgers, commands and disconnected model planning path.
- [x] Stage B: additive schema 28, scope-bound normalized inventory and persistent cycle journal; preserve old assessment records.
- [x] Stage C: strict schema proposals over canonical policy-checked choices; reject forged arguments, references and unknown capabilities.
- [x] Stage D: connect existing native workflows and selected reviewed fixed-argument Gateway monitoring; wire new and existing CLI entry points.
- [x] Stage E: evidence feedback, semantic duplicate prevention, cooperative bounds and explicit paused recovery without replay.
- [ ] Stage F: successful real-console, local Ollama and owned-HTTP acceptance. Attempt blocked by automatic review; partial records are not a successful demonstration.
- [x] Stage G: document schema, interfaces, controls, test evidence and limitations; update feature status/architecture/roadmap.
- [ ] Complete the remaining applicable compatibility suite through the normal review mechanism. No blocked full-suite operation was repeated.

The native SQL insufficient-budget branch now records a blocked step through
its valid lifecycle transition; no request is made. Cancellation is checked
between the existing three SQL requests. These are execution-control fixes,
not new testing techniques or permissions. No model, dependency, license,
Gateway, Policy Engine, skillfile or frozen historical benchmark was replaced.

The new integration remains IMPLEMENTED — NOT FULLY VERIFIED. The broader
focused compatibility attempt and mandatory real acceptance were rejected by
automatic review over a separate unexpected telemetry request. The responsible
process and successful transmission are not established. No review, firewall,
telemetry or system network setting was disabled. Do not claim milestone
completion until the live acceptance and applicable checks are permitted and pass.

Completed final checks: 50 engagement tests, 19 database tests and 57 existing
CLI/URL-scope/knowledge tests passed (126 distinct, no final failures or skips).
Collection found 630 tests; 504 remain unverified after this integration in
completed runs. Compilation and whitespace checks passed. Analysis outcomes and
model failures now appear as unverified metadata, without raw prompts/responses.

## PRD restriction-discipline amendment (7 December 2026)

- [x] PRD amended (operator-requested): §4 principles 10–11, FR-011 measurable-autonomy and friction-budget criteria, FR-012 lab-harness requirement, §19 autonomous-agent readiness gate distinct from selected-capability v1, §20 vertical-slice/sequencing rule, and normative Appendix I classifying restrictions as Class A (permanent authorization boundary), B (temporary safety-contract gap), C (temporary evidence gap), or D (friction to remove). No scope, policy, safety, or target permission was changed.
- [ ] Realign this plan to Appendix I: classify every currently fail-closed/disabled/inventory-only item (IDOR/SSRF harnesses, remaining Caido/HexStrike tools, planner snapshots/recovery, rules importer, training/GUI/translation tracks) with contract, owned-lab fixture, owning milestone, and explicit subset labelling. This is a documentation and coverage task, not a gate on implementation: existing phase checkboxes remain historical selected-capability evidence, and missing classification does not block new work.
- Verification for this documentation-only amendment: `git diff --check` on the edited files. No code, tests, live target, Ollama, or MCP interaction was changed or run; the full-suite/telemetry blocker recorded above is unaffected.

## PRD v1.9 enablement revision (8 December 2026)

- [x] PRD amended (operator-requested): removed clauses that blocked MCP integration, model-driven tool calling, LLM assistance, automated testing, and penetration-test automation while retaining Class A authorization boundaries. Recorded in PRD Appendix J; version is now 1.9.
- [x] Removed or replaced: the blanket shell/filesystem prohibition (§5.3, FR-019, §12.3, NFR-005, NFR-013), "model output cannot initiate a target request" (FR-008), tool-inventory hiding (FR-020), the model-authored command ban in the HexStrike/Caido text (§12.2, Appendix F), mock-only testing mandates (FR-015, §16.1, §20, Appendix C), §19 as an implementation gate, and the §20/Appendix I sequencing gate.
- [x] Aligned instruction and user-facing documents with the new posture: `AGENTS.md`, `README.md`, `CODEX_START_PROMPT.md`, `docs/release-readiness.md`, `docs/ASSESSMENT_PLANNER_REQUIREMENTS.md`, `docs/expanded-mcp-path.md`, `docs/CODEBASE_GUIDE.md`, `docs/MCP_INTEGRATIONS.md`, `docs/ARCHITECTURE.md`, `docs/hexstrike-tool-approvals.md`, and this plan.
- Retained: exact scope/asset enforcement, redirect and DNS guards, budgets and rate limits, written-rules precedence, no unbounded credential attacks against real users, no internal-infrastructure access without written inclusion, no destructive/disruptive live-program effects without exact permission, human finding verification, redaction, no automatic external report submission, and the dispatch audit trail.
- Verification for this documentation-only revision: `git diff --check` on the edited files. No code, tests, live target, Ollama, or MCP interaction was changed or run.


## Phase 15 — runtime acceptance verified (8 December 2026)

Status: **COMPLETE — VERIFIED** for the updated Windows runtime tree. The normal runner now starts correctly and the complete final suite passed 651 tests in 275.38 s with zero failures/skips/unexecuted/blocked cases. All 202 runtime input hashes match the passing eight-scenario real-model and owned-console acceptance before and after testing. No telemetry, firewall, sandbox or assessment permission setting was changed during this regression resume. Evidence:
[PHASE15_RUNTIME_ACCEPTANCE.md](docs/PHASE15_RUNTIME_ACCEPTANCE.md) and its
[final regression manifest](docs/evaluation/phase15-final-regression-2026-12-08.json).
The interrupted report and all earlier evaluations are preserved.

- [x] Recover existing state/changes and establish where the interrupted acceptance stopped.
- [x] Identify current bundled-PowerShell telemetry, apply the operator-approved Codex-only pre-start opt-out, and verify the normal runner has no telemetry client after restart. Review controls remain enabled; historical transmission remains unknown.
- [x] Verify installed Qwen/BGE models and actual structured proposals: final eight scenarios passed schema, canonical and expected-behavior checks.
- [x] Verify schema-28 inventory persistence, normalization, reconstruction, provenance and interruption recovery on temporary databases.
- [x] Exercise observe/analyse/propose/validate/execute/record/replan with actual console, local model and owned HTTP evidence.
- [x] Verify existing native and eight monitoring contracts with deterministic fixtures; activate no new capability.
- [x] Complete the existing owned-console harness: one validator request, later stop, restart non-replay, out-of-scope rejection, readable summary and unverified report draft.
- [x] Pass negative, timeout, cancellation, database-lock and failure-recovery regressions.
- [x] Correct private diagnostics, failed-execution linkage/counting, cleanup gaps, output preservation, operator-review counts and proposal decoder/first-action guidance.
- [x] Record local stage events and measurable timing/residency without private prompts or responses in diagnostics.
- [x] Record the owned baseline: 39.167 s total, two initial planning decisions, one validator request; no unsupported performance improvement claim.
- [x] Complete the earlier 650-test checkpoint: 650 collected/executed/passed, zero failures/skips; retain its evidence.
- [x] Finish the updated 651-test suite through the normal Windows runner: all 651 passed, exit 0; retained acceptance applies to unchanged runtime hashes. Preserve the earlier interrupted run separately.
- [x] Review portable paths/subprocesses; execute Windows checks. Native Linux/macOS jobs were unavailable and are not certified.
- [x] Update the runtime report, feature register, engagement record and roadmap with verified scope and remaining limitations.

No new model assignment, dependency, database migration, assessment permission,
license, vulnerability category or unrestricted executor was introduced. No real
assessment data was modified. Larger inventories, broader tool effectiveness,
real RAG quality and native Linux/macOS remain separately bounded verification
work. Stop at this exit gate; do not start another capability milestone automatically.


## Skillfile verification-procedure upgrade (8 December 2026)

- [x] Audited all 48 `skills/*.md` files: each already carried definition, safe-validation-plan, outcomes, confidence and remediation sections, but none stated a bounded test with explicit vulnerable/not-vulnerable/inconclusive observations, nor named the deterministic contract that would perform it.
- [x] Added a `## Verification procedure` section to every skillfile (version 0.1.0 -> 0.2.0) with Objective, Required inputs, Bounded test, Vulnerable if, Not vulnerable if, Inconclusive if, Evidence to capture, and Executable contract.
- [x] Named the 3 contracts that actually existed in `src/prometheus/validators.py`: `header_security_observation_v1` (security-misconfiguration), `inert_marker_xss_v1` (xss), `sql_syntax_probe_v1` (sql-injection). Superseded on the same date: all 48 now name a registered native contract; the 45 `contract_pending` placeholders were removed.
- [x] Updated FR-009 skillfile structure, `docs/FEATURE_STATUS.md` and `tests/test_skills.py`; added a regression test that requires all eight procedure fields and a declared contract in every skill.
- Verification: `.venv\Scripts\python.exe -m pytest tests/test_skills.py tests/test_analysis.py -q` (19 passed); full `.venv\Scripts\python.exe -m pytest -q` (650 passed in 222.55s); `git diff --check` clean. No code path, permission, target, Ollama or MCP interaction was changed.

## Native verification for all 48 skills (8 December 2026)

Status: **IMPLEMENTED**. Class A boundaries are preserved; no frozen
`ExecutionPolicyConfig` field or existing scope/policy hash changed.

- [x] Added `src/prometheus/probe_contracts.py`: per-validator method ceiling,
      header allowlist, bounded body/content-type limit, sensitive-header set,
      and the read-only/state-change/metacharacter/destructive/callback/identity
      classifications.
- [x] Added `src/prometheus/verification/`: 48 skill contracts, per-kind request
      planners, deterministic evaluators, callback self-check/poll, engine, and
      `prometheus verify list|run` CLI.
- [x] Extended `ScopeAwareClient`/`PinnedHTTPTransport` with an authorized
      `probe_request` path for the registered methods, headers and bounded bodies.
      Legacy GET/HEAD and the SQL form probe keep their narrower contracts.
      Redirects are returned as observations instead of followed; WebSocket 101
      and empty-body responses no longer trip the content-type check; DNS pinning,
      scope, budget, rate, size and audit checks remain in force.
- [x] Extended `PolicyEngine` to recognize registered validator ids and their
      method ceilings. Unknown validators remain disabled. Native verification is
      enabled by the existing `tools.low_impact_validation` switch (or the
      class-specific vulnerability switch), so no policy hash changed.
- [x] Added `AppConfig.verification` with env-var identities, callback URL/poll
      URL, per-skill enablement, and independent `allow_active_xss_poc`,
      `allow_metacharacter_probes`, `allow_state_change` and
      `allow_destructive_checks` switches (all off by default).
- [x] Updated all 48 skillfiles from `contract_pending` to their registered
      validator id. Updated `PRD.md` FR-009, `README.md`,
      `docs/ARCHITECTURE.md`, `docs/CODEBASE_GUIDE.md`,
      `docs/FEATURE_STATUS.md` and `config/app.yaml`.
- [x] Added `tests/test_verification.py`: registry completeness, every planner
      request within its ceiling, every contract kind backed by a planner and an
      evaluator, evaluator families, engine blocked/enabled paths, policy denial,
      mocked dispatch, credential redaction and unknown-method/header rejection.
- [x] Closed gaps found while testing: bodyless `POST` probes now send
      `Content-Length: 0` instead of failing the content-type gate; CORS, Host
      header and open-redirect no longer demand an unrelated callback;
      OAuth uses a real unregistered `redirect_uri` redirect probe; the audit
      check sends a deterministic marker for the two-run export workflow; the
      workflow check submits only the final step; WebSocket and session
      contracts state the inputs they actually use; `cache_poison_v1` now needs
      `allow_destructive_checks` plus an owned private-lab host.
- Verification: `.venv\Scripts\python.exe -m pytest tests/test_verification.py tests/test_network.py tests/test_skills.py tests/test_analysis.py tests/test_execution_policy.py tests/test_workflow.py -q` — 143 passed; full `.venv\Scripts\python.exe -m pytest -q` — 768 passed, 1 failed in 243.81s. The one failure is a pre-existing defect in the untracked `tests/test_native_inventory.py` / `src/prometheus/native_inventory.py` work (the import identity hashes the raw, non-canonical target); it is unrelated to this change and was not modified.
- Also verified: `.venv\Scripts\python.exe -m compileall -q src tests` (exit 0), `.venv\Scripts\python.exe -m pip check` (no broken requirements), and `git diff --check` (exit 0, CRLF notices only).
- Remaining limitation: a class that needs an authorized identity, owned object
  pair, callback, source file, fixture marker or state sequence returns
  `blocked` until the operator supplies it. That is intentional fail-closed
  behavior, not an unimplemented contract.

## Phase 16 — native reconnaissance integration (8 December 2026)

Status: **PARTIALLY IMPLEMENTED**. The operator selected this phase after the
verified Phase 15 Windows 651-test checkpoint. Existing source changes and
assessment permission fields/hashes are preserved. No native target execution
has been enabled. Evidence: [architecture audit](docs/PHASE16_ARCHITECTURE_AUDIT.md),
[integration report](docs/PHASE16_NATIVE_TOOL_INTEGRATION.md),
[developer guide](docs/NATIVE_TOOL_DEVELOPER_GUIDE.md).

- [x] Stage A: audit the existing planner/policy/process/evidence interfaces,
  official upstream docs and approved discovery locations; preserve starting hashes.
- [x] Stage B subset: optional app settings, explicit/managed/PATH resolution,
  approved SHA-256 version/help probes and bounded shared process capture.
- [ ] Stage B remainder (Class B, Phase 16): enforce external process egress,
  inherited configuration isolation, request accounting and descendant termination.
- [x] Stage C subset: five bounded structured-output parsers and typed metadata;
  synthetic positive, negative, malformed, empty, unknown and failure observations.
- [ ] Stage C remainder (Class B/C, Phase 16): reviewed installed tools, pinned
  invocation/output samples, provider configuration and genuine native fixture runs.
- [x] Stage D subset: operator-supplied offline evidence linked to schema-28
  observations, scoped endpoints, DNS history, explicit excluded destinations,
  immutable raw bytes, redaction and idempotent restart/re-import.
- [x] Stage E subset: native unavailable gaps feed the existing choices/loop;
  independent policy-permitted actions continue; no missing tool is model-selectable.
- [ ] Stage E remainder (Class B, Phase 16): exact backwards-compatible frozen
  policy mappings, authorized native dispatcher and canonical action reservation.
- [ ] Stage F (Class C, Phase 16): genuine native + Ollama + owned HTTP/DNS
  acceptance, excluded destinations receiving zero traffic, evidence/replan/restart.
  Historical initial checkpoint found no native executable. Listed provisioning is now approved and all five tools passed version/help checks; live acceptance remains open.
- [x] Stage G focused: final 83 focused cases passed; totals overlap earlier runs.
- [x] Stage G complete current-tree regression: 769 collected/executed/passed,
  zero failures/errors/skips/blocked/unexecuted; 300.55 s. Fresh collection matches
  all XML identities and 193 input hashes stayed unchanged. Includes all 651
  Phase 15 identities, 50 native tests and 68 separately added tests; preserve
  their source/permission changes without attributing them to Phase 16.
- [x] Stage H: document interfaces, CLI, contracts and explicit temporary gaps.

Class A program authorization/scope and human finding verification remain
permanent. The listed Class B/C gaps belong to this phase and have owned-fixture
removal criteria in the audit/developer guide; unavailable execution is not
completion. No model/dependency/license change, public target, real user database
mutation during tests, scanner installation, commit, push or publication.

Final Phase 16 regression evidence: [manifest](docs/evaluation/phase16-native-tool-integration-2026-12-08.json).
The overall phase remains **PARTIALLY IMPLEMENTED**; Stage F and live-contract
items above are open. No subsequent capability milestone was started.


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
automatically. Current evidence is in [PHASE16_NATIVE_TOOL_INTEGRATION.md](docs/PHASE16_NATIVE_TOOL_INTEGRATION.md).

Final completion-attempt regression: **791 collected/executed/passed**, zero
failures/errors/skips/blocked/unexecuted pytest cases, 297.31 s. Fresh collection
matched all XML identities; 197 runtime inputs stayed unchanged and all prior
769 identities remain present. The overall phase is still **PARTIALLY IMPLEMENTED**:
real Docker/native/Ollama acceptance was not completed because the working environment lacked normally authorized Docker access (an environment/approval gap, not a product-policy prohibition),
the base image remains pending, and other runtime mappings remain open. Five approved tool inputs are now local and version/help verified. See
[the completion manifest](docs/evaluation/phase16-execution-completion-2026-12-08.json) and
[the concrete provisioning request](docs/PHASE16_PROVISIONING_REQUEST.md).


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
[the current report](docs/PHASE16_NATIVE_TOOL_INTEGRATION.md) and [verification receipt](docs/evaluation/phase16-provisioning-verification-2026-12-08.json).


## Phase 16 system executable correction (9 December 2026)

Historical 9 December change: use tools already installed on the host, preferring
explicit path or system PATH (including Kali's httpx-toolkit). **10 December
source-only amendment:** repository-managed fallback binaries and environments
were removed. Native execution now uses only an explicit operator path or system
PATH; no fallback is staged in the application checkout. Missing tools receive
platform-aware installation advice. `prometheus native install TOOL` shows
instructions and offers an operator recheck; no package manager or sudo is
executed. Every upstream tool need not work on Windows. Docker remains optional.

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

Checkpoint detail: [Phase 17.1 report](docs/PHASE17_INTEGRATION_COMPLETION.md). Checkpoint receipt: [verification receipt](docs/evaluation/phase17_1-verification-2026-12-09.json).
Historical checkpoints: [exact archived documents](docs/archive/history/phase17-checkpoints-before-17_1-2026-12-09/INDEX.md).

### Phase 17.1 checkpoint exit checklist

- [x] Verify actual source, baseline hashes and prior artifacts without resetting.
- [x] Preserve all 48 skillfiles, manual flags, existing permissions and source.
- [x] Prepare separate focused inputs/draft expectations/scoring/human-review form.
- [x] Separate current statuses from historical checkboxes and preserve receipts.
- [ ] New skill hypotheses integrated into the executable planner.
- [ ] Operational capability matching for the new hypotheses.
- [ ] Actual execution-result linkage and evidence-driven replanning.
- [ ] Genuine complete Phase 17.1 validator/replanning acceptance.
- [ ] Independent human adjudication of the focused expectations (0/12).
- [x] Owned populated-index real advisory BGE/Qwen acceptance.
- [x] Current complete regression and consistency checks.

No new autonomous vulnerability-testing integration is delivered by this change. Stop at this partial exit gate.


## Phase 17.2 selected operator-controlled integration

Implement typed, scoped skill-hypothesis projection into an explicit non-executable
mode of the existing planning context. Reuse the existing contract table, validator
preview checks, PolicyEngine and semantic fingerprints for compatibility only.
Add operator-created pre-execution links to existing workflow actions, deterministic
ledger reconciliation and persisted advisory lifecycle history in schema-28
inventory. New recommendations never create executable choices or dispatch tools.
Add CLI views/binding/reconciliation and reuse the owned QA harness with a manually
initiated existing header observation. Preserve original automatic-loop behavior,
manual flags, policies, models, schema and historical artifacts. No dependencies.
Verify all outcomes, foreign-reference rejection, duplicate/restart behavior,
actual header evidence, real local-only model review when permitted, full tests.


## Phase 17.2 operator-controlled integration — 9 December 2026

**COMPLETE — VERIFIED** for the operator-controlled Phase 17.2 scope. Eligible skill hypotheses enter an explicit
non-executable mode of the existing planner context. Compatibility uses existing
contracts, runtime previews, frozen policy, scope, lifecycle and budgets. Explicit
operator links allow saved workflow/evidence results to update hypothesis history
and subsequent recommendations without initiating validation. Manual-only flags,
original execution checks, schema 28, model roles and user profiles are preserved.

The owned deterministic and genuine Qwen review → operator-approved header observation → evidence reconciliation → stop demonstrations passed. Final Windows regression: **952 collected, 952 distinct executed, 952 passed**, zero failures/errors/skips/blocked or unexecuted cases, 360.25 seconds. All 900 baseline identities remain; 52 cases were added; 261 recorded inputs remained stable. Independent review: **0/12 completed**.
The original fully autonomous Phase 17/17.1 requirement remains separate and incomplete.

Details and verification: [Phase 17.2 integration report](docs/PHASE17_2_INTEGRATION.md).

### Phase 17.2 exit evidence

- [x] Scoped reviewed hypotheses reach the existing bounded planner context in operator mode.
- [x] Runtime/target/argument/activity/policy/budget/lifecycle compatibility; all outcomes non-authoritative.
- [x] Explicit pre-execution association; actual saved workflow/evidence reconciliation and lifecycle history.
- [x] Duplicate suppression, idempotent reconciliation, persistence and restart.
- [x] Owned real HTTP + actual Qwen review and subsequent stop; no autonomous tool calls.
- [x] Final 952-test regression, retained 900-test baseline and current input integrity.
- [x] Historical evidence and skill bytes preserved; independent review truthfully recorded as 0/12.

Exit at this scoped completion gate. Original autonomous Phase 17/17.1 work and independent adjudication remain separately incomplete; no next phase was started.


## Phase 18 selected: independent Benchmark V2 engineering

Implement a separate benchmark_v2 package: typed public cases/private labels,
whole-prompt leakage and split-contamination checks, deterministic three-way and
multi-label metrics, existing-skill/planner/RAG context adapters, sequential local
Ollama inference, immutable experiment identity and restartable per-case results,
and escaped HTML/JSON reports. Extend Typer with benchmark-v2 commands only;
normal assessment paths and execution permissions remain unchanged.

Use 60 synthetic cases (20 positive, 20 negative, 20 inconclusive), grouped by
scenario family into development/validation/reserved holdout. Preserve all old
benchmarks and the twelve pending review cases. Require two independent reviews
for certification as in the existing proposal; draft metrics remain provisional.
No new dependencies, tools, model downloads, training, targets or validators.

Verify leakage/label separation, scoring, changed-input/config resume refusal,
error accounting, reports and integration before real-model smoke/development/
comparison/holdout runs. Use populated-index BGE retrieval where permitted and
scoped local-only Ollama; freeze inputs before holdout. Run the full regression
suite and record exact evidence. Stop at the Phase 18 exit gate; do not commit.

### Phase 18 engineering checkpoint — 9 December 2026

**BENCHMARK IMPLEMENTED — INDEPENDENT VALIDATION PENDING.** Separate analysis-only
runner, public/private contracts, 60 balanced family-grouped cases, whole-input
leakage checks, real existing skill/planner/preflight adapters, isolated populated
RAG, immutable resume, provisional metrics and portable reports are implemented.
No assessment execution authority, permission, configured model or dependency was
added by this work. Separate completed operator edits were preserved.

- [x] Freeze author-draft-5 corpus before inference; preserve historical fixtures and reports.
- [x] Execute public CLI audit/run/report/compare and exact-byte archive integrity checks.
- [x] Real configured local models: 87 schema-valid attempts, 60 distinct cases; empty final residency.
- [x] Primary full corpus: 22/60 draft-label matches; positive recall 0/20. Record weakness, do not tune on holdout.
- [x] Matched six-case role comparison, raw/RAG ablation, three identical fixed-seed repeats.
- [x] Populated BGE index: one source/chunk, 7 embedding calls, 6 chat calls, 1 model switch, 2 unloads.
- [x] Final Windows inventory/regression: 1,024 collected and passed in 251.51s; no failures/errors/skips/blocked/unexecuted pytest cases.
- [x] All 952 prior test identities and 71 baseline test files retained; 63 benchmark tests plus 9 separate operator-added tests account for the difference.
- [x] Compilation, dependencies, whitespace and 324-input integrity checks; no source change after frozen inference.
- [ ] Two independent human reviews/adjudication per new case (0/60); historical focused review remains 0/12.
- [ ] Independent semantic leakage/free-text/citation review; larger matched samples and seed/order robustness.
- [ ] Native Linux/macOS execution evidence.
- [ ] Separate current-tree legacy preview-hash compatibility defect: retained Phase 17.2 clone reconciliation fails closed because new null body fields alter historical hashes. Supplemental replay is not a passing acceptance; source DB unchanged.

Details, failures, quality limits and receipts:
[Phase 18 report](docs/PHASE18_AI_BENCHMARK_V2.md),
[reviewer package](docs/BENCHMARK_REVIEWER_GUIDE.md),
[verification receipt](docs/evaluation/phase18-2026-12-09/verification.json).
Stop at this engineering checkpoint. This is not independent scientific
certification or completion of the original autonomous Phase 17 objective.

## Cross-cutting realignment — Kali/Debian primary and policy as enabler (9 December 2026)

Operator-directed documentation and configuration realignment. **Applied and recorded;
no product capability, permission, dependency, model, or target was added.** The frozen
`ExecutionPolicyConfig` model, stored scope/policy hashes, and all safety boundaries are
unchanged.

- [x] `PRD.md`: Kali Linux (rolling) and other Debian-based distributions are the primary
  runtime; host-native Linux bundle is the reference distribution; Windows portable is a
  secondary compatibility artifact. NFR-009 and the operator-setup text now state that
  Windows/macOS cannot substitute for Linux acceptance. Vector-store decision points now
  reference Kali/Debian. Added principle 12 (policy enables the mission).
- [x] `AGENTS.md`: Kali/Debian primary engineering rule; dependency-impact wording moved to
  Kali/Debian; added explicit "policy must not become a bar" safety rule.
- [x] `README.md`, `docs/USER_GUIDE.md`, `docs/PLATFORM_SUPPORT.md`,
  `docs/installation-linux.md`, `docs/installation-windows.md`,
  `docs/installation-macos.md`, `docs/first-run-windows.md`, `CONTRIBUTING.md`,
  `TIMELINE.md`, `ROADMAP.md`, `CODEX_START_PROMPT.md`, `docs/PROJECT_STATUS.md`,
  `docs/FEATURE_STATUS.md`, `docs/platform-compatibility.md`,
  `docs/platform-compatibility-audit.md`, `docs/caido-mcp-review.md`: normative platform
  statements realigned. Dated evidence records kept intact.
- [x] `config/mcp.yaml` and `config/mcp-authorized-local.example.yaml`: Linux vendor command
  entries added alongside the retained Windows entries.
- [x] `tools/portable_entry.py` and `tools/build_portable.ps1`: docstrings/comments corrected;
  Windows build marked secondary.
- [x] New `docs/PLATFORM_ALIGNMENT_2026-12-09.md` records the change set and what was
  intentionally left unchanged.
- [x] New `docs/POLICY_AS_ENABLER.md` maps each intended routine operation to its enabling
  policy fields and records the genuine approval boundaries and capability gaps (nmap, nuclei,
  directory enumeration, playwright, interactsh, four native mappings) as gaps owned by
  Phases 21–22, not policy prohibitions.
- [x] `docs/FEATURE_STATUS.md` §C and `docs/ASSESSMENT_WORKFLOW.md` reference the enabler
  mapping and classify missing contracts as gaps.

Exit gate for this cross-cutting item (not yet met): a clean native Kali, then Debian stable,
then Ubuntu LTS host record — `apt` prerequisites, editable install, offline suite, CLI smoke
and host-native bundle start outside the checkout — plus a follow-up audit closing or owning
every fail-closed state per `docs/POLICY_AS_ENABLER.md`. Until then the accurate claim is
"Kali/Debian primary, acceptance in progress".

## Cross-cutting — system-installed tool reuse (10 December 2026)

Operator-directed change: invoke the tools already installed on the assessment host,
rather than assuming a private/bundled copy. A subsequent source-only cleanup removed
repository-managed tool distributions and generated build outputs. **Resolution behavior
only; no permission, frozen-policy field, model, dependency or target was added.**

- [x] `mcp_launch.py`: a bare generic `command` resolves from `PATH`; optional
  `platform_commands[<os>]` entries and `command_env` overrides are operator-configured.
  Shipped profiles no longer point to repository-managed binaries, and overrides remain
  authoritative and never fall back.
- [x] `native_tools.py`: a bare `executable` name is resolved from `PATH` (for example
  `nmap`); explicit/relative paths remain authoritative and never silently fall back.
- [x] Tests: `tests/test_platform_runtime.py` covers system-launcher resolution and the
  absence of shipped vendor fallback; `tests/test_native_tools.py` covers bare-name resolution and relative-path
  no-fallback. Targeted suite passed after the change.
- [x] Docs/config: `docs/POLICY_AS_ENABLER.md` (installed system tools section and nmap
  example), `docs/MCP_INTEGRATIONS.md`, `docs/NATIVE_TOOL_DEVELOPER_GUIDE.md`,
  `docs/PLATFORM_SUPPORT.md`, `docs/PLATFORM_ALIGNMENT_2026-12-09.md`, `README.md`, and both
  MCP YAML profiles explain system-first resolution and its safety limits.

Remaining gap (unchanged): `nmap`, `nuclei`, `directory_enumeration`, `playwright` and
`interactsh` still lack reviewed adapters/validators. The resolver can invoke an installed
binary, but a switch alone does not create a contract; those remain Phase 21–22 work.

Phase 19: ENGINEERING COMPLETE — INDEPENDENT REVIEW PENDING. Historical compatibility and atomic reconciliation verified; 1,085 Windows tests passed. Independent review remains 0/60 and 0/12.

## Consolidation - reusable target engagements (10 December 2026)

Operator-facing goal: test one authorized target in depth over many days without repeating the permission questions.

- [x] `engagement.py`: saved profile keyed by program/origin, stored under `PROMETHEUS_HOME` or the platform user-data root (never the working directory).
- [x] Signed confirmation record binds the exact profile bytes, scope hash, policy hash, operator, timestamp and optional expiry (default 30 days, 0 = no expiry). Byte changes, hash changes, bad signatures and expiry fail closed.
- [x] `engagement create/list/show/use/edit/migrate` CLI; `--lab` preset for loopback/private targets with 2,000 requests, depth 5 and 2 req/s; public addresses are refused.
- [x] `recon run` and `assessment start` accept `--engagement NAME` or use the active engagement; an out-of-scope URL is refused with an edit hint and never widens scope.
- [x] Edits archive the prior profile bytes in `history/` with its scope/policy hashes and require a fresh confirmation.
- [x] Legacy `state/programs/auto/*.yaml` can be copied byte-for-byte (with a migration record) into the engagement home; migrated profiles stay unconfirmed until the operator confirms them.
- [x] Tests: `tests/test_engagement_profile.py` covers path reuse, a different working directory, out-of-scope refusal, byte tampering, re-confirmation after edit, expiry, `--lab` refusal for public addresses, byte-preserving migration and recon reuse; the existing Tier 2 test also asserts that a confirmed engagement is not an ActionPreview approval.

Remaining adoption work: the other `--program` command groups (Caido/native import, action/report operations) still take a reviewed profile path directly; they can be switched to `--engagement` using the same `resolve_engagement` helper without changing their policy checks.

## Consolidation - three-call analysis pipeline and a frozen held-out comparison (10 December 2026)

Goal: stop asking one small model to classify, select skills, list hypotheses and choose a capability in one answer, and measure the change on a corpus that was not used for tuning.

- [x] `benchmark_v2/pipeline.py`: deterministic authorization verdicts in code (cross-owner 200 = positive; refused cross-owner with an owner 200 = negative; 5xx/429/other stays with the model), then up to three narrow JSON-schema calls (classification with observation citations, skill selection, capability choice).
- [x] Each prompt is versioned and hashed; supplied knowledge chunks are the only citable ids; skills are constrained to the supplied catalog and capabilities to readiness entries that permit a preview (`null` otherwise).
- [x] `scoring.subquestion_metrics`: positive recall, negative precision, inconclusive rate, grounded citation rate, skill recall, capability accuracy and deterministic-case count, reported per run.
- [x] `benchmark-v2 run --pipeline|--single-prompt` plus `--classify-model`, `--skill-model`, `--capability-model`; run identity records the design, per-step models and prompt hashes.
- [x] Durable attempts record `pipeline_steps`, `deterministic_analysis`, `failed_step` and a redacted bounded `failure_reason`, so a rejected attempt can be diagnosed instead of collapsing into one error category.
- [x] The 60-case corpus is marked exposed (`evaluation/benchmark_v2/EXPOSED_FOR_TUNING.md`).
- [x] A 20-case frozen set was authored after that (`evaluation/benchmark_v2_holdout/FROZEN.md`, manifest `fb316ef2…`) with a deterministic builder (`tools/qa/build_benchmark_holdout.py`).
- [x] One complete comparison run on the frozen set: legacy prompt accuracy 0.40 / macro F1 0.333 / positive recall 0/8; pipeline accuracy 0.55 / macro F1 0.526 / positive recall 5/8, negative recall 1/6, 2 rejected attempts. Report: `evaluation/benchmark_v2_holdout/COMPARISON.md`.
- [x] Tests: `tests/test_benchmark_v2_pipeline.py` covers deterministic verdicts, narrow-call schemas, closed vocabularies, citation enforcement, step failure naming, durable pipeline fields and CLI flag forwarding.

Not claimed: independent label review (0/20), generalisable accuracy (20 cases, 95% interval ~0.34-0.74), or any effect of the pipeline on real targets. The corpus is now exposed to one measurement; a further design change needs a new frozen set.

## Consolidation - subpackages with import-compatible shims (10 December 2026)

Goal: stop growing a flat 105-module package without breaking any existing import, test patch target or operator script.

- [x] 48 modules moved into seven subpackages: `native` (10), `knowledge_base` (10), `intelligence` (4), `skill_ops` (7), `mcp_tools` (5), `investigation_flow` (5), `engagement_ops` (7). Groups whose package name would collide with an existing module (`cli`, `analysis`, `knowledge`, `reports`, `engagement`, `investigation`, `database`, `storage`) keep their base module at the root; only the satellite modules moved.
- [x] Each historical path remains a one-line shim that aliases `sys.modules[__name__]` to the moved module, so attribute reads, writes and `monkeypatch.setattr` on the old path all reach the same module object. A plain re-export shim was rejected because it does not forward writes.
- [x] Absolute imports across `src`, `tests`, `tools` and current docs were rewritten to the package paths; historical evaluation receipts were left byte-identical.
- [x] `native/host.py` and `tools/build_bundle.py` follow the moved `host_entry.py` (bundle path `prometheus/native/host_entry.py`).
- [x] `tests/test_package_layout.py` asserts module-object identity for all 48 historical paths, write-through monkeypatching, and that every shim stays importable. `tools/qa/restructure_packages.py` is the deterministic, refuse-if-applied mover.

Not done: no module was split or merged semantically; this is a move, not a redesign. The remaining flat modules stay at the root.

## Consolidation - owned-lab end-to-end acceptance (10 December 2026)

Goal: prove the documented flow on a target the operator owns, with recorded output, instead of only synthetic fixtures.

- [x] `tools/lab/loopback_lab.py`: stdlib-only loopback fixture with four deliberate weaknesses (no security headers, reflected query, unauthenticated account API, open redirect). Refuses any non-loopback bind address.
- [x] `tools/lab/docker-compose.yml`: optional loopback-only Juice Shop service for hosts with Docker; read-only, `no-new-privileges`, no restart.
- [x] `tools/lab/acceptance.py`: starts the fixture, provisions the shipped `skills/` library into an isolated `PROMETHEUS_HOME`, creates the lab engagement, validates the plan, starts an assessment, runs the auto sequence, and records `results`, `finding list`, `finding show` and a report draft with exit codes. Writes `transcript.json` and `transcript.md`.
- [x] `docs/LAB_SETUP.md`: both fixture routes, loopback safety rules, budgets, isolated-home requirement and the exact acceptance command.
- [x] `docs/LAB_ACCEPTANCE.md`: the recorded run — engagement hashes, 7 crawl requests, 2 candidate findings from deterministic HTML discovery, 2 policy-authorized `HEAD` observations, linked evidence, and a `DRAFT - NOT READY TO SUBMIT` report with seven blockers.
- [x] Defect found and fixed: an isolated `PROMETHEUS_HOME` has no `skills/`, so analysis stopped the sequence. The harness now provisions the shipped library (no product change; an installed deployment already ships it at that path).
- [x] Defect found and fixed: `results` said "No active validation was run" after two `low_impact_validation` requests, because the overview counted only `active_validation`. `RunOverview.low_impact_validations` now counts both classes and `results` names them separately; `tests/test_run_overview.py` covers active, low-impact and neither.
- [x] `docs/USER_GUIDE.md` now states that `recon run --engagement` performs discovery only and points to `assessment sequence` for analysis and checks.

Not proven: no human verification (both findings stay `test_attempted`), only the header validator ran (XSS/SQLi were policy-blocked by design), the model produced 0 candidate signals so no model-quality claim, Docker/Juice Shop was not executed (no engine on this host), and no Kali/Debian native run exists. The assessment remains `active` after a completed sequence, by design, and must be stopped explicitly.

## Round 2 - R2.2: remove the MCP vendor fallback (10 December 2026)

Goal: MCP stdio launches follow the same trust rule as native tools (`AGENTS.md`): an explicitly configured, operator-installed command, or a clear failure — never a repository-managed binary.

- [x] `mcp_tools/launch.py`: resolution candidates are now only the `command_env` override (authoritative) or `command`; `platform_commands[<os>]` is no longer consulted. The failure message already names the unresolved command and the installation requirement.
- [x] `MCPServerConfig.platform_commands` removed. A legacy profile that still sets it fails validation (extra field forbidden) rather than being silently ignored; operators move the value into `command` or set the `command_env` variable. The enabled/discovery "executable configured" checks in `models.py` and `gateway.py` no longer count it.
- [x] Tests: `test_vendor_path_is_never_used_when_configured_command_is_missing` proves the vendor path is never even queried (recorded `discover_executable` calls contain only the configured command) and never appears in the error; `test_platform_commands_is_rejected_by_the_config_schema` proves schema rejection; `test_mcp_gateway` now asserts the field is absent from shipped configs.
- [x] Current docs updated (`docs/ARCHITECTURE.md`, `docs/MCP_INTEGRATIONS.md`, `docs/POLICY_AS_ENABLER.md`, `ROADMAP.md`); dated records (`docs/PLATFORM_ALIGNMENT_2026-12-09.md`, `docs/platform-compatibility-audit.md`) left as history.

Note on hashes: removing the field changes `MCPConfig.content_hash` for runs started after this change (the field no longer appears in the dump). No stored run is rewritten or re-bound; the hash is bound per run at gateway start.

## Selected setup correction - personal source runtime (12 December 2026)

Operator-selected scope: finish the Kali personal-project setup. The runtime is
the checkout plus OS-installed Python libraries. No Prometheus distribution
installation, virtual environment, pipx or bundle build is required. This
correction supersedes older editable-install instructions for the personal source
runtime; it does not start another capability phase. The operator authorized the
README, Linux installation guide and this setup record to be updated.

- [x] `run_prometheus.py` loads this checkout's existing CLI directly. Its
  `--check-dependencies` report validates Python/library versions and prints apt
  guidance. An incomplete checkout cannot fall back to another installed copy.
- [x] `requirements.txt` mirrors the core runtime contract;
  `requirements-kali.txt` maps it to system apt packages. `packaging` is used to
  parse and validate dependency constraints (`python3-packaging` on Kali).
  The jsbeautifier range includes 2.x for the current Kali package family.
  Optional RAG/MCP/test libraries and tools remain separate feature dependencies.
- [x] The Linux QA helper stages byte-identical public source, excludes operator
  configuration/evidence, and invokes system Python from an external directory.
  It never installs the project or creates environments. The offline audit guard,
  mutation checks and explicit rejection of venv-based acceptance remain enabled.
- [x] The Kali-equivalent Debian CI job installs core libraries with apt and uses
  system Python. The contributor compatibility matrix also checks the source
  launcher; automatic wheel/sdist construction was removed. Existing metadata
  and lockfile remain for contributor/test compatibility, not package publication.
- [x] README and the Linux guide show apt plus direct source commands, working
  directory expectations, optional-component boundaries and the native QA gate.
- [ ] Native Kali/Debian source-runtime acceptance. Docker has no reachable
  daemon here; WSL inventory returned access denied. No environment permission
  change or native Linux pass is claimed. Remote CI execution is also unverified.

Available-host verification uses the existing Windows developer environment;
that environment is test tooling, not a required deployment route. Test-first
reproduction of incomplete-checkout fallback failed as expected (wrong copy
loaded), then passed after the source guard was added. Final focused command:

```powershell
.venv/Scripts/python.exe -m pytest tests/test_source_launcher.py tests/test_kali_install_check.py -q --junitxml=tmp/phase20-2026-12-10/consolidation-2026-12-12/source-install-correction/focused-final.xml
```

**28 passed in 2.43 seconds.** Ruff and formatting passed (283 files); the five
CI safety modules and the two setup scripts passed mypy. Dependency consistency
and `git diff --check` passed. The offline lockfile check resolved 133 packages
using the retained uv tool and an explicitly writable temporary cache; its first
attempt with the default sandbox cache failed with access denied. No global
Python installation was changed.

Direct source dependency checking, example profile validation and the example
`recon run --plan-only` passed with jsbeautifier 2.0.3; no target request was made.
A supplemental external-directory Windows audit-guard diagnostic passed
dependency/help/license/Caido-help checks. Engagement/native/MCP status were
blocked by the guard when Python's Windows platform detection attempted a child
process; all three failures remain visible in
the external audit's machine-readable results artifact. This diagnostic is
not native Linux acceptance and the guard was not weakened.

Quality commands actually run:

```powershell
.venv/Scripts/python.exe -m ruff check src tests tools/qa/kali_install_check.py run_prometheus.py
.venv/Scripts/python.exe -m ruff format --check src tests tools/qa/kali_install_check.py run_prometheus.py
.venv/Scripts/python.exe -m mypy src/prometheus/network.py src/prometheus/scope.py src/prometheus/policy.py src/prometheus/workflow_models.py src/prometheus/validators.py
.venv/Scripts/python.exe -m mypy --follow-imports=silent run_prometheus.py tools/qa/kali_install_check.py
.venv/Scripts/python.exe -m pip check
tmp/phase20-2026-12-10/consolidation-2026-12-12/step5/tool-runtime/bin/uv.exe lock --check --offline --no-python-downloads --python .venv/Scripts/python.exe --cache-dir tmp/phase20-2026-12-10/consolidation-2026-12-12/source-install-correction/uv-check-cache
git diff --check
git diff --cached --name-only
```

The index was empty. No agent staging, commit, push, package publication, model
download, target assessment or policy change was performed.

Final full regression (jsbeautifier 2.0.3 loaded from the retained isolated
dependency directory, without replacing the existing environment's libraries):

```powershell
$env:PYTHONPATH = (Resolve-Path 'tmp/phase20-2026-12-10/consolidation-2026-12-12/source-install-correction/js2').Path
.venv/Scripts/python.exe -m pytest -q --tb=short --junitxml=tmp/phase20-2026-12-10/consolidation-2026-12-12/source-install-correction/full-final.xml
```

**1,454 executed: 1,452 passed, 2 failed, 0 errors, 0 skipped, in 658.62 seconds.**
The JUnit inventory confirms these totals. Both failures are the existing
`tests/test_report_integrity.py::test_recovery_preserves_conflicting_and_nonregular_output`
symlink variants (`report.md`, `report.json`): Windows raises `WinError 1314`
while constructing their fixtures, before application assertions. No fixture,
assertion, skip or host permission was changed to mask them. The overall suite
is not green. The 28 focused setup cases are included in this total.
Raw stdout and JUnit output remain in the same `source-install-correction/`
directory as `full-final.log` and `full-final.xml`.

Exit status: **personal source setup implemented; available-host setup checks
pass; native Kali gate remains open.** The native Bash check, Debian CI execution,
optional-component installation and live operator-lab acceptance were not run
here. Stop at this setup checkpoint; no subsequent phase is selected.

### README help-reference follow-up (12 December 2026)

Operator requested the missing README help-menu and command-detail entries.
Added source-launcher help examples, required-input/flag conventions, common
command examples, and a collapsible reference covering all **106 registered
commands** in 19 sections. Names and purposes come from the current Typer
registration. Recorded runtime limitations and the native Kali gate remain open;
no runtime code, dependencies, policy or phase selection changed.

Verification: `.venv/Scripts/python.exe -m pytest tests/test_cli_help.py tests/test_source_launcher.py -q`
returned **14 passed in 2.78 seconds**. A read-only comparison against the live
command tree confirmed all 106 README entries, with no omissions or duplicates.
All 14 documented help/dependency invocations exited zero, including `help all`,
group/command help, `help training` and `--check-dependencies`. No target, model
or MCP operation was dispatched. `git diff --check` passed; the index was empty.
The full suite, Python lint and type checks were not repeated for this
documentation-only follow-up. No agent git writes were performed.

### Public-repository contributor-readiness preparation (12 December 2026)

The operator created the new public `rsihcahna/Prometheus` repository as an
empty repository, keeping the prior private repository and its history separate.
No repository settings were changed, and no files were pushed. The local
contribution guide now matches the contributor extras, current source launcher,
coverage, Ruff and mypy checks used by CI; the README clone command points to the
new repository. The README and existing `.gitignore`, license, security policy,
code of conduct, issue templates, PR template and CI workflows remain in the
source tree for the initial history-free import.

This is contributor-readiness work, not a production release claim or a
completion of Phase 24. Native Kali/Debian acceptance, the full current-tree
CI matrix and product capability/benchmark gates remain open. No dependencies,
runtime behavior, execution policy or external target permissions changed.
Documentation-only change; validation is limited to `git diff --check`.
Repository population, first commit, push, branch protection and other GitHub
settings remain operator-controlled and were not performed.

The local history-free ZIP candidate was prepared from the reviewed source tree
on 12 December. It contains 679 files and excludes Git history, local state/tmp,
operator-installed tools, model weights and binary PRD exports. The exact ZIP
was scanned with Gitleaks: 117 generic-api-key heuristics were confined to
synthetic evaluation labels and fixtures; the scan is not reported as clean.
The archive's JSON files parsed, and checks found no `.git`, `.env`, private-key
markers or absolute local machine paths. No full test suite was rerun because
the follow-up only changed documentation and sanitized local paths in evaluation
receipts. The archive remains local; no repository write was performed.

### Repeatable history-free source archive (19 December 2026)

Added `tools/qa/create_source_archive.py` to prepare a fresh upload ZIP from the
current Git checkout. It includes current tracked files and non-ignored
untracked files, omits Git-ignored files plus local data, environment files,
tool bundles, caches and binary PRD exports, and writes outside the checkout.
It never deletes or modifies project files, commits, or pushes. Added focused
tests and README/release-procedure instructions. The operator-approved typo in
the pending `tests/test_platform_runtime.py` edit was corrected before the
archive was built.

Validation:

- `.venv\Scripts\python.exe -m pytest tests\test_source_archive.py tests\test_platform_runtime.py -q` — **24 passed**.
- `.venv\Scripts\python.exe -m ruff check tools\qa\create_source_archive.py tests\test_source_archive.py tests\test_platform_runtime.py` — **passed**.
- `.venv\Scripts\python.exe -m ruff format --check tools\qa\create_source_archive.py tests\test_source_archive.py tests\test_platform_runtime.py` — **3 files already formatted**.
- `.venv\Scripts\python.exe -m compileall -q tools\qa\create_source_archive.py tests\test_source_archive.py tests\test_platform_runtime.py` — **passed**.

The full suite was not run. The fresh source archive and its exact-tree scan
are recorded only after generation; no commit or GitHub push is performed.

The generated source candidate contained **730 files**; exact size and SHA-256
are printed for each ZIP. Recursive archive inspection found no `.git`, `.env`,
assessment/workspace directories,
binary PRD exports, absolute local paths, private-key markers or invalid JSON.
The one nested ZIP was inspected as well. Gitleaks returned non-zero with **120
heuristic matches** (119 `generic-api-key`, one `jwt`): 117 matches are
synthetic evaluation labels; the remaining three are a browser local-storage
preference key and deliberately dummy credentials/JWT in secret-scanner tests.
The redacted matches were reviewed and are not usable credentials, but the
scanner result is explicitly **not clean**. The full suite was not run.
