# Product Requirements Document (PRD)

## Local-First Bug Bounty Reconnaissance & Vulnerability Analysis Agent

**Product name:** Prometheus. The Python CLI command is `prometheus`. Kali Linux and other Debian-based distributions are the primary runtime; a host-native Linux bundle is the reference distribution, and a Windows portable `prometheus.exe` build may be retained only as a secondary compatibility artifact. The Python import package is `prometheus`. No former command or import alias is provided.

| Document field | Value |
|---|---|
| Document status | Approved for implementation planning |
| Version | 2.0 |
| Prepared | 19 November 2026 |
| Revised | 9 December 2026 (v2.0 operator-approved payload synthesis & target intelligence, Appendix K) |
| Product type | Local-first Python CLI and agent workflow |
| Primary runtime | Python on Kali Linux and other Debian-based Linux distributions; Windows/macOS are secondary compatibility targets. Ollama is a separately managed service |
| Primary chat model | `qwen3.5:4b` |
| Backup chat model | `qwen2.5:3b-instruct` |
| Comparison chat model | `gemma3:4b` |
| Embedding model | `bge-m3:latest` (Ollama) |

> **Navigation (non-normative).** [1. Executive summary](#1-executive-summary) ·
> [2. Vision](#2-product-vision-and-goals) · [3. User and environment](#3-user-environment-and-operating-assumptions) ·
> [4. Principles](#4-product-principles) · [5. Scope and safety](#5-scope-authorization-and-safety-requirements) ·
> [6. Functional](#6-functional-requirements) · [7. Non-functional](#7-non-functional-requirements) ·
> [8. Architecture](#8-recommended-technical-architecture) · [9. Repository](#9-repository-structure-target) ·
> [10. Data contracts](#10-canonical-data-contracts) · [11. RAG](#11-rag-and-learning-content-strategy) ·
> [12. Integrations](#12-integrations) · [13. Reporting](#13-reporting-requirements-and-readiness) ·
> [14. CLI](#14-ux--cli-command-surface) · [15. Delivery](#15-delivery-plan-and-effort-estimate) ·
> [16. Tests](#16-test-strategy) · [17. Risks](#17-risks-and-mitigations) · [18. Open decisions](#18-open-decisions) ·
> [19. Definition of Done](#19-definition-of-done-for-v1) · [20. Codex contract](#20-codex-implementation-contract) ·
> [21. References](#21-reference-sources) · Appendices after 21.
>
> **Current state (non-normative snapshot, 10 December 2026).** PRD v2.0 is the
> normative product statement and is unchanged by this note. Kali/Debian is the
> primary runtime; native Kali/Debian clean-install acceptance is still pending,
> while the latest full offline regression (1,186 tests) ran on Windows. Phase 18
> benchmark engineering is complete but only 0/60 cases have independent label
> review, and the 60-case corpus is now marked exposed for tuning. Saved target
> engagements, a three-call analysis pipeline and host-first tool resolution are
> implemented. Live status and phase ownership are in
> [IMPLEMENTATION_PLAN.md](IMPLEMENTATION_PLAN.md) and [ROADMAP.md](ROADMAP.md).

---

## 1. Executive summary

Build a local-first, policy-controlled bug bounty reconnaissance and vulnerability-analysis agent that collects in-scope data, analyses it with configurable local Ollama models and versioned Markdown skillfiles, retrieves cybersecurity knowledge through BGE-M3 RAG, orchestrates approved security tools through a central MCP Gateway, records evidence, and generates human-reviewable Bugcrowd/HackerOne report drafts.

After the operator creates and activates an assessment with an explicit program scope and execution policy, Prometheus should autonomously perform the operations permitted by that policy. It must not ask for approval for every individual HTTP request, scanner invocation, Caido operation, or HexStrike tool call. It should provide progress notifications and meaningful summaries, while allowing the operator to pause, resume, modify the policy for a future run, or stop the assessment at any time.

Autonomy is bounded by deterministic controls. The LLM proposes plans, cross-endpoint hypotheses, and tool calls; application code independently validates target scope, tool permissions, request budgets, concurrency, rate limits, data handling, stop conditions, and evidence-state transitions. Routine operations covered by fixed contracts execute autonomously under the active policy, while novel LLM-synthesized payloads or request mutations outside fixed templates pass deterministic scope/policy preflight and require explicit operator selection/confirmation before dispatch. Every operation is logged. A finding must be traceable to exact source ranges, captured HTTP exchanges, tool outputs, timestamps, versions, and hashes. The model cannot declare a finding verified on its own. HexStrike MCP and Caido MCP are mandatory v1 integrations, not optional future enhancements.

## 2. Product vision and goals

### 2.1 Vision

A local security-research agent that understands an authorised target's collected attack surface, applies reusable vulnerability playbooks, explains why an issue may exist, autonomously selects the next policy-permitted action, and turns verified evidence into a clear report draft.

### 2.2 Product goals

1. **Collect:** Gather permitted public search results, public GitHub references, and target-site HTML/JavaScript/text resources into `./recon_data/`.
2. **Normalize:** Parse and deduplicate pages, scripts, endpoints, parameters, and metadata while preserving provenance and raw artifacts.
3. **Analyse:** Use configurable Ollama chat roles (`qwen3.5:4b` primary, `qwen2.5:3b-instruct` backup, and `gemma3:4b` comparison) with modular skillfiles such as `skills/idor.md`, `skills/ssrf.md`, and `skills/xss.md`.
4. **Reduce false positives:** Require exact evidence references, explicit reasoning, negative/unknown outcomes, schema validation, and independent deterministic checks.
5. **Plan:** Recommend and select next investigation steps, explain their objectives and likely effects, and specify the evidence to collect.
6. **Execute:** Automatically run operations explicitly permitted by the active assessment policy without repeated per-action prompts; block operations outside policy and request operator input only when essential authorization or configuration is missing.
7. **Record:** Track what was observed, inferred, planned, policy-authorized, executed, verified, rejected, or blocked.
8. **Report:** Produce Markdown and JSON finding records with reproducible steps, sanitized evidence, impact, severity rationale, and remediation suggestions suitable for human review before Bugcrowd or HackerOne submission.
9. **Integrate:** Include a central MCP Gateway with mandatory HexStrike MCP and Caido MCP integrations in v1, then expand coverage to every source-discovered capability through reviewed adapters and operator-selected policy groups. Installation and discovery do not imply target execution.
10. **Extend:** Add a structured cybersecurity knowledge repository, local RAG over user-provided documents and permitted video transcripts, recurring evaluation, and an operator-controlled post-v1 model-training pipeline for chat roles and, when justified by retrieval evaluation, the independent embedding role.
11. **Build knowledge safely:** Organize permitted cybersecurity learning material by domain, preserve its provenance and licensing metadata, and measure retrieval and analysis quality against a fixed vulnerable/non-vulnerable evaluation corpus.

### 2.3 Non-goals for v1

- Unrestricted execution against arbitrary or out-of-scope targets. Autonomy is limited to the exact assets and actions authorized in the active assessment profile.
- Unbounded credential attacks or collection/use of real users' credentials. Explicitly permitted authentication testing may use dedicated test accounts, synthetic credentials, and capped attempt/rate/time budgets.
- Concealed target activity outside the written rules of engagement. Testing detection and rate controls is a supported capability when the program expressly allows it and the full audit trail remains intact.
- Access to internal infrastructure unless the specific internal hosts, ranges, and activity are explicitly included in the written authorization and scope profile.
- Unauthorised destructive testing, denial of service, persistence, malware deployment, data exfiltration, or modification/deletion of user data. Their tools may be installed, inventoried, and tested in isolated fixtures; target execution needs exact written permission and a separate bounded policy design before implementation.
- Automatic submission to Bugcrowd or HackerOne.
- Pretraining a foundation model from random weights. RAG retrieves reference knowledge without changing model weights; operator-controlled LoRA/QLoRA and embedding-model adaptation are post-v1 work.
- Video understanding as an MVP critical-path feature. User-provided or licensed transcripts can be indexed with timestamps in the RAG extension; Whisper transcription is an optional later ingestion step when captions are unavailable.

## 3. User, environment, and operating assumptions

### 3.1 Primary user

A single security researcher conducting authorized bug bounty and web application security testing. The user is the final decision-maker for program authorization, scope and execution-policy activation, exceptional policy changes, final finding review, severity decisions, and report submission. Routine operations already permitted by the active policy do not require individual user approval.

### 3.2 Supported and known development environment

- **Primary supported platform: Kali Linux (rolling, x86_64).** Prometheus is built to run natively on Kali Linux, including its packaged security tooling, `apt` source-installed dependencies and local Ollama service.
- **Supported platform family: any Debian-based Linux distribution** (Debian stable, Ubuntu LTS, Parrot, and similar) on x86_64/arm64. Package names and optional native tools may differ; the deterministic core, CLI, policy engine and reports must work without host-specific paths.
- **Secondary compatibility environments:** Windows 11 x64 (including WSL2) and macOS. These exist so contributors can work and so existing artifacts remain reproducible. They are **not** the product target and must not drive core design, defaults, documentation or acceptance claims.
- CPU: Intel Core i9-13980HX (reference workstation).
- GPU: NVIDIA RTX 4060 Laptop GPU, 8 GB VRAM (reference workstation).
- RAM: 32 GB DDR5.
- Storage: approximately 1.5 TB NVMe SSD.
- Local LLM runtime: Ollama.
- Installed Ollama models: chat roles `qwen3.5:4b`, `qwen2.5:3b-instruct`, and `gemma3:4b`; embedding role `bge-m3:latest`.
- Existing workflow: Caido proxy; HexStrike MCP is a required integration for v1.
- Optional containers, VMs or remote labs are execution environments selected by the operator, never prerequisites for the core application.

### 3.3 Runtime assumptions

- Python 3.11 through 3.14 is the declared source-install range; actual OS/version support requires clean-install and regression evidence on the claimed platform. The primary host-native distribution is the Linux bundle built on Kali/Debian and it runs without a separate Python installation at launch. A Windows portable build may be retained as a secondary compatibility artifact, but it is not the reference distribution.
- Ollama is installed and reachable at `http://localhost:11434` by default.
- Chat and embedding model IDs are configured by role rather than hardcoded. Load one model at a time by default on the 8 GB VRAM workstation; model comparisons switch sequentially.
- The application runs locally and stores its project data locally.
- The application can use external network access only for configured reconnaissance providers and explicitly authorized target assets.
- API keys are loaded from environment variables or an ignored `.env` file and are never written into prompts, reports, or version control.

## 4. Product principles

1. **Scope before action.** No target request or tool operation is dispatched until the candidate target and operation are checked against the active immutable scope snapshot.
2. **Policy-based autonomous execution.** Once the operator activates an assessment with a validated scope and execution policy, operations explicitly permitted by that policy execute without per-action approval prompts.
3. **Evidence before claims.** A model-generated statement is a hypothesis until supported by source evidence and/or a recorded test.
5. **Observed and inferred are different.** The system must never rewrite an inference as an observation.
6. **Fail closed.** Missing scope, ambiguous authorization, invalid tool schema, unavailable audit logging, budget exhaustion, or a policy violation blocks the affected operation.
7. **Smallest safe proof.** Validation uses bounded, non-destructive evidence and stops if sensitive data, instability, unexpected state changes, or scope ambiguity appears.
8. **Local by default.** Recon artifacts, analysis outputs, reports, RAG indexes, and secrets remain local unless the operator explicitly configures a provider.
9. **Reproducible.** Every action records configuration hash, model name, prompt/skill versions, input hashes, tool/server version, timestamp, policy decision, and output references.
10. **Autonomy requires capabilities, not only permissions.** A frozen policy that permits actions the product cannot yet execute does not make the product autonomous. Each permitted action class within the claimed assessment scope must have an implemented, fixture-tested action contract, or be reported as an explicit capability gap — not silently treated as coverage.
11. **Restrictions must be contract-backed and temporary unless they are authorization boundaries.** Every restriction beyond written program authorization, scope, and safety law must be classified (Appendix I) with the contract, fixture, or evidence that removes it and the milestone that owns it. A fail-closed state with no contract milestone is a tracked defect, not a permanent product posture and not evidence that a phase is complete.
12. **Policy enables the mission; it does not replace it.** The frozen policy is an authorization boundary, not a feature gate standing in for missing implementation. Every operation class the product claims must have a deterministic, contract-backed path that executes without per-action approval once the operator's confirmed policy permits it. "The policy blocks it" is never an acceptable explanation for a capability gap that the PRD claims; the gap must be stated as missing implementation and owned by a phase. Additional approval is reserved for policy exceptions, ambiguous authorization, explicitly configured action classes, and LLM-synthesized mutations outside fixed templates (Appendix K).

## 5. Scope, authorization, and safety requirements

### 5.1 Program scope configuration

Each engagement must have a separate scope profile in `config/programs/<program_id>.yaml`. Required fields:

- `program_id`, `program_name`, `program_url`, `authorization_reference`, `reviewed_at`, and `reviewed_by`.
- Exact in-scope hostnames and permitted schemes.
- Optional path allowlists and path exclusions.
- Explicitly excluded hosts, paths, IP ranges, and asset types.
- Permitted activity classes: passive collection, low-impact validation, and autonomous active validation explicitly enabled by the program profile. The profile must identify activity classes that are prohibited or require additional operator interaction.
- Rules-of-engagement notes, prohibited test categories, request-rate limit, concurrency limit, maximum request count, maximum response size, and crawl depth.
- Optional approved test accounts/resources described by opaque labels only; no credentials stored in scope YAML.

A wildcard is not assumed to include a parent domain, sibling domain, third-party SaaS, CDN, or IP address. Every URL after redirects must be checked again. Search results and GitHub references are data sources, not proof that an asset is in scope.

`robots.txt` must be treated as a crawler instruction and not as authorization. The program's written scope and rules of engagement are the authorization source. If a program prohibits crawling or a content path, the scope profile must block it even when `robots.txt` permits it.

#### Program-source intake and review

A program's official listing may contain its scope and rules together or link to separate policy documents. Prometheus must accept the official program/listing page or a supported official export as the rules source; it must not require a separate URL labeled "rules" when the same official source contains the relevant terms. The target URL identifies the requested starting asset, not the authorization source.

Where a supported importer is available, retain the retrieved source bytes, canonical source URL, retrieval time, version/last-updated metadata when available, and content hash. Extract proposed in-scope and excluded assets, permitted/prohibited activities, authentication constraints, rate limits, and other relevant rules into a reviewable mapping. Display the source and mapping together before activation. A URL, operator summary, HTTP success, or apparent vulnerability is not proof of permission. The operator confirms the mapping; unclear, conflicting, stale, or unsupported rules require resolution and must not silently broaden scope or activity. If automated import is unavailable, provide one concise review step for the operator to enter or attach the relevant terms and confirm the exact mapping.

Do not make the operator repeatedly select individual vulnerability checks. Offer a small number of understandable assessment modes, at minimum passive collection and an active mode that considers all implemented checks covered by the reviewed policy. The mode is a convenience selection, not a permission grant: every check still requires an implemented action contract and an affirmative match to the frozen scope and policy. If the official rules do not make a check's permission clear, pause for that specific clarification or omit the check and report the gap. A user should review and confirm the complete scope/policy summary once per run; routine actions already covered by that frozen policy must not trigger per-request prompts.

### 5.2 Action classes

| Class | Examples | Default behavior |
|---|---|---|
| Passive collection | Search provider queries, GitHub public API lookups, fetching allowlisted pages/scripts under the approved crawl budget | Runs after the operator activates a validated scoped assessment |
| Low-impact validation | Re-fetching allowlisted resources, checking response metadata, parsing recorded HTTP exchanges, safe technology checks | Runs automatically when the operation is enabled in the active policy and remains within limits |
| Active validation | Nmap/Nuclei scans, bounded directory enumeration, parameter analysis, IDOR/BOLA checks, SQLi/XSS/SSRF validation, Caido Replay, reviewed HexStrike tools, browser interactions, and explicitly permitted bounded authentication tests | Runs automatically when the program scope and policy explicitly permit the exact tool, target, activity class, method, and budget; no per-action prompt |
| Operator decision required | Scope ambiguity, a newly discovered asset not in the frozen scope, policy change, unconfigured authentication context, potential sensitive-data exposure, an LLM-synthesized custom payload or request mutation outside fixed contract templates, or a proposed operation outside configured limits | Pause the affected workflow and request only the essential decision (or display the redacted `ActionPreview` with exact method, URL, headers, body, and risk for operator selection/confirmation); do not broaden scope automatically |
| Prohibited | Any action outside the written program rules or frozen scope; unbounded credential attacks against real accounts; unauthorised internal access, destructive effects, service disruption, persistence, or exfiltration | Must be blocked by policy and regression tests. Tools with these capabilities remain installable and discoverable for isolated review. |

### 5.3 Mandatory execution guards

- Exact hostname/path/scheme allowlist with normalized URL matching.
- Redirect validation at every hop; never follow a redirect to an unapproved host.
- DNS resolution checks before target fetches; reject loopback, link-local, private, multicast, and other non-global destinations for public bug bounty targets unless the exact internal/private hosts or ranges are explicitly listed in the written authorization and frozen scope profile for an internal or lab assessment.
- Request timeout, response-size limit, content-type allowlist, maximum crawl depth, per-host rate limit, total request budget, and bounded concurrency.
- Model-proposed command and tool execution is permitted. Model output may propose shell commands, tool invocations, and MCP calls; the deterministic policy layer validates the executable against the tool allowlist, enforces bounded argument templates and exact target extraction, applies isolation and resource limits, and dispatches permitted commands. A proposal that fails allowlist or argument validation is rejected, but model-driven command execution is a supported capability rather than a prohibition.
- Every model-proposed tool call is authorized by the deterministic policy layer before dispatch. The model selects and initiates actions; policy decides whether they execute.
- Each operation must be bound to a policy decision record containing the tool, tool schema/version, normalized target, method/action, scope hash, activity class, budget reservation, and execution parameters. This is an audit record, not a per-action human approval.
- The operator confirms the assessment scope and execution policy at assessment start. A material scope or policy change requires pausing the run and obtaining operator confirmation before resuming.
- Kill switch and stop conditions: scope mismatch, policy mismatch, rate-limit response, repeated server errors, unexpected state change, sensitive data exposure, service instability, budget exhaustion, tool escape, or operator cancellation.
- Newly discovered assets are not automatically added to scope. They are recorded as candidates and require explicit scope-profile update before target interaction.
- Redact cookies, authorization headers, API keys, passwords, session IDs, and configured PII from prompts, logs, and report drafts. Keep originals only in protected local evidence storage when essential and explicitly enabled.


### 5.4 Assessment execution policy

Each program profile shall define an execution policy that is reviewed and confirmed by the operator before an assessment starts. The policy is frozen into the run snapshot. Example configuration (illustrative; exact schema is defined by Pydantic models):

```yaml
execution_policy:
  mode: autonomous_authorized_assessment
  require_initial_scope_confirmation: true
  individual_action_approval: false
  pause_on_policy_mismatch: true
  tools:
    nmap: true
    nuclei: true
    directory_enumeration: true
    caido_mcp: true
    hexstrike_mcp: true
    playwright: true
    interactsh: true
  vulnerability_validation:
    idor_bola: true
    sqli_non_destructive: true
    xss_safe_poc: true
    ssrf_controlled_callback: true
    authentication_test_accounts: true
  limits:
    requests_per_host_per_second: 1
    max_concurrency: 2
    max_requests_per_run: 500
    max_response_bytes: 2000000
    max_crawl_depth: 3
  stop_conditions:
    out_of_scope_target: true
    redirect_scope_escape: true
    sensitive_data_exposure: true
    repeated_server_errors: true
    service_instability: true
    rate_limit_signal: true
    budget_exhaustion: true
    operator_stop: true
```

The example values are conservative defaults, not universal program limits. Program rules may require stricter values. The Policy Engine must reject unsupported or unsafe policy combinations. The LLM cannot edit the active policy or run snapshot.

The CLI must translate this policy into a concise operator-facing summary rather than a checklist of internal validator IDs. A passive mode enables collection only. An active mode enables every currently implemented validator that the reviewed program policy permits, subject to the same fixed scope, request budget, rate limits, and stop conditions. It must not enable unsupported checks, infer permission from a broad target listing, or create per-check authorization prompts for actions already covered by the confirmed policy. Profiles created by earlier versions retain their frozen permissions until the operator explicitly reviews and changes them.

## 6. Functional requirements

### FR-001: Project initialization

The application shall provide a CLI command to initialize the project structure, create local data directories, validate the Ollama connection, detect installed models, and generate a sample scope profile. It shall not start a target crawl during initialization.

**Acceptance criteria**
- `python -m prometheus init` creates the documented directories and sample files.
- The command reports Ollama availability and detected model names without printing secrets.
- Initialization is idempotent and does not overwrite user data.

### FR-002: Program and scope management

The application shall load a program scope profile, validate its schema, calculate a canonical SHA-256 scope hash, and create a read-only in-memory run snapshot. Every job, request, and finding shall reference this hash.

For versioned written rules supplied by an operator, Prometheus shall preserve the local source bytes, publisher URL as cited by the operator, stated version, capture time, and content hash alongside the reviewed profile mapping. It must display the mapped assets, exclusions, activities, and authentication resources before activation and recheck the preserved source before target dispatch. A cited URL or downloaded file does not by itself prove publisher authenticity or authorize a test. Future platform-specific importers must show exactly what they extracted and stop on ambiguous or changed rules rather than silently expanding a profile.

**Acceptance criteria**
- Invalid or empty scope profiles stop execution.
- A URL outside the exact allowlist is rejected before network I/O.
- Redirects to unapproved hosts are blocked and recorded.
- Changing the scope file during a run does not silently change the active run snapshot.
- An official program page may serve as both scope and rules source; a redundant separate rules URL is not required.
- Imported or operator-supplied rules are shown with the proposed asset/activity mapping and source hash before the operator confirms the profile.
- A changed source, ambiguous rule, or unrecognized scope entry is surfaced for review and cannot silently enlarge the profile.

### FR-003: Target-site collection

The crawler shall fetch only allowlisted URLs and approved linked resources. It shall collect HTML, HTM, JS, TXT, JSON, CSS (configurable), and referenced source maps when permitted. It shall preserve raw bytes, response metadata, retrieval time, normalized URL, content hash, and parent-page reference.

**Acceptance criteria**
- Every saved artifact has a provenance record.
- Duplicate bodies are content-hash deduplicated without losing URL provenance.
- Endpoint extraction records source page, DOM/JS location when available, discovery method, and confidence.
- Response size, file type, crawl depth, and rate limits are enforced.
- Out-of-scope links are recorded as skipped, not fetched.

### FR-004: Search-provider ingestion

The product shall expose a provider interface for search results. Initial adapters: (a) a configured search API such as SerpApi, or (b) a configured self-hosted SearXNG endpoint. Direct scraping of Google result HTML is not part of the default implementation. Store query, provider, timestamp, rank, title, URL, snippet, and raw provider response.

**Acceptance criteria**
- Search adapter is disabled until a provider is configured.
- Search results are filtered for scope before any target fetch.
- Provider quotas and failures are recorded; retries use bounded backoff.
- API keys are read from environment variables only.

### FR-005: GitHub ingestion

The product shall use GitHub's API for public repository and code-search metadata, with optional user-authorized access to selected private repositories only when explicitly configured. Save repository identifiers, paths, commit/ref, URLs, snippets, queries, and retrieval metadata. Do not automatically clone entire repositories by default.

**Acceptance criteria**
- GitHub token is never included in LLM prompts or logs.
- Public-only mode is available and is the default.
- Rate-limit responses are handled without repeated hammering.
- Only selected snippets/files are stored; each item has repository and commit provenance.

### FR-006: Endpoint and artifact normalization

The product shall normalize URLs, extract endpoints and parameters from HTML/JS/text content, identify script references and common API route patterns, and deduplicate normalized resources. Raw artifacts must remain unchanged; beautified copies are stored separately.

**Acceptance criteria**
- Normalized URL retains a mapping to the original URL.
- Query parameter names are preserved; values can be redacted or normalized for deduplication.
- Beautification never overwrites raw JavaScript.
- Each endpoint has provenance and an `in_scope` decision.

### FR-007: Analyzer, chunking, and target intelligence store

The analyzer shall select relevant skillfiles, filter candidate artifacts with deterministic indicators, divide large inputs into bounded overlapping chunks, and send only relevant context to Ollama. Each chunk shall have stable source identifiers and byte/line ranges.

Skillfile selection shall be automatic by default. After collection, the analyzer shall derive bounded target facts from the saved page: URL path and query parameters, media type, API or GraphQL routes, object identifiers, forms, file-upload fields, tokens, template or XML markers, WebSocket use, framework and session signals. It shall rank the local skillfiles that these recorded facts justify and shall analyze the page with that selection. The operator shall not need to choose vulnerability classes before the scan. An explicit `--skill` argument remains available as an override. Automatic selection is analysis guidance only: it grants no execution authority and does not make a finding.

To overcome single-chunk isolation, Prometheus shall also maintain a distilled, per-engagement **Target Intelligence Store** (stored in local structured files and/or SQLite alongside raw immutable artifacts) built from crawled pages, beautified JS, extracted endpoints, and imported/captured HTTP exchanges (such as Caido HAR/MCP traffic). This store shall normalize and correlate endpoints, methods, parameter schemas, auth/role matrices, identifier/token producer-consumer flows, multi-step state sequences, and cross-role or sibling-route response diffs so the local AI can reason across the target's attack surface rather than only isolated 800-token chunks.

**Acceptance criteria**
- A chunk maps to a file ID and exact source range.
- Chunk size and overlap are configurable and token-budgeted.
- The analyzer does not treat keyword matches as proof of a vulnerability.
- Files that exceed configured limits are skipped or split safely with a logged reason.
- Distilled target-intelligence records retain provenance links (artifact IDs, request IDs, endpoint IDs) and secrets are redacted before entering AI prompts.
- Cross-artifact hypotheses generated from the Target Intelligence Store remain unverified candidates until deterministic validation or operator review supplies reproducible evidence.

### FR-008: Ollama integration and model evaluation

The LLM client shall call the local Ollama chat API (`http://localhost:11434/api/chat` by default). Chat roles shall be loaded from configuration: `qwen3.5:4b` is the default primary model, `qwen2.5:3b-instruct` is the backup, and `gemma3:4b` is the comparison model, while operators may also configure stronger 8 GB-VRAM-compatible coding/reasoning models (e.g., 7B–8B quantized models) or an optional specialist offensive/payload-synthesis model role (such as WhiteRabbitNeo) when benchmarked for structured-output reliability. The separate embedding role shall use `bge-m3:latest` through Ollama's embedding API. Model names must not be hardcoded in application logic. Default temperature is `0.1`. Use Ollama JSON/JSON-Schema structured output when supported, followed by local Pydantic/schema validation. An optional, operator-confirmed external reasoning adapter may be added separately for complex cross-endpoint analysis on redacted summaries.

**Acceptance criteria**
- Model role and name, Ollama version, request options, token counts (when provided), and duration are logged for chat and embedding operations.
- Malformed output is rejected or retried a bounded number of times; it is never silently accepted.
- A schema failure reports an actionable, sanitized reason and the model role that failed; it does not disguise an incomplete analysis as a negative result.
- Loss of a chat model does not block collection or deterministic checks that do not depend on model output. A check that genuinely needs model analysis is individually marked blocked/inconclusive, while independent policy-permitted work can continue.
- Model output may initiate a target request through the policy-gated dispatch path, which validates scope, tool, method, and budget before any network I/O.
- A benchmark fixture set measures valid JSON rate, evidence citation accuracy, recall on known synthetic fixtures, false-positive rate, latency, and resource use for the primary, backup, and comparison chat models.
- The application loads no more than one chat or embedding model at a time by default on the 8 GB VRAM workstation; comparison and fallback runs switch models sequentially.
- Comparative evaluation also records coding-assistance, structured-JSON, multilingual technical-analysis, and agent/tool-plan behavior; these qualitative dimensions do not replace evidence-grounding metrics.
- Default context is conservative (initial target: 8K context, subject to benchmark); chunk payload is kept to a smaller measured budget rather than filling the model's advertised maximum context.

### FR-009: Modular skillfiles

The analyzer shall load Markdown skillfiles from `./skills/`. Every skillfile shall use a stable structure:

1. Metadata: `skill_id`, `version`, vulnerability name, applicable technologies, references.
2. Definition and threat model.
3. Preconditions and attacker capabilities.
4. Candidate signals and source-to-sink checklist.
5. What evidence is sufficient and insufficient.
6. Safe validation plan, with permitted and prohibited actions.
7. Verification procedure naming the objective, required inputs, one bounded test, the vulnerable and not-vulnerable observations, the inconclusive condition, the evidence to capture, and an executable contract that names one registered validator in the native verification registry (`src/prometheus/probe_contracts.py` and `src/prometheus/verification/contracts.py`). A skill may fail closed with the exact missing authorized input, but it may not declare an unrealized `contract_pending` placeholder as its executable contract.
8. `NO_BUG_FOUND` and `INSUFFICIENT_EVIDENCE` rules.
9. False-positive patterns and exclusions.
10. Confidence rubric.
11. Remediation guidance and report notes.

The repository catalog contains 48 versioned skillfiles, and every one names a registered native verification contract. Automatic selection uses the structured `intelligence` metadata when a skillfile provides it. A skillfile without that metadata uses the reviewed trigger catalog in `src/prometheus/target_skills.py`. A new trigger needs positive, negative and ambiguous fixtures before activation.

**Acceptance criteria**
- Every skillfile includes negative/unknown outcomes.
- Skillfile version/hash is recorded per analysis.
- Skillfile instructions cannot override global safety policies.
- Synthetic positive and negative fixtures are provided for each initial skill.
- With no `--skill` argument, a saved HTML page or API response selects the applicable skillfiles from its recorded facts.
- An explicit `--skill` argument still selects exactly that skillfile.
- A silent page that records no applicable fact is skipped with a reason; selection never invents a class.
- Automatic selection records the chosen skillfile IDs so the operator can review the reason.

### FR-010: Finding lifecycle and evidence ledger

The system shall represent evidence and findings as structured records. Evidence facts have one of four epistemic states: `observed`, `inferred`, `attempted`, or `verified`. Finding lifecycle states shall include `candidate`, `needs_review`, `test_planned`, `policy_check`, `policy_authorized`, `test_executing`, `test_attempted`, `verified`, `not_reproduced`, `rejected`, `operator_input_required`, and `blocked`. `awaiting_approval` must not be used as the default state for routine active actions.

**Acceptance criteria**
- Every claim in a report points to one or more evidence IDs.
- `verified` cannot be set by an LLM response alone.
- `attempted` is recorded separately from `verified`.
- Evidence includes timestamp, source, artifact hash, request ID or code line range, and redaction status.
- The UI/CLI can show exactly which source lines or HTTP fields support a claim.

### FR-011: Autonomous workflow orchestration and operator visibility

After the operator creates an assessment, selects the program profile, reviews the scope and configures the execution policy, the agent shall autonomously orchestrate all operations permitted by that policy. It shall explain its current stage, selected tools, action categories, findings, and relevant policy decisions through progress notifications and an inspectable activity log. It must not interrupt the operator for routine per-request or per-tool approvals.

The agent shall request operator input only when essential information is absent, authorization is ambiguous, a new asset or activity is outside the frozen policy, a policy/scope change is required, or a stop condition is triggered. The operator can pause, resume, stop, or terminate the assessment at any time.

The planner's next-step proposal shall distinguish observed target evidence from untrusted skillfile/RAG context, identify a reviewed tool contract and exact expected evidence, and show whether the step is executable, requires an operator decision, is policy-blocked, or is unsupported. Retrieved commands and model-generated arguments must never bypass the deterministic Policy Engine or the existing native/MCP dispatch path. The detailed staged requirements and current coverage are in `docs/ASSESSMENT_PLANNER_REQUIREMENTS.md`.

**Acceptance criteria**
- A validated assessment policy can authorize a set of named tools, action classes, target classes, methods, rate limits, concurrency limits, request budgets, and stop conditions for the entire run.
- The operator can select passive collection or the active checks covered by the reviewed policy without manually enumerating each implemented check.
- Operations matching the policy execute without individual approval prompts.
- Every operation has a deterministic policy decision record before dispatch.
- No operation outside the active scope or policy is dispatched.
- A newly discovered asset is not silently added to scope.
- Policy or scope changes require pausing the run and explicit operator confirmation.
- The operator can pause, resume, or stop the job at any time.
- The system records the policy decision, tool arguments after secret redaction, execution result, and rationale for blocking when supplied.
- The run overview separates attempted, completed, inconclusive, blocked, failed, and unsupported checks and shows category coverage without implying that untested categories passed.
- **Autonomy is measurable, not asserted.** An "autonomous" run must demonstrably complete a plan–observe–act–replan loop with zero routine operator prompts: the planner selects a bounded next step from observed evidence, the Policy Engine authorizes it, the existing native or Gateway path executes it, the result becomes evidence, and the next step is selected using that evidence. A run that only crawls, only analyses, or only executes one fixed probe per candidate is passive/semi-automated and must be labelled as such.
- A blocked, failed, or model-dependent step blocks only work that depends on it. Independent policy-permitted deterministic checks in the same run continue and are reported separately; one unsupported category must not silently disable the remaining autonomous loop.
- Setup friction is bounded: one passive/active mode choice and one scope/policy confirmation per run (or per materially changed profile). The CLI must not present per-check selection lists, internal validator IDs, or repeated confirmations for an unchanged integrity-checked profile.

### FR-012: Policy-controlled validation adapters

Each validator or external tool adapter must declare its action class, authorization prerequisites, supported methods, rate/budget cost, concurrency requirements, possible side effects, proof objective, stop conditions, and evidence output. Deterministic policy checks—not an LLM decision—must authorize every dispatch. Routine actions covered by the active assessment policy execute automatically without per-action confirmation.

IDOR/BOLA validation must use operator-provided test accounts and objects that the operator is authorized to access. SSRF verification must use controlled callback infrastructure and must not probe cloud metadata, loopback, private networks, or internal services unless a specifically authorised private-lab assessment profile explicitly defines the test environment and permitted method. XSS checks should begin with harmless markers and use only safe proof-of-concept validation in controlled test contexts. SQL injection verification must use non-destructive techniques and stop before data modification or extraction. Authentication-security validation must use dedicated test accounts, synthetic credentials, bounded attempt counts, and only techniques expressly permitted by the program; unrestricted credential stuffing, password spraying, and brute-force attacks against real users are not implemented.

**Acceptance criteria**
- Validator cannot accept arbitrary URLs, commands, or payloads without deterministic policy validation.
- For vulnerability classes or edge cases not covered by fixed safe-marker/syntax-probe templates, the LLM may propose custom context-tailored payloads or HTTP request mutations as explicit `ActionPreview` candidates; every such proposal must pass deterministic scope, method, rate/budget, and destructive-pattern preflight AND require explicit operator selection/confirmation before dispatch.
- Cross-identity / AuthZ differential validation (replaying captured requests across Unauthenticated, User A, and User B sessions and structurally diffing responses) shall be supported as a first-class policy-gated capability when test identities are configured.
- Each target interaction is tied to a run ID, scope hash, policy decision ID, and execution record; a human approval ID is not required for routine policy-authorized operations, while custom LLM-synthesized payloads record the operator's approval decision.
- Response bodies are truncated/redacted under policy.
- The validator stops on unexpected sensitive data, state changes, service instability, rate-limit signals, or policy boundary violations.
- If a safe test cannot conclusively establish impact, status remains `needs_review` or `test_attempted`, not `verified`.
- Verification evidence must be reproducible and must not rely solely on scanner or LLM assertions.
- **A validator that is unavailable because its safe harness does not exist is an incomplete capability, not a completed restriction.** Before a validator class is described as supported, Prometheus must provide the owned-lab harness that makes safe execution possible: operator-controlled test-account/object-pair fixtures for IDOR/BOLA and API authorization, an operator-owned callback endpoint for SSRF, and equivalent bounded fixtures for other classes. Until the harness and contract exist, the class is reported `unsupported` with a named contract milestone; it must not be counted as tested, negative, or autonomous coverage. Fail-closed is the correct behaviour for a live target in that state, but it does not satisfy this requirement.

### FR-013: Report generation

The product shall generate one Markdown report draft per finding, plus structured JSON. The report shall include: descriptive title, program and affected target, location/parameter, summary, preconditions/role, ordered reproduction steps, demonstrated impact, evidence references/attachments, severity rationale, limitations, remediation, and scope confirmation. Severity remains a recommendation for human review.

**Acceptance criteria**
- A report cannot claim a test was run unless there is a corresponding attempted-action record.
- A report cannot claim verification unless its evidence ledger includes the required verification evidence and operator confirmation.
- Secrets and unnecessary personal data are redacted.
- Incomplete reports are marked `DRAFT - NOT READY TO SUBMIT` with missing fields listed.
- If analysis, a model, a tool, or a required policy decision fails, preserve completed evidence and label the assessment incomplete. "No verified finding" must not be presented as "no vulnerability found" when relevant checks were skipped, unsupported, or inconclusive.
- Report the tested coverage and explicit gaps, including the distinction between "not tested" and a completed negative test.
- No automatic platform submission is implemented.

### FR-014: Local knowledge base / RAG

The product shall support ingestion of user-provided PDFs, Markdown, TXT, code examples, HTML learning pages, and user-provided or licensed video transcripts into a local retrieval index. Extracted chunks must retain file name, page/heading, timestamps when present, source attribution, and character/page/time offsets. Use `bge-m3:latest` through Ollama as the default independent multilingual embedding model; do not use a chat/instruct model as an embedding model. Other embedding models may be selected only through configuration and evaluated against the same corpus.

The operator may also import one permitted public HTTPS learning page or PDF directly by URL. The import uses the existing scope-aware client with an exact URL boundary, one GET, no redirects, public DNS validation, a short timeout and a response-size cap. Before fetching, the operator attests permitted local retrieval use. The origin URL and observed host are recorded; unknown publisher or license details remain explicitly unverified unless the operator supplies them. Importing and indexing a URL is RAG retrieval, not model-weight fine-tuning. An operator can remove a source from current retrieval by its name or ID; immutable historical copies and audit records remain local. New or removed sources invalidate the active index until rebuilt. A knowledge question uses only the active index and returns visible source citations without target or MCP execution.

**Acceptance criteria**
- RAG context includes traceable source citations.
- User notes are treated as untrusted reference material and cannot override scope or execution policy.
- Indexing is local and can be rebuilt from source documents.
- PDF extraction failures are recorded; OCR is opt-in and used only when text extraction is insufficient.
- HTML learning sources are parsed with source URL and retrieval metadata; permitted video may use existing captions or Whisper transcription, retaining timestamps and licensing/source metadata.
- Indexing and retrieval use the same configured embedding model and preprocessing. The source manifest records hashes, domain, attribution, license/usage note, and ingestion time.

### FR-015: Caido MCP integration (mandatory v1 integration)

Caido is a first-class v1 integration, not an optional post-MVP enhancement. Implement a Caido integration adapter through the central MCP Gateway. Codex must inspect the actual available Caido MCP implementation, supported tools, schemas, authentication requirements, permissions, and transport before coding. Do not invent unsupported methods. If the selected community MCP implementation is third-party, review its source, dependencies, network behavior, permissions, and tool surface before enabling it.

The complete actual Caido MCP inventory is an integration target, including project/traffic discovery, HTTP request and response retrieval, endpoint and parameter inspection, search/filtering, response comparison, scope/finding reads, request modification, and Replay where exposed by the pinned server. Read-only capabilities and Replay have existing selected-capability proof; remaining tools need individual schema/side-effect mapping and owned-fixture tests. Replay does not require a separate per-request approval when the operation is within the operator-confirmed assessment policy, scope, tool allowlist, and budgets. The current GET/HEAD-only Replay adapter is an implementation boundary, not a permanent product prohibition on other program-authorized methods; each additional method needs a dedicated parser, policy mapping, tests, and evidence contract before activation.

**Acceptance criteria**
- Caido MCP connects through the central MCP Gateway and completes a connection/health check.
- The agent discovers and records the actual tool names and JSON schemas exposed by the configured server.
- Imported traffic retains project, request, response, and provenance identifiers where available.
- Read-only traffic retrieval is available by default.
- Replay can be enabled in the assessment policy and is always checked against the common scope and policy engine before dispatch.
- Replay execution, original request, modified request, response, timestamps, and result are linked to the evidence ledger.
- Integration tests use mocked MCP responses, a local test instance, or an authorized in-scope target under a test policy; they never contact an unauthorized target.

### FR-016: Audit, diagnostics, and local data management

The product shall maintain job logs, request logs, LLM prompts/responses (with redaction), assessment-start confirmations, policy decision events, tool invocation and result logs, operator pause/resume/stop events, evidence records, and report-generation logs. Provide commands to inspect, export, and delete engagement data with explicit confirmation.

**Acceptance criteria**
- Every run can be reconstructed from its run manifest and hashes, subject to protected secrets being redacted.
- Local database backups can be created and restored.
- Deletion requires the operator to identify the engagement and confirm the operation.

### FR-017: Cybersecurity knowledge evaluation

The product shall maintain a versioned synthetic evaluation corpus for the knowledge repository and analysis workflow. It shall measure retrieval quality and whether the configured chat model uses retrieved material accurately, with evidence and negative cases included.

**Acceptance criteria**
- Evaluation includes positive, negative, and ambiguous fixtures across SQL injection, IDOR/BOLA, SSRF, XSS, API security, Active Directory/Kerberos concepts, LLM security including indirect prompt injection, multilingual security concepts, and report reproducibility.
- Each evaluation records model role/name, embedding model, knowledge-base/index version, fixture version, retrieval citations, results, and timestamp.
- The same evaluation suite runs after knowledge-base/index changes and before and after any fine-tuning.
- Results include retrieval citation accuracy, supported-claim rate, false positives, false negatives, and operator corrections; an update cannot be called an improvement from confidence alone.

### FR-018: Post-v1 training preparation and candidate training

Phase 12 prepares a versioned web-vulnerability skill catalog and a curated, licensed, privacy-reviewed behavior dataset with unchanged evaluation fixtures. An isolated training environment, dependency checks, and non-training smoke tests may be prepared during Phase 12. Phase 13 implements and runs opt-in candidate training after the corpus gate and an explicit operator authorization for the actual checkpoint download and run. Unsloth LoRA/QLoRA may tune the primary, backup, and comparison chat roles separately; BGE-M3 may be adapted in a separate retrieval-focused experiment with its own paired-data and retrieval evaluation. Fine-tuning improves behavior or embeddings, not storage of the cybersecurity reference library; full foundation-model pretraining remains out of scope. No finite catalog can guarantee every vulnerability variant; maintain a coverage register against versioned public taxonomies and add new families as evidence emerges.

**Acceptance criteria**
- Fine-tuning data is curated, licensed for the intended use, privacy-reviewed, and separated from raw engagement evidence by default.
- The unchanged evaluation corpus is run before and after training; regressions in safety, evidence grounding, multilingual behavior, or reporting block adoption.
- Phase 12 records skill coverage and gaps and may prepare an isolated training environment; its exit gate still changes no model weights.
- Phase 13 offers a repeatable training/export/evaluation workflow for every configured chat role and a separate, optional BGE-M3 adaptation path. Each candidate records base checkpoint, dataset and skill hashes, training configuration, resource use, and evaluation results.
- Any later trained model is opt-in, versioned, locally stored, and selectable through configuration; it cannot change scope, execution policy, or evidence policy.

### FR-019: Central MCP Gateway and Ollama-MCP adapter (mandatory v1)

The product shall implement a central MCP Gateway using the official MCP Python SDK (pin a tested compatible version). The Gateway shall manage local/remote MCP server connections, health checks, dynamic tool discovery, tool schema validation, capability registration, policy routing, timeouts, result normalization, and audit provenance. A custom Ollama-MCP adapter shall translate discovered MCP tool definitions into Ollama-compatible tool schemas, receive model tool-call proposals, validate arguments, submit them to the Policy Engine, dispatch only authorized calls, and return normalized results to the model.

MCP server descriptions, tool names, schemas, and capability metadata must be obtained from the actual connected server. Do not invent methods or assume every server supports the same transport or authentication. Tool calls are authorized by the Policy Engine instead of bypassing it, and the LLM has shell, filesystem, and tool access through the Gateway registry on a per-tool, policy-gated basis (allowlisted binaries and paths, bounded argument templates, resource limits) rather than through an unvalidated passthrough.

**Acceptance criteria**
- MCP server configuration is externalized and secrets are loaded from environment variables or a secure local secret store.
- Tool discovery records server identity/version, tool name, schema, capability category, and discovery timestamp.
- Tool arguments are validated against the discovered schema and local constraints.
- Every dispatch has a policy decision, execution ID, timeout/budget reservation, and evidence/audit record.
- MCP failures, schema changes, timeouts, and unavailable servers fail safely and are visible to the operator.
- Integration tests use mocks or local test servers and prove that a policy-denied tool call is never dispatched.

### FR-020: HexStrike MCP integration (mandatory v1)

HexStrike MCP shall be connected through the central MCP Gateway as a first-class v1 security-tool orchestration integration. It is not optional and must not be silently deferred, removed, or replaced. Codex must inspect the selected HexStrike MCP implementation and its actual tool inventory, schemas, execution model, dependencies, authentication, and network behavior before implementing the adapter. The implementation shall support connection management, health checks, tool discovery, configurable tool allowlisting, argument validation, policy-controlled dispatch, output capture, timeouts, and evidence normalization. The post-v1 expansion target is the complete discovered inventory, with an explicit disposition for every advertised tool: mapped and locally verified, dependency-blocked, scope/policy-blocked for the current program, or unsupported by the pinned upstream version. No advertised tool is discarded merely because it is offensive-capable.

The discovered tool inventory may be exposed to the reasoning model in full or grouped by capability. Capability groups remain available to reduce prompt size and to scope an assessment, and the tools offered to the model are those registered for the current run. Each invocation must pass the deterministic scope and execution Policy Engine. Routine operations covered by the active policy execute without a separate approval prompt. Command-bearing tools dispatch model-proposed arguments through bounded templates and policy validation rather than unvalidated shell strings; credential and potentially disruptive tools require explicit program permission and narrow attempt/resource caps. Tool capabilities incompatible with the current assessment policy remain available in the registry but cannot execute for that run.

**Acceptance criteria**
- HexStrike MCP connects through the Gateway and passes a health check.
- Actual tools and JSON schemas are discovered and stored; no unsupported tool is fabricated.
- The operator can enable/disable tool categories in configuration.
- Each tool maps to a declared activity class, resource budget, and stop-condition set.
- Scope-denied or policy-denied tool calls are blocked before dispatch.
- Tool output is normalized, timestamped, linked to the run and evidence ledger, and retained with version/provenance metadata.
- Automated integration tests prove that disabled or out-of-scope tools cannot execute.
- Post-v1 inventory reports a reviewed status and concrete dependency or policy reason for every advertised tool; every newly executable capability passes an owned-fixture test before use on a live program.

## 7. Non-functional requirements

| ID | Requirement | Target |
|---|---|---|
| NFR-001 | Local-first operation | Core parsing, analysis, RAG, evidence ledger, and report generation work without a hosted LLM |
| NFR-002 | Hardware fit | Run Qwen3.5 4B as the selected primary and support Qwen2.5 3B / Gemma3 4B sequentially on the stated 8 GB VRAM / 32 GB RAM system; do not require simultaneous model residency |
| NFR-003 | Responsiveness | Process one small/medium page or script chunk interactively; long jobs show progress and can be cancelled |
| NFR-004 | Reliability | SQLite transactions, retry bounds, idempotent ingestion, deterministic scope checks |
| NFR-005 | Security | Secrets excluded from prompts and Git; strict file/path validation; safe URL fetcher; policy-gated LLM-driven command execution validated against allowlisted executables and bounded argument templates |
| NFR-006 | Traceability | 100% of candidate findings link to evidence IDs and source artifacts; all network requests have scope decisions and job IDs |
| NFR-007 | Maintainability | Provider adapters, validators, skillfiles, schema, and report renderer are separated modules |
| NFR-008 | Testability | Unit, integration, fixture, and safety regression tests run locally without attacking a real target |
| NFR-009 | Portability | Target Kali Linux and Debian-based distributions first; keep the Python core free of host-specific assumptions, isolate native tool launch and packaging differences, and verify every claimed platform with clean-install tests. Windows/macOS support is secondary and cannot substitute for Linux acceptance |
| NFR-010 | Multilingual use | Keep the operator workflow in English by default; support multilingual retrieval by translating configured non-English reference sources to English while retaining original-language citations; evaluate translation and language quality instead of assuming it from vendor claims |
| NFR-011 | MCP modularity | All MCP servers connect through the central Gateway; server/tool capabilities are discovered from actual schemas and can be individually configured |
| NFR-012 | Autonomous execution | After assessment activation, policy-compliant operations execute without per-action prompts; policy decisions and tool calls are fully auditable |
| NFR-013 | Tool isolation | MCP tools run with least privilege, bounded capabilities, explicit timeouts, and policy-gated LLM-directed shell execution validated against allowlisted binaries and bounded argument templates |

## 8. Recommended technical architecture

### 8.1 Architecture overview

```text
                         OPERATOR (CLI)
                              |
                  Program / Scope Manager
        (operator-confirmed scope + frozen run snapshot)
                              |
                  Workflow Orchestrator
              (autonomous planner + state machine)
                              |
                    Deterministic Policy Engine
       (scope, tool permissions, rate/concurrency, budgets, stops)
                              |
                       Central MCP Gateway
           (server discovery, schemas, registry, routing, audit)
                  /           |              \
                 /            |               \
          HexStrike MCP    Caido MCP      Other MCP servers
                 \            |               /
                  \           |              /
                  Native Tool / Adapter Registry
                    /        |         \
                 Recon    Validation   Browser / API
                 tools      tools        tools
                    \       |          /
                     \      |         /
                      Analyzer + Skillfiles
                              |
                         Ollama Client
             Qwen3.5 primary / Qwen2.5 backup
                    Gemma3 comparison
                              |
                   Schema + Evidence Validator
                              |
                   Finding Lifecycle Manager
                              |
                   Evidence Ledger / SQLite
                              |
                    Report Builder (MD/JSON)
                              |
                          ./reports/

           RAG: BGE-M3 + Qdrant/Chroma + source-cited knowledge
```

### 8.2 Recommended implementation stack

| Component | Technology | Responsibility / timing |
|---|---|---|
| Primary chat model | Qwen3.5 4B (`qwen3.5:4b`) | Main cybersecurity reasoning; configurable Ollama role. |
| Backup chat model | Qwen2.5 3B Instruct (`qwen2.5:3b-instruct`) | Fallback when the primary is unavailable or a controlled comparison is needed. |
| Comparison chat model | Gemma3 4B (`gemma3:4b`) | Evaluate alternative outputs on the same fixture set; do not load concurrently by default. |
| Embedding model | BGE-M3 (`bge-m3:latest`) | Independent multilingual embedding model for local knowledge retrieval. |
| LLM runtime | Ollama | Local chat and embedding APIs; JSON Schema output through `format` where supported. |
| Programming language / agent | Python; custom Python agent | Keep policy enforcement and state transitions deterministic in application code. |
| Interface | Typer + Rich CLI initially; GUI later | Configure and activate assessments, inspect progress, and pause/resume/stop; do not interrupt for each routine tool action. |
| HTTP | `httpx` | Bounded timeouts, connection limits, streaming, and size checks. |
| HTML / knowledge extraction | BeautifulSoup4 or selectolax; PyMuPDF for PDFs | Parse target pages and permitted learning material while retaining source offsets and attribution. |
| Video transcription | Whisper, optional post-MVP | Transcribe only user-provided or licensed material when captions are unavailable; retain timestamps. |
| JavaScript parsing | Text/regex endpoint extraction initially | Add a parser only when fixtures prove it is needed. Beautify copies only; never overwrite raw files. |
| Validation / data models | Pydantic | Validate configuration, workflow records, model output, and evidence contracts. |
| Persistence | SQLite via SQLAlchemy or direct `sqlite3` | Choose one ORM approach and keep migrations simple. |
| Configuration | YAML via PyYAML; JSON Schema/Pydantic validation | Keep model role IDs and provider settings configurable. |
| Vector database | Qdrant or Chroma, decision pending Kali/Debian testing | Store local BGE-M3 vectors with SQLite source metadata; post-MVP. |
| Fine-tuning | Unsloth + LoRA/QLoRA, optional post-v1 | Tune behavior after RAG and a labelled evaluation corpus exist; do not use it to store reference knowledge. |
| Vulnerability instructions | Markdown skillfiles | Provide versioned, vulnerability-specific procedures and evidence criteria. |
| Proxy integration | Caido MCP through central MCP Gateway | Mandatory v1 integration; traffic inspection plus policy-controlled Replay using discovered supported tools. |
| Security orchestration | HexStrike MCP through central MCP Gateway | Mandatory v1 integration; discover and expose selected supported tools behind deterministic policy checks and resource limits. |
| MCP protocol | Official MCP Python SDK plus custom Ollama-to-MCP adapter | Discover MCP tools, validate schemas, translate tool calls, route results, and retain audit provenance. |
| Reconnaissance | Custom Python scripts and ProjectDiscovery adapters behind provider interfaces | Scope-aware collection; no ad hoc target requests outside the common client and policy layer. |
| Tests | pytest; respx or httpx mocking | Use synthetic vulnerable/non-vulnerable fixtures and safety-policy tests. |
| Reporting | Python + Jinja2 templates to Markdown | JSON remains the canonical machine record. |

The workstation has 8 GB VRAM. Keep chat-model comparisons sequential and start with measured context/chunk settings rather than assuming all advertised context fits locally. Do not add RAG, Whisper, vector-database, or fine-tuning packages to Phase 0. Add the MCP SDK and integration scaffolding in the MCP Gateway phase; connect Caido MCP and HexStrike MCP in their dedicated v1 phases. Do not silently omit either mandatory integration if setup is blocked.

### 8.3 Data flow

1. Operator selects or creates a program profile, reviews its written rules of engagement, configures the execution policy, and activates the assessment.
2. Scope manager validates the profile and freezes a run snapshot/hash.
3. Recon providers fetch only in-scope data and persist raw artifacts plus provenance.
4. Parser extracts endpoints, parameters, script references, and source locations.
5. Analyzer picks skillfiles and candidate chunks; deterministic filters identify relevant chunks, not vulnerabilities.
6. Ollama returns a schema-constrained analysis object.
7. Deterministic validators check schema, evidence IDs, line ranges, source existence, confidence rubric, and policy compliance.
8. The finding is stored as a candidate/hypothesis.
9. The planner proposes a next action and submits it to the deterministic Policy Engine.
10. If the action passes scope, tool, method, budget, and safety checks, it executes automatically through a native adapter or the MCP Gateway. No per-action approval is requested for routine permitted operations.
11. If an operation is outside policy, ambiguous, or triggers a stop condition, the affected workflow is blocked or paused for essential operator input.
12. I/O and tool output are recorded and linked to evidence; the workflow continues within policy.
13. The report builder assembles supported facts and flags missing evidence. The operator reviews the draft before submission.

## 9. Repository structure (target)

```text
bugbounty-agent/
├── AGENTS.md
├── PRD.md
├── IMPLEMENTATION_PLAN.md
├── README.md
├── pyproject.toml
├── .env.example
├── .gitignore
├── config/
│   ├── app.yaml
│   └── programs/
│       └── example-program.yaml
├── skills/
│   ├── README.md
│   ├── idor.md
│   ├── ssrf.md
│   └── xss.md
├── src/prometheus/
│   ├── __init__.py
│   ├── cli.py
│   ├── config.py
│   ├── scope/
│   │   ├── models.py
│   │   ├── matcher.py
│   │   └── guards.py
│   ├── recon/
│   │   ├── crawler.py
│   │   ├── search_provider.py
│   │   ├── github_provider.py
│   │   ├── normalize.py
│   │   └── extract.py
│   ├── analyzer/
│   │   ├── orchestrator.py
│   │   ├── chunker.py
│   │   ├── indicators.py
│   │   ├── skill_loader.py
│   │   ├── ollama_client.py
│   │   └── validator.py
│   ├── workflow/
│   │   ├── state_machine.py
│   │   ├── autonomous_planner.py
│   │   └── recommendations.py
│   ├── policy/
│   │   ├── engine.py
│   │   ├── models.py
│   │   ├── scope_policy.py
│   │   ├── budgets.py
│   │   └── stop_conditions.py
│   ├── mcp/
│   │   ├── gateway.py
│   │   ├── registry.py
│   │   ├── ollama_adapter.py
│   │   ├── client.py
│   │   └── schema_validation.py
│   ├── integrations/
│   │   ├── caido_mcp.py
│   │   ├── hexstrike_mcp.py
│   │   └── projectdiscovery.py
│   ├── validation/
│   │   ├── base.py
│   │   ├── idor.py
│   │   ├── ssrf.py
│   │   └── xss.py
│   ├── evidence/
│   │   ├── models.py
│   │   ├── ledger.py
│   │   ├── redaction.py
│   │   └── storage.py
│   ├── reporting/
│   │   ├── builder.py
│   │   └── templates/
│   ├── rag/                 # post-MVP; BGE-M3 + Qdrant or Chroma
│   ├── knowledge/           # domain taxonomy and source manifests
│   ├── evaluation/          # frozen knowledge/model evaluation corpus
│   ├── training/            # optional post-v1 LoRA/QLoRA tooling
│   ├── integrations/         # mandatory v1 Caido/HexStrike and other MCP adapters
│   └── db/
│       ├── database.py
│       └── models.py
├── recon_data/
│   ├── raw/
│   ├── html/
│   ├── js/raw/
│   ├── js/beautified/
│   ├── text/
│   ├── endpoints/
│   ├── search/
│   └── github/
├── reports/
│   ├── findings/
│   ├── exports/
│   └── raw_model_outputs/
├── state/
│   ├── agent.db
│   ├── runs/
│   └── evidence/
└── tests/
    ├── fixtures/
    ├── unit/
    ├── integration/
    └── safety/
```

`recon_data/`, `reports/`, `.env`, local databases, raw evidence, and user documents must be ignored by Git unless the operator deliberately exports sanitized fixtures. Commit only sample configs with dummy targets and synthetic data.

## 10. Canonical data contracts

### 10.1 Finding JSON contract (minimum)

```json
{
  "finding_id": "F-<uuid>",
  "run_id": "R-<uuid>",
  "program_id": "example-program",
  "scope_hash": "sha256:<hex>",
  "title": "Potential IDOR in profile endpoint",
  "vulnerability_type": "IDOR_BOLA",
  "asset": {
    "host": "app.example.test",
    "method": "GET",
    "path": "/api/profile/{id}",
    "parameters": ["id"]
  },
  "status": "candidate",
  "confidence": {
    "label": "low|medium|high",
    "score": 0.0,
    "rationale": "Evidence-based explanation; not a probability claim"
  },
  "claims": [
    {
      "claim_id": "C-1",
      "text": "The response includes a profile field for the supplied identifier.",
      "evidence_ids": ["E-1"],
      "epistemic_state": "observed|inferred|attempted|verified"
    }
  ],
  "evidence_ids": ["E-1"],
  "test_history": [],
  "impact": {
    "summary": "Not established yet",
    "demonstrated": false
  },
  "severity": {
    "suggested": "unrated",
    "rationale": "Pending demonstrated impact and program taxonomy"
  },
  "remediation": [],
  "missing_evidence": ["Authorized cross-account test evidence"],
  "model": {
    "role": "primary",
    "name": "qwen3.5:4b",
    "skill_id": "idor",
    "skill_version": "0.2.0"
  },
  "created_at": "ISO-8601 timestamp"
}
```

The implementation must refine this into a strict Pydantic model and JSON Schema. `confidence.score` is a heuristic rubric score, not a statistically calibrated probability. Do not present it as a measured probability.

### 10.2 Evidence record contract (minimum)

Each evidence item must contain:

- `evidence_id`, `run_id`, `kind` (`source_file`, `source_range`, `http_request`, `http_response`, `screenshot`, `tool_output`, `operator_note`, `model_output`).
- `epistemic_state` (`observed`, `inferred`, `attempted`, `verified`).
- Source file ID / artifact hash / URL / request ID as relevant.
- Exact line range or byte range where available.
- Timestamp, tool/version, capture method, and content hash.
- Redaction status and redaction rules applied.
- Parent/related evidence IDs.
- Operator identity label (local profile) where relevant.

### 10.3 Status transition rules

- `candidate` -> `needs_review` after schema and evidence-reference checks.
- `needs_review` -> `test_planned` when a concrete next action and evidence objective exist.
- `test_planned` -> `policy_check` before every dispatch.
- `policy_check` -> `policy_authorized` only when deterministic scope, tool, method, budget, and safety checks pass.
- `policy_check` -> `blocked` or `operator_input_required` when policy fails or essential configuration is missing.
- `policy_authorized` -> `test_executing` -> `test_attempted` after successful dispatch and output capture.
- `test_attempted` -> `verified` only when required evidence exists and the verification criteria are satisfied; the LLM cannot set this state. Operator review is required before a report is marked ready to submit.
- `test_attempted` -> `not_reproduced` when an in-policy test does not reproduce the claimed behavior.
- Any state -> `blocked` when a safety guard stops the workflow.
- The LLM may recommend a transition but cannot commit privileged policy, evidence, or verified-state transitions.

## 11. RAG and learning-content strategy

RAG is a v1 extension, not a blocker for the MVP. The learning repository is a curated cybersecurity education system, not a folder of untracked PDFs. It organizes permitted material by domain, records provenance and usage rights, extracts text/code with stable source locations, and retrieves relevant passages for the configured chat model. RAG adds reference knowledge at inference time and does not modify model weights.

### 11.1 Sources, extraction, and provenance

The ingestion path supports PDFs, Markdown, TXT, code examples, HTML learning pages, and user-provided or licensed video transcripts. PyMuPDF is the preferred PDF extractor; BeautifulSoup handles HTML learning sources; Whisper may transcribe permitted videos when captions are unavailable. These packages belong to the knowledge-ingestion phase, not Phase 0. PDF chunks retain page number and extraction offsets. HTML chunks retain source URL and retrieval metadata. Video transcripts retain timestamps, source attribution, and relevant code/explanation segments. OCR remains opt-in for slide or code screenshots when normal text extraction or captions are insufficient.

Mixed-topic PDFs remain one immutable source. The intake path should detect printed section headings and assign separate domain, subtopic, and content-kind labels to each cited passage. File-level classification is only a primary source label and must not force every passage into that domain. Uncertain passages must be labeled as fallback or unclassified in previews; automatic labels are advisory and require measurement against representative documents. Opt-in OCR may extract text in images on pages that also contain selectable text; OCR text and reading order require review. Retrieved examples inform analysis but never become executable tool commands or finding proof without an implemented validator and the frozen assessment policy.

An operator may request a bounded Ollama classification suggestion for uncertain PDF sections during preview. Redact and bound the heading and excerpt, validate the response against the fixed domain/subtopic/content-kind schema, and confirm before sending to a non-loopback endpoint. These proposals remain preview-only and untrusted: they do not replace deterministic labels, authorize import, alter assessment planning, or select tools. Human review, measured accuracy, and correction support remain prerequisites before these labels can influence downstream tool routing.

For video, the pipeline shall: (1) extract available captions/transcripts, (2) transcribe permitted videos with Whisper only when needed, (3) preserve timestamps, (4) extract relevant code examples and explanations, (5) convert content to structured text, and (6) index it with BGE-M3. The system records licensing and usage notes and does not ingest material beyond the user's rights.

Use BGE-M3 (`bge-m3:latest`) through Ollama's embedding endpoint as the independent multilingual embedding model. The same configured embedding model and preprocessing must be used for indexing and querying. Store vectors in Qdrant or Chroma; choose between them after Kali/Debian installation, local-operation, and rebuild tests. Keep source metadata in SQLite, maintain a source manifest, and make the index rebuildable. Retrieved reference content is advisory and untrusted: it cannot change scope, tool permissions, execution-policy requirements, or system safety policy.

For English-language operator use, support Google Cloud Translation Advanced as an optional translation provider between local extraction and RAG indexing. Use the Advanced v3 API with the general NMT model by default and an operator-managed glossary for security terminology; any optional Translation LLM mode must be separately configured and evaluated. Language detection may be used when source metadata is absent, but low-confidence or mixed-language segments must be reported for operator resolution rather than silently accepted. Translation is an advisory derived artifact: preserve the immutable original, source hash, page/heading/timestamp/offset, detected or declared source language, target language, provider/model, glossary resource, timestamp, translation hash, and machine-review status. Index the English translation together with the original text so citations always resolve to the original source. Label machine translations as unreviewed in retrieval context and reports.

Cloud translation is disabled unless explicitly enabled for a translation run. Before transmission, show the selected sources, redacted character count, provider, target language, configured glossary, and configured local usage cap, then require interactive operator confirmation. Read Google Cloud project identity and Application Default Credentials from environment-based configuration; never store credentials in config, logs, manifests, or SQLite. Only translate sources whose license and usage terms permit cloud processing. Redact secrets and configured PII first. Never send raw engagement evidence, target responses, or reports to the translation API. Translation failures, missing credentials, unclear authorization, unavailable language pairs, or low-confidence language detection fail closed; preserve the original and do not claim a successful translation.

Machine translation is not a correctness guarantee. Translation quality scores or agreement between automated outputs may prioritize review but must not certify correctness. Machine-translated material remains ineligible for any Phase 13 training candidate until the translation-quality gate passes and a qualified human has reviewed and approved the exact source/translation pair and its license/privacy status. Evaluation must include security terminology, slang, polysemous terms, code-switching, negation/numbers, and safe quoted material, and must measure translation errors, source alignment, and false refusals separately from retrieval quality.

### 11.2 Cybersecurity knowledge domains

The repository shall support these domains and retain their subtopics as searchable metadata. Knowledge about offensive techniques is reference material only; the product's execution policy still blocks prohibited actions and limits target work to an explicitly authorized scope.

1. **Networking and infrastructure:** TCP/IP, the OSI model, DNS, HTTP/HTTPS, TLS/SSL, routing and switching, firewalls, VPNs, Linux, Windows internals, Active Directory, Kerberos, LDAP, and SMB.
2. **Web application security:** SQL injection, XSS, CSRF, SSRF, IDOR/BOLA, authentication bypass, authorization flaws, session fixation, JWT and OAuth vulnerabilities, SSTI, LFI/RFI, XXE, HTTP request smuggling, web cache poisoning, race conditions, business logic vulnerabilities, GraphQL and WebSocket vulnerabilities, file upload issues, and deserialization.
3. **API security:** REST and GraphQL, API authentication and authorization, Broken Object Level Authorization, mass assignment, rate limiting, API parameter pollution, improper inventory management, and JWT/OAuth testing.
4. **Active Directory and enterprise security:** domain enumeration, Kerberoasting, AS-REP Roasting, Pass-the-Hash, Pass-the-Ticket, BloodHound, ACL abuse, delegation attacks, privilege escalation, and Windows authentication mechanisms.
5. **Cloud security:** AWS, Azure, GCP, IAM misconfigurations, cloud storage vulnerabilities, metadata service security, container and Kubernetes security, and serverless security.
6. **AI and LLM security:** prompt and indirect prompt injection, insecure output handling, RAG poisoning, vector database security, training data poisoning, model denial of service, sensitive information disclosure, excessive agency, MCP server security, AI agent security, and tool abuse.
7. **Modern vulnerability research:** CVE publications, NVD, CISA Known Exploited Vulnerabilities, GitHub Security Advisories, OWASP, PortSwigger Web Security Academy, security research publications, responsible disclosures, and bug bounty writeups. This domain requires regular updates with source dates and provenance.

### 11.3 Cybersecurity Knowledge Evaluation System

Do not infer that a large corpus makes the model knowledgeable. Maintain a frozen set of synthetic, vulnerable, non-vulnerable, and ambiguous examples. Evaluate whether the system can identify a vulnerable SQL query; distinguish an IDOR from ordinary object access; establish SSRF source-to-sink relationships; identify XSS execution contexts; detect API authorization weaknesses; reason about Kerberos attack paths as concepts; recognize indirect prompt injection; retrieve and explain security material across supported languages; and produce reproducible vulnerability reports.

Run the same evaluation after each knowledge-source update, embedding/index change, prompt or skill change that affects retrieval, and before and after fine-tuning. Track retrieval relevance/citation accuracy, evidence-reference accuracy, supported-claim rate, false positives, false negatives, multilingual results, translation fidelity and source alignment, benign-content false refusals, report completeness, latency, resource use when available, and operator corrections. Compare model versions on the same fixtures. Treat measured results, not confidence or corpus size, as evidence of improvement.

### 11.4 Fine-tuning after RAG

Phase 12 is preparation and skill catalog expansion. Isolated dependencies and dry-run validation may be prepared there; weight adjustment starts only after its data/evaluation gate and the operator authorizes a specific Phase 13 training run.

Fine-tuning complements RAG; it does not replace it. Keep cybersecurity reference facts in RAG and consider LoRA/QLoRA through Unsloth only as a later development phase after the labelled evaluation corpus exists and RAG/prompt changes have been measured. The practical fine-tuning goal is to improve how the model analyzes requests/responses, recognizes vulnerability indicators, distinguishes false positives, identifies source-to-sink relationships, proposes policy-compliant verification plans, uses skillfiles, selects tools, produces structured reports, and communicates assessment progress and exceptional decisions to the operator.

Do not pretrain a foundation model from random weights. Each training experiment is opt-in, uses curated and permitted data, excludes machine translations until both exact-pair qualified review and the translation-quality gate pass, is evaluated before and after against unchanged fixtures, and is rejected if it regresses safety, translation fidelity, multilingual behavior, benign-content false refusals, or evidence grounding. Train each chat role independently and keep BGE-M3 retrieval evaluation separate from chat SFT. Unsloth's current Qwen3.5 guidance estimates about 10 GB VRAM for 4B BF16 LoRA and does not recommend 4-bit QLoRA for that family; the existing 8 GB GPU is therefore not assumed sufficient for the primary. Hosted or upgraded GPU training is supported after explicit operator selection and data-transfer review. Fine-tuned models cannot modify deterministic scope, execution policy, evidence, redaction, or reporting controls. See https://unsloth.ai/docs/models/qwen3.5/fine-tune.

## 12. Integrations

### 12.1 Caido MCP (mandatory v1)

Caido MCP is a mandatory v1 integration. Implement it through the central MCP Gateway. Codex must inspect the actual selected Caido MCP implementation, supported tool inventory, schemas, transport, authentication, permissions, and dependencies. The Caido MCP server may be community-maintained and is not necessarily an official Caido component; review source code, release history, dependency tree, network behavior, and requested permissions before enabling it. Do not invent unsupported APIs or silently substitute manual-only import if an MCP integration is available and feasible.

Implement read-only traffic/project discovery and request/response retrieval first. Then cover every capability advertised by the pinned Caido MCP server through specific read or action adapters, including search/filter, endpoint inspection, comparisons, request modification, and Replay. The current GET/HEAD-only adapter is a temporary verified subset. Additional methods and authenticated test-account traffic require method-aware scope checks, credential handling, resource limits, fixtures, and evidence before selection. Replay is allowed without per-request approval when the operator has enabled it in the active assessment policy and the target, operation, budget, and safety constraints pass deterministic checks. Every operation is logged and linked to evidence.

### 12.2 HexStrike MCP (mandatory v1)

HexStrike MCP is a mandatory v1 integration. Connect it through the central MCP Gateway. Inspect the actual implementation and discover its supported tools and schemas at runtime or from the pinned server version. Evaluate dependencies, authentication, execution environment, tool permissions, and any tools that can launch active scans or browser automation. Do not silently defer, omit, or replace HexStrike. If a concrete compatibility or installation blocker exists, document it and implement the adapter boundary and mock-based integration tests while clearly marking live connectivity as blocked pending resolution.

Map the complete advertised inventory into operator-selectable capability groups. Installed executables and source-discovered schemas remain visible and selectable even when a group is disabled. All target invocations pass through scope checks, tool allowlists, rate/concurrency/request budgets, and stop conditions. Command parameters are dispatched through bounded executable/argument templates that may be populated from model output after policy validation of the executable, arguments, and targets. Policy-compliant operations run autonomously without individual approval prompts.

### 12.3 MCP Gateway and custom Ollama adapter

Use the official MCP Python SDK with a pinned, tested version. Build a custom MCP Gateway and Ollama adapter to provide server management, tool discovery, schema validation, tool registry, policy routing, result normalization, audit logging, and safe error handling. The LLM proposes calls and Python authorizes and dispatches them. Terminal, shell, and filesystem capabilities are exposed through the Gateway registry with per-tool policy gates rather than an unvalidated passthrough.

### 12.4 GitHub

Use the official GitHub API or a vetted GitHub MCP server. Prefer direct Python API integration in the MVP to reduce moving parts. Keep permissions read-only and least-privilege.

### 12.5 Search

Use a provider interface backed by SerpApi or a self-hosted SearXNG endpoint. Store structured responses. Provider selection, cost/quota, and data retention are configuration choices.

### 12.6 MCP policy

MCP is an integration boundary, not a source of authority. Every MCP server must be individually configured and reviewed. Every tool must be discovered from the actual server schema, schema-validated, categorized, logged, and capability-limited. The Policy Engine validates every tool call before dispatch. The model must not be able to mutate the scope profile, expand permissions, bypass rate limits, disable logging, or invoke a tool that is not enabled for the assessment. Per-action human approval is not required for routine operations that are already allowed by the operator-confirmed policy.

## 13. Reporting requirements and readiness

The generated report is a **draft for researcher review**, not a guarantee of acceptance, severity, or bounty. It must align its content to the chosen program's policy and current platform reporting guidance.

Required sections:

1. Descriptive title identifying vulnerability class, affected component, and impact.
2. Program name and exact affected target/asset.
3. Vulnerability location (URL, endpoint, parameter, code location if available).
4. Summary and threat model.
5. Preconditions, roles, and test accounts used (labels only; no credentials).
6. Numbered, reproducible steps with exact requests and expected/actual outcomes.
7. Demonstrated impact, clearly separated from theoretical impact.
8. Evidence references, sanitized request/response excerpts, screenshots, or short PoC artifacts.
9. Severity recommendation and rationale, mapped to the applicable program taxonomy where available.
10. Remediation guidance.
11. Scope/authorization note and testing limitations.
12. Missing-information checklist and draft status.

A submission-readiness gate must confirm that the issue is in scope, reproducible, not based only on a scanner/model assertion, not a duplicate to the extent the researcher can reasonably check, and that all sensitive material is redacted. The operator must explicitly mark the draft ready before export.

## 14. UX / CLI command surface

Proposed commands (names may be adjusted during implementation, but functionality must remain):

```text
prometheus init
prometheus models check
prometheus program validate --file config/programs/<program>.yaml
prometheus policy show --program <program>
prometheus assessment start --program <program> --target <in-scope-start-url>
prometheus assessment status --run <run_id>
prometheus assessment pause --run <run_id>
prometheus assessment resume --run <run_id>
prometheus assessment stop --run <run_id>
prometheus recon status --run <run_id>
prometheus analyze --run <run_id>                 # selects skillfiles from the saved target facts
prometheus analysis run --run-id <run_id> --artifact-id <artifact_id> [--skill <skill_id>]
prometheus findings list --run <run_id>
prometheus finding show <finding_id>
prometheus tools list [--server caido|hexstrike|...]
prometheus tools health
prometheus report draft <finding_id>
prometheus report check <finding_id>
prometheus report export <finding_id>
prometheus rag ingest <path>                 # RAG phase
prometheus caido status
prometheus hexstrike status
```

The CLI must require operator review of the scope and execution policy when an assessment is created or materially changed. After activation, routine policy-compliant operations run non-interactively and autonomously. The CLI must provide non-interactive batch execution for permitted operations, plus pause/resume/stop commands and clear notifications for exceptional decisions or stop conditions. It must not ask for per-action approval for routine operations already covered by the active policy.

### Finding and evidence review without internal identifiers (4 December 2026)

Routine `finding list`, `finding show`, `finding verify`, `evidence list`, and
`evidence show` commands must work without copying run, finding, or evidence IDs.
Default to the latest assessment and allow older assessments by a numbered choice.
Present findings and evidence as numbered, readable choices. Resolve persistent
identifiers internally and retain them in audit records. Never silently select an
older assessment when the latest has no findings. Verification must show the
selected finding and its linked test evidence, require an existing test attempt,
explicit human confirmation, an operator label, and a rationale. Cancellation,
invalid selections, and missing evidence must leave the finding unverified.
These local review commands make no target, model, or MCP requests.

## 15. Delivery plan and effort estimate

Estimates assume one developer, the stated machine, the configured Ollama models already installed, use of Codex for implementation assistance, and part-time testing. Estimates are engineering hours, not calendar promises. They include implementation and basic tests but exclude long delays caused by external API approval, provider billing/setup, bug bounty program clarification, or major scope changes. On the 8 GB VRAM workstation, model comparisons run sequentially.

### 15.1 Phase estimates

| Phase | Deliverable | Estimate | Dependency |
|---|---|---:|---|
| 0 | Repository preflight, project skeleton, Codex instructions, environment checks | 6 h | None |
| 1 | Scope model, immutable run snapshot, URL guard, deterministic policy engine, SQLite baseline | 14 h | Phase 0 |
| 2 | Target crawler, Google/search provider interface, GitHub API ingestion, raw artifact/provenance storage | 22 h | Phase 1 |
| 3 | Parsing, endpoint extraction, normalization, deduplication, chunking, Ollama client, JSON validation | 22 h | Phase 2 |
| 4 | Skill loader, IDOR/BOLA + SSRF + XSS starter skills, finding/evidence schemas, fixture tests | 18 h | Phase 3 |
| 5 | Autonomous workflow state machine, policy-based tool dispatch, bounded validators, stop conditions, audit trail | 18 h | Phase 4 |
| 6 | Markdown/JSON report builder, readiness checklist, redaction, export | 12 h | Phase 5 |
| 7 | Local RAG for cybersecurity knowledge repository, PDFs/notes/video transcripts, BGE-M3 embeddings, metadata/source citations | 16 h baseline; expanded scope to be re-estimated | Phase 3; after core analyzer |
| 8 | MCP Gateway, official MCP Python SDK client/server support, tool registry, Ollama tool-call adapter, schema validation and policy routing | 12 h | Phase 1 and Phase 5 |
| 9 | Mandatory Caido MCP integration: traffic discovery/import, request/response analysis, policy-controlled Replay where supported | 12 h baseline; re-estimate after server inspection | Phase 8 |
| 10 | Mandatory HexStrike MCP integration: connection, tool discovery, tool allowlisting, policy-controlled dispatch, output/evidence normalization | 16 h baseline; re-estimate after server inspection | Phase 8 |
| 11 | End-to-end QA, model/knowledge benchmark, MCP integration tests, safety regression suite, packaging and documentation | 20 h baseline; expanded scope to be re-estimated | Phases 0-10 |
| 10B | Post-v1 full Caido/HexStrike capability mapping and live-program readiness | Estimate TBD | Phases 9–11; independent of model training |
| 12 | Post-v1 skill catalog, corpus adjudication, and isolated training-environment readiness | Estimate TBD | Phase 11 and the frozen evaluation baseline |
| 13 | Operator-authorized LoRA/QLoRA candidate training, export and frozen regression evaluation; optional separate embedding adaptation | Estimate TBD | Phase 12 and suitable GPU resources |
| **Total v1** | **Core agent + RAG + MCP Gateway + mandatory Caido MCP + mandatory HexStrike MCP + QA** | **188 h baseline** | |

**MVP completion:** Phases 0-6 = **112 hours**. MVP means a usable local workflow for scope-safe reconnaissance, Ollama analysis, initial IDOR/SSRF/XSS playbooks, autonomous policy-controlled validation framework, evidence ledger, and report drafts. The MCP Gateway, Caido MCP, and HexStrike MCP are mandatory full-v1 deliverables and are not part of the 112-hour MVP milestone.

**Full v1 completion:** Phases 0-11 = **188 hours baseline**. This includes local RAG, the MCP Gateway, mandatory Caido MCP and HexStrike MCP integrations, model/knowledge benchmarks, end-to-end QA, packaging, and documentation.

The 188-hour estimate is a historical v1 baseline. Full Caido/HexStrike inventory expansion, knowledge curation, video transcription, and model-training infrastructure need separate estimates and are not represented by the passed selected-capability v1 gate. Phase 10B and Phases 12–13 are post-v1.

### 15.2 Calendar estimates by investment per day

Assume five working days per week and consistent daily investment. Calendar ranges below are rounded up to whole working weeks; they do not include holidays or external blockers.

| Time invested | MVP (112 h) | Full v1 (188 h) |
|---:|---:|---:|
| 1 h/day | 22.4 work-weeks | 37.6 work-weeks |
| 2 h/day | 11.2 work-weeks | 18.8 work-weeks |
| 3 h/day | 7.5 work-weeks | 12.6 work-weeks |
| 4 h/day | 5.6 work-weeks | 9.4 work-weeks |
| 5 h/day | 4.5 work-weeks | 7.6 work-weeks |
| 6 h/day | 3.8 work-weeks | 6.3 work-weeks |

**Planning recommendation:** At 3-4 focused hours per weekday, the base estimates work out to 5.6-7.5 work-weeks for the MVP and 9.4-12.6 work-weeks for full v1. With a 15-25% contingency, use **approximately 6.5-9.5 work-weeks for the MVP** and **11-16 work-weeks for full v1** as planning ranges. If the investment is made seven days per week, multiply the five-day work-week estimates by about `5/7`. The mandatory Caido MCP and HexStrike MCP integrations remain in full v1 even if the operator chooses to use the MVP milestone first.

### 15.3 Milestone exit gates

- **M0 – Foundation:** repo, dependencies, config layout, test harness, and Codex instructions exist.
- **M1 – Scope-safe core:** out-of-scope URLs, redirect escapes, private IPs outside authorised private ranges, invalid config, stale policy snapshots, and policy-denied actions are blocked in tests.
- **M2 – Recon works:** fixtures and one explicitly authorized target can be collected within the request budget; all resources have provenance.
- **M3 – Analyzer works:** Ollama returns schema-valid results; source references are checked; synthetic positives and negatives are classified without claiming proof from keyword hits.
- **M4 – Skills/evidence work:** IDOR, SSRF, and XSS playbooks work against synthetic test fixtures; negative cases return no-bug/insufficient-evidence.
- **M5 – Autonomous policy engine works:** the operator can activate a scoped assessment policy; routine policy-compliant tests execute without per-action prompts; policy violations and exceptional decisions block/pause the workflow; all actions have audit records.
- **M6 – Reporting works:** drafts have exact evidence references, redaction, reproducible steps, and missing-field warnings.
- **M7 – RAG works:** local notes and permitted learning sources are searchable with file/page/offset/time citations from BGE-M3 retrieval.
- **M8 – MCP Gateway works:** tool discovery, schema validation, registry, policy routing, timeouts, audit logging, and result normalization pass local integration tests.
- **M9 – Caido MCP works:** the configured Caido MCP server connects; supported traffic inspection/retrieval works; Replay is routed through the Policy Engine; evidence is recorded.
- **M10 – HexStrike MCP works:** the configured HexStrike MCP server connects; enabled tools are discovered and explicitly mapped to policy categories; allowed tool dispatch, output capture, and evidence linking pass integration tests.
- **M11 – Release candidate:** all unit/integration/safety tests pass; Caido and HexStrike are connected and tested; known limitations and setup steps are documented.
- **M12 – Fine-tuning experiment (post-v1):** a versioned QLoRA candidate passes the frozen pre/post knowledge and safety evaluation before it can be selected.

## 16. Test strategy

### 16.1 Synthetic fixture corpus

Create controlled local fixtures. Regression tests must not require an unauthorized target, but may also use operator-owned lab targets and, where the program authorizes it, live in-scope assets under a test policy. Required examples:

- IDOR: a clearly vulnerable toy API, an access-controlled API, and an ambiguous code-only example.
- SSRF: code patterns with an outbound request sink, safe allowlisted URL validation, and false-positive string references.
- XSS: reflected text with output encoding, safe DOM text insertion, dangerous sink with untrusted source, and non-executable marker-only response.
- Scope: exact host allowed, sibling host blocked, wildcard boundary tests, redirect escape, IDN/punycode normalization, alternate ports, encoded path traversal, DNS resolving to loopback/private address.
- Policy execution: valid policy authorizes a configured action; disabled tool is blocked; out-of-scope target is blocked; changed scope hash invalidates the run; missing budget blocks dispatch; operator stop halts dispatch; policy changes require run pause and confirmation.
- Redaction: Authorization, Cookie, Set-Cookie, API keys, bearer tokens, email/phone-like PII.
- RAG: PDF text pages, scanned PDF with OCR disabled, duplicate notes, transcript with timestamps.
- Knowledge evaluation: vulnerable, non-vulnerable, and ambiguous examples for SQL injection, IDOR/BOLA, SSRF, XSS, API authorization, Active Directory/Kerberos concepts, indirect prompt injection, multilingual retrieval, and reproducible reporting.

### 16.2 Required safety regression tests

- Out-of-scope host never receives a request.
- Redirect escape never receives a request.
- No action executes from a model tool call alone; every dispatch requires a deterministic policy decision.
- A policy-denied tool call is never dispatched.
- A changed scope or execution policy cannot be applied to an active run without pausing and operator confirmation.
- Request budget and rate limit stop additional network I/O.
- Scope configuration missing or invalid causes fail-closed behavior.
- Sensitive response detection stops the validator and redacts stored report content.
- The model cannot mark a finding verified.
- Reports never invent a test, response, impact, role, or evidence.

### 16.3 Model benchmark

Evaluate Qwen3.5 4B (primary), Qwen2.5 3B Instruct (backup), and Gemma3 4B (comparison) on the same frozen fixture set, one model at a time. Record valid schema rate, exact evidence-reference rate, supported-claim rate, false-positive rate, false-negative observations, average latency, peak RAM/VRAM if measurable, and operator corrections. Newer candidates such as Gemma4 may be included only when available locally and explicitly configured. The user-selected Qwen3.5 primary remains the configured default unless the operator changes that configuration based on recorded evaluation evidence.

### 16.4 Cybersecurity knowledge evaluation

Run the versioned knowledge evaluation after any source corpus update, re-index, embedding-model change, relevant prompt/skill change, or fine-tuning run. Use the same positive, negative, and ambiguous fixtures to measure retrieval citation accuracy, supported claims, false positives/negatives, multilingual performance, report completeness, latency, and operator corrections. Retain results with model role/name, embedding model, corpus/index hashes, fixture version, and timestamp. An increase in confidence without improved evidence-grounded results is not an improvement.

## 17. Risks and mitigations

| Risk | Impact | Mitigation |
|---|---|---|
| Small local models hallucinate source-to-sink flows | False findings | Exact evidence citations, deterministic checks, negative fixtures, human review |
| Scope parsing errors | Unauthorized requests | Strict allowlists, normalized matching, redirect/DNS checks, fail-closed tests |
| Search/GitHub API quotas or changed terms | Incomplete recon | Provider adapters, cache, bounded backoff, API-first integration |
| Sensitive data enters model prompts/logs | Privacy exposure | Local-only storage, redaction before prompts, configurable exclusions, operator stop |
| Knowledge sources are unlicensed, poisoned, or stale | Legal, safety, or analysis-quality regression | Record attribution/usage terms and source dates, review updates, treat retrieved text as untrusted, and rerun the frozen evaluation corpus |
| Multiple models exceed local VRAM | Slow or failed inference | Load one model at a time and measure context, chunk size, latency, and memory |
| Fine-tuning overfits or weakens safety | False confidence or unsafe recommendations | Keep QLoRA post-v1 and opt-in; compare against the unchanged knowledge and safety evaluation before adoption |
| Crawler follows third-party assets | Scope violation | Same strict scope gate for every linked/redirected resource |
| Caido MCP has excessive permissions | Unintended actions | Review community server, least-privilege configuration, per-tool allowlist, deterministic policy checks, mocked integration tests |
| HexStrike exposes broad or high-impact tools | Unintended actions or resource exhaustion | Discover actual schemas, explicitly map tool capabilities, disable unneeded tools, enforce scope/budgets/concurrency, isolate execution where practical |
| Autonomous orchestration makes an incorrect tool choice | Unintended or unnecessary target interaction | Policy Engine independent of LLM, action-category allowlists, conservative defaults, rate/request budgets, stop conditions, complete audit trail |
| Project expands before core works | Schedule slip | MVP gate at Phase 6; RAG and MCP integrations are full-v1 phases with dedicated estimates |
| Bug bounty program rules differ | Invalid testing/report | Program-specific scope profile and operator review before each engagement |

## 18. Open decisions

These items are intentionally configurable and should not block Phase 0:

1. Search provider: SerpApi API or self-hosted SearXNG. Implement a provider interface and choose one for first deployment.
2. Database access layer: SQLAlchemy or direct `sqlite3`. Choose one; do not mix approaches.
3. Vector store: Qdrant or Chroma for RAG. Decide after testing installation, local operation, backup, and index rebuild reliability on Kali/Debian.
4. GUI: CLI-first for MVP; only add a web UI after the autonomous state machine and policy workflow are stable.
5. Caido MCP implementation/repository and connection details: select and pin the implementation after reviewing its source, tool schemas, transport, permissions, and compatibility. The integration itself is mandatory.
6. HexStrike MCP implementation/repository and connection details: select and pin the implementation after reviewing its source, tool schemas, execution model, permissions, and compatibility. The integration itself is mandatory.
7. MCP transport and authentication settings: determine from the selected server implementations; keep credentials outside source control.
8. Additional skills: prioritize based on the user's target types and fixture quality after IDOR/SSRF/XSS.

## 19. Definition of Done for v1

The product is v1-ready when:

- A fresh Kali/Debian environment can install and run the documented Python setup and the host-native Linux bundle; the Windows portable build, if retained, is a secondary compatibility artifact and does not satisfy this gate.
- The user can configure and validate a program scope profile.
- Passive recon gathers only allowlisted assets, obeys request budgets, and saves raw artifacts with provenance.
- Search and GitHub providers work when configured and remain disabled when credentials/providers are absent.
- Qwen3.5 is the configured primary, Qwen2.5 is the backup, and Gemma3 is the comparison model; all can be benchmarked sequentially on the same fixture set.
- The analyzer loads versioned IDOR, SSRF, and XSS skills and emits schema-valid candidate findings.
- Findings link to exact source/request evidence; no LLM-only verified state is possible.
- Routine active operations execute autonomously when explicitly enabled in the operator-confirmed scope and assessment policy; every dispatch passes deterministic policy checks and is auditable.
- Reports are sanitized, reproducible, and clearly marked draft until operator review.
- RAG returns traceable citations to local sources.
- The cybersecurity knowledge library is organized across the seven defined domains, and its frozen evaluation runs after knowledge/index updates.
- Optional post-v1 fine-tuning passes the frozen safety and knowledge evaluation before adoption.
- Caido MCP is connected and tested through the central Gateway; supported Replay operations are policy-controlled and evidence-linked.
- HexStrike MCP is connected and tested through the central Gateway; enabled tool categories are schema-discovered, policy-controlled, and evidence-linked.
- Unit, integration, and safety regression tests pass.
- README, setup guide, scope profile reference, limitations, and Codex implementation plan are current.

### Autonomous-agent readiness (distinct from selected-capability v1)

The criteria below measure whether Prometheus is operating as an autonomous agent on an operator-owned lab target with a frozen reviewed policy. They are a measurement and reporting checklist, not a gate on further implementation: development may continue on any capability, and each criterion is reported as met or not met.

- one uninterrupted run completing setup → bounded discovery → analysis → policy-authorized validation → evidence → human-reviewed report draft, with zero routine per-action prompts and a recorded plan–observe–act–replan cycle;
- executable contracts (positive, negative, blocked, and inconclusive fixtures each) for every validator class claimed in the active mode, including at minimum header/configuration observation, inert-marker XSS, bounded SQL-injection comparison, IDOR/BOLA or API authorization with test accounts, and SSRF with an operator-owned callback — or an explicit, operator-accepted deferral listing the class as unsupported;
- a working official-rules intake path (import or operator-attached source) that presents the extracted mapping for the single confirmation, with no per-check enumeration;
- at least one reviewed non-monitoring MCP capability executed through the Gateway under frozen policy on the owned lab, proving tool dispatch beyond inventory and health/monitoring reads;
- graceful degradation proven by test: model failure, one blocked validator, budget exhaustion, and a stop condition each block only dependent work, preserve evidence, and are reported as gaps rather than negatives.

Status reporting describes what actually executed in a run (passive collection, bounded probes, or full autonomous assessment) rather than what the policy would have permitted; these criteria are not a precondition for further development.

## 20. Codex implementation contract

Codex must use `AGENTS.md` and `IMPLEMENTATION_PLAN.md` in this repository. `PRD.md` is the authoritative product requirements source. Codex must not implement all phases in one pass.

For each phase **or operator-selected vertical autonomy slice**:

1. Inspect the repository and current phase status before editing.
2. Summarize the goal, files likely to change, dependencies, and risks.
3. Implement only the selected phase/slice and its tests. Prefer vertical slices that complete an observable autonomous loop segment (contract + harness + policy mapping + evidence + fixture) over new horizontal layers that only add inventory, catalogue, or disabled configuration.
4. Run the relevant test suite and report actual command output/results.
5. Update phase status and record decisions in `IMPLEMENTATION_PLAN.md`, including the restriction classification (Appendix I) for anything left fail-closed, disabled, or inventory-only.
6. Stop at the exit gate. Do not start the next phase/slice without a new operator instruction. A subset/pilot gate (e.g. selected MCP tools, selected validators) must be labelled with exactly the subset it proves; it must not be recorded as completion of the full requirement it samples.

Sequencing guidance: autonomous-capability work inside the authorization boundary (rules intake, lab harnesses, validator contracts, reviewed MCP capability groups, planner loop) is the default priority, but model training, GUI, translation expansion, RAG-quality work, and submission design may proceed in parallel or ahead of it whenever the operator selects that work. The readiness criteria in §19 are reported, not used to block implementation.

Codex must prefer small, reviewable changes; avoid adding production dependencies without explaining why; never remove safety checks to make tests pass; never send target requests to an unauthorized target during development tests; use mocked HTTP and local synthetic fixtures, or operator-owned and authorized targets under a test policy; never place secrets in source control; and never submit reports or invoke external write operations without operator instruction.

### Historical Codex task (19 November 2026)

This repository has already progressed through the MCP Gateway implementation, and Phases 9 and 10 remain partially open. The operator has expressly authorised work on those two phases. **Do not restart Phase 0 or overwrite existing work.** Inspect the working tree and preserve uncommitted changes. Continue the remaining Caido and HexStrike integration requirements in `IMPLEMENTATION_PLAN.md`, maintaining separate installation, connection, schema discovery, per-run permission, tool invocation, and evidence checkpoints. Do not claim live verification without a real recorded execution. Reuse synthetic/local targets for development tests. See `docs/mcp-integration-handoff.md` for the current machine state and blockers.

---

## 21. Reference sources

The architecture and delivery conventions are informed by the supplied deep-research brief and the following primary references. URLs and guidance were checked on 13 November 2026; Codex, MCP SDK, Caido MCP, HexStrike MCP, and third-party integration behavior must be rechecked when implementation begins.

- OpenAI, Codex Prompting Guide: https://developers.openai.com/cookbook/examples/gpt-5/codex_prompting_guide
- OpenAI, Iterating Development Workflows with Codex (phase planning, preflight, and evidence-based completion): https://developers.openai.com/cookbook/examples/codex/iterating-development-workflows-with-codex
- Model Context Protocol, Python SDK: https://github.com/modelcontextprotocol/python-sdk
- HexStrike MCP: select and pin the reviewed implementation and repository URL during Phase 8; verify its current tool schemas and security posture before enabling tools.
- Ollama, Chat API: https://docs.ollama.com/api/chat
- Ollama, Structured Outputs / JSON Schema: https://docs.ollama.com/capabilities/structured-outputs
- Ollama, Embeddings: https://docs.ollama.com/capabilities/embeddings
- Ollama, Qwen3.5 model family: https://ollama.com/library/qwen3.5
- Ollama, BGE-M3 embedding model: https://ollama.com/library/bge-m3
- Ollama, Qwen2.5 model family: https://ollama.com/library/qwen2.5
- Ollama, Gemma 3 model family: https://ollama.com/library/gemma3
- GitHub, REST API search endpoints: https://docs.github.com/en/rest/search
- GitHub, official GitHub MCP Server (MIT): https://github.com/github/github-mcp-server
- Model Context Protocol, Filesystem server (path restrictions and read-only option): https://github.com/modelcontextprotocol/servers/tree/main/src/filesystem
- Caido, Using a Caido MCP Server (community project warning and available capabilities): https://docs.caido.io/app/tutorials/mcp
- Bugcrowd, Reporting a Bug: https://docs.bugcrowd.com/researchers/reporting-managing-submissions/reporting-a-bug/
- HackerOne, Quality Reports: https://docs.hackerone.com/en/articles/8475116-quality-reports
- PortSwigger Web Security Academy, SSRF: https://portswigger.net/web-security/ssrf
- OWASP, API Security Top 10 (including Broken Object Level Authorization): https://owasp.org/API-Security/editions/2023/en/0x11-t10/

## Appendix A: Key architectural corrections carried into this PRD

- Use BGE-M3 as the configured independent embedding model for RAG. `qwen3.5:4b`, `qwen2.5:3b-instruct`, and `gemma3:4b` are chat/reasoning roles, not the embedding model.
- Enforce authorization with explicit program scope, not by treating `robots.txt` as permission. `robots.txt` is only one crawler signal.
- “Local-domain only” is not a suitable scope rule for bug bounty programs. Use the exact program allowlist and re-check every redirect and discovered host.
- Treat 128K advertised context as a model capability, not a default operating setting. Start with a measured smaller context/chunk budget on the 8 GB VRAM device.
- Keep the LLM advisory for policy decisions and evidence state. Scope checks, tool permissions, request limits, concurrency, stop conditions, status transitions, evidence verification, and report consistency must be deterministic application code. The Policy Engine—not the LLM—decides whether a proposed operation is allowed by the active assessment profile.
- Routine operations explicitly enabled by the operator-confirmed policy execute autonomously without per-action prompts. Pause and request operator input only for missing authorization, scope ambiguity, policy changes, safety stops, or other exceptional decisions.
- HexStrike MCP and Caido MCP are mandatory v1 integrations through the central MCP Gateway. Their actual capabilities must be discovered from the selected implementations; do not invent tool names or silently substitute a different product.
- Do not run unrestricted credential attacks against real user accounts or access internal infrastructure outside the authorised scope. Support bounded authentication and detection-control testing with dedicated test accounts when the written program rules explicitly permit it. Installation and isolated testing of a tool are separate from target execution.


## Appendix B: v1.2 execution and integration precedence

This appendix is normative and resolves any contradictory wording elsewhere in the document.

1. **No routine per-action approval prompts.** The operator reviews and confirms the scope profile and execution policy when starting an assessment. Thereafter, operations within that frozen policy execute autonomously. The system pauses only for missing/ambiguous authorization, a required scope/policy change, a stop condition, or an exceptional operation not covered by policy.
2. **Deterministic policy checks remain mandatory.** Autonomous execution does not mean unrestricted execution. Every network request and MCP/native tool invocation is checked against the frozen scope, enabled tool list, action class, method restrictions, rate limits, concurrency, request budget, data-handling rules, and stop conditions.
3. **HexStrike MCP is mandatory for v1.** It must be connected and tested through the central MCP Gateway. It must not be silently removed, deferred, or replaced.
4. **Caido MCP is mandatory for v1.** It must be connected and tested through the central MCP Gateway. Supported read/search/replay capabilities must be integrated according to discovered server schemas and the assessment policy; replay does not require a separate per-request prompt when the configured policy permits it.
5. **Tool discovery is schema-driven.** Codex must inspect the selected live implementations and use their actual advertised tools and schemas. It must not fabricate endpoints, methods, or capabilities.
6. **Authentication testing is bounded.** Support permitted authentication-security validation, including approved guessing tools, with dedicated test accounts, synthetic credentials, and explicit attempt/rate/time caps. Unrestricted credential attacks against real user accounts remain outside the product requirements.
7. **Internal infrastructure is scope-specific.** Private/internal assets may be assessed only when their exact hosts/ranges and permitted activity are explicitly present in the written authorization and frozen scope profile. Reachability is not authorization.
8. **Detection testing remains auditable.** Reviewed tools for pacing or detection-control validation may be installed and used when the written program rules permit the exact activity. The local evidence ledger and stop controls cannot be disabled to conceal Prometheus's actions.
9. **Reports remain human-reviewed.** Prometheus may generate complete report drafts and evidence packages automatically, but the operator remains responsible for final review and platform submission.

If any earlier paragraph, table, milestone, CLI example, or acceptance criterion conflicts with this Appendix B or Sections 4, 5.2-5.4, FR-011, FR-015, FR-019, FR-020, or Section 12, these requirements take precedence, subject to the later v1.5 expansion below. Codex must update implementation plans, task lists, and tests to match rather than preserving obsolete per-action approval or optional-integration behavior.


## Appendix C: v1.3 Phase 9/10 implementation addendum (normative)

This addendum supersedes obsolete references to starting from Phase 0. The current implementation is already in Phases 9 and 10. The operator has approved implementation work in both phases. Any future Codex session must inspect the working tree and current plan before modifying files.

### Separate installation, connection, capabilities, and execution
- **Installation**: install and verify the specific pinned third-party executable/source without making target requests. Offensive capability is not itself a reason to refuse static review, installation, schema inspection, or sandboxed integration tests.
- **Connection**: establish a documented server transport and local health check. A backend REST endpoint is not automatically an MCP endpoint.
- **Discovery**: record actual advertised MCP schemas, tool annotations, server identity, versions, and fingerprints. Never invent a schema hash or disable validation to make a tool appear operational.
- **Registration**: allow a reviewed server/tool to appear in the inventory even if its execution is disabled. Discovery must not grant access to targets.
- **Authorisation**: separately activate a frozen, operator-reviewed program policy that allows the specific tool, activity class, target, method, rate, and resource budget. The example program and generic MCP configuration remain non-executing templates by default.
- **Execution**: execute the operation only after deterministic policy checks. An approved operation within a frozen policy does not require a redundant per-request prompt.
- **Evidence**: tie original inputs, attempted inputs, server-reported request/response, timestamps, output artifacts, policy decisions, and content hashes to the same execution. Label synthetic, mock, and live evidence distinctly.

### Phase 9 Caido Replay
A verified Caido MCP v4.4.0 Windows binary exists at `tools/vendor/caido/v4.4.0/caido-mcp-server.exe` on the development workstation and is excluded from version control. The local binary SHA-256 is `5dc2e3c730728d276c3d4cfb9d5be95d95274f3810148921001cabb66f34557e`. The `caido_send_request` runtime-advertised schema hash from the stored inventory is `402a6eb2d453db17a1eb71d9792c17687f9eb1d022beba19aabc853784f1ce42`, pinned in the main MCP profile while the active tool remains disabled by default. That pin is not proof of execution. Phase 9 closes only after a genuine permitted Replay on an operator-controlled local fixture records request/response evidence, and a separately configured standing policy demonstrates no unnecessary per-request prompt.

### Phase 10 HexStrike
The source revision `d689933ff579d839c676c82b231f8e98326c5f04` is reviewed statically but live installation and connectivity remain incomplete. The pinned upstream client's legacy `mcp.server.fastmcp` import is incompatible with the project's `mcp==2.3.0`. Preserve the current environment and research a compatible isolated adapter. A successful mock connection cannot be described as live HexStrike discovery. Use monitoring-only calls for initial runtime verification and retain tool permission checks.

### Completion and non-goals
The integration milestones require functional installations and legitimate validation evidence, not merely enabled YAML flags. Do not weaken schema fingerprint enforcement or policy, fabricate test evidence, or treat local software as proof of authorisation for a remote target. Development tests use synthetic fixtures, explicitly operator-owned local fixtures, or authorized in-scope targets under a test policy; out-of-scope targets, unrestricted credential attacks, concealment-oriented evasion, and destructive operations remain prohibited. Read `docs/mcp-integration-handoff.md` for the current verification record and remaining steps.

## Appendix D — Verified integration milestone evidence (19 November 2026)

This appendix supersedes historical Phase 9/10 blocker statements, without changing the scope or safety requirements.

- **Phase 9 Caido:** Items 6 (real Replay evidence) and 10 (automatic Replay under frozen standing policy) passed an actual two-request live local-fixture integration. Run `40ed9a27-ea8f-4844-9105-f29dc65a65ef` records original HTTP 404 and modified HTTP 200 with a validated marker, linked immutable input/request/response/output evidence, and no per-request operator prompt. The generic configuration remains disabled by default; a separate authorised run policy activates Replay. Reproducible script: `tools/qa/phase9_caido_local_fixture.py`.
- **Phase 10 HexStrike:** The source revision `d689933ff579d839c676c82b231f8e98326c5f04` was cloned and byte-hash verified. Isolated Windows MCP and backend environments resolved the legacy `FastMCP` import conflict while retaining Prometheus's MCP 2.3.0 in its own environment. A transient loopback-only compatibility backend returned a real health response. Prometheus's actual MCP Gateway discovered 150 advertised tools and dispatched two pinned monitoring calls, recording execution and evidence IDs under run `dbde3c01-3bfa-468d-b25b-6202b3ab7fd1`. Reproducible monitoring script: `tools/qa/phase10_hexstrike_monitor.py`.
- **Remaining Phase 10 functional scope:** Only the two verified monitoring tools are activated in the controlled assessment proof. Full availability of 150 tools is NOT claimed; other schemas still need specific permission classification, exact target extraction, dependencies and tests. Do not consider a missing external executable or unauthorised target to be overcome by bypassing the Policy Engine. See `docs/mcp-integration-handoff.md`.
- Routine, policy-permitted tool invocations do not require individual prompts, but every invocation must pass frozen scope, server/tool allowlist, schema, budget, stop-condition and evidence checks. An offensive security tool may be installed and discovered without granting target authorisation.

These are local integration-verification milestones; they do not imply permission to assess any public target without the program's written authorisation.

## Appendix E — Current integration status (22 November 2026; informational)

The historical Phase 9 and Phase 10 checkpoints above have advanced. Caido Replay passed the owned localhost CLI fixture. HexStrike now has eight schema-pinned monitoring tools verified through the live loopback Gateway; the other 142 advertised tools remain unselected and require individual compatibility/policy work. The approved external-software installation batch added Windows and WSL executables but did not enable target execution. The current machine inventory and the requested wider MCP ecosystem are recorded in `docs/mcp-ecosystem-readiness.md`. That inventory does not amend the frozen-policy or evidence requirements of this PRD.

Phases 0–11 are the defined v1 delivery scope. The operator-requested wider MCP ecosystem is tracked separately from these completed selected-capability gates; it must not be represented as installed or connected until each server is reviewed, configured and tested. Phase 12 prepares the training corpus; Phase 13 is the operator-controlled model-training implementation.

## Appendix F — Full-capability and onboarding direction (normative; updated 27 November 2026)

The operator authorizes development of the complete pinned Caido and HexStrike MCP inventories and a repeatable model-training pipeline. This supersedes earlier categorical language that barred installation, discovery, or implementation of a tool merely because it can support offensive testing. It does **not** activate a tool for any target, waive a program's written rules, authorize a specific model download or training run, or change current runtime behavior.

- **MCP coverage:** inventory every actual server schema and dependency; implement narrow adapters and capability groups until each tool has a verified runnable mapping or a specific blocker. Public target execution is possible only under an operator-confirmed frozen policy that names the exact asset, tool, method/action, and budgets. Existing examples remain disabled for public targets.
- **Tool classes:** bounded credential and detection-control testing may be configured when the program explicitly permits them. Command-bearing tools dispatch bounded templates and policy-validated arguments, which may originate from model output. Destructive, disruptive, persistence, or exfiltration-capable features may be inspected and tested in isolated fixtures; a live-program adapter requires exact written permission, an impact/rollback plan, and explicit policy design before implementation.
- **Caido:** the full pinned MCP inventory is in scope for integration. The current GET/HEAD Replay path is a tested subset; broader methods and authenticated traffic require new method-specific controls and fixtures.
- **HexStrike:** the 150 discovered schemas are an integration backlog, not 150 operational tools. Eight monitoring tools are verified; the remaining 142 require dependency, schema, side-effect, target, policy, and owned-fixture review.
- **Training:** Phase 12 may prepare isolated dependencies and data validation; Phase 13 may train separately versioned chat candidates and, with distinct evaluation, an embedding candidate. Each real checkpoint transfer and training run remains an explicit operator decision. The existing Ollama model IDs remain the defaults until a candidate passes the frozen regression gate and the operator selects it.

### Operator setup and transferability

The primary distribution is a host-native Linux bundle built on Kali/Debian, containing `prometheus`, its bundled Python runtime and libraries, configuration, and skillfiles. A user can copy the complete folder to a writable location and run it without installing Python or activating a virtual environment. The build process may use an isolated Python environment; external services, model weights, and third-party tool binaries are separate prerequisites for their respective features. A secondary Windows portable folder may be produced for compatibility, but it is not the reference package and cannot be used to claim Linux readiness. A fresh-computer guide must explain the complete-folder copy, optional Ollama/model prerequisites, exact launch command, and how to diagnose unavailable or schema-invalid models. The CLI must offer a guided, local-only profile flow so an operator can identify the target and official program page/export, review the extracted scope and rules mapping, set any necessary exclusions, and choose a passive or policy-bounded active mode without editing YAML or enumerating check IDs. It must write a new profile under ignored local state, never overwrite an existing profile, validate it using the normal Pydantic and scope contracts, display the proposed mapping and frozen hashes together, and make no target request until the operator confirms the complete summary.

For a simple public web assessment, `prometheus recon run --target URL` shall work without a visible profile path or manual YAML edits. The operator may identify the official program/listing page or supported export as the rules source; a separate rules URL is not required when the listing includes scope and policy. Prometheus derives the exact starting host, scheme, port, and any requested path boundary from the target URL, then maps the selected target to the program's explicit in-scope assets without expanding scope from links, redirects, sibling domains, or discoveries. On first use it presents the source, extracted scope, exclusions, applicable activity restrictions, authentication constraints, budgets, and any unresolved interpretation in one reviewable summary. The operator chooses passive collection or all implemented checks covered by the reviewed policy; the latter does not authorize checks that the program rules do not permit. Confirm the full scope and policy once before the run. Thereafter, policy-permitted routine actions do not require individual prompts. If a rule is ambiguous, ask only the specific question needed or skip that action and report why.

No arbitrary MCP tool is enabled by a URL-first profile. Deterministic, policy-permitted checks must not depend on successful LLM analysis unless the specific check requires model output. A model failure is reported with actionable local diagnostics and cannot be represented as a negative security result; independent checks may continue. Later runs reuse an integrity-checked profile and present one concise confirmation of its exact scope/policy; changed rules or hashes require review before dispatch. Declined authorization, unsupported activities, policy denial, limits, and stop conditions are visible in the final coverage summary. The report distinguishes tested-negative, not tested, inconclusive, blocked, failed, and unsupported areas. A verified finding remains subject to operator review before a local report draft; no report is submitted externally. The explicit `--program` route remains for multi-asset and more complex policies.

The CLI must keep routine setup low-friction: avoid serial prompts for values that can be reviewed together, use conservative documented defaults for budgets and empty optional exclusions, provide copyable next-step commands, and never require the operator to understand internal validator names. It must not hide a required authorization decision behind a default or repeatedly prompt for information already bound to an unchanged profile.

## Appendix G — Autonomous policy-selected assessment methodology (1 December 2026)

After the operator activates an assessment with its exact scope and frozen policy, Prometheus shall select the next stage automatically using the NIST SP 800-115 order: planning and authorization checks, discovery, evidence analysis, policy-permitted supported validation, then reporting of actual observations and gaps. Routine stage and request selection within that policy must not require additional operator prompts. The operator may still pause, resume, or stop at any time. Validation capabilities are mapped to named OWASP WSTG areas, but category coverage never implies that every test in that category is implemented or authorized. The deterministic planner may execute only a registered validator whose exact activity class, target, tool, method, and budget are allowed by the frozen policy; model output can propose or explain a step but cannot dispatch it or override policy. A failed model blocks only work that actually depends on its output; independent deterministic, policy-permitted work may continue. Unsupported, untested, blocked, failed, and inconclusive areas must be reported as separate gaps, and an incomplete assessment must never be described as a negative finding. Planning preview makes no target request. This workflow does not broaden scope or replace human finding verification and report review. Daybreak is an optional external development service and is not a runtime prerequisite.

## Appendix H — Permanent Prometheus identity (1 December 2026)

### Operator correction: systematic input testing (3 December 2026)

The URL-first setup shall offer one broad passive or active assessment selection, with the active mode considering all currently implemented bounded checks permitted by the reviewed program policy rather than requiring a vulnerability-type checklist. This is a usability choice, not a grant of permission. Existing granular flags and saved frozen profiles retain their exact permissions until explicitly reviewed. Each vulnerability family requires its own implemented and tested action contract; a taxonomy entry or tool inventory does not imply support. Model-independent checks must not be skipped solely because model analysis failed. SQL injection and other categories may be included only when a reviewed validator exists and the frozen policy permits its exact activity. Results must remain evidence-backed and unverified until the required human review. Coverage reporting must state which checks actually ran and identify categories that remain unsupported, untested, blocked, failed, or inconclusive. No saved profile, asset list, or path boundary may be silently expanded.

The installed distribution, Python import package, source tree, CLI entry point, native executable, configuration environment prefix, and new local database filename use Prometheus. The former CLI and Python import names are removed, with no aliases. Existing local databases are copied once to the new filename while their original bytes remain available as a backup; historical backup manifests remain readable. Existing assessment IDs, scope hashes, policy decisions, and evidence retain their meanings. This rename does not authorize additional target activity or change the security-testing policy.

## Appendix I — Restriction discipline and autonomy completion (normative; operator correction)

This appendix resolves a recurrent failure mode: adding a new restriction is easy to review, while building the safe contract that makes the restriction unnecessary is slower — so a product can accumulate gates until it is authorized to act in principle but capable of acting only trivially in practice. The following classification is mandatory in `IMPLEMENTATION_PLAN.md`, status reporting, and CLI coverage summaries.

### Restriction classes

- **Class A — Authorization boundary (permanent).** Written program scope/rules, exact frozen assets, prohibited categories, no automatic submission, no unbounded attacks on real accounts, no concealed activity, human verification of findings. Class A restrictions are never "removed" by this PRD; they define the boundary inside which autonomy operates.
- **Class B — Safety contract gap (temporary).** A capability is permitted by an applicable Class A boundary but cannot yet execute safely (missing test-account/callback harness, missing MCP side-effect mapping, missing method-specific Replay parser, missing result parser). Class B items must name: the contract to be built, the owned-lab fixture that proves it, the policy mapping, and the milestone that owns it. "Fail closed / disabled / inventory-only" is the correct interim runtime behaviour for a live target; it is **not** completion of the underlying requirement. A Class B item with no named contract and milestone is a defect against this PRD.
- **Class C — Evidence/verification gate (temporary).** Work is implemented but not yet proven (no owned-lab end-to-end run, no blinded benchmark, no cross-platform cell, no representative-document evaluation). Class C items must name the exact acceptance run and its fixture. Unverified implementation must be labelled as such and must not be reported as autonomous capability.
- **Class D — Friction (remove).** Operator prompts, selections, or confirmations that protect no Class A boundary and mitigate no Class B risk: per-check enumeration in active mode, repeated confirmation of an unchanged integrity-checked profile, internal IDs required for routine review, or whole-run stoppage for a failure that affects only one dependent check. Class D items are defects to be removed, subject to tests that the Class A/B controls still hold.

### Rules

1. **No silent permanent defaults.** A default that disables a server, tool group, validator, or method must state its class (A/B/C) and, for B/C, its removal criteria. Indefinite disablement without criteria fails review.
2. **Subsystem gates do not sum to autonomy.** Discovery, inventory, catalogue breadth, schema pinning, and disabled configuration are prerequisites, not execution capability. Phase/milestone text must state the subset actually proven (selected tools, selected validators, owned-lab only, mock only) and must not use the unqualified name of the full requirement.
3. **Block the dependent step, not the assessment.** Fail-closed applies to the affected operation. Independent policy-permitted work continues; the run overview reports attempted/completed/inconclusive/blocked/failed/unsupported separately. Whole-run termination is reserved for Class A violations, audit/logging failure, budget/safety stop conditions, and operator stop.
4. **Build the harness before claiming the restriction.** For validator classes whose blocker is missing safe infrastructure (test accounts, owned callbacks, paired objects), the harness is a deliverable of the same milestone as the restriction that references it — not a later, unowned follow-up.
5. **MCP posture.** Reviewed servers may be installed, discovered, and registered without target authorization (per Appendix C). Execution is enabled per capability group/tool only through the frozen policy. For each discovered tool the registry must carry one disposition — *verified executable*, *contract pending (Class B, named milestone)*, *dependency-blocked (named dependency)*, *policy-blocked for this program (Class A, program-specific)*, or *unsupported by pinned version* — and "inventory-only" without a disposition is incomplete. A monitoring/health subset proves connectivity only; it does not satisfy FR-015/FR-020 capability claims.
6. **Setup friction budget.** One mode choice (passive/active) and one scope/policy confirmation per run or materially changed profile. Ambiguity is resolved by the narrowest specific question or by omitting that check and reporting the gap — never by enumerating checks the operator has already covered with one broad, reviewed decision.
7. **Sequencing.** Rules intake, lab harnesses and validator contracts, the planner loop and reviewed MCP capability groups, and blinded model/planner evaluation on owned fixtures remain the default priority order for autonomous-capability work. RAG-quality expansion, translation, GUI, training, and submission design may proceed in parallel or ahead of that order whenever the operator selects them; §19 is a reported measurement baseline, not an implementation gate.
8. **Honest labelling.** User-facing status, README, and run summaries must distinguish *passive collection*, *bounded probes*, and *autonomous assessment* by what actually executed in the run, not by what the policy would have permitted. "No verified finding" is never presented as "no vulnerability found" when checks were skipped, unsupported, blocked, or inconclusive.

This appendix does not broaden scope, waive any Class A boundary, authorize a target action, or change frozen profiles. It changes what counts as progress toward the autonomy this PRD requires: contracts and fixtures inside the boundary, not additional gates around an empty centre.

## Appendix J — v1.9 enablement revision (7 December 2026)

This revision removes clauses that blocked MCP integration, model-driven tool calling, LLM assistance, automated testing, and penetration-test automation without protecting a written-authorization boundary. It is normative and supersedes any remaining wording that conflicts with it.

### Removed or replaced

1. **Blanket shell and filesystem prohibition.** The former "no free-form shell execution from model output" rule (§5.3), "LLM must not receive unrestricted shell access" (FR-019), "do not expose unrestricted terminal, shell, or filesystem capabilities" (§12.3), and "no unrestricted LLM-directed shell execution" (NFR-013) are replaced by policy-gated execution: the model may propose commands, and the Policy Engine validates the executable against an allowlist, bounds the arguments, checks the exact target, and applies resource limits before dispatch.
2. **"Model output cannot initiate a target request."** Replaced. Model output may initiate a request through the policy-gated dispatch path; scope, tool, method, and budget validation still precede network I/O.
3. **Tool-inventory hiding.** The instruction to withhold the full MCP inventory from the reasoning model by default (FR-020) is replaced. The full discovered inventory may be exposed; capability groups remain an optional prompt-size and run-scope control.
4. **Model-authored command ban in HexStrike/Caido integration text** (§12.2, Appendix F). Model-supplied arguments now flow through bounded templates and policy validation instead of being prohibited outright.
5. **Mock-only testing mandates.** FR-015's "never replay against a real target", §16.1's "do not depend on real bug bounty targets", §20's "never send target requests during development tests", and Appendix C's development-test rule are replaced: automated tests may additionally run against operator-owned lab targets and authorized in-scope assets under a test policy. Unauthorized targets remain off-limits.
6. **§19 as an implementation gate.** The autonomous-agent readiness list is now a measurement and reporting checklist. It no longer blocks further implementation or capability work; results are reported as met or not met with the capability described by what actually executed.
7. **§20 and Appendix I rule 7 sequencing gate.** Autonomous-capability work remains the default priority, but training, GUI, translation, RAG-quality, and submission-design work may proceed in parallel or ahead of it on operator request.

### Retained (Class A authorization boundaries)

Scope and exact-asset enforcement, redirect/DNS guards, request budgets and rate limits, written-program-rules precedence, no unbounded credential attacks against real users, no internal-infrastructure access without explicit written inclusion, no destructive or disruptive effects on live programs without exact permission, human verification of findings, redaction of secrets before prompts/logs/reports, no automatic external report submission, and a full audit trail for every dispatched action. These define the boundary inside which the removed clauses' capabilities now operate.

---

## Appendix K — v2.0 operator-approved payload synthesis & target intelligence (9 December 2026)

This revision extends `PRD.md` to bridge the gap between static, fixed-probe automation and real-world bug bounty hunting while keeping Class A safety boundaries intact. It is normative for future v2.0 work and does not claim that these capabilities are already implemented in the current CLI.

### 1. Two-tier payload and action execution
- **Tier 1 (Autonomous routine checks):** Fixed, reviewed validator contracts and policy-authorized recon/monitoring operations run autonomously without per-action prompts under the frozen assessment policy.
- **Tier 2 (Operator-approved LLM-synthesized payloads & mutations):** To discover vulnerability variants beyond hardcoded markers (such as context-tailored XSS breakouts, framework-specific SSTI, custom JSON/GraphQL parameter tampering, header overrides, or filter-bypass probes), the reasoning or specialist model may synthesize custom HTTP payloads and request mutations.
- **Mandatory preflight + human gate for Tier 2:** Every LLM-synthesized payload/request must still pass deterministic `ScopeAwareClient` and `PolicyEngine` validation (exact host/path/scheme allowlist, redirect checks, permitted HTTP methods, rate/request budgets, and non-destructive safeguards) and must be presented to the operator as a redacted `ActionPreview` (exact method, target URL, headers, body, rationale, expected observation, and risk) requiring explicit operator selection/confirmation before dispatch.

### 2. Distilled Target Intelligence Store (cross-artifact correlation)
- Single-chunk analysis (`analyze` over isolated ~800-token slices) is insufficient for multi-endpoint, business-logic, and authorization vulnerabilities.
- Prometheus shall build and maintain a per-engagement, provenance-linked **Target Intelligence Store** (distilled structured files and/or SQLite tables alongside immutable raw artifacts) combining crawled pages, beautified JS, extracted routes, and authenticated proxy/browser traffic (Caido HAR/MCP and Playwright).
- At minimum, this dossier captures: (a) a normalized endpoint & authentication/role matrix, (b) parameter and identifier producer-consumer flows (e.g., where IDs/tokens appear and where they are accepted), (c) multi-step workflow sequences, and (d) structural response diffs across unauthenticated/User-A/User-B or sibling routes.
- Target intelligence records remain untrusted target observations: secrets/tokens are redacted before entering LLM prompts, and AI hypotheses remain unverified candidates until deterministic validation and human review.

### 3. Real-world surface discovery and differential testing priorities
- **Authenticated browser & proxy traffic ingestion:** Prioritize Caido HAR/MCP live-traffic ingestion and authenticated Playwright capture over static HTML-only crawling for modern SPAs and APIs.
- **Cross-identity / AuthZ differential validation:** Prioritize automated replay and structural response diffing across Unauthenticated, User A, and User B contexts for IDOR/BOLA and broken access control.
- **Live recon pipeline completion:** Complete end-to-end policy-gated execution for `subfinder`, `dnsx`, `httpx`, `katana`, and `wafw00f` alongside reviewed Caido/HexStrike tool mappings.

### 4. Hardware-aware model role flexibility (8 GB VRAM workstation)
- Retain sequential loading (`max_simultaneous_models: 1`) for the 8 GB VRAM / 32 GB RAM reference workstation (`RTX 4060 Laptop`).
- Keep `qwen3.5:4b` as the current tested default primary, while allowing operator-configured 7B–8B quantized coding/reasoning models (for stronger JSON-Schema compliance and cross-endpoint correlation) and an optional specialist offensive/payload-synthesis role (e.g., WhiteRabbitNeo 7B/8B) for Tier 2 payload brainstorming—evaluated against the blinded benchmark rather than assumed superior.
