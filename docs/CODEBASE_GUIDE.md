# Codebase guide

Start with [ARCHITECTURE.md](ARCHITECTURE.md) for the component graph, [FEATURE_STATUS.md](FEATURE_STATUS.md) for working boundaries, and [AGENTS.md](../AGENTS.md) for repository rules. This guide points to actual Python interfaces. Paths below are relative to the repository root.

## Repository map

```text
project-root/
├── src/prometheus/         Python package and packaged YAML defaults
├── config/                  App, MCP, and example program profiles
├── skills/                  Versioned Markdown vulnerability references
├── tests/                   Offline pytest suites and synthetic fixtures
├── evaluation/              Reviewed evaluation/training drafts and results
├── tools/                   Packaging and operator-owned QA helpers
├── docs/                    User, architecture, readiness, and integration records
├── .github/                 CI workflows and contribution templates
├── pyproject.toml           Package metadata, extras, and CLI entry points
├── PRD.md                   Intended product requirements
└── IMPLEMENTATION_PLAN.md   Phase gates and recorded results
```

Contributors normally edit `src`, `config`, `skills`, `tests`, and the matching docs. `tools/qa` contains local fixtures and operator-supplied optional-tool checks, not core runtime. `tools/lab` holds the owned-loopback fixture, its optional compose file and the scripted acceptance harness described in [LAB_SETUP.md](LAB_SETUP.md). `.github` is maintained with platform support changes. `state`, `recon_data`, `knowledge`, `reports`, `dist`, and any operator-provisioned tool directories are local/generated and ignored; never commit an engagement or model weight from them. `evaluation/release/phase11-model-benchmark-real.json` is a tracked synthetic benchmark result, not a general accuracy claim.

Inside `src/prometheus`, large module families were consolidated into the
subpackages `native`, `knowledge_base`, `skill_ops`, `mcp_tools`,
`investigation_flow`, `engagement_ops` and `intelligence` (see the package table
in [ARCHITECTURE.md](ARCHITECTURE.md#package-layout)). The former flat module
names still import: each shim aliases its `sys.modules` entry to the moved
module, so reads, writes and test monkeypatching keep working. Prefer the
package path in new code; `tests/test_package_layout.py` protects both
properties.


## Core module map

Each row names the public contract, data flow, failure boundary, configuration, related tests, and natural extension point. A module may also contain private helpers; read its docstrings and call sites before changing it. Pydantic contracts generally reject invalid input with `ValueError`/validation errors; CLI commands turn expected failures into readable exit code 2.

`finding_review_cli.py` registers the finding/evidence list, show, and verification
commands on the main CLI's Typer groups. It resolves numbered selections within one
captured assessment, filters verification evidence to the chosen finding's test
history, and delegates the final transition to `FindingLedger.verify`. The ledger
checks that the reviewed finding has not changed and commits the operator note,
claim update, and verified transition in one SQLite transaction. The internal
`_connection` arguments let ledger operations share that transaction; ordinary
callers continue to use the ledgers' own transactions. Regression coverage is in
`tests/test_finding_review_cli.py` and the existing finding/evidence/CLI tests.

| Module | Purpose and main API | Input → output; failure boundary | Config, tests, extension point |
|---|---|---|---|
| `__main__.py`, `cli.py` | `run` starts Typer; command groups call services. `results` and `analyze` avoid requiring IDs for the latest run. | CLI options → printed status/local records; caught service errors become CLI failures. | `pyproject.toml` entry points; `tests/test_cli.py`, `test_url_scope_run.py`. Add commands to an existing Typer group, keeping service logic outside CLI. |
| `config.py` | `AppConfig`, `ProgramConfig`, and `load_app_config`/`load_program_config` validate YAML, scope, activity, and policy. | YAML/env → immutable validated contracts; duplicate keys, invalid scope and mismatched policy fail before execution. | `config/app.yaml`, `config/programs/*`; `tests/test_config_samples.py`. Add fields with validators, samples and migration considerations. |
| `program_setup.py` | Builds and saves guided passive URL profiles after a written-source note. | Exact URL and review answers → local profile; invalid notes/URL are rejected. | Saved under ignored `state/programs`; `tests/test_program_setup.py`. Extend prompts without widening default permissions. |
| `scope.py` | `normalize_url`, `require_in_scope`, DNS/redirect checks, and `RunScopeSnapshot` freeze authorization. | Candidate URL + program → normalized in-scope URL or `ScopeViolation`. | Program YAML; `tests/test_scope.py`. A new URL rule belongs here and needs a negative fixture. |
| `policy.py` | `PolicyEngine.evaluate` checks an action against the frozen policy, method, tool, activity and budget. | Proposed action → `PolicyDecision` with allow/deny reason; no model-provided override. | Program `execution_policy`; `tests/test_execution_policy.py`. Extend action classes only with deterministic mapping and audit. |
| `database.py` | `Database` owns SQLite migrations, run state, rate slots, requests, MCP decisions, findings and transactions. | Validated records → durable IDs/rows; transactions roll back on failure. | Default `state/prometheus.sqlite3`; `tests/test_database.py`. Add schema changes with a tested migration, not direct SQL in arbitrary modules. |
| `network.py` | `ScopeAwareClient` and `PinnedHTTPTransport` are the target HTTP boundary. | Scoped request → bounded response and request event; DNS, redirect, budget, size, type, rate and stop checks fail closed. | Program limits; `tests/test_network.py`. New target-fetch behavior belongs behind this client. |
| `crawler.py` | `ReconCrawler.crawl` queues bounded URLs, uses the network client and saves artifacts. | Active run/start URL → `CrawlSummary`, raw files, endpoints, events; skipped/blocked URLs are recorded. | Crawl config and program limits; `tests/test_crawler.py`. Extend extraction rather than bypassing the request client. |
| `storage.py` | `ArtifactStore.save_raw`, `save_variant`, `read` keep raw bytes distinct from transformations. | Bytes + metadata → content-hashed file path; mismatches or unsafe paths fail. | `recon_data` root; `tests/test_extraction.py`, `test_database.py`. Add new variants without overwriting raw evidence. |
| `extraction.py`, `normalization.py` | `extract_html`, `extract_javascript`, `canonicalize_endpoint` identify resources and canonical URLs. | Saved text/URL → structured resources/endpoints; malformed references are excluded. | Crawl config; `tests/test_extraction.py`. Add parsers with source-location preservation. |
| `providers.py` | `SearXNGProvider`, `GitHubProvider`, `ProviderIngestionService` collect configured passive research references. | Query/config → bounded `ProviderBatch`; disabled provider, missing token and rate limits are explicit errors. | `providers` in app YAML and env token names; `tests/test_providers.py`. Add providers behind the existing client interface. |
| `platform_runtime.py`, `mcp_launch.py`, `process_management.py` | OS detection, executable discovery, reviewed MCP launch, bounded subprocess handling. | Configured operator command/args or explicit path → host `PATH` resolution, then clear unavailable error; model-proposed arguments are validated against allowlisted templates, never a raw shell string. | `PROMETHEUS_HOME`, MCP command overrides; `tests/test_platform_runtime.py`, `test_mcp_gateway.py`. Add OS adapters here, not inside reasoning code. |

## Analysis, knowledge, and reporting modules

| Module | Purpose and main API | Input → output; failure boundary | Config, tests, extension point |
|---|---|---|---|
| `chunker.py`, `indicators.py` | `chunk_source` preserves byte/line mapping; `select_candidate_chunks` chooses promising chunks. | Decoded source → bounded chunks/signals; selection is not proof. | `analysis` chunk limits; `tests/test_chunker.py`, `test_indicators.py`. New indicators must not imply verification. |
| `models.py` | `ArtifactRecord`, `AnalysisOutput`, `AnalysisRecord` and citation contracts validate model-related data. | JSON/records → typed, bounded claims; invalid citations fail validation. | Model contracts; `tests/test_phase3_models.py`. Version contracts deliberately. |
| `ollama.py` | `OllamaClient.health`, `list_models`, `chat`, `embed` call the configured local API. | Prompts/model ID → structured response or typed timeout/protocol error. | `ollama`, `models`, `analysis` in app YAML; `tests/test_ollama.py`. Other AI providers need an explicit adapter interface; none is general-purpose yet. |
| `analysis.py` | `AnalysisEngine.analyze_source` verifies bytes, chunks, skills and optional RAG, then validates local model output. | Immutable artifact + bytes → candidate/no-candidate/failed execution and persisted citations; model failure is not a negative test. | Analysis config; `tests/test_analysis.py`. Preserve exact-range and fallback semantics. |
| `benchmark.py` | `BenchmarkRunner` and `load_benchmark_fixtures` compare configured chat roles on frozen synthetic cases. | Fixture set/model calls → validity, citation and latency results; malformed fixtures fail rather than changing expected labels. | `tests/fixtures/phase3_benchmark.json`; `tests/test_benchmark.py`. Extend only with independent held-out cases. |
| `skills.py` | `SkillLoader.load_all`, `load`, `select_for_signals` parse versioned Markdown/YAML rules. | `skills/*.md` → hash-bound `SkillFile` set; duplicate keys and invalid references fail. | Skill directory; `tests/test_skills.py`, `test_phase4_fixtures.py`. Add a skill with licensed references and synthetic positive/negative cases. |
| `target_skills.py` | `profile_target` derives bounded facts from a saved URL, media type and body; `select_target_skills` ranks applicable files across the 48-skill catalog and selects only the top three per artifact; analysis processes them sequentially across at most two chunks and six jobs, including saved JavaScript. | Saved page facts → advisory skill IDs with reasons; no fact means no selection, and selection grants no execution authority. | `tests/test_target_skills.py`, `tests/test_analysis.py`. Add a trigger only with positive, negative and ambiguous fixtures. |
| `redaction.py` | `redact_sensitive_text` removes known secrets and configured PII patterns before prompts/output. | Text → redacted text; callers remain responsible for where raw bytes are stored. | `redaction.pii_patterns`; `tests/test_redaction.py`. Add patterns without hiding evidence provenance. |
| `knowledge_models.py`, `knowledge_extraction.py` | Source/citation contracts and `extract_document` for text, HTML, PDF and subtitle-like inputs. | Licensed file + metadata → located segments or extraction error. | `knowledge` limits; `tests/test_knowledge_extraction.py`. New format needs source offsets and license metadata. |
| `knowledge.py`, `vector_store.py` | `KnowledgeService` ingests/translates/indexes/searches; `QdrantVectorStore` stores BGE-M3 vectors locally. | Source/chunks/embeddings → versioned citations; missing model/index/source fails explicitly. | Knowledge roots and model ID; `tests/test_rag.py`. Add retrieval adapters behind the existing service, keeping chat and embedding roles separate. |
| `knowledge_evaluation.py`, `translation_evaluation.py` | Frozen synthetic evaluation and translation quality gates. | Fixture set + provider results → measured results/corrections, never automatic training eligibility. | Evaluation fixtures; `tests/test_knowledge_evaluation.py`, `test_translation_evaluation.py`. Extend independent held-out cases. |
| `translation.py`, `video_transcription.py` | Optional Google Cloud Translation provider and optional Whisper SRT transcription. | Source text or owned video → translated text/cues; credentials, transfer confirmation, and optional dependencies can block. | Translation config/env; `tests/test_translation.py`, `test_video_transcription.py`. Keep external calls explicit and source timestamps intact. |
| `evidence.py`, `findings.py` | `EvidenceLedger.add`, `FindingLedger.add/transition` check source hashes, ranges, claim states and human confirmation. | Observations/candidates → provenance-checked records; invalid transitions/claims fail. | Frozen run and DB; `tests/test_evidence.py`, `test_findings.py`. Add evidence kinds without allowing model-only verification. |
| `reports.py` | `ReportService.create_draft/check/signoff/export` creates local evidence-linked Markdown/JSON. | Finding + operator inputs → draft/readiness/signed export; stale hashes block sign-off. | `reports` root; `tests/test_reports.py`. New formats should render the same validated `ReportDocument`. |
| `run_overview.py`, `release_management.py` | Metadata-only latest-run summary; local export, backup, restore and delete. | Run ID or latest → readable status/bundle; missing or changed artifacts fail integrity checks. | State/data roots; `tests/test_run_overview.py`, `test_release_management.py`. Keep raw bodies out of summaries. |

## Execution and integration modules

| Module | Purpose and main API | Input → output; failure boundary | Config, tests, extension point |
|---|---|---|---|
| `workflow_models.py`, `workflow.py` | `ActionPreview`, `ActionExecutionResult`, `ApprovalWorkflow` manage proposal, policy decision, execution and stop. | Finding/proposed URL → saved action and result; denied scope, budget or approval blocks. | Program policy; `tests/test_workflow.py`. Keep state transitions and evidence append-only. |
| `validators.py` | `BoundedReadOnlyValidator` and `InertMarkerXSSValidator` implement narrow GET/HEAD checks. | Validated preview → bounded request result; unsupported method/target fails. | Validator policy; `tests/test_workflow.py`, `test_execution_policy.py`. New validators need deterministic target mapping and local fixture evidence. |
| `probe_contracts.py`, `verification/` | `probe_contracts` is the method/header/body ceiling; `VerificationEngine.run` maps one skill to a contract, planner, evaluator, identity/callback resolution and `ScopeAwareClient.probe_request`. | Skill context → `vulnerable`, `not_vulnerable`, `inconclusive` or `blocked` with missing inputs; policy, scope, budget and destructive/state-change gates fail closed. | App `verification`, program `tools.low_impact_validation`; `tests/test_verification.py`, `test_network.py`. Add a skill contract, planner kind, evaluator and skillfile line together. |
| `autonomous.py` | `AutonomousRunner.run` selects only supported XSS parameter candidates, then delegates to workflow. | Active run/finding set → considered/proposed/attempted/blocked counts and skip reasons; unsupported classes are skipped. | Frozen policy; `tests/test_workflow.py`. Add categories one reviewed contract at a time. |
| `mcp_gateway.py` | `MCPGateway`, `OfficialMCPConnector`, `OllamaMCPAdapter` discover, schema-pin, policy-check and dispatch tools. | Reviewed MCP config/schema/model proposal → allowed result or `MCPDispatchDenied`; every execution is audited. | `config/mcp.yaml`; `tests/test_mcp_gateway.py`. Extend through tool policies and target extractors, not model-to-server calls. |
| `caido.py`, `caido_replay_cli.py` | HAR import/inspection/preview and opt-in bounded Replay command registration. | Local HAR or selected stored request → parsed entries/preview or scoped Gateway result; invalid HAR or policy denies. | Caido/MCP configs; `tests/test_caido.py`, `test_caido_live_cli.py`. Distinguish offline preview from real Replay. |

## Important execution sequences

1. **Start/configure:** entry point → Typer command → `load_app_config`/`load_program_config` → Pydantic validation → service construction.
2. **Assessment/recon:** written source and exact scope → frozen hashes → active SQLite run → `ReconCrawler` → `ScopeAwareClient` → request log → immutable `ArtifactStore` → endpoint extraction.
3. **Analysis/LLM:** saved artifact hash check → chunks and indicator selection → matching `SkillLoader` entries → optional `KnowledgeService.search` citations → `OllamaClient.chat` → local `AnalysisOutput` validation → evidence and candidate finding. Timeout/invalid JSON remains a failure.
4. **Knowledge:** license/source metadata → `extract_document` → chunk IDs → Ollama BGE-M3 `embed` → local Qdrant index → cited search hits. `KnowledgeService` can use a separately confirmed translation provider; it does not update weights.
5. **MCP:** config/source/version → `OfficialMCPConnector` → server `list_tools` → schema fingerprint → enabled registered tool → `PolicyEngine` and scope checks → `MCPGateway.dispatch` → bounded output/evidence. A discovered schema alone cannot execute.
6. **Validation/report:** candidate → `ApprovalWorkflow.propose` → policy result → supported validator request → response/negative/blocked record → human review → `ReportService` draft/check/signoff/local export.

## Extension checklist

- **Python module:** place it in `src/prometheus`, state its responsibility in a module docstring, expose a small injected interface, and add a focused offline fixture.
- **Config option:** change Pydantic contract, sample YAML and packaged default together; add invalid-value checks. Do not silently change old profile meaning.
- **AI provider:** only Ollama is implemented. Propose an adapter that matches `OllamaClient`'s needed chat/embed contract and keeps model output advisory; do not present it as an existing plugin API.
- **Knowledge format:** extend `knowledge_extraction.py` and supported extension contracts, preserving source/license/position; add a tiny licensed synthetic fixture.
- **MCP adapter:** add reviewed server config, pinned schema and deterministic target/method mapping; test denial and owned fixture success. See [MCP_INTEGRATIONS.md](MCP_INTEGRATIONS.md).
- **Skillfile:** follow `skills/*.md` metadata/selection syntax; validate with `SkillLoader` and include positive, negative and ambiguous examples. Every skillfile needs a `## Verification procedure` whose `Executable contract` names its registered validator in `src/prometheus/verification/contracts.py`; keep the name in sync with `probe_contracts.py` and `tests/test_verification.py`.
- **Report format:** render from validated `ReportDocument` after readiness/sign-off checks, without raw secret leakage.
- **Platform adapter:** use `platform_runtime.py`/`process_management.py`; add Windows/Linux/macOS matrix evidence and explain native dependencies.

There is no general plugin loader for arbitrary providers, validators, report formats or knowledge extractors. Propose such an interface as a separate task instead of assuming one exists.
