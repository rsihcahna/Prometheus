# Prometheus

Prometheus is a local-first, operator-controlled assistant for authorised bug bounty and application-security work. It keeps scope, policy and evidence decisions deterministic around untrusted model output, so a local LLM can suggest the next step but can never authorize or dispatch one.

It is for security researchers and operators who hold written authorization for a target and want a repeatable, auditable workflow on their own machine. Kali Linux (rolling) and other Debian-based distributions are the primary hosts; Windows and macOS are secondary compatibility environments.

## Safety model

- Written permission comes first. The exact host, scheme, port, paths and exclusions are frozen as scope and policy hashes.
- Every request goes through one scope-aware client with DNS pinning, redirect re-validation, request budgets and rate limits.
- LLM output is advisory data. The deterministic policy engine authorizes each action; Tier 2 synthesized payloads still require explicit `ActionPreview` approval.
- Raw evidence is immutable; secrets are redacted before prompts, logs and reports. A finding is never marked verified from model output alone.
- Ambiguous scope, authorization, DNS or policy fails closed.

## Install

Run the personal project directly from its checkout on Kali. Install its runtime
libraries with the OS package manager, then use the source launcher:

```sh
git clone https://github.com/rsihcahna/Prometheus.git Prometheus
cd Prometheus
sudo apt update
xargs -r sudo apt install -y -- < requirements-kali.txt
python3 run_prometheus.py --check-dependencies
python3 run_prometheus.py --help
```

No virtual environment, pipx, editable install or installation of Prometheus as a
Python distribution is required. Run the commands below from the checkout.
`requirements.txt` lists core Python library constraints; `requirements-kali.txt`
lists the corresponding apt packages. The launcher checks the installed versions
and prints actionable errors without changing the Python installation.

Kali is the primary route; see [Kali/Debian installation](docs/installation-linux.md), [Windows](docs/installation-windows.md) (secondary) and [macOS](docs/installation-macos.md) (secondary, unverified). Other Debian-based hosts must provide library versions that satisfy the dependency check; older distribution releases may not do so.

Contributors who choose a separate development environment can use
`uv sync --locked --extra test`. Add `--extra lint` for the quality tools.
The tracked `uv.lock` covers the supported Python versions and optional extras;
CI checks that it matches `pyproject.toml`. This contributor tooling is separate
from the direct source runtime. After intentional dependency changes, run `uv lock` and review
the lockfile diff before committing it.

Ollama and model weights are managed separately for model-backed analysis.
RAG/MCP Python SDKs, Caido, HexStrike and native tools are additional installations
for their respective features; the core apt list does not install them. Installing
a tool never grants execution authority or starts a service.

### Install the persistent `prometheus` command

After the dependency check succeeds, run this once as the user who will use
Prometheus:

```sh
python3 run_prometheus.py --install-command
```

Open a new terminal, then run `prometheus --help` or `prometheus help all` from
any directory. On Kali/Linux this creates an executable launcher at
`~/.local/bin/prometheus` and adds its directory to your `.profile`, `.bashrc`
and `.zshrc` PATH configuration. On Windows it creates a `prometheus.cmd` launcher
in `%LOCALAPPDATA%/Prometheus/bin` and updates your user PATH; restart the terminal
application so it receives that environment. Existing unrelated launchers are
never overwritten.

This is a user-level source launcher using the checkout and the Python
interpreter that ran the installer. Keep both in place. It runs from the checkout
so configuration and skills remain available; use absolute paths for files in
other directories. An explicit `PROMETHEUS_HOME` still takes precedence.
Installing as root configures root's command, not another user's shell.

### Optional Tab autocomplete

Tab autocomplete suggests command names and options as you type. It is separate
from installing the command. After installing the launcher and opening a new
terminal, use the shell you actually run:

```sh
prometheus completion install zsh
# Or: prometheus completion install bash
```

Supported shells are `bash`, `zsh`, `fish`, `powershell` and `pwsh`.
`prometheus completion show zsh` prints a shell script for manual setup; it is an
advanced alternative, not a command installer. The confusing automatic root
flags `--install-completion` and `--show-completion` have been replaced by this
explicit `completion` group. See `prometheus completion --help` for details.

## Help menu and command details

Run these commands from the checkout using `python3 run_prometheus.py`.
Use the short name `prometheus` after `--install-command`, or keep using the
source prefix `python3 run_prometheus.py` shown below.

| What you need | Command |
| --- | --- |
| Main menu of commands and groups | `python3 run_prometheus.py --help` |
| Same styled main menu as `--help` | `python3 run_prometheus.py help` |
| Complete command index with examples | `python3 run_prometheus.py help all` |
| Commands within one group | `python3 run_prometheus.py help assessment` |
| Same styled command details as its `--help` screen | `python3 run_prometheus.py help engagement create` |
| Built-in usage, option defaults and required parameters | `python3 run_prometheus.py engagement create --help` |
| Knowledge/RAG versus model-training explanation | `python3 run_prometheus.py help training` |
| Runtime library readiness without loading the CLI | `python3 run_prometheus.py --check-dependencies` |

For any registered command, insert `help` before its group/name for guided
explanations, or append `--help` for the same styled usage and options. `help all`
uses styled panels grouped by command family, with purposes and examples. For example:

```sh
python3 run_prometheus.py help recon run
python3 run_prometheus.py recon run --help
python3 run_prometheus.py help knowledge ingest
python3 run_prometheus.py knowledge ingest --help
python3 run_prometheus.py assessment sequence --help
python3 run_prometheus.py report draft --help
```

The help commands describe operations without running the selected operation.
The styled help screens identify required inputs and show option defaults.
Flags belong to the command that lists them. In particular, `--run` and
`--run-id` are command-specific spellings, and `--engagement` is not a global
option. Uppercase values such as `RUN_ID`, `FINDING_ID` and `NAME` are placeholders
for your saved records. There is no implemented `train` command; knowledge
indexing uses embeddings and does not fine-tune model weights.

### Automatic skillfile analysis

Start with `python3 run_prometheus.py recon run --target https://app.example.test/`.
Guided setup records the written permission source, scope review, operator and
exclusions. It no longer asks you to choose security headers, inert XSS markers
or SQLi, and `--authorized-check` has been removed from recon and engagement setup.

All 48 local skillfiles have an automatic advisory mapping. Saved HTML, API and
JavaScript facts rank the relevant files; only the top three matches per artifact
are analyzed sequentially, with at most two source chunks and six analysis jobs.
The existing artifact limits still apply. `analysis run --skill` remains an
expert override for one saved artifact.

New guided profiles permit collection and local analysis. Existing reviewed
profiles retain their testing permissions; automatic skill selection grants no
active-test permission. Model results remain unverified candidates for review.

### Common commands

| Task | Command | Details |
| --- | --- | --- |
| Inspect configured models | `python3 run_prometheus.py models status` | Contacts the configured Ollama service and checks the configured model roles. |
| List saved engagements | `python3 run_prometheus.py engagement list` | Shows saved profiles and confirmation validity. |
| Inspect an engagement | `python3 run_prometheus.py engagement show NAME` | Shows its scope, policy hashes and confirmation state. |
| Select a saved engagement | `python3 run_prometheus.py engagement use NAME` | Sets the default engagement for commands that support it. |
| Preview collection | `python3 run_prometheus.py recon run --engagement NAME --target https://app.example.test/ --plan-only` | Validates the proposed recon plan without sending target requests. |
| Read the latest assessment summary | `python3 run_prometheus.py results` | Shows what actually ran, results and coverage gaps. |
| Inspect saved assessment state | `python3 run_prometheus.py assessment state` | Shows the latest saved inventory and planning results. |
| Analyze saved pages | `python3 run_prometheus.py analyze` | Uses local model analysis on saved pages; selects skillfiles from saved target facts; sends no target request. |
| Review findings | `python3 run_prometheus.py finding list` / `python3 run_prometheus.py finding show` | Uses numbered selections for reviewing saved findings. |
| Review evidence | `python3 run_prometheus.py evidence list` / `python3 run_prometheus.py evidence show` | Displays saved evidence and source ranges. |
| Draft a local report | `python3 run_prometheus.py report draft --finding-id FINDING_ID` | Writes a draft from an existing finding and its saved evidence. |
| Inspect native-tool availability | `python3 run_prometheus.py native status` | Resolves host tools without launching them. |
| Inspect MCP configuration | `python3 run_prometheus.py mcp status` | Shows local settings without starting or connecting to servers. |
| View knowledge categories | `python3 run_prometheus.py knowledge domains` | Lists supported domains for knowledge ingestion. |

Model analysis needs the configured Ollama service and models. Knowledge/RAG,
translation, transcription and MCP operations need their respective additional
components. A registered command is not a claim of native-platform acceptance
or an available execution contract; see the limitations below.

### Complete command reference

Each row below describes a registered command. Use
`python3 run_prometheus.py help GROUP COMMAND` for its required inputs and an
example, or `python3 run_prometheus.py GROUP COMMAND --help` for all options and
defaults. For standalone commands such as `results`, omit `GROUP`.

<details>
<summary>Show all registered commands and their purposes</summary>

**Standalone commands**

| Command | Purpose |
| --- | --- |
| `results` | Show what the latest assessment actually did, without requiring internal IDs. |
| `analyze` | Analyze saved pages locally; no target request or internal IDs required. |
| `license` | Show the project license, warranty notice and installed notice paths. |
| `help` | Find a command, its required options, and a practical example. |

**`program` - Validate and inspect program authorization profiles.**

| Command | Purpose |
| --- | --- |
| `program create` | Create a passive-only program profile without making network requests. |
| `program validate` | Validate a scope profile and print its immutable snapshot hash. |
| `program attach-rules` | Freeze a supplied rules copy beside a reviewed profile; do not infer permissions. |

**`assessment` - Create and control assessments with frozen scope and policy.**

| Command | Purpose |
| --- | --- |
| `assessment state` | Show the latest saved engagement inventory and planning results without internal IDs. |
| `assessment recover-planning` | Acknowledge an interrupted planning cycle while paused; grants no replay permission. |
| `assessment investigate` | Collect optional in-scope evidence, then plan, validate and record supported next steps. |
| `assessment skill-review` | Review recorded endpoint evidence; never discover, test or verify a vulnerability. |
| `assessment skill-history` | Read saved advisory review history; tests and verified findings remain separate. |
| `assessment investigations` | Inspect supported investigations, missing prerequisites and prior outcomes. |
| `assessment investigation-link` | Associate a reviewed hypothesis with an existing preview before execution. |
| `assessment investigation-reconcile` | Reconcile explicitly linked, saved assessment results; perform no requests. |
| `assessment start` | Create and activate a run after exact scope and policy hash confirmation. |
| `assessment status` | Show frozen authorization identity, state, progress counts, and latest activity. |
| `assessment inspect` | Inspect one local run and its evidence counts without contacting a target. |
| `assessment export` | Export one run's records and raw evidence to a new local directory. |
| `assessment delete` | Delete a stopped run and its local artifacts after exact confirmation. |
| `assessment backup` | Back up the complete assessment database and artifact tree locally. |
| `assessment restore` | Verify and restore an assessment backup into paths that do not exist. |
| `assessment run` | Run the next policy-permitted native validation candidates without routine prompts. |
| `assessment plan` | Preview supported next actions and policy decisions without target traffic. |
| `assessment sequence` | Run the automatic policy-selected sequence, or an explicitly selected stage. |
| `assessment pause` | Pause a running assessment and record the operator decision. |
| `assessment resume` | Resume a paused assessment using its unchanged frozen profile. |
| `assessment stop` | Stop a running or paused assessment and record the reason. |
| `assessment auth-check` | Check whether auth test-account environment variables are ready without printing secrets. |

**`recon` - Run bounded passive collection against an authorized scope.**

| Command | Purpose |
| --- | --- |
| `recon run` | Run bounded discovery, local analysis, and only the explicitly authorized supported checks. |
| `recon dossier` | Build and display the distilled Target Intelligence Dossier for a run. |
| `recon authz-diff` | Replay scoped GET endpoints across configured identities to flag AuthZ parity. |

**`provider` - Search explicitly configured passive research providers.**

| Command | Purpose |
| --- | --- |
| `provider search` | Search the configured SearXNG instance; results never trigger target requests. |
| `provider github-code` | Search GitHub code references without fetching target or repository content. |

**`models` - Inspect the configured local Ollama model service.**

| Command | Purpose |
| --- | --- |
| `models status` | Check Ollama health and show whether configured models are installed. |

**`analysis` - Analyze saved artifacts as source-grounded candidates.**

| Command | Purpose |
| --- | --- |
| `analysis run` | Run local model analysis against one previously saved text artifact; selects skillfiles from its saved facts, or use `--skill` to override. |
| `analysis artifacts` | List saved artifacts for a run so one can be selected for analysis. |
| `analysis benchmark` | Run the same synthetic fixtures sequentially on all configured chat roles. |

**`evidence` - Inspect evidence references and exact source ranges.**

| Command | Purpose |
| --- | --- |
| `evidence list` | List numbered evidence records from the latest assessment. |
| `evidence show` | Review stored evidence using a numbered choice, without internal IDs. |

**`finding` - List and inspect saved candidate findings.**

| Command | Purpose |
| --- | --- |
| `finding list` | List numbered findings from the latest assessment. |
| `finding show` | Review a finding by a numbered choice, without internal IDs. |
| `finding verify` | Select a finding and linked evidence, then personally confirm demonstrated impact. |

**`action` - Preview and policy-route bounded validation actions.**

| Command | Purpose |
| --- | --- |
| `action preview` | Create an exact, no-network action preview for operator review. |
| `action show` | Show an action preview, status, and its audit events. |
| `action list` | List action statuses for one persisted run. |
| `action approve` | Add explicit approval when the frozen assessment policy requires it. |
| `action reject` | Reject a pending action and record the operator rationale. |
| `action defer` | Defer an action and return its finding to review. |
| `action edit` | Replace a pending preview; all prior approvals are invalidated. |
| `action execute` | Execute one bounded action after deterministic frozen-policy checks. |
| `action synthesize` | Ask the configured local model to synthesize Tier 2 custom probes for operator approval. |

**`workflow` - Stop an active run and inspect workflow state.**

| Command | Purpose |
| --- | --- |
| `workflow stop` | Trip the run kill switch and invalidate all unused approvals. |

**`report` - Draft, review, sign off, and locally export finding reports.**

| Command | Purpose |
| --- | --- |
| `report draft` | Create a Markdown and JSON report draft from saved finding and evidence records. |
| `report check` | Recheck report freshness, evidence, and readiness against canonical records. |
| `report signoff` | Collect interactive review confirmations before marking a report ready. |
| `report export` | Export a signed-off report to local Markdown and JSON files. |

**`knowledge` - Build and search the local, provenance-tracked knowledge library.**

| Command | Purpose |
| --- | --- |
| `knowledge domains` | List the seven supported cybersecurity knowledge domains. |
| `knowledge taxonomies` | Show the published catalogs used as classification references. |
| `knowledge subtopics` | List the searchable metadata tags available for one domain. |
| `knowledge ingest` | Copy an authorized local document into the immutable knowledge library. |
| `knowledge ingest-dir` | Preview or bulk-import local sources with conservative automatic categories. |
| `knowledge classification-review` | Correct one cached label; the next index build uses the reviewed section label. |
| `knowledge classification-draft` | List exact PDF sections for a human to label before accuracy evaluation. |
| `knowledge classification-evaluate` | Measure deterministic section-label accuracy on a frozen human-labeled PDF set. |
| `knowledge add` | Import one public learning URL and make its content searchable. |
| `knowledge sources` | List local sources with attribution, license, hash, and update time. |
| `knowledge remove` | Exclude one source from future retrieval while retaining its audit history. |
| `knowledge events` | Inspect recent knowledge ingestion and extraction outcomes. |
| `knowledge index` | Create/reuse the local Qdrant index using the configured BGE-M3 embedding role. |
| `knowledge search` | Search the active local index and show source citations and excerpts. |
| `knowledge ask` | Answer from indexed references with visible citations; no target action. |
| `knowledge backup` | Back up the SQLite manifest, immutable sources, and local Qdrant index. |
| `knowledge transcribe` | Transcribe an authorized local video with an existing local Whisper checkpoint and ingest its SRT. |
| `knowledge translate` | Translate one curated knowledge source to English using Google Cloud Translation Advanced. |
| `knowledge translation-review` | Review one exact machine translation and record license/privacy attestations. |
| `knowledge translation-adjudicate` | Guide a qualified human review and write a hash-bound attested corpus copy. |
| `knowledge translation-evaluate` | Evaluate Google translation against a held-out, human-adjudicated synthetic corpus. |
| `knowledge evaluate` | Run the frozen synthetic retrieval-and-answer evaluation corpus. |
| `knowledge correction` | Record an operator's adjudication of one evaluation case. |

**`caido` - Import operator-selected Caido HAR exports and inspect policy-routed traffic.**

| Command | Purpose |
| --- | --- |
| `caido replay` | Replay one bounded GET/HEAD via the reviewed Caido MCP, without extra prompts. |
| `caido import-har` | Copy a selected HAR file into local immutable storage and classify entries against scope. |
| `caido inspect` | Inspect stored traffic from an authorized Caido project through an active run. |
| `caido entries` | List imported HAR entries with redacted URLs and deterministic scope decisions. |
| `caido replay-preview` | Create a no-network preview for a safe imported inert-marker GET; normal approvals still apply. |

**`mcp` - Inspect reviewed MCP server configuration and discovered tool schemas.**

| Command | Purpose |
| --- | --- |
| `mcp status` | Show local MCP settings without connecting to or starting any server. |
| `mcp discover` | Start one reviewed but disabled MCP server and print its actual schemas; no tools run. |
| `mcp inventory` | Show tool schemas previously discovered and recorded for one assessment. |

**`engagement` - Create, inspect and reuse confirmed target engagements.**

| Command | Purpose |
| --- | --- |
| `engagement create` | Build a profile, show its hashes, and confirm it once. |
| `engagement list` | List saved engagements and whether each confirmation is valid. |
| `engagement show` | Show one engagement's scope, policy hashes and confirmation state. |
| `engagement use` | Set the engagement used by target-touching commands when --engagement is omitted. |
| `engagement edit` | Change scope or policy, archive the old version and re-confirm. |
| `engagement migrate` | Copy old URL-first profiles into the engagement home without changing their bytes. |

**`native` - Inspect optional native recon tools and import unverified local output.**

| Command | Purpose |
| --- | --- |
| `native status` | Resolve optional tools without launching executables or contacting targets. |
| `native install` | Ask the operator to install a missing system tool; never run a package manager. |
| `native inspect` | Inspect provenance; --probe launches version/help only after a SHA-256 pin matches. |
| `native host-status` | Check approved image/binary identities in network-none; never contact a target. |
| `native import-output` | Import operator-supplied output into an active assessment; this does not run a tool. |

**`verify` - Run deterministic, policy-gated verification for one skill class.**

| Command | Purpose |
| --- | --- |
| `verify list` | List every skill contract, its validator, required inputs and enable state. |
| `verify run` | Run one skill's bounded plan and print the presence/absence verdict. |

**`benchmark-v2` - Provisional, local-only Benchmark V2 evaluation; no tool execution.**

| Command | Purpose |
| --- | --- |
| `benchmark-v2 audit` | Check corpus hashes, split isolation, public-input cues and draft labels. |
| `benchmark-v2 run` | Evaluate installed configured models sequentially; never download or dispatch. |
| `benchmark-v2 review-status` | Validate human-review readiness and exposure without certifying answers. |
| `benchmark-v2 report` | Score saved attempts separately from inference; preserve earlier reports. |
| `benchmark-v2 compare` | Create a matched-task model comparison; no inference or tool execution. |

**`completion` - Optional Tab autocomplete for an installed prometheus command.**

| Command | Purpose |
| --- | --- |
| `completion install` | Install Tab autocomplete into the chosen shell's user configuration. |
| `completion show` | Print a Tab autocomplete script for manual setup; does not install the command. |

</details>

## Confirm a target once

```sh
# 1. Create and confirm once; the written source, exclusions and checks are asked here only.
python3 run_prometheus.py engagement create --name mytarget --target https://app.example.test/ \
  --rules-url https://example.test/rules --rules-summary "Bounded testing is permitted." --operator you

# 2. Optional: make it the default for this terminal.
python3 run_prometheus.py engagement use mytarget

# 3. Run as often as needed; any in-scope path reuses the same engagement.
python3 run_prometheus.py recon run --target https://app.example.test/api/orders --engagement mytarget
```

A URL outside the confirmed scope is refused and never widens it. `python3 run_prometheus.py engagement edit NAME` changes budgets, depth, rate or scope and requires a fresh confirmation. Confirmations expire after 30 days by default and are invalidated by any profile change.

## 3-command demo on an owned lab

The first command starts a deliberately vulnerable application on loopback only:

```sh
docker run -d -p 127.0.0.1:3000:3000 bkimminich/juice-shop
python3 run_prometheus.py engagement create --name lab --lab --target http://127.0.0.1:3000/ --yes
python3 run_prometheus.py recon run --target http://127.0.0.1:3000/ --engagement lab --plan-only
```

Remove `--plan-only` to collect from your own loopback lab. The lab preset refuses any public address; never point it at a host you do not own.

## Current limitations

| Area | Status |
| --- | --- |
| Primary platform | Kali/Debian native clean-install and full-suite acceptance is still pending; recorded full-suite runs are from Windows |
| Secondary platforms | Windows compatibility evidence exists; macOS is unverified |
| Optional integrations | Caido Replay has an owned-localhost acceptance; HexStrike has eight verified monitoring reads out of 150 advertised schemas |
| Native tools | Host-installed tools are preferred, but several PRD switches (`nmap`, `nuclei`, directory enumeration, Playwright, Interactsh) still lack reviewed adapters |
| AI quality | The 60-case benchmark corpus is exposed for tuning; no held-out improvement is claimed |
| Reports | Local draft/review/signoff/export only; nothing is submitted automatically |

Capabilities that are unavailable because a contract is missing are recorded as gaps owned by a roadmap phase, not as policy prohibitions.

## Create a history-free source archive

To prepare a clean ZIP for the separate public repository, run this from the
repository checkout:

```powershell
python .\tools\qa\create_source_archive.py
```

On Kali/Debian, run `python3 tools/qa/create_source_archive.py`. The ZIP is
created beside the checkout with a timestamped name. It includes tracked files
and non-ignored untracked files from the current working tree, so your local
source edits are included. It omits Git history, local environments, assessment
data, caches, installed tools, model files and binary PRD exports. It does not
delete or modify source files, run tests or secret scanners, commit, or push.
Review the printed summary and scan the exact ZIP before uploading it.
The private operator depth-completion work log is omitted.
Use `--dry-run` to preview counts or `--output PATH` to choose another output
location outside the checkout.

## Learn more

- [User guide](docs/USER_GUIDE.md) and [assessment workflow](docs/ASSESSMENT_WORKFLOW.md)
- [Owned lab setup](docs/LAB_SETUP.md) and the [recorded lab acceptance](docs/LAB_ACCEPTANCE.md)
- [Platform support](docs/PLATFORM_SUPPORT.md) and [compatibility evidence](docs/platform-compatibility.md)
- [Policy as enabler](docs/POLICY_AS_ENABLER.md) and [architecture](docs/ARCHITECTURE.md)
- [Feature status](docs/FEATURE_STATUS.md), [roadmap](ROADMAP.md) and [contributing](CONTRIBUTING.md)
- [Archive index](docs/archive/INDEX.md) for superseded detail
- [Public source release procedure](docs/PUBLIC_SOURCE_RELEASE.md)
