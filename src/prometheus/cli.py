# SPDX-License-Identifier: AGPL-3.0-only
"""Command-line interface for scoped recon and local candidate analysis."""

import asyncio
import ipaddress
import os
import sys
from importlib import metadata as package_metadata
from pathlib import Path
from urllib.parse import urlsplit

import typer
from dotenv import load_dotenv
from rich.console import Console

from prometheus import __version__
from prometheus.action_report_cli import (
    _confirm_active_action,
    _confirm_report_signoff,
    _decide_action,
    _load_action,
    _parse_preview_header,
    _print_action_preview,
    _report_service_for,
    _workflow_for,
    action_approve,
    action_defer,
    action_edit,
    action_execute,
    action_list,
    action_preview,
    action_reject,
    action_show,
    register_action_report_commands,
    report_check,
    report_draft,
    report_export,
    report_signoff,
    workflow_stop,
)
from prometheus.assessment_cli import (
    _assessment_transition,
    assessment_backup,
    assessment_delete,
    assessment_export,
    assessment_inspect,
    assessment_pause,
    assessment_plan,
    assessment_restore,
    assessment_resume,
    assessment_run,
    assessment_sequence,
    assessment_start,
    assessment_status,
    assessment_stop,
    attach_program_rules,
    create_program,
    register_assessment_commands,
    validate_program,
)
from prometheus.autonomous import AutonomousRunner
from prometheus.benchmark_v2.cli import register_benchmark_v2
from prometheus.caido import import_har
from prometheus.caido_replay_cli import register_caido_replay_command
from prometheus.cli_help import HelpAwareGroup, configure_help, render_guide
from prometheus.command_install import install_command_option, register_completion_commands
from prometheus.config import load_app_config, load_program_config
from prometheus.crawler import ReconCrawler
from prometheus.database import Database, _preserve_existing_database
from prometheus.engagement_ops.cli import register_engagement_commands
from prometheus.engagement_ops.profile_cli import register_engagement_profile_commands
from prometheus.finding_review_cli import register_review_commands
from prometheus.investigation_flow.cli import register_investigation_commands
from prometheus.knowledge import KnowledgeError, KnowledgeService
from prometheus.knowledge_base.cli import (
    knowledge_add,
    knowledge_ask,
    knowledge_backup,
    knowledge_classification_draft,
    knowledge_classification_evaluate,
    knowledge_classification_review,
    knowledge_domains,
    knowledge_events,
    knowledge_index,
    knowledge_ingest,
    knowledge_ingest_dir,
    knowledge_remove,
    knowledge_search,
    knowledge_sources,
    knowledge_subtopics,
    knowledge_taxonomies,
    knowledge_transcribe,
    register_knowledge_commands,
)
from prometheus.knowledge_base.eval_cli import (
    knowledge_correction,
    knowledge_evaluate,
    knowledge_translate,
    knowledge_translation_adjudicate,
    knowledge_translation_evaluate,
    knowledge_translation_review,
    register_knowledge_eval_commands,
)
from prometheus.knowledge_base.extraction import extract_document
from prometheus.knowledge_base.url import fetch_public_page
from prometheus.mcp_tools.caido_cli import (
    CaidoView,
    caido_entries,
    caido_import_har,
    caido_inspect,
    caido_replay_preview,
    mcp_discover,
    mcp_inventory,
    mcp_status,
    register_mcp_caido_commands,
)
from prometheus.mcp_tools.gateway import (
    MCPGateway,
    OfficialMCPConnector,
    discover_mcp_server,
)
from prometheus.mcp_tools.models import load_mcp_config
from prometheus.native.cli import register_native_commands
from prometheus.ollama import OllamaClient
from prometheus.recon_cli import (
    _analyze_saved_pages,
    _artifact_encoding,
    _format_rate,
    _prompt_nonempty_value,
    _show_run_overview,
    analysis_artifacts,
    analysis_benchmark,
    analysis_run,
    analyze,
    github_code_search,
    models_status,
    provider_search,
    recon_run,
    register_recon_commands,
    results,
)
from prometheus.result_workspace import install_auto_workspaces
from prometheus.run_overview import load_run_overview
from prometheus.scan_jobs import register_scan_commands
from prometheus.skill_ops.cli import register_skill_review_commands
from prometheus.translation import GoogleCloudTranslationProvider
from prometheus.translation_evaluation import (
    TranslationChallengeCorpus,
    translation_corpus_content_hash,
)
from prometheus.verification.cli import register_verification_commands

app = typer.Typer(
    cls=HelpAwareGroup,
    name="prometheus",
    help=(
        "Prometheus: Local-first, operator-controlled bug bounty research assistant. "
        "Copyright (c) 2026 Sanindhya Shankaram; AGPL-3.0-only; no warranty. "
        "Run `prometheus help all` for examples or `prometheus license` for notices."
    ),
    no_args_is_help=True,
    add_completion=False,
    pretty_exceptions_show_locals=False,
)
program_app = typer.Typer(help="Validate and inspect program authorization profiles.")
assessment_app = typer.Typer(help="Create and control assessments with frozen scope and policy.")
recon_app = typer.Typer(help="Run bounded passive collection against an authorized scope.")
provider_app = typer.Typer(help="Search explicitly configured passive research providers.")
models_app = typer.Typer(help="Inspect the configured local Ollama model service.")
analysis_app = typer.Typer(help="Analyze saved artifacts as source-grounded candidates.")
evidence_app = typer.Typer(help="Inspect evidence references and exact source ranges.")
finding_app = typer.Typer(help="List and inspect saved candidate findings.")
action_app = typer.Typer(help="Preview and policy-route bounded validation actions.")
workflow_app = typer.Typer(help="Stop an active run and inspect workflow state.")
report_app = typer.Typer(help="Draft, review, sign off, and locally export finding reports.")
knowledge_app = typer.Typer(help="Build and search the local, provenance-tracked knowledge library.")
caido_app = typer.Typer(help="Import operator-selected Caido HAR exports and inspect policy-routed traffic.")
mcp_app = typer.Typer(help="Inspect reviewed MCP server configuration and discovered tool schemas.")
app.add_typer(program_app, name="program")
app.add_typer(assessment_app, name="assessment")
app.add_typer(recon_app, name="recon")
app.add_typer(provider_app, name="provider")
app.add_typer(models_app, name="models")
app.add_typer(analysis_app, name="analysis")
app.add_typer(evidence_app, name="evidence")
app.add_typer(finding_app, name="finding")
app.add_typer(action_app, name="action")
app.add_typer(workflow_app, name="workflow")
app.add_typer(report_app, name="report")
app.add_typer(knowledge_app, name="knowledge")
app.add_typer(caido_app, name="caido")
app.add_typer(mcp_app, name="mcp")
register_caido_replay_command(caido_app)
register_review_commands(finding_app, evidence_app)
console = Console()

register_engagement_commands(assessment_app, console)
register_engagement_profile_commands(app, console)

register_skill_review_commands(assessment_app, console)

register_investigation_commands(assessment_app, console)

register_native_commands(app, console)

register_verification_commands(app, console)

register_benchmark_v2(app, console)
register_completion_commands(app)
register_mcp_caido_commands(mcp_app, caido_app)
register_knowledge_commands(knowledge_app)
register_knowledge_eval_commands(knowledge_app)
register_assessment_commands(program_app, assessment_app)
register_recon_commands(app, recon_app, provider_app, models_app, analysis_app)
register_scan_commands(app)
register_action_report_commands(action_app, workflow_app, report_app)


@app.callback(invoke_without_command=True)
def main(
    ctx: typer.Context,
    install_command: bool = typer.Option(
        False,
        "--install-command",
        callback=install_command_option,
        is_eager=True,
        help="Install a persistent user-level prometheus command and PATH entry from this checkout.",
    ),
) -> None:
    """Show available commands for the reconnaissance assistant."""
    if ctx.invoked_subcommand in {"help", "completion"} or ctx.meta.get("prometheus_help_requested"):
        return
    if os.environ.get("PROMETHEUS_HOME"):
        from prometheus.platform_runtime import application_root

        home = application_root()
        home.mkdir(parents=True, exist_ok=True)
        os.chdir(home)
    load_dotenv(override=False)
    if ctx.invoked_subcommand != "benchmark-v2":
        # Offline evaluation owns separate temporary data. It must not inspect
        # or back up a production assessment merely to audit a corpus.
        try:
            _preserve_existing_database(Path("state/prometheus.sqlite3"))
        except ValueError as exc:
            console.print(f"[red]Existing assessment data could not be copied:[/red] {exc}")
            raise typer.Exit(code=2) from exc
    if ctx.invoked_subcommand is None:
        console.print(ctx.get_help())


@app.command("license")
def license_information() -> None:
    """Show the project license, warranty notice and installed notice paths."""
    root = (
        Path(sys.executable).resolve().parent if getattr(sys, "frozen", False) else Path(__file__).resolve().parents[2]
    )
    console.print(f"Prometheus {__version__}", markup=False)
    console.print("Original project: Copyright (c) 2026 Sanindhya Shankaram.")
    console.print("License for original project code: AGPL-3.0-only.")
    console.print("Provided without warranty; see LICENSE Sections 15-17 and DISCLAIMER.md.")
    for name in ("LICENSE", "AUTHORS.md", "NOTICE", "DISCLAIMER.md", "RESPONSIBLE_USE.md", "THIRD_PARTY_NOTICES.md"):
        local = root / name
        if name == "THIRD_PARTY_NOTICES.md" and not local.is_file():
            local = root / "docs" / name
        if not local.is_file() and not getattr(sys, "frozen", False):
            try:
                distribution = package_metadata.distribution("prometheus")
                local = next(
                    (
                        Path(distribution.locate_file(item))
                        for item in distribution.files or ()
                        if item.name == name and "licenses" in item.parts
                    ),
                    local,
                )
            except package_metadata.PackageNotFoundError:
                pass
        console.print(f"{name}: {local if local.is_file() else 'not included in this installation'}", markup=False)
    source_url = os.environ.get("PROMETHEUS_SOURCE_URL", "").strip()
    try:
        parsed = urlsplit(source_url)
    except ValueError:
        parsed = urlsplit("")
    if (
        parsed.scheme == "https"
        and parsed.hostname
        and not any((parsed.username, parsed.password, parsed.query, parsed.fragment))
    ):
        console.print(f"Source for this version: {source_url}", markup=False)
    else:
        console.print("Source URL: not configured; verify the official repository for this version.")


@app.command("help")
def guided_help(
    ctx: typer.Context,
    path: list[str] = typer.Argument(None, help="Optional group and command, or 'all' or 'training'."),
) -> None:
    """Find a command, its required options, and a practical example."""
    if not render_guide(app, path or (), console, context=ctx):
        raise typer.Exit(code=2)


def _knowledge_service(
    database: Database,
    ollama: OllamaClient,
    app_config,
    *,
    translation_provider=None,
) -> KnowledgeService:
    settings = app_config.knowledge
    return KnowledgeService(
        database,
        ollama,
        embedding_model=app_config.models.embeddings.model,
        source_root=settings.source_root,
        vector_root=settings.vector_root,
        max_source_bytes=settings.maximum_source_bytes,
        chunk_max_chars=settings.chunk_max_chars,
        chunk_overlap_chars=settings.chunk_overlap_chars,
        embedding_batch_size=settings.embedding_batch_size,
        search_top_k=settings.search_top_k,
        minimum_similarity=settings.minimum_similarity,
        pii_patterns=app_config.redaction.pii_patterns,
        translation_provider=translation_provider,
        translation_max_characters=settings.translation.maximum_characters_per_run,
        translation_minimum_confidence=settings.translation.minimum_language_confidence,
    )


def _planner_knowledge_retriever(database: Database, *, ollama_client: OllamaClient | None = None):
    """Use an active RAG index when present; never fetch outside configured Ollama."""
    app_config = load_app_config()
    owns_client = ollama_client is None
    ollama = ollama_client or OllamaClient(app_config.ollama)
    service = _knowledge_service(database, ollama, app_config)
    try:
        service.active_index()
    except KnowledgeError as exc:
        if owns_client:
            ollama.close()
        if str(exc) == "knowledge index is not built; run the knowledge index command":
            return None, None
        raise
    if not _confirm_remote_source_transfer(
        app_config.ollama.base_url, "redacted planner queries for knowledge retrieval"
    ):
        if owns_client:
            ollama.close()
        raise ValueError("planner knowledge retrieval was cancelled")
    return service.search, ollama if owns_client else None


def _confirm_remote_source_transfer(base_url: str, payload_label: str) -> bool:
    parsed = urlsplit(base_url)
    host = parsed.hostname or ""
    try:
        local = ipaddress.ip_address(host).is_loopback
    except ValueError:
        local = host.lower() == "localhost"
    if local:
        return True
    return typer.confirm(
        f"This will send {payload_label} to the configured Ollama endpoint {base_url}. Continue?",
        default=False,
    )


def _evidence_location(row) -> str:
    locations = []
    if row["artifact_id"]:
        locations.append(f"artifact={row['artifact_id']}")
    if row["start_line"] is not None:
        locations.append(f"lines={row['start_line']}-{row['end_line']} bytes={row['start_byte']}-{row['end_byte']}")
    if row["request_id"]:
        locations.append(f"request={row['request_id']}")
    return ", ".join(locations) if locations else "no source range"


configure_help(app)

install_auto_workspaces(app)


def run() -> None:
    """Entry point used by the installed console script."""
    app(prog_name="prometheus")
