# SPDX-License-Identifier: AGPL-3.0-only
"""Reconnaissance, provider search, Ollama models, analysis, and results CLI commands."""

from __future__ import annotations

import json
import re
import sqlite3
from pathlib import Path

import httpx
import typer

from prometheus.analysis import AnalysisEngine, AnalysisError, AnalysisExecution
from prometheus.benchmark import BenchmarkRunner, load_benchmark_fixtures
from prometheus.config import ScopeConfig
from prometheus.engagement import resolve_engagement
from prometheus.knowledge import KnowledgeError
from prometheus.models import ArtifactRecord
from prometheus.network import AuditLoggingUnavailable
from prometheus.ollama import OllamaError
from prometheus.program_setup import (
    auto_profile_path,
    build_url_scoped_program,
    load_saved_url_profile,
    replace_url_profile,
    save_url_profile,
    validate_written_rules_url,
    validate_written_source_note,
)
from prometheus.providers import (
    GitHubProvider,
    ProviderHTTPClient,
    ProviderIngestionService,
    SearXNGProvider,
)
from prometheus.run_overview import RunOverview
from prometheus.scope import create_run_snapshot, normalize_url, redact_url_for_log
from prometheus.storage import ArtifactStore
from prometheus.workflow import WorkflowError


def _prompt_nonempty_value(label: str, value: str | None = None) -> str:
    """Keep the CLI in the current setup step until a required value is supplied."""
    from prometheus import cli as _cli

    while value is None or not value.strip():
        if value is not None:
            _cli.console.print(f"{label} cannot be blank. Please enter it again.")
        value = _cli.typer.prompt(label)
    return value.strip()


def _artifact_encoding(headers_json: str | None) -> str:
    if not headers_json:
        return "utf-8"
    try:
        headers = json.loads(headers_json)
    except (TypeError, json.JSONDecodeError):
        return "utf-8"
    content_type = headers.get("content-type", "") if isinstance(headers, dict) else ""
    match = re.search(r"charset\s*=\s*['\"]?([A-Za-z0-9._-]+)", content_type, re.IGNORECASE)
    return match.group(1) if match else "utf-8"


def _format_rate(value: float | None) -> str:
    return "n/a" if value is None else f"{value:.0%}"


def _show_run_overview(overview: RunOverview) -> None:
    """Present only stored status and counts, with no raw response or secret content."""
    from prometheus import cli as _cli

    console = _cli.console
    console.print(f"Target: {overview.target_host} | crawl: {overview.status}")
    console.print("Crawl completion describes collection only; it is not a vulnerability verdict.")
    console.print(
        "Path scope: " + (", ".join(overview.allowed_paths) or "all paths on the scoped hosts"),
        markup=False,
    )
    console.print(
        f"{overview.pages_fetched} pages fetched; {overview.endpoints_discovered} endpoint "
        f"records; {overview.paths_skipped} paths skipped."
    )
    console.print(f"{overview.artifacts_saved} artifacts stored (includes imports and cached evidence).")
    if overview.same_host_paths:
        console.print("Discovered same-host paths (unverified):")
        for path in overview.same_host_paths[:10]:
            console.print(f"  {path}", markup=False)
        if len(overview.same_host_paths) > 10:
            console.print(f"  ...and {len(overview.same_host_paths) - 10} more.")
    if overview.analysis_records:
        console.print(
            f"Model analysis: {overview.analysis_records} saved results; "
            f"{overview.analysis_candidates} candidate signals."
        )
        console.print(f"Artifacts with model results: {overview.analyzed_artifacts} of {overview.artifacts_saved}.")
        if overview.insufficient_evidence_results:
            console.print(f"{overview.insufficient_evidence_results} analysis outcomes need more evidence.")
        console.print("Model outcomes describe the supplied chunks; untested behavior remains unresolved.")
    elif overview.model_attempts:
        reasons = []
        if overview.model_timed_out:
            reasons.append("the model timed out")
        if overview.model_invalid_output:
            reasons.append("model responses failed local validation")
        if overview.model_unavailable:
            reasons.append("Ollama was unreachable on some attempts")
        console.print("No model analysis completed" + (f" ({'; '.join(reasons)})" if reasons else "") + ".")
    else:
        console.print("No model analysis has run.")
    if overview.active_validations:
        console.print(f"{overview.active_validations} active validation requests.")
    if overview.low_impact_validations:
        console.print(
            f"{overview.low_impact_validations} low-impact validation requests (read-only checks; review the evidence)."
        )
    if not overview.active_validations and not overview.low_impact_validations:
        console.print("No active validation was run.")
    if overview.verified_findings:
        console.print(f"{overview.verified_findings} verified vulnerabilities.")
    elif not overview.analysis_records and not overview.sql_assessments:
        reason = "model analysis did not complete" if overview.model_attempts else "no model analysis completed"
        console.print(f"Assessment inconclusive: {reason}. Vulnerability presence is undetermined.")
    else:
        console.print("Verification: 0 confirmed findings recorded for this run.")
        console.print("Limited assessment; untested paths and vulnerability classes remain unresolved.")
    for observation in overview.sql_assessments:
        console.print(f"SQLi assessment: {observation}", markup=False)
    if overview.findings_needing_review:
        console.print(f"{overview.findings_needing_review} unverified candidate findings need review.")
    if overview.pages_fetched and not overview.analysis_records:
        console.print("To retry analysis of saved pages: prometheus analyze")


def results(
    run_id: str | None = typer.Option(None, "--run", help="Saved run; defaults to the latest."),
    database_path: Path = typer.Option(Path("state/prometheus.sqlite3"), "--database"),
    data_root: Path = typer.Option(Path("recon_data"), "--data-root", help="Saved artifacts for local interpretation."),
    output_dir: Path | None = typer.Option(
        None, "--output-dir", help="Webpage folder; defaults to the platform results directory."
    ),
    details: bool = typer.Option(False, "--details", hidden=True),
) -> None:
    """Show what the latest assessment actually did, without requiring internal IDs."""
    from prometheus import cli as _cli

    console = _cli.console
    try:
        overview = _cli.load_run_overview(database_path, run_id)
    except (OSError, sqlite3.Error, ValueError, KeyError, TypeError) as exc:
        console.print(f"[red]Cannot show results:[/red] {exc}")
        raise typer.Exit(code=2) from exc
    if details:
        _cli._show_run_overview(overview)
        _show_saved_understanding(overview.run_id, database_path=database_path, data_root=data_root)
    else:
        console.print(f"Saved results: {overview.target_host} ({overview.status})", markup=False)
    from prometheus.result_workspace import publish_cli_workspace

    publish_cli_workspace(database_path, overview.run_id, data_root=data_root, output_root=output_dir)


def _show_saved_understanding(run_id: str, *, database_path: Path, data_root: Path) -> None:
    """Explain validated saved evidence without calling a model or target."""
    from prometheus import cli as _cli
    from prometheus.intelligence.interpretation import load_saved_interpretation, render_surfaces

    try:
        app_config = _cli.load_app_config()
        cards, gaps = load_saved_interpretation(
            database_path,
            run_id,
            data_root=data_root,
            maximum=6,
            pii_patterns=app_config.redaction.pii_patterns,
        )
        _cli.console.print(render_surfaces(cards), markup=False)
        if gaps:
            _cli.console.print(f"Saved intelligence has {gaps} processing gaps; coverage is incomplete.")
    except (ValueError, OSError, sqlite3.Error):
        _cli.console.print("Saved intelligence unavailable: the evidence or scope could not be validated.")


def _analysis_priority(overview: RunOverview, database_path: Path, data_root: Path) -> tuple[str, ...]:
    """Order saved artifacts by recorded feature richness, best first.

    Retrieval order spends the bounded analysis budget on menu pages fetched
    first. Pages carrying credential fields, SQL context or forms are
    analyzed before static content pages; ties keep retrieval order, and
    unreadable artifacts rank last instead of failing the batch.
    """
    from prometheus.target_skills import profile_target

    uri = Path(database_path).resolve().as_uri() + "?mode=ro"
    connection = sqlite3.connect(uri, uri=True)
    connection.row_factory = sqlite3.Row
    try:
        rows = connection.execute(
            "SELECT a.artifact_id AS artifact_id, a.storage_path AS storage_path, "
            "a.media_type AS media_type, r.program_id AS program_id, "
            "(SELECT p.normalized_url FROM artifact_provenance AS p "
            " WHERE p.artifact_id = a.artifact_id AND p.run_id = a.run_id "
            " ORDER BY p.retrieved_at, p.provenance_id LIMIT 1) AS normalized_url "
            "FROM artifacts AS a JOIN runs AS r ON r.run_id = a.run_id AND r.scope_hash = a.scope_hash "
            "WHERE a.run_id = ? ORDER BY a.retrieved_at, a.artifact_id",
            (overview.run_id,),
        ).fetchall()
    except sqlite3.DatabaseError:
        return overview.artifact_ids
    finally:
        connection.close()

    def score(row) -> tuple[int, ...]:
        try:
            body = ArtifactStore(data_root, str(row["program_id"]), overview.run_id).read(str(row["storage_path"]))
            text = body[:262_144].decode("utf-8", errors="replace")
        except (OSError, ValueError):
            return (0, 0, 0, 0, 0)
        features = profile_target(str(row["normalized_url"] or ""), row["media_type"], text).features
        return (
            int("password_field_observation" in features),
            int("sql_context" in features),
            int("form_observation" in features),
            int("input_parameter" in features),
            len(features),
        )

    indexed = list(enumerate(rows))
    indexed.sort(key=lambda item: (score(item[1]), -item[0]), reverse=True)
    ordered = tuple(str(row["artifact_id"]) for _index, row in indexed)
    # Keep any overview artifact the join could not describe, in retrieval order.
    missing = tuple(item for item in overview.artifact_ids if item not in set(ordered))
    return ordered + missing


def _analyze_saved_pages(
    overview: RunOverview,
    *,
    database_path: Path,
    data_root: Path,
    max_artifacts: int,
    reanalyze: bool = False,
    should_stop=None,
) -> bool:
    from prometheus import cli as _cli

    console = _cli.console
    _run_passive_saved(overview.run_id, database_path=database_path, data_root=data_root)
    if not overview.artifact_ids:
        console.print("No saved page is available for local analysis.")
        return False
    selected = _analysis_priority(overview, database_path, data_root)
    console.print(f"Saved analysis: {len(selected)} artifacts; batch limit {max_artifacts} new artifacts.")
    completed = True
    new = reused = skipped = failed = visited = 0
    for artifact_id in selected:
        if should_stop is not None and should_stop():
            completed = False
            break
        if new + failed >= max_artifacts:
            break
        visited += 1
        try:
            result = _cli.analysis_run(
                run_id=overview.run_id,
                artifact_id=artifact_id,
                database_path=database_path,
                data_root=data_root,
                role="primary",
                skill_id=None,
                no_fallback=False,
                reuse_completed=not reanalyze,
            )
            if result is None:
                completed = False
                failed += 1
            elif result.status == "reused":
                reused += 1
            elif result.status == "skipped":
                skipped += 1
            else:
                new += 1
        except typer.Exit as exc:
            if exc.exit_code:
                completed = False
                failed += 1
    console.print(
        f"Analysis batch: {new} newly analyzed; {reused} reused; {skipped} skipped; {failed} failed; "
        f"{len(selected) - visited} not visited in this batch."
    )
    _record_model_coverage(
        overview.run_id,
        database_path=database_path,
        data_root=data_root,
        notes={
            artifact_id: {
                "reasons": ["Not visited in this invocation: model artifact batch limit or operator cancellation."]
            }
            for artifact_id in selected[visited:]
        },
    )
    _show_saved_understanding(overview.run_id, database_path=database_path, data_root=data_root)
    return completed


def _run_passive_saved(run_id: str, *, database_path: Path, data_root: Path):
    """Independent all-artifact pass, before model limits or model availability."""
    import hashlib

    from prometheus import cli
    from prometheus.passive_observations import analyze_saved_run
    from prometheus.result_workspace import _atomic, _clean

    report = analyze_saved_run(database_path, run_id, data_root=data_root)
    directory = database_path.parent / "passive_observations"
    directory.mkdir(parents=True, exist_ok=True)
    path = directory / (hashlib.sha256(run_id.encode()).hexdigest()[:20] + ".json")
    _atomic(path, json.dumps(_clean(report.to_dict(), cli.load_app_config().redaction.pii_patterns), indent=2))
    cli.console.print(
        f"Passive observations: {len(report.observations)} unverified; {report.artifacts_checked} artifacts checked; {len(report.gaps)} evidence gaps."
    )
    return report


def _record_model_coverage(run_id: str, *, database_path: Path, data_root: Path, notes=None):
    from prometheus import cli
    from prometheus.model_coverage import build_model_coverage, coverage_path
    from prometheus.result_workspace import _atomic, _clean

    if notes is not None:
        with sqlite3.connect(database_path.resolve().as_uri() + "?mode=ro", uri=True) as connection:
            hashes = dict(
                connection.execute("SELECT artifact_id,content_hash FROM artifacts WHERE run_id=?", (run_id,))
            )
        notes = {key: {**value, "artifact_hash": hashes.get(key)} for key, value in notes.items()}
    report = build_model_coverage(
        database_path, run_id, data_root=data_root, app_config=cli.load_app_config(), notes=notes
    )
    path = coverage_path(database_path, run_id)
    path.parent.mkdir(parents=True, exist_ok=True)
    _atomic(path, json.dumps(_clean(report, cli.load_app_config().redaction.pii_patterns), indent=2))
    cli.console.print(
        f"Model coverage: {report['pages_not_analyzed']} of {report['pages_total']} pages not analyzed; {report['chunks_not_analyzed_known']} of {report['chunks_total_known']} known chunks not analyzed; {report['pages_with_unknown_chunk_count']} pages have unknown chunk counts. Reasons are in the results page."
    )
    return report


def analyze(
    run_id: str | None = typer.Option(None, "--run", help="Saved run; defaults to the latest."),
    database_path: Path = typer.Option(Path("state/prometheus.sqlite3"), "--database"),
    data_root: Path = typer.Option(Path("recon_data"), "--data-root"),
    max_artifacts: int = typer.Option(
        25, "--max-artifacts", min=1, max=25, help="Maximum newly analyzed artifacts; reused results do not consume it."
    ),
    reanalyze: bool = typer.Option(False, "--reanalyze", help="Intentionally repeat matching saved analysis."),
    foreground: bool = typer.Option(False, "--foreground", help="Wait here instead of queuing local analysis."),
    no_model: bool = typer.Option(False, "--no-model", help="Run saved deterministic rules only; no inference."),
) -> None:
    """Analyze saved pages locally; no target request or internal IDs required."""
    from prometheus import cli as _cli

    console = _cli.console
    try:
        overview = _cli.load_run_overview(database_path, run_id)
    except (OSError, sqlite3.Error, ValueError, KeyError, TypeError) as exc:
        console.print(f"[red]Cannot analyze:[/red] {exc}")
        raise typer.Exit(code=2) from exc
    if not overview.artifact_ids:
        console.print("No saved page is available for local analysis.")
        raise typer.Exit(code=2)
    if no_model is True:
        from prometheus.result_workspace import publish_cli_workspace

        _run_passive_saved(overview.run_id, database_path=database_path, data_root=data_root)
        _record_model_coverage(
            overview.run_id,
            database_path=database_path,
            data_root=data_root,
            notes={
                artifact_id: {"reasons": ["Model disabled by --no-model for this invocation."]}
                for artifact_id in overview.artifact_ids
            },
        )
        publish_cli_workspace(database_path, overview.run_id, data_root=data_root)
        return
    if foreground is False:
        from prometheus.scan_jobs import queue_analysis

        try:
            job = queue_analysis(
                database_path, overview.run_id, data_root=data_root, max_artifacts=max_artifacts, reanalyze=reanalyze
            )
        except (OSError, ValueError) as exc:
            console.print("Local analysis could not be queued: " + str(exc), markup=False)
            raise typer.Exit(code=2) from exc
        console.print(f"Saved URL accepted for local analysis: {overview.target_host}", markup=False)
        console.print("Analysis queued. Progress: prometheus scans; duration depends on the local model.")
        console.print(f"Results webpage: {job.webpage}", markup=False)
        return
    completed = _cli._analyze_saved_pages(
        overview,
        database_path=database_path,
        data_root=data_root,
        max_artifacts=max_artifacts,
        reanalyze=reanalyze,
    )
    _cli._show_run_overview(_cli.load_run_overview(database_path, overview.run_id))
    if not completed:
        raise typer.Exit(code=2)


def recon_run(
    program_file: Path | None = typer.Option(None, "--program", exists=True, dir_okay=False, readable=True),
    engagement: str | None = typer.Option(
        None,
        "--engagement",
        help="Reuse a confirmed engagement (defaults to the active engagement) instead of URL-first setup.",
    ),
    target: str = typer.Option(..., "--target", help="In-scope starting URL for the authorized assessment."),
    plan_only: bool = typer.Option(False, "--plan-only", help="Validate the plan without network access."),
    no_analysis: bool = typer.Option(
        False, "--no-analysis", "--no-model", help="Skip inference; deterministic saved-data rules still run."
    ),
    review_policy: bool = typer.Option(
        False, "--review-policy", help="Review a new future-run policy; preserve the prior saved profile.", hidden=True
    ),
    maximum_actions: int = typer.Option(10, "--max-actions", min=1, max=100, hidden=True),
    operator: str | None = typer.Option(None, "--operator", hidden=True),
    confirm_scope_hash: str | None = typer.Option(None, "--confirm-scope-hash", hidden=True),
    confirm_policy_hash: str | None = typer.Option(None, "--confirm-policy-hash", hidden=True),
    run_id: str | None = typer.Option(None, "--run-id", help="Continue an already active assessment.", hidden=True),
    rules_url: str | None = typer.Option(None, "--rules-url", help="Written HTTPS rules link for first URL-only use."),
    authorization_note: str | None = typer.Option(
        None,
        "--authorization-note",
        help="Citation to written permission when no HTTPS rules link is available.",
        hidden=True,
    ),
    rules_summary: str | None = typer.Option(
        None, "--rules-summary", help="Your review of scope and activities permitted by the written rules.", hidden=True
    ),
    excluded_paths: str | None = typer.Option(
        None, "--excluded-paths", help="Comma-separated paths excluded by the written rules.", hidden=True
    ),
    foreground: bool = typer.Option(
        False, "--foreground", help="Wait for collection in this terminal instead of detaching."
    ),
    legacy_setup: bool = typer.Option(False, "--legacy-setup", hidden=True),
    authorized_check: str | None = typer.Option(
        None,
        "--authorized-check",
        help="Active by default. Compatibility mode selector; use --passive for collection only.",
    ),
    passive: bool = typer.Option(
        False, "--passive", help="Opt into passive collection only; disable all active validators for this run."
    ),
    requests: int | None = typer.Option(None, "--requests", min=1, max=100000),
    depth: int | None = typer.Option(None, "--depth", min=0, max=30),
    rate: float | None = typer.Option(None, "--rate", min=0.001, max=20),
    yes: bool = typer.Option(False, "--yes", help="Confirm the displayed mode and requested limits noninteractively."),
) -> None:
    """Run active assessment by default; use --passive for collection without active checks."""
    from prometheus import cli as _cli

    console = _cli.console
    if isinstance(legacy_setup, bool) and not legacy_setup:
        from prometheus.scan_jobs import submit_from_cli

        try:
            if (
                any(
                    value is not None
                    for value in (
                        operator,
                        confirm_scope_hash,
                        confirm_policy_hash,
                        run_id,
                        authorization_note,
                        rules_summary,
                        excluded_paths,
                    )
                )
                or review_policy
            ):
                raise ValueError(
                    "Normal intake uses a target and permission source. Explicit scope overrides require the advanced reviewed-profile workflow."
                )
            submit_from_cli(
                target=target,
                rules_url=rules_url,
                program_file=program_file,
                engagement=engagement,
                no_analysis=no_analysis,
                plan_only=plan_only,
                foreground=foreground,
                authorized_check=authorized_check,
                requests=requests,
                depth=depth,
                rate=rate,
                yes=yes,
                maximum_actions=maximum_actions,
                passive=passive is True,
            )
        except (ValueError, OSError) as exc:
            console.print("URL intake could not be queued: " + str(exc), markup=False)
            raise typer.Exit(code=2) from exc
        return
    try:
        selected_engagement = resolve_engagement(target, engagement)
        if selected_engagement is not None:
            if program_file is not None:
                raise ValueError("Choose either --program or --engagement, not both")
            if review_policy or rules_url or authorization_note or rules_summary or excluded_paths:
                raise ValueError(
                    "Engagement reuse does not accept URL-first setup options; "
                    f"edit it with `prometheus engagement edit {selected_engagement.name}`"
                )
            program_file = selected_engagement.profile_path
            console.print(
                f"Reusing confirmed engagement {selected_engagement.name} "
                f"(scope {selected_engagement.snapshot.scope_hash[:12]}, policy {selected_engagement.snapshot.policy_hash[:12]})"
            )
        url_only = program_file is None
        app_config = _cli.load_app_config()
        selected_checks: tuple[str, ...] = ()
        if url_only:
            saved_path = auto_profile_path(target)
            if saved_path.exists() and not review_policy:
                program = load_saved_url_profile(target)
                if any(
                    value is not None
                    for value in (
                        rules_url,
                        authorization_note,
                        rules_summary,
                        excluded_paths,
                    )
                ):
                    raise ValueError(
                        "A saved URL scope already exists. Remove setup options to reuse it, or add "
                        "--review-policy to preserve it and review a new future-run policy."
                    )
                if program.execution_policy.tools.header_security_observation:
                    selected_checks += ("security_headers",)
                if program.execution_policy.vulnerability_validation.xss_safe_poc:
                    selected_checks += ("inert_marker_xss",)
                if program.execution_policy.vulnerability_validation.sqli_non_destructive:
                    selected_checks += ("sqli",)
                console.print(f"Reusing saved URL scope for {redact_url_for_log(target)}")
            else:
                guided_setup = (
                    (rules_url is None and authorization_note is None)
                    or rules_summary is None
                    or operator is None
                    or excluded_paths is None
                )
                target_host = normalize_url(target).host
                source_error = None
                try:
                    if rules_url:
                        rules_url = validate_written_rules_url(rules_url)
                    if authorization_note is not None:
                        authorization_note = validate_written_source_note(target_host, authorization_note)
                except ValueError as exc:
                    if not guided_setup:
                        raise
                    source_error = str(exc)
                    rules_url = None
                    authorization_note = None
                if rules_url is None and authorization_note is None:
                    while True:
                        if source_error:
                            console.print(f"Invalid permission source: {source_error}")
                            source_error = None
                        written_source = _cli.typer.prompt(
                            "Written permission source (HTTPS rules page, not target URL; "
                            "or citation; Enter for separate note)",
                            default="",
                            show_default=False,
                        ).strip()
                        if not written_source:
                            written_source = _cli.typer.prompt(
                                "Written permission source (publisher, page/document, and permission)",
                            ).strip()
                        try:
                            if written_source.lower().startswith(("https://", "http://")):
                                rules_url = validate_written_rules_url(written_source)
                            else:
                                authorization_note = validate_written_source_note(target_host, written_source)
                        except ValueError as exc:
                            source_error = str(exc)
                            continue
                        break
                rules_summary = _prompt_nonempty_value(
                    "Summarize the written scope and activities permitted by the source",
                    rules_summary,
                )
                operator = _prompt_nonempty_value("Your operator label", operator)
                raw_exclusions = excluded_paths
                if raw_exclusions is None:
                    raw_exclusions = _cli.typer.prompt(
                        "Excluded path patterns, comma-separated (blank if none)",
                        default="",
                        show_default=False,
                    )
                while True:
                    parsed_exclusions = tuple(part.strip() for part in raw_exclusions.split(",") if part.strip())
                    try:
                        ScopeConfig(
                            in_scope_hosts=(target_host,),
                            excluded_paths=parsed_exclusions,
                        )
                    except ValueError as exc:
                        if not guided_setup:
                            raise
                        console.print(f"Invalid excluded path: {exc}")
                        raw_exclusions = _cli.typer.prompt(
                            "Correct excluded path patterns, comma-separated (blank for none)",
                            default=raw_exclusions,
                            show_default=bool(raw_exclusions),
                        )
                        continue
                    break
                excluded_paths = raw_exclusions
                program = build_url_scoped_program(
                    target=target,
                    rules_url=rules_url,
                    authorization_note=authorization_note,
                    rules_summary=rules_summary,
                    operator=operator,
                    excluded_paths=parsed_exclusions,
                )
                if saved_path.exists():
                    load_saved_url_profile(target)
                    replace_url_profile(program, saved_path)
                else:
                    save_url_profile(program, saved_path)
                console.print("Saved the reviewed URL scope locally for later runs.")
            operator = program.reviewed_by
        else:
            program = _cli.load_program_config(program_file)
            operator = operator or "local-operator"
        snapshot = create_run_snapshot(program)
        normalized = snapshot.check_url(target)
        if selected_engagement is not None:
            # The signed engagement record already confirmed these exact hashes.
            confirm_scope_hash = snapshot.scope_hash
            confirm_policy_hash = snapshot.policy_hash
    except Exception as exc:
        console.print(f"[red]Cannot start crawl:[/red] {exc}")
        raise typer.Exit(code=2) from exc
    console.print(f"Program: {snapshot.program.program_id}")
    console.print(f"Scope hash: {snapshot.scope_hash}")
    console.print(f"Execution policy hash: {snapshot.policy_hash}")
    console.print(f"Starting URL: {redact_url_for_log(normalized.url)}")
    console.print("Skillfile selection: automatic from collected evidence; no vulnerability-class choice required.")
    console.print(
        f"Request limit: {snapshot.program.limits.maximum_requests}; "
        f"depth limit: {snapshot.program.limits.maximum_crawl_depth}; "
        f"CSS: {'included' if app_config.crawling.include_css else 'excluded'}"
    )
    if url_only:
        console.print(f"Exact host: {program.scope.in_scope_hosts[0]}")
        console.print(f"Scheme/port: {program.scope.permitted_schemes[0]}/{program.scope.permitted_ports[0]}")
        console.print(f"Allowed paths: {', '.join(program.scope.path_allowlist) or 'all paths on this host'}")
        console.print(f"Excluded paths: {', '.join(program.scope.excluded_paths) or 'none'}")
        console.print(f"Authorization source: {program.authorization_reference}")
        console.print(f"Operator review: {program.activity.rules_of_engagement}")
        if selected_checks:
            console.print(
                "Enabled activity: passive collection plus explicitly selected checks: "
                + ", ".join(selected_checks)
                + ". No MCP tools are enabled by the URL-first profile."
            )
        else:
            console.print("Enabled activity: passive GET collection only; no validation checks or MCP tools enabled.")
    if plan_only:
        console.print("Plan is valid. No network request was made.")
        return
    if url_only:
        activity_summary = (
            "passive collection and checks " + ", ".join(selected_checks)
            if selected_checks
            else "passive collection only"
        )
        if not _cli.typer.confirm(
            "I reviewed the written permission source and confirm this exact scope and "
            f"{activity_summary} policy. Start?",
            default=False,
        ):
            console.print("Crawl not started; no target request was made.")
            raise typer.Exit(code=2)
        confirm_scope_hash = snapshot.scope_hash
        confirm_policy_hash = snapshot.policy_hash
    elif run_id is None and (confirm_scope_hash != snapshot.scope_hash or confirm_policy_hash != snapshot.policy_hash):
        console.print("[red]Crawl not started:[/red] confirm both displayed hashes for this assessment.")
        raise typer.Exit(code=2)
    database = _cli.Database()
    try:
        summary = _cli.ReconCrawler(
            snapshot,
            database,
            data_root="recon_data",
            include_css=app_config.crawling.include_css,
            include_source_maps=app_config.crawling.include_source_maps,
            beautify_javascript=app_config.crawling.beautify_javascript,
            cache_ttl_seconds=app_config.crawling.cache_ttl_seconds,
            maximum_queued_urls=app_config.crawling.maximum_queued_urls,
        ).crawl(
            normalized.url,
            run_id=run_id,
            operator_identity_label=operator if run_id is None else None,
            confirmed_scope_hash=confirm_scope_hash,
            confirmed_policy_hash=confirm_policy_hash,
            keep_assessment_active=url_only and bool(selected_checks),
        )
    except AuditLoggingUnavailable as exc:
        console.print(
            "[red]Crawl stopped:[/red] request audit logging failed. "
            "Review saved assessment state before retrying; no further requests are permitted."
        )
        raise typer.Exit(code=2) from exc
    except httpx.RequestError as exc:
        console.print(
            "[red]Crawl failed:[/red] network connection error. "
            "Check the assessment status and audit log before retrying."
        )
        raise typer.Exit(code=2) from exc
    finally:
        database.close()
    if url_only:
        console.print(f"Crawl: {summary.status}")
    else:
        console.print(f"Run: {summary.run_id} ({summary.status})")
    console.print(
        f"Requests: {summary.requested_urls}; fetched: {summary.fetched_urls}; "
        f"artifacts: {summary.artifacts_saved}; endpoints: {summary.endpoints_saved}; "
        f"cache hits: {summary.cache_hits}; skipped: {summary.skipped_urls}"
    )
    if summary.stop_reason:
        console.print(f"Stopped: {summary.stop_reason}")
    if url_only:
        terminal_status = "completed"
        terminal_reason = None
        try:
            analysis_complete = False
            if summary.artifacts_saved and not no_analysis:
                try:
                    overview = _cli.load_run_overview(Path("state/prometheus.sqlite3"), summary.run_id)
                    analysis_complete = _cli._analyze_saved_pages(
                        overview,
                        database_path=Path("state/prometheus.sqlite3"),
                        data_root=Path("recon_data"),
                        max_artifacts=25,
                    )
                    if not analysis_complete:
                        console.print(
                            "Local analysis did not complete; deterministic input checks remain available under the frozen policy."
                        )
                except (OSError, sqlite3.Error, ValueError, KeyError, TypeError) as exc:
                    console.print(f"Local analysis could not start: {exc}")
            if selected_checks:
                if not summary.artifacts_saved:
                    console.print("Authorized checks skipped because discovery saved no pages to analyze.")
                elif summary.status != "completed":
                    console.print("Authorized checks skipped because discovery did not complete.")
                else:
                    validation_database = _cli.Database(Path("state/prometheus.sqlite3"))
                    planner_ollama = None
                    try:
                        retriever, planner_ollama = _cli._planner_knowledge_retriever(validation_database)
                        result = _cli.AutonomousRunner(
                            validation_database,
                            snapshot,
                            knowledge_retriever=retriever,
                        ).run(
                            summary.run_id,
                            maximum_actions=maximum_actions,
                        )
                    except (OSError, ValueError, WorkflowError, KnowledgeError, httpx.RequestError) as exc:
                        terminal_status = "failed"
                        terminal_reason = f"{type(exc).__name__}: {exc}"
                        console.print(f"[red]Authorized validation failed:[/red] {exc}")
                        raise typer.Exit(code=2) from exc
                    finally:
                        if planner_ollama is not None:
                            planner_ollama.close()
                        validation_database.close()
                    console.print(
                        f"Policy-authorized validation: considered {result.considered}, "
                        f"proposed {result.proposed}, attempted {result.attempted}, blocked {result.blocked}."
                    )
                    for reason in result.skipped:
                        console.print(f"Validation skipped: {reason}")
                    for observation in getattr(result, "sql_results", ()):
                        console.print(f"SQLi assessment: {observation}", markup=False)
                    console.print(
                        "Coverage gaps: blind/time-based SQLi, authenticated and token-dependent forms, JSON bodies, IDOR/BOLA, SSRF, and other unsupported categories remain untested."
                    )
                    if result.stop_reason:
                        console.print(f"Validation stopped for operator review: {result.stop_reason}")
            try:
                _cli._show_run_overview(_cli.load_run_overview(Path("state/prometheus.sqlite3"), summary.run_id))
            except (OSError, sqlite3.Error, ValueError, KeyError, TypeError):
                console.print(
                    f"{summary.fetched_urls} pages fetched; {summary.endpoints_saved} endpoint records. "
                    "Assessment inconclusive: saved results could not be loaded. "
                    "Vulnerability presence is undetermined."
                )
        except BaseException as exc:
            if terminal_status == "completed":
                terminal_status = "failed"
                terminal_reason = f"{type(exc).__name__}: post-crawl assessment did not complete"
            raise
        finally:
            if selected_checks and summary.status == "completed":
                final_database = _cli.Database(Path("state/prometheus.sqlite3"))
                try:
                    final_database.finish_active_assessment(
                        summary.run_id,
                        status=terminal_status,
                        reason=terminal_reason,
                    )
                finally:
                    final_database.close()


def provider_search(
    program_file: Path = typer.Option(..., "--program", exists=True, dir_okay=False, readable=True),
    query: str = typer.Option(..., "--query"),
) -> None:
    """Search the configured SearXNG instance; results never trigger target requests."""
    from prometheus import cli as _cli

    console = _cli.console
    app_config = _cli.load_app_config()
    settings = app_config.providers.search
    if not query.strip():
        console.print("Query cannot be empty.")
        raise typer.Exit(code=2)
    if not settings.enabled or not settings.base_url:
        console.print("Search is disabled. Configure providers.search.base_url and enable it first.")
        raise typer.Exit(code=2)
    snapshot = create_run_snapshot(_cli.load_program_config(program_file))
    if not _cli.typer.confirm(
        f"Send this query to configured SearXNG endpoint {settings.base_url}?\n{query}",
        default=False,
    ):
        console.print("Search cancelled. No provider request was made.")
        return
    http_client = ProviderHTTPClient(
        settings.base_url, timeout_seconds=settings.timeout_seconds, allow_private_addresses=True
    )
    database = _cli.Database()
    run_id = None
    try:
        run_id = database.create_run(snapshot, status="provider_search")
        batch = ProviderIngestionService(database, run_id, snapshot).search(
            SearXNGProvider(settings, http_client), query
        )
        database.finish_run(run_id, "completed")
        console.print(f"Stored {len(batch.results)} results for run {run_id}.")
        for result in batch.results:
            console.print(f"- {result.title}: {redact_url_for_log(result.url or '')}")
    except Exception as exc:
        if run_id:
            database.finish_run(run_id, "failed", f"{type(exc).__name__}: {exc}")
        raise
    finally:
        http_client.close()
        database.close()


def github_code_search(
    program_file: Path = typer.Option(..., "--program", exists=True, dir_okay=False, readable=True),
    query: str = typer.Option(..., "--query"),
) -> None:
    """Search GitHub code references without fetching target or repository content."""
    from prometheus import cli as _cli

    console = _cli.console
    settings = _cli.load_app_config().providers.github
    if not query.strip():
        console.print("Query cannot be empty.")
        raise typer.Exit(code=2)
    if not settings.enabled:
        console.print("GitHub search is disabled in app configuration.")
        raise typer.Exit(code=2)
    snapshot = create_run_snapshot(_cli.load_program_config(program_file))
    if not _cli.typer.confirm(f"Send this code search query to the GitHub API?\n{query}", default=False):
        console.print("Search cancelled. No provider request was made.")
        return
    http_client = ProviderHTTPClient(settings.api_base_url, timeout_seconds=settings.timeout_seconds)
    database = _cli.Database()
    run_id = None
    try:
        run_id = database.create_run(snapshot, status="provider_search")
        batch = ProviderIngestionService(database, run_id, snapshot).search(
            GitHubProvider(settings, http_client), query
        )
        database.finish_run(run_id, "completed")
        console.print(f"Stored {len(batch.results)} reference results for run {run_id}.")
        for result in batch.results:
            console.print(f"- {result.title}: {redact_url_for_log(result.url or '')}")
    except Exception as exc:
        if run_id:
            database.finish_run(run_id, "failed", f"{type(exc).__name__}: {exc}")
        raise
    finally:
        http_client.close()
        database.close()


def models_status() -> None:
    """Check Ollama health and show whether configured models are installed."""
    from prometheus import cli as _cli

    console = _cli.console
    app_config = _cli.load_app_config()
    client = _cli.OllamaClient(app_config.ollama)
    try:
        health = client.health()
        if not health.available:
            console.print(f"[red]Ollama unavailable:[/red] {health.error}")
            raise typer.Exit(code=2)
        console.print(f"Ollama is available (version {health.version}).")
        try:
            installed = set(client.list_models())
        except OllamaError as exc:
            console.print(f"[red]Could not list installed models:[/red] {exc}")
            raise typer.Exit(code=2) from exc
        roles = {
            "primary": app_config.models.chat.primary,
            "fallback": app_config.models.chat.fallback,
            "comparison": app_config.models.chat.comparison,
            "embeddings": app_config.models.embeddings.model,
        }
        for role, model_name in roles.items():
            state = "installed" if model_name in installed else "missing"
            style = "green" if state == "installed" else "yellow"
            console.print(f"{role}: [{style}]{model_name} ({state})[/{style}]")
    finally:
        client.close()


def analysis_run(
    run_id: str = typer.Option(..., "--run-id", help="Existing run that owns the artifact."),
    artifact_id: str = typer.Option(..., "--artifact-id", help="Saved raw artifact to analyze."),
    database_path: Path = typer.Option(Path("state/prometheus.sqlite3"), "--database"),
    data_root: Path = typer.Option(Path("recon_data"), "--data-root"),
    role: str = typer.Option("primary", "--role", help="primary, fallback, or comparison."),
    skill_id: str | None = typer.Option(
        None, "--skill", help="Explicit skill ID from skills/*.md; by default select from signals."
    ),
    no_fallback: bool = typer.Option(False, "--no-fallback", help="Do not try the configured backup model."),
    reuse_completed: bool = typer.Option(
        True,
        "--reuse-completed/--reanalyze",
        help="Reuse matching saved analysis results instead of making new model calls.",
    ),
) -> AnalysisExecution | None:
    """Run local model analysis against one previously saved text artifact."""
    from prometheus import cli as _cli

    console = _cli.console
    app_config = _cli.load_app_config()
    if role not in {"primary", "fallback", "comparison"}:
        console.print("Role must be primary, fallback, or comparison.")
        raise typer.Exit(code=2)
    if not _cli._confirm_remote_source_transfer(
        app_config.ollama.base_url,
        "artifact source, its retrieval query, and any matching knowledge excerpts",
    ):
        console.print("Analysis cancelled. No artifact or knowledge content was sent.")
        return

    database = _cli.Database(database_path)
    ollama = _cli.OllamaClient(app_config.ollama)
    try:
        with database.transaction() as connection:
            row = connection.execute(
                """SELECT a.*, r.program_id, r.scope_hash,
                          p.source_url, p.normalized_url, q.response_headers_json
                   FROM artifacts AS a
                   JOIN runs AS r ON r.run_id=a.run_id AND r.scope_hash=a.scope_hash
                   LEFT JOIN artifact_provenance AS p
                     ON p.artifact_id=a.artifact_id AND p.run_id=a.run_id AND p.scope_hash=a.scope_hash
                   LEFT JOIN requests AS q
                     ON q.request_id=a.request_id AND q.run_id=a.run_id AND q.scope_hash=a.scope_hash
                   WHERE a.artifact_id=? AND a.run_id=?
                   ORDER BY p.retrieved_at LIMIT 1""",
                (artifact_id, run_id),
            ).fetchone()
        if row is None:
            console.print("Artifact was not found in that run.")
            raise typer.Exit(code=2)
        original_url = row["source_url"] or row["normalized_url"] or "https://unknown.invalid/"
        normalized_url = row["normalized_url"] or original_url
        encoding = _artifact_encoding(row["response_headers_json"])
        source = ArtifactRecord(
            artifact_id=row["artifact_id"],
            run_id=row["run_id"],
            scope_hash=row["scope_hash"],
            content_hash=row["content_hash"],
            original_url=original_url,
            normalized_url=normalized_url,
            media_type=row["media_type"],
            encoding=encoding,
            size_bytes=row["size_bytes"],
            storage_path=row["storage_path"],
            retrieved_at=row["retrieved_at"],
            parent_artifact_id=row["parent_artifact_id"],
        )
        body = ArtifactStore(data_root, row["program_id"], run_id).read(row["storage_path"])
        knowledge_service = _cli._knowledge_service(database, ollama, app_config)
        with database.transaction() as connection:
            active_index = connection.execute(
                "SELECT state_value FROM knowledge_state WHERE state_key='active_index_id'"
            ).fetchone()
        if active_index is None and knowledge_service.list_sources():
            raise AnalysisError(
                "Knowledge sources are present but not indexed. Run 'prometheus knowledge index' "
                "before analysis so the saved knowledge is used."
            )
        result = AnalysisEngine(
            app_config,
            ollama,
            database=database,
            knowledge_retriever=knowledge_service.search if active_index else None,
        ).analyze_source(
            source, body, role=role, allow_fallback=not no_fallback, skill_id=skill_id, reuse_completed=reuse_completed
        )
        console.print(
            f"Analysis {result.status}: {result.chunks_selected} of {result.chunks_considered} chunks selected."
        )
        if result.auto_selected_skills:
            console.print("Skillfiles selected from saved target facts: " + ", ".join(result.auto_selected_skills))
        if result.reused_analysis_ids:
            console.print(
                f"Reused {len(result.reused_analysis_ids)} validated results; "
                f"{len(result.records) - len(result.reused_analysis_ids)} new model results."
            )
        for record in result.records:
            if record.analysis_id in result.reused_analysis_ids:
                continue
            console.print(
                f"{record.output.outcome} [{record.skill_id}@{record.skill_version}]: {record.output.title} "
                f"({record.model_role}/{record.model_name}, {record.output.confidence_label} confidence, "
                f"{len(record.knowledge_citations)} knowledge citations)",
                markup=False,
            )
        if result.skipped_reason:
            console.print(f"Skipped: {result.skipped_reason}")
        return result
    except (AnalysisError, OllamaError, OSError, ValueError) as exc:
        console.print(f"[red]Analysis failed:[/red] {exc}")
        raise typer.Exit(code=2) from exc
    finally:
        ollama.close()
        database.close()


def analysis_artifacts(
    run_id: str = typer.Option(..., "--run-id", help="Run whose saved artifacts should be listed."),
    database_path: Path = typer.Option(Path("state/prometheus.sqlite3"), "--database"),
) -> None:
    """List saved artifacts for a run so one can be selected for analysis."""
    from prometheus import cli as _cli

    console = _cli.console
    database = _cli.Database(database_path)
    try:
        with database.transaction() as connection:
            rows = connection.execute(
                """SELECT a.artifact_id, a.media_type, a.size_bytes,
                          p.source_url, a.content_hash
                   FROM artifacts AS a
                   LEFT JOIN artifact_provenance AS p
                     ON p.artifact_id=a.artifact_id AND p.run_id=a.run_id AND p.scope_hash=a.scope_hash
                   WHERE a.run_id=?
                   GROUP BY a.artifact_id
                   ORDER BY a.retrieved_at, a.artifact_id""",
                (run_id,),
            ).fetchall()
        if not rows:
            console.print("No saved artifacts found for that run.")
            return
        for row in rows:
            source = redact_url_for_log(row["source_url"] or "")
            console.print(
                f"{row['artifact_id']}  {row['media_type'] or 'unknown'}  "
                f"{row['size_bytes']} bytes  {row['content_hash'][:12]}  {source}"
            )
    finally:
        database.close()


def analysis_benchmark(
    fixtures: Path = typer.Option(
        Path("tests/fixtures/phase3_benchmark.json"),
        "--fixtures",
        exists=True,
        dir_okay=False,
        readable=True,
        help="Synthetic JSON fixture set.",
    ),
    output: Path | None = typer.Option(None, "--output", help="Optional new JSON report path."),
) -> None:
    """Run the same synthetic fixtures sequentially on all configured chat roles."""
    from prometheus import cli as _cli

    console = _cli.console
    app_config = _cli.load_app_config()
    if not _cli._confirm_remote_source_transfer(app_config.ollama.base_url, "synthetic benchmark fixtures"):
        console.print("Benchmark cancelled. No fixtures were sent.")
        return
    try:
        selected = load_benchmark_fixtures(fixtures)
    except ValueError as exc:
        console.print(f"[red]Invalid fixtures:[/red] {exc}")
        raise typer.Exit(code=2) from exc
    client = _cli.OllamaClient(app_config.ollama)
    try:
        report = BenchmarkRunner(app_config, client).run(selected)
    except OllamaError as exc:
        console.print(f"[red]Benchmark failed:[/red] {exc}")
        raise typer.Exit(code=2) from exc
    finally:
        client.close()
    report_path = output or Path("evaluation/results") / f"phase3-{report.benchmark_id}.json"
    if report_path.exists():
        console.print(f"Report already exists and was not overwritten: {report_path}")
        raise typer.Exit(code=2)
    report_path.parent.mkdir(parents=True, exist_ok=True)
    report_path.write_text(report.model_dump_json(indent=2) + "\n", encoding="utf-8")
    console.print(f"Benchmark report saved: {report_path}")
    for model in report.models:
        console.print(
            f"{model.role} ({model.model_name}): valid={model.valid_json_rate:.0%}, "
            f"citation={model.evidence_citation_accuracy:.0%}, "
            f"recall={_format_rate(model.recall)}, false positives={_format_rate(model.false_positive_rate)}"
        )


def recon_dossier(
    run_id: str = typer.Option(..., "--run-id", help="Assessment or recon run ID to summarize."),
    data_root: Path = typer.Option(Path("recon_data"), "--data-root", help="Directory containing saved raw artifacts."),
    save: bool = typer.Option(False, "--save", help="Save the redacted dossier JSON under state/intelligence."),
    json_output: bool = typer.Option(False, "--json", help="Print the full dossier as JSON."),
    database_path: Path = typer.Option(
        Path("state/prometheus.sqlite3"), "--database", help="SQLite state database path."
    ),
) -> None:
    """Build and display the distilled Target Intelligence Dossier for a run."""
    from prometheus import cli as _cli
    from prometheus.intelligence.target import TargetIntelligenceBuilder

    console = _cli.console
    app_config = _cli.load_app_config()
    database = _cli.Database(database_path)
    try:
        builder = TargetIntelligenceBuilder(
            database,
            data_root=data_root,
            pii_patterns=app_config.redaction.pii_patterns,
        )
        dossier = builder.build(run_id)
        saved_path = builder.save(dossier) if save else None
    except (ValueError, OSError) as exc:
        console.print(f"[red]Dossier build failed:[/red] {exc}")
        raise typer.Exit(code=2) from exc
    finally:
        database.close()
    if json_output:
        console.print_json(dossier.model_dump_json(indent=2))
    else:
        console.print(dossier.to_markdown(pii_patterns=app_config.redaction.pii_patterns), markup=False)
    if saved_path is not None:
        console.print(f"Saved dossier: {saved_path}")


def recon_authz_diff(
    run_id: str = typer.Option(..., "--run-id", help="Active assessment run ID."),
    program_file: Path = typer.Option(
        ..., "--program", exists=True, dir_okay=False, readable=True, help="Frozen program YAML profile."
    ),
    auth_a_env: str = typer.Option(
        "PROMETHEUS_AUTH_A", "--auth-a-env", help="Environment variable holding primary user auth header value."
    ),
    auth_b_env: str = typer.Option(
        "PROMETHEUS_AUTH_B", "--auth-b-env", help="Environment variable holding optional second user auth header value."
    ),
    header_name: str = typer.Option(
        "Authorization", "--header-name", help="Allowlisted header name (e.g. Authorization or Cookie)."
    ),
    include_unauth: bool = typer.Option(
        True,
        "--include-unauth/--no-unauth",
        help="Compare authenticated responses against an unauthenticated baseline.",
    ),
    max_targets: int = typer.Option(
        12, "--max-targets", min=1, max=50, help="Maximum candidate GET endpoints to replay."
    ),
    data_root: Path = typer.Option(Path("recon_data"), "--data-root", help="Directory containing saved raw artifacts."),
    database_path: Path = typer.Option(
        Path("state/prometheus.sqlite3"), "--database", help="SQLite state database path."
    ),
) -> None:
    """Replay scoped GET endpoints across configured identities to flag AuthZ parity."""
    from prometheus import cli as _cli
    from prometheus.authz_diff import AuthzDiffRunner, resolve_identities

    console = _cli.console
    app_config = _cli.load_app_config()
    try:
        identities = resolve_identities(
            auth_a_env=auth_a_env,
            auth_b_env=auth_b_env,
            header_name=header_name,
            include_unauth=include_unauth,
        )
        snapshot = create_run_snapshot(_cli.load_program_config(program_file))
        database = _cli.Database(database_path)
        try:
            runner = AuthzDiffRunner(
                database,
                snapshot,
                data_root=str(data_root),
                pii_patterns=app_config.redaction.pii_patterns,
            )
            result = runner.run(run_id, identities, max_targets=max_targets)
        finally:
            database.close()
    except (ValueError, OSError, httpx.HTTPError) as exc:
        console.print(f"[red]AuthZ diff failed:[/red] {exc}")
        raise typer.Exit(code=2) from exc

    console.print(
        f"AuthZ differential complete: tested={result.targets_tested} "
        f"requests={result.requests_sent} identities={','.join(result.identities_used)} "
        f"anomalies={len(result.anomalies)}"
    )
    for item in result.anomalies:
        console.print(
            f"  [{item.anomaly_kind}] {item.target_url} "
            f"({item.baseline_identity}={item.baseline_status}, {item.compared_identity}={item.compared_status}) "
            f"finding={item.finding_id}"
        )
    for reason in result.skipped_reasons:
        console.print(f"  Skipped: {reason}")


def recon_diff(
    baseline: str = typer.Option(..., "--baseline", help="Earlier run ID of the same frozen scope."),
    current: str = typer.Option(..., "--current", help="Later run ID to compare against the baseline."),
    database_path: Path = typer.Option(
        Path("state/prometheus.sqlite3"), "--database", help="SQLite state database path."
    ),
    json_output: bool = typer.Option(False, "--json", help="Print the full diff as JSON."),
) -> None:
    """Report what changed between two retained recon runs; never contacts a target."""
    from prometheus import cli as _cli
    from prometheus.recon_diff import diff_runs

    console = _cli.console
    try:
        report = diff_runs(database_path, baseline, current)
    except (ValueError, OSError) as exc:
        console.print(f"Diff failed: {exc}", markup=False)
        raise typer.Exit(code=2) from exc
    if json_output:
        console.print(json.dumps(report.as_dict(), indent=2), markup=False, soft_wrap=True, highlight=False)
        return
    console.print(f"{report.baseline_run} -> {report.current_run}", markup=False)
    console.print(
        f"  endpoints: +{len(report.new_endpoints)} -{len(report.removed_endpoints)} "
        f"| parameters: +{len(report.new_parameters)} -{len(report.removed_parameters)} "
        f"| bodies: {len(report.changed_bodies)} changed, +{len(report.new_bodies)} -{len(report.gone_bodies)} "
        f"| hosts: +{len(report.new_hosts)} -{len(report.gone_hosts)}",
        markup=False,
    )
    for item in report.new_endpoints[:20]:
        console.print(f"  NEW  {item.method or '-':6} {item.url}", markup=False)
    for item in report.removed_endpoints[:20]:
        console.print(f"  GONE {item.method or '-':6} {item.url}", markup=False)
    for url, name in report.new_parameters[:20]:
        console.print(f"  PARAM {name} on {url}", markup=False)
    for change in report.changed_bodies[:20]:
        console.print(f"  BODY {change.url}", markup=False)
    for host in report.new_hosts:
        console.print(f"  HOST {host}", markup=False)
    for note in report.caveats():
        console.print(f"  Note: {note}", markup=False)


def recon_secret_scan(
    run_id: str = typer.Option(..., "--run-id", help="Retained run whose artifacts are scanned locally."),
    database_path: Path = typer.Option(
        Path("state/prometheus.sqlite3"), "--database", help="SQLite state database path."
    ),
    data_root: Path = typer.Option(Path("recon_data"), "--data-root", help="Directory holding retained artifacts."),
    json_output: bool = typer.Option(False, "--json", help="Print the full redacted report as JSON."),
) -> None:
    """Scan retained artifacts for credential-shaped strings; values are never printed."""
    from prometheus import cli as _cli
    from prometheus.secret_scan import scan_run

    console = _cli.console
    try:
        report = scan_run(database_path, run_id, data_root=data_root)
    except (ValueError, OSError) as exc:
        console.print(f"Secret scan failed: {exc}", markup=False)
        raise typer.Exit(code=2) from exc
    if json_output:
        console.print(json.dumps(report.as_dict(), indent=2), markup=False, soft_wrap=True, highlight=False)
        return
    console.print(
        f"run {report.run_id}: {report.artifacts_scanned} artifact(s) scanned, "
        f"{report.artifacts_skipped} skipped, {len(report.matches)} match(es)",
        markup=False,
    )
    if report.kinds:
        console.print("  kinds: " + ", ".join(f"{kind} x{count}" for kind, count in report.kinds.items()), markup=False)
    for match in report.matches[:50]:
        console.print(
            f"  [{match.confidence}] {match.kind} line {match.line} len={match.value_length} "
            f"sha256={match.digest} {match.url or match.artifact_id}",
            markup=False,
        )
    for note in report.caveats():
        console.print(f"  Note: {note}", markup=False)


def recon_coverage(
    run_id: str = typer.Option(..., "--run-id", help="Retained run to compute coverage closure for."),
    database_path: Path = typer.Option(
        Path("state/prometheus.sqlite3"), "--database", help="SQLite state database path."
    ),
    json_output: bool = typer.Option(False, "--json", help="Print the full coverage report as JSON."),
    require_complete: bool = typer.Option(
        False, "--require-complete", help="Exit 1 when any discovered endpoint lacks a verdict."
    ),
) -> None:
    """Report discovered endpoints that never reached analysis; never contacts a target."""
    from prometheus import cli as _cli
    from prometheus.coverage import BLOCKED, load_coverage

    console = _cli.console
    try:
        report = load_coverage(database_path, run_id)
    except (ValueError, OSError) as exc:
        console.print(f"Coverage failed: {exc}", markup=False)
        raise typer.Exit(code=2) from exc
    if json_output:
        console.print(json.dumps(report.as_dict(), indent=2), markup=False, soft_wrap=True, highlight=False)
    else:
        state = "COMPLETE" if report.complete else "NOT COMPLETE"
        console.print(
            f"run {report.run_id}: {state} | discovered {report.endpoints_discovered} | "
            f"covered {report.endpoints_covered} | blocked {report.endpoints_blocked} | "
            f"never tested {report.endpoints_never_tested}",
            markup=False,
        )
        if report.hosts:
            console.print("  hosts: " + ", ".join(report.hosts), markup=False)
        if report.skills_exercised:
            console.print(
                f"  skills exercised ({len(report.skills_exercised)}): " + ", ".join(report.skills_exercised),
                markup=False,
            )
        for gap in report.gaps[:50]:
            label = "BLOCKED" if gap.state == BLOCKED else "NEVER TESTED"
            suffix = f" — {gap.note}" if gap.note else ""
            console.print(f"  {label} {gap.url}{suffix}", markup=False)
        for note in report.caveats():
            console.print(f"  Note: {note}", markup=False)
    if require_complete and not report.complete:
        raise typer.Exit(code=1)


def register_recon_commands(
    app: typer.Typer,
    recon_app: typer.Typer,
    provider_app: typer.Typer,
    models_app: typer.Typer,
    analysis_app: typer.Typer,
) -> None:
    from prometheus.passive_observations import passive_command

    app.command("results")(results)
    app.command("analyze")(analyze)
    recon_app.command("run")(recon_run)
    recon_app.command("passive")(passive_command)
    recon_app.command("dossier")(recon_dossier)
    recon_app.command("diff")(recon_diff)
    recon_app.command("secret-scan")(recon_secret_scan)
    recon_app.command("coverage")(recon_coverage)
    recon_app.command("authz-diff")(recon_authz_diff)
    provider_app.command("search")(provider_search)
    provider_app.command("github-code")(github_code_search)
    models_app.command("status")(models_status)
    analysis_app.command("run")(analysis_run)
    analysis_app.command("artifacts")(analysis_artifacts)
    analysis_app.command("benchmark")(analysis_benchmark)
