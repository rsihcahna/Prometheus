# SPDX-License-Identifier: AGPL-3.0-only
"""Detached, policy-bound assessment jobs with local pages and serial model use."""

from __future__ import annotations

import argparse
import getpass
import hashlib
import html
import io
import json
import math
import os
import subprocess
import sys
import threading
import uuid
from datetime import UTC, datetime
from pathlib import Path
from typing import Any, Literal, cast

import typer
from pydantic import BaseModel, ConfigDict, Field
from rich.console import Console
from rich.table import Table

from prometheus.config import ProgramConfig
from prometheus.database import Database
from prometheus.engagement_ops.state import safe_text
from prometheus.local_locks import local_lock
from prometheus.permission_intake import ScopeReviewRequired, fetch_permission, interpret_permission
from prometheus.program_rules import attach_rules_source
from prometheus.program_setup import build_url_scoped_program, validate_written_rules_url
from prometheus.result_workspace import (
    _atomic,
    _clean,
    _publish_payload,
    _write_index,
    default_results_root,
    export_workspace,
)
from prometheus.scope import RunScopeSnapshot, create_run_snapshot, normalize_url

_TERMINAL = {"completed", "needs_scope_review", "cancelled", "failed", "analysis_incomplete"}


class ScanJob(BaseModel):
    model_config = ConfigDict(extra="forbid")
    id: str = Field(pattern=r"^[a-f0-9]{32}$")
    kind: Literal["collection", "analysis"] = "collection"
    target: str
    source_url: str | None = None
    program: ProgramConfig | None = None
    path: Path
    database_path: Path
    data_root: Path
    output_root: Path
    webpage: Path
    source_path: Path | None = None
    source_hash: str | None = None
    run_id: str | None = None
    run_webpage: Path | None = None
    stage: Literal[
        "queued",
        "reading_source",
        "needs_scope_review",
        "waiting_collection",
        "gathering",
        "waiting_model",
        "analyzing",
        "validating",
        "completed",
        "cancelled",
        "failed",
        "analysis_incomplete",
    ] = "queued"
    message: str = "Collection has not started."
    requests: int = 0
    request_limit: int = 25
    eta_seconds: int | None = 25
    no_analysis: bool = False
    max_artifacts: int = 25
    maximum_actions: int = Field(default=10, ge=1, le=100, strict=True)
    reanalyze: bool = False
    # Historical records omitted this field; loading them must not add authority.
    requested_mode: Literal["passive", "active"] = "passive"
    requested_requests: int | None = Field(default=None, ge=1, le=100000, strict=True)
    requested_depth: int | None = Field(default=None, ge=0, le=30, strict=True)
    requested_rate: float | None = Field(default=None, gt=0, le=20)
    validation_summary: dict[str, Any] = Field(default_factory=dict)
    pid: int | None = None
    created_at: str = Field(default_factory=lambda: datetime.now(UTC).isoformat())
    updated_at: str = Field(default_factory=lambda: datetime.now(UTC).isoformat())


def require_collection_profile(program: ProgramConfig) -> RunScopeSnapshot:
    snapshot = create_run_snapshot(program)
    tools = program.execution_policy.tools.model_dump()
    tools.pop("passive_recon", None)
    if (
        program.activity.permitted_classes != ("passive_collection",)
        or any(tools.values())
        or any(program.execution_policy.vulnerability_validation.model_dump().values())
        or program.execution_policy.enabled_mcp_servers
        or program.execution_policy.mcp_tool_allowlist
        or program.execution_policy.native_tool_allowlist
    ):
        raise ValueError("Background jobs support collection-only profiles; validation authority cannot be detached.")
    return snapshot


def require_active_profile(program: ProgramConfig) -> RunScopeSnapshot:
    snapshot = create_run_snapshot(program)
    policy = program.execution_policy
    if not (
        ("low_impact_validation" in program.activity.permitted_classes and policy.tools.header_security_observation)
        or (
            "active_validation" in program.activity.permitted_classes
            and (policy.vulnerability_validation.xss_safe_poc or policy.vulnerability_validation.sqli_non_destructive)
        )
    ):
        raise ScopeReviewRequired(
            "This profile has no executable active checks. Review a new future-run active policy; the existing passive profile was not broadened."
        )
    return snapshot


def passive_run_profile(program: ProgramConfig) -> ProgramConfig:
    """Explicit opt-out narrows a new run; never alters the saved source profile."""
    create_run_snapshot(program)
    if (
        "passive_collection" not in program.activity.permitted_classes
        or not program.execution_policy.tools.passive_recon
    ):
        raise ScopeReviewRequired("This profile does not authorize passive collection.")
    payload = program.model_dump(mode="json")
    payload["activity"]["permitted_classes"] = ["passive_collection"]
    policy = payload["execution_policy"]
    policy["tools"] = {"passive_recon": True}
    policy["vulnerability_validation"] = {}
    policy["enabled_mcp_servers"] = []
    policy["mcp_tool_allowlist"] = []
    policy["native_tool_allowlist"] = []
    result = ProgramConfig.model_validate(payload)
    require_collection_profile(result)
    return result


def read_job(path: Path) -> ScanJob:
    if path.is_symlink() or path.stat().st_size > 1_000_000:
        raise ValueError("Invalid saved job record")
    job = ScanJob.model_validate_json(path.read_text(encoding="utf-8"))
    if path.resolve() != job.path.resolve() or path.stem != job.id:
        raise ValueError("Saved job identity mismatch")
    return job


def _save(job: ScanJob) -> None:
    job.updated_at = datetime.now(UTC).isoformat()
    _atomic(job.path, job.model_dump_json(indent=2))


def _cancelled(job: ScanJob) -> bool:
    return job.path.with_suffix(".cancel").exists()


def _pending_payload(job: ScanJob) -> dict:
    host = normalize_url(job.target).host
    totals = {
        name: 0
        for name in (
            "requests",
            "pages_fetched",
            "artifacts_saved",
            "endpoints_discovered",
            "analyzed_artifacts",
            "insufficient_evidence_results",
            "analysis_candidates",
            "verified_findings",
            "active_validations",
            "low_impact_validations",
        )
    }
    totals["requests"] = job.requests
    program = job.program
    scope = program.scope if program else None
    details = {
        "Requested mode": job.requested_mode,
        "Validators": "All disabled for passive collection"
        if job.requested_mode == "passive"
        else "Existing bounded validators, subject to the exact frozen policy and remaining request budget",
        "Validation result": json.dumps(job.validation_summary),
        "Validation action allowance": job.maximum_actions,
        "Permission source": job.source_url or (job.program.authorization_reference if job.program else "Pending"),
        "Requested URL": job.target,
        "Progress": job.stage,
        "Progress note": job.message,
        "Request allowance": job.request_limit,
        "Collection estimate": f"{job.eta_seconds}s plus network delays"
        if job.eta_seconds is not None
        else "Not available",
        "Operator": job.program.reviewed_by if job.program else getpass.getuser(),
    }
    if scope and program is not None:
        details.update(
            {
                "Scope hash": create_run_snapshot(program).scope_hash,
                "Execution policy hash": program.execution_policy.policy_hash,
                "Allowed paths": ", ".join(scope.path_allowlist) or "All paths on the exact host",
                "Excluded paths": ", ".join(scope.excluded_paths) or "None recorded",
                "Imported terms": program.activity.rules_of_engagement,
            }
        )
    if (
        job.source_path
        and job.source_path.parent == job.path.parent
        and job.source_path.name.startswith(job.id + ".permission.")
        and not job.source_path.is_symlink()
        and job.source_path.is_file()
        and job.source_path.stat().st_size <= 1000000
    ):
        source = job.source_path.read_bytes()
        if job.source_hash == hashlib.sha256(source).hexdigest():
            details["Source excerpt (untrusted)"] = safe_text(source.decode("utf-8", errors="replace"), 5000)
            details["Source capture hash"] = job.source_hash
    return {
        "version": 1,
        "generated_at": job.updated_at,
        "run": {
            "id": job.run_id or job.id,
            "program": host,
            "program_id": "job-" + job.id,
            "status": job.stage,
            "scope_hash": "Pending source interpretation",
            "started_at": job.created_at,
            "finished_at": job.updated_at if job.stage in _TERMINAL else None,
            "stop_reason": job.message,
            "hosts": [host],
        },
        "overview": totals,
        "scope_details": details,
        "endpoints": [],
        "findings": [],
        "reports": [],
        "checks": [],
        "analysis": [],
        "intelligence": [],
        "gaps": [job.message],
        "assessment_file": "assessment.md",
    }


def _status_page(job: ScanJob) -> None:
    from prometheus import cli

    payload = _pending_payload(job)
    payload = _clean(payload, cli.load_app_config().redaction.pii_patterns)
    # Titles and source text stay inert. The same themed assets serve queued and
    # completed jobs; a refresh during collection only reloads a local file.
    path = _publish_payload(payload, [], job.output_root, "job-" + job.id)
    if job.stage not in _TERMINAL:
        text = path.read_text(encoding="utf-8").replace(
            '<meta charset="utf-8">', '<meta charset="utf-8"><meta http-equiv="refresh" content="3">', 1
        )
        _atomic(path, text)


def create_job(
    target: str,
    *,
    source_url: str | None = None,
    program: ProgramConfig | None = None,
    database_path: str | Path = "state/prometheus.sqlite3",
    data_root: str | Path = "recon_data",
    output_root: str | Path | None = None,
    no_analysis: bool = False,
    kind: Literal["collection", "analysis"] = "collection",
    run_id: str | None = None,
    max_artifacts: int = 25,
    reanalyze: bool = False,
    authorized_check: str = "passive",
    requests: int | None = None,
    depth: int | None = None,
    rate: float | None = None,
    maximum_actions: int = 10,
) -> ScanJob:
    target = normalize_url(target).url
    if kind == "collection" and program is not None and authorized_check == "passive":
        require_collection_profile(program).check_url(target)
    if source_url is not None:
        source_url = validate_written_rules_url(source_url)
    if program is None and source_url is None:
        raise ValueError("A permission source URL or an existing reviewed profile is required.")
    root = Path("state/scan_jobs").resolve()
    root.mkdir(parents=True, exist_ok=True)
    identifier = uuid.uuid4().hex
    output = (Path(output_root) if output_root is not None else default_results_root()).resolve()
    folder = output / ("run-" + hashlib.sha256(("job-" + identifier).encode()).hexdigest()[:20])
    job = ScanJob(
        id=identifier,
        kind=kind,
        target=target,
        source_url=source_url,
        program=program,
        path=root / (identifier + ".json"),
        database_path=Path(database_path).resolve(),
        data_root=Path(data_root).resolve(),
        output_root=output,
        webpage=folder / "index.html",
        no_analysis=no_analysis,
        run_id=run_id,
        max_artifacts=max_artifacts,
        reanalyze=reanalyze,
        requested_mode=cast(Literal["passive", "active"], authorized_check),
        requested_requests=requests,
        requested_depth=depth,
        requested_rate=rate,
        maximum_actions=maximum_actions,
    )
    if program is not None and kind == "collection":
        job.request_limit = program.limits.maximum_requests
        job.eta_seconds = math.ceil(job.request_limit / program.limits.requests_per_second)
    if kind == "collection" and requests is not None:
        job.request_limit = requests
    if kind == "collection" and rate is not None:
        job.eta_seconds = math.ceil(job.request_limit / rate)
    if kind == "analysis":
        job.eta_seconds = None
    _save(job)
    _status_page(job)
    return job


def spawn_worker(job: ScanJob) -> None:
    environment = os.environ.copy()
    source_root = str(Path(__file__).resolve().parent.parent)
    environment["PYTHONPATH"] = source_root + os.pathsep + environment.get("PYTHONPATH", "")
    arguments = [sys.executable, "-m", "prometheus.scan_jobs", "--job", str(job.path)]
    if getattr(sys, "frozen", False):
        arguments = [sys.executable, "_scan-worker", "--job", str(job.path)]
    options: dict[str, Any] = {
        "stdin": subprocess.DEVNULL,
        "stdout": subprocess.DEVNULL,
        "stderr": subprocess.DEVNULL,
        "cwd": str(Path.cwd()),
        "env": environment,
        "close_fds": True,
    }
    if os.name == "nt":
        options["creationflags"] = (
            subprocess.DETACHED_PROCESS | subprocess.CREATE_NEW_PROCESS_GROUP | subprocess.CREATE_NO_WINDOW
        )
    else:
        options["start_new_session"] = True
    process = subprocess.Popen(arguments, **options)
    job.pid = process.pid


def _source_program(job: ScanJob) -> ProgramConfig:
    if job.program is not None:
        return _setup_limits(
            job.program,
            job,
            job.program.limits.maximum_requests,
            job.program.limits.maximum_crawl_depth,
            job.program.limits.requests_per_second,
        )
    if job.source_url is None:
        raise ScopeReviewRequired("No permission source is available for this job.")
    job.stage = "reading_source"
    job.message = "Reading the selected permission source; target collection has not started."
    _save(job)

    def audit(record):
        path = job.path.with_suffix(".source-audit.jsonl")
        if path.is_symlink():
            raise ValueError("Source audit must not follow symbolic links")
        with path.open("a", encoding="utf-8") as output:
            output.write(json.dumps({**record, "at": datetime.now(UTC).isoformat()}) + "\n")
            output.flush()
            os.fsync(output.fileno())

    content, extension = fetch_permission(job.source_url, audit=audit)
    job.source_path = job.path.with_suffix(".permission" + extension)
    with job.source_path.open("xb") as output:
        output.write(content)
    job.source_hash = hashlib.sha256(content).hexdigest()
    _save(job)
    mapping = interpret_permission(job.target, content, extension)
    program = build_url_scoped_program(
        target=job.target,
        rules_url=job.source_url,
        rules_summary=mapping.summary,
        operator=getpass.getuser(),
        excluded_paths=mapping.excluded_paths,
        authorized_checks=(
            *(("security_headers",) if "low_impact_validation" in mapping.permitted_activities else ()),
            *(("inert_marker_xss", "sqli") if "active_validation" in mapping.permitted_activities else ()),
        )
        if job.requested_mode == "active"
        else (),
    )
    requested = program.scope.path_allowlist or ("/*",)
    imported = mapping.allowed_paths or ("/*",)
    allowed = _intersect_paths(requested, imported)
    scope = program.scope.model_copy(
        update={"path_allowlist": () if allowed == ("/*",) else allowed, "excluded_hosts": mapping.excluded_hosts}
    )
    program = ProgramConfig.model_validate(
        {
            **program.model_dump(mode="json"),
            "scope": scope.model_dump(mode="json"),
        }
    )
    if job.requested_mode == "active" and set(mapping.permitted_activities) & {
        "low_impact_validation",
        "active_validation",
    }:
        policy = program.execution_policy
        program = ProgramConfig.model_validate(
            {
                **program.model_dump(mode="json"),
                "execution_policy": policy.model_copy(
                    update={"tools": policy.tools.model_copy(update={"low_impact_validation": True})}
                ).model_dump(mode="json"),
            }
        )
    program = _setup_limits(
        program, job, mapping.source_maximum_requests, mapping.source_maximum_depth, mapping.source_requests_per_second
    )
    return attach_rules_source(
        program,
        job.source_path,
        source_url=job.source_url,
        version="sha256-" + hashlib.sha256(content).hexdigest()[:16],
    )


def _setup_limits(program: ProgramConfig, job: ScanJob, request_cap, depth_cap, rate_cap) -> ProgramConfig:
    def choose(requested, default, cap):
        if requested is not None and cap is not None and requested > cap:
            raise ScopeReviewRequired(
                "A requested setup limit exceeds the written source or existing reviewed policy. No target collection was started."
            )
        return requested if requested is not None else min(default, cap) if cap is not None else default

    requests = choose(job.requested_requests, program.limits.maximum_requests, request_cap)
    depth = choose(job.requested_depth, program.limits.maximum_crawl_depth, depth_cap)
    rate = float(choose(job.requested_rate, program.limits.requests_per_second, rate_cap))
    limits = program.limits.model_copy(
        update={"maximum_requests": requests, "maximum_crawl_depth": depth, "requests_per_second": rate}
    )
    policy_limits = program.execution_policy.limits.model_copy(
        update={"max_requests_per_run": requests, "max_crawl_depth": depth, "requests_per_host_per_second": rate}
    )
    return ProgramConfig.model_validate(
        {
            **program.model_dump(mode="json"),
            "limits": limits.model_dump(mode="json"),
            "execution_policy": program.execution_policy.model_copy(update={"limits": policy_limits}).model_dump(
                mode="json"
            ),
        }
    )


def _intersect_paths(requested: tuple[str, ...], imported: tuple[str, ...]) -> tuple[str, ...]:
    import fnmatch

    results = set()
    for one in requested:
        for two in imported:
            if any(char in pattern.rstrip("*") for pattern in (one, two) for char in "*?["):
                raise ScopeReviewRequired("Complex path patterns require scope review.")
            if one.endswith("*") and two.endswith("*"):
                if one[:-1].startswith(two[:-1]):
                    results.add(one)
                elif two[:-1].startswith(one[:-1]):
                    results.add(two)
            elif not one.endswith("*") and fnmatch.fnmatchcase(one, two):
                results.add(one)
            elif not two.endswith("*") and fnmatch.fnmatchcase(two, one):
                results.add(two)
    if not results:
        raise ScopeReviewRequired("Requested and imported path scopes do not overlap.")
    return tuple(sorted(results))


def run_job(job: ScanJob) -> None:
    with local_lock(job.path.with_suffix(".worker.lock")):
        saved = read_job(job.path)
        if saved.stage in _TERMINAL:
            return
        if saved.stage != "queued":
            saved.stage = "failed"
            saved.message = "A prior worker was interrupted. Review saved results before starting another job; no collection was replayed."
            _save(saved)
            _status_page(saved)
            return
        _execute_job(saved)


def _execute_job(job: ScanJob) -> None:
    from prometheus import cli

    if job.stage in _TERMINAL:
        return
    job.pid = os.getpid()
    stopped = threading.Event()

    def heartbeat():
        while not stopped.wait(2):
            try:
                _save(job)
                _status_page(job)
            except (OSError, ValueError):
                stopped.set()

    thread = threading.Thread(target=heartbeat, daemon=True)
    thread.start()
    original_console = cli.console
    cli.console = Console(file=io.StringIO(), markup=False)
    try:
        if _cancelled(job):
            raise InterruptedError("Cancelled before collection.")
        program = _source_program(job)
        snapshot = (
            (require_active_profile(program) if job.requested_mode == "active" else require_collection_profile(program))
            if job.kind == "collection"
            else create_run_snapshot(program)
        )
        if job.kind == "collection":
            snapshot.check_url(job.target)
        else:
            import sqlite3
            from contextlib import closing

            with closing(sqlite3.connect(job.database_path.resolve().as_uri() + "?mode=ro", uri=True)) as connection:
                row = connection.execute(
                    "SELECT snapshot_json FROM runs WHERE run_id=? AND scope_hash=?", (job.run_id, snapshot.scope_hash)
                ).fetchone()
                if row is None or json.loads(row[0])["program"] != program.model_dump(mode="json"):
                    raise ValueError("Saved analysis job does not match the frozen run")
        job.program = program
        job.request_limit = program.limits.maximum_requests
        job.eta_seconds = math.ceil(job.request_limit / program.limits.requests_per_second)
        if job.kind == "collection":
            job.stage = "waiting_collection"
            job.message = "Waiting for this host's collection slot."
            lock = job.path.parent / (
                "host-" + hashlib.sha256(normalize_url(job.target).host.encode()).hexdigest()[:20] + ".lock"
            )
            with local_lock(lock, cancelled=lambda: _cancelled(job)):
                if _cancelled(job):
                    raise InterruptedError("Cancelled before collection.")
                with Database(job.database_path) as database:
                    job.run_id = database.create_run(snapshot)
                    database.activate_assessment(
                        job.run_id,
                        snapshot,
                        operator_identity_label=program.reviewed_by,
                        confirmed_scope_hash=snapshot.scope_hash,
                        confirmed_policy_hash=snapshot.policy_hash,
                    )
                    job.stage = "gathering"
                    job.message = "Gathering information under the imported collection policy."
                    _save(job)

                    def progress(event):
                        if event.stage == "started":
                            job.requests += 1
                            job.eta_seconds = max(
                                0, math.ceil((job.request_limit - job.requests) / program.limits.requests_per_second)
                            )

                    config = cli.load_app_config()
                    allocation = (
                        max(1, job.request_limit - min(job.maximum_actions, job.request_limit // 2))
                        if job.requested_mode == "active"
                        else None
                    )
                    summary = cli.ReconCrawler(
                        snapshot,
                        database,
                        data_root=job.data_root,
                        include_css=config.crawling.include_css,
                        include_source_maps=config.crawling.include_source_maps,
                        beautify_javascript=config.crawling.beautify_javascript,
                        cache_ttl_seconds=config.crawling.cache_ttl_seconds,
                        maximum_queued_urls=config.crawling.maximum_queued_urls,
                        on_request=progress,
                        should_stop=lambda: _cancelled(job) or stopped.is_set(),
                        maximum_collection_requests=allocation,
                    ).crawl(job.target, run_id=job.run_id, keep_assessment_active=job.requested_mode == "active")
                    if summary.status == "completed" and job.requested_mode == "passive":
                        database.finish_active_assessment(job.run_id, status="completed", reason=None)
        if _cancelled(job):
            raise InterruptedError("Cancelled; gathered evidence is retained.")
        from prometheus.recon_cli import _run_passive_saved

        if job.run_id is None:
            raise ValueError("No frozen saved run is available for passive analysis")
        _run_passive_saved(job.run_id, database_path=job.database_path, data_root=job.data_root)
        if job.kind == "collection" and job.requested_mode == "active":
            from dataclasses import asdict

            job.stage = "validating"
            job.message = "Running existing bounded checks under the frozen active policy; no model result is required."
            _save(job)
            with local_lock(lock, cancelled=lambda: _cancelled(job)):
                with Database(job.database_path) as database:
                    database.require_active_assessment(job.run_id, snapshot)
                    result = cli.AutonomousRunner(database, snapshot, data_root=job.data_root).run(
                        job.run_id,
                        maximum_actions=job.maximum_actions,
                        cancelled=lambda: _cancelled(job) or stopped.is_set(),
                    )
                    job.validation_summary = asdict(result)
                    if result.stop_reason:
                        database.system_transition_if_active(
                            job.run_id, snapshot, transition="pause", rationale=result.stop_reason
                        )
                        if _cancelled(job):
                            raise InterruptedError("Validation cancelled; captured evidence is retained.")
                        raise ScopeReviewRequired("Validation stopped: " + result.stop_reason)
                    else:
                        if not database.finish_active_assessment(job.run_id, status="completed", reason=None):
                            raise ScopeReviewRequired(
                                "The assessment was stopped or paused concurrently; no further operation was permitted."
                            )
        if not job.no_analysis:
            job.stage = "waiting_model"
            job.message = "Collection saved. Waiting for the local model; other targets can keep collecting."
            _save(job)
            with local_lock(job.path.parent / "model.lock", cancelled=lambda: _cancelled(job)):
                job.stage = "analyzing"
                job.eta_seconds = None
                job.message = "Analyzing saved evidence locally. Analysis duration depends on the model."
                _save(job)
                overview = cli.load_run_overview(job.database_path, job.run_id)
                success = (
                    cli._analyze_saved_pages(
                        overview,
                        database_path=job.database_path,
                        data_root=job.data_root,
                        max_artifacts=job.max_artifacts,
                        reanalyze=job.reanalyze,
                        should_stop=lambda: _cancelled(job) or stopped.is_set(),
                    )
                    if overview.artifact_ids
                    else True
                )
                if _cancelled(job):
                    raise InterruptedError("Cancelled after the current analysis artifact; saved results are retained.")
                if not success:
                    job.stage = "analysis_incomplete"
                    job.message = "Collection saved; local analysis needs attention. See the results page."
        if job.stage != "analysis_incomplete":
            job.stage = "completed"
            job.message = "Saved results are ready. Collection limits and untested areas remain in the report."
    except ScopeReviewRequired as exc:
        job.stage = "needs_scope_review"
        job.message = "Needs scope review: " + safe_text(str(exc), 1000)
    except InterruptedError as exc:
        job.stage = "cancelled"
        job.message = safe_text(str(exc), 1000)
    except ValueError as exc:
        job.stage = "needs_scope_review" if job.run_id is None else "failed"
        job.message = (
            "Needs scope review: " + safe_text(str(exc), 1000)
            if job.run_id is None
            else "Saved run validation failed; no further collection was permitted."
        )
    except Exception as exc:
        job.stage = "failed"
        job.message = (
            "Background job stopped (" + type(exc).__name__ + "). Saved evidence is retained; review the webpage."
        )
    finally:
        stopped.set()
        thread.join(timeout=5)
        cli.console = original_console
        if (
            job.kind == "collection"
            and job.requested_mode == "active"
            and job.run_id
            and job.program
            and job.stage in {"failed", "cancelled", "needs_scope_review"}
        ):
            try:
                with Database(job.database_path) as database:
                    database.system_transition_if_active(
                        job.run_id,
                        create_run_snapshot(job.program),
                        transition="stop" if job.stage == "cancelled" else "pause",
                        rationale=job.message,
                    )
            except (OSError, ValueError):
                job.message += " Active-state cleanup needs operator review."
        _save(job)
        if job.run_id:
            try:
                job.run_webpage = export_workspace(
                    job.database_path,
                    job.run_id,
                    data_root=job.data_root,
                    output_root=job.output_root,
                    pii_patterns=cli.load_app_config().redaction.pii_patterns,
                    background_status={"Stage": job.stage, "Message": job.message},
                )
                _save(job)
                relative = "../" + job.run_webpage.parent.name + "/index.html"
                _atomic(
                    job.webpage,
                    '<!doctype html><html><meta charset="utf-8"><meta http-equiv="refresh" content="0;url='
                    + relative
                    + '"><title>Prometheus results</title><a href="'
                    + html.escape(relative, quote=True)
                    + '">Open saved results</a></html>',
                )
                (job.webpage.parent / "manifest.json").unlink(missing_ok=True)
                with local_lock(job.output_root / ".catalog.lock"):
                    _write_index(job.output_root)
            except (OSError, ValueError):
                _status_page(job)
        else:
            _status_page(job)


def submit_from_cli(
    *,
    target: str,
    rules_url: str | None,
    program_file: Path | None,
    engagement: str | None,
    no_analysis: bool,
    plan_only: bool,
    foreground: bool,
    authorized_check: str | None = None,
    requests: int | None = None,
    depth: int | None = None,
    rate: float | None = None,
    yes: bool = False,
    maximum_actions: int = 10,
    passive: bool = False,
) -> None:
    from prometheus import cli
    from prometheus.engagement import resolve_engagement
    from prometheus.program_setup import auto_profile_path, load_saved_url_profile

    if passive and authorized_check not in {None, "passive"}:
        raise ValueError("--passive conflicts with --authorized-check active.")
    mode = "passive" if passive else authorized_check or "active"
    if mode not in {"passive", "active"}:
        raise ValueError("Choose passive or active for --authorized-check.")
    if program_file is not None and (engagement is not None or rules_url is not None):
        raise ValueError("Choose an existing profile or one permission source URL.")
    program = cli.load_program_config(program_file) if program_file else None
    if program is None and engagement:
        selected = resolve_engagement(target, engagement)
        program = selected.snapshot.program if selected else None
    if program is None and rules_url is None and auto_profile_path(target).exists():
        program = load_saved_url_profile(target)
    if program is None and rules_url is None:
        # Remember the user's source choice, then fetch it afresh in the worker.
        # A previous link never grants scope or validation authority by itself.
        for path in sorted(Path("state/scan_jobs").glob("*.json"), key=lambda item: item.stat().st_mtime, reverse=True):
            try:
                previous = read_job(path)
                if previous.source_url is None:
                    continue
                matches = previous.target == normalize_url(target).url
                if not matches and previous.program is not None:
                    require_collection_profile(previous.program).check_url(target)
                    matches = True
                if matches:
                    rules_url = previous.source_url
                    break
            except (OSError, ValueError):
                continue
    if plan_only:
        normalize_url(target)
        cli.console.print(
            "Mode: passive — all validators disabled."
            if mode == "passive"
            else "Mode: active - existing bounded checks require an explicitly active reviewed policy. Plan only: no requests."
        )
        cli.console.print(
            f"Requested limits: requests={requests if requests is not None else 25}, depth={depth if depth is not None else 1}, rate={rate if rate is not None else 1.0}/s; source restrictions remain authoritative."
        )
        cli.console.print("URL accepted for plan review. No source fetch or target collection was made.")
        return
    if program is None and rules_url is None:
        rules_url = cli.typer.prompt("Permission source URL").strip()
    if program is not None:
        if mode == "passive":
            program = passive_run_profile(program)
        else:
            try:
                require_active_profile(program)
            except ScopeReviewRequired as exc:
                raise ScopeReviewRequired(
                    str(exc) + " Use --passive only when you explicitly want collection without active checks."
                ) from exc
    cli.console.print(
        "Mode: passive — all validators disabled."
        if mode == "passive"
        else "Mode: active - run existing bounded checks permitted by the reviewed policy."
    )
    cli.console.print(
        f"Setup limits: requests={requests or (program.limits.maximum_requests if program else 25)}, depth={depth if depth is not None else program.limits.maximum_crawl_depth if program else 1}, rate={rate or (program.limits.requests_per_second if program else 1.0)}/s; written source limits still apply."
    )
    if not yes and not cli.typer.confirm("Confirm this setup?", default=False):
        cli.console.print("Setup cancelled; no job or target request was made.")
        return
    job = create_job(
        target,
        source_url=rules_url,
        program=program,
        no_analysis=no_analysis,
        authorized_check=mode,
        requests=requests,
        depth=depth,
        rate=rate,
        maximum_actions=maximum_actions,
    )
    if foreground:
        cli.console.print("URL accepted: " + safe_text(job.target, 2048), markup=False)
        run_job(job)
    else:
        try:
            spawn_worker(job)
        except OSError:
            job.stage = "failed"
            job.message = "Could not start the background worker."
            _save(job)
            _status_page(job)
            raise
        cli.console.print("URL accepted: " + safe_text(job.target, 2048), markup=False)
    if foreground:
        saved = read_job(job.path)
        cli.console.print("Progress: " + saved.stage.replace("_", " "))
    else:
        cli.console.print(
            f"Gathering estimate: ~{job.eta_seconds}s of request spacing, plus network delays"
            + ("; local analysis follows." if not no_analysis else ".")
        )
    cli.console.print("Progress: prometheus scans | stop: prometheus scans stop " + job.id[:8])
    cli.console.print("Results webpage: " + str(job.webpage), markup=False)


def queue_analysis(
    database_path: Path, run_id: str, *, data_root: Path, max_artifacts: int, reanalyze: bool
) -> ScanJob:
    import sqlite3
    from contextlib import closing

    with closing(sqlite3.connect(database_path.resolve().as_uri() + "?mode=ro", uri=True)) as connection:
        row = connection.execute("SELECT snapshot_json FROM runs WHERE run_id=?", (run_id,)).fetchone()
        if row is None:
            raise ValueError("Saved run was not found")
        frozen = json.loads(row[0])
        program = ProgramConfig.model_validate(frozen["program"])
        snapshot = RunScopeSnapshot(
            program, frozen["scope_hash"], datetime.fromisoformat(frozen["snapshot_created_at"])
        )
    host = snapshot.program.scope.in_scope_hosts[0]
    scheme = snapshot.program.scope.permitted_schemes[0]
    port = snapshot.program.scope.permitted_ports[0]
    authority = f"[{host}]" if ":" in host else host
    if (scheme, port) not in {("https", 443), ("http", 80)}:
        authority += ":" + str(port)
    job = create_job(
        f"{scheme}://{authority}/",
        program=program,
        kind="analysis",
        run_id=run_id,
        database_path=database_path,
        data_root=data_root,
        max_artifacts=max_artifacts,
        reanalyze=reanalyze,
    )
    spawn_worker(job)
    return job


def register_scan_commands(app) -> None:
    scans = typer.Typer(
        invoke_without_command=True, help="Check or stop background collection and local analysis jobs."
    )

    @scans.callback()
    def status(ctx: typer.Context):
        if ctx.invoked_subcommand:
            return
        from prometheus import cli

        table = Table("Job", "URL", "Progress", "Collection estimate", "Results")
        for path in sorted(Path("state/scan_jobs").glob("*.json")):
            try:
                job = read_job(path)
            except (OSError, ValueError):
                continue
            estimate = (
                f"~{job.eta_seconds}s + network"
                if job.stage == "gathering" and job.eta_seconds is not None
                else "Waiting"
                if job.stage in {"queued", "reading_source", "waiting_collection", "waiting_model"}
                else "—"
            )
            table.add_row(
                job.id[:8],
                safe_text(job.target, 240),
                f"{job.stage} ({job.requests}/{job.request_limit} requests)",
                estimate,
                str(job.run_webpage or job.webpage),
            )
        cli.console.print(table)

    @scans.command("stop")
    def stop(identifier: str):
        from prometheus import cli

        matches = []
        if not 8 <= len(identifier) <= 32 or any(c not in "0123456789abcdef" for c in identifier):
            raise typer.BadParameter("Use the job ID shown by prometheus scans")
        for path in Path("state/scan_jobs").glob(identifier + "*.json"):
            try:
                matches.append(read_job(path))
            except (ValueError, OSError):
                continue
        if len(matches) != 1:
            raise typer.BadParameter("Job ID is missing or ambiguous")
        matches[0].path.with_suffix(".cancel").touch()
        cli.console.print(
            "Stop requested. The current request or analysis artifact may finish; saved evidence is retained."
        )

    app.add_typer(scans, name="scans")

    @app.command("_scan-worker", hidden=True)
    def bundled_worker(job: Path = typer.Option(..., "--job")):
        run_job(read_job(job))


def main() -> None:
    parser = argparse.ArgumentParser()
    parser.add_argument("--job", required=True, type=Path)
    arguments = parser.parse_args()
    run_job(read_job(arguments.job))


if __name__ == "__main__":
    main()
