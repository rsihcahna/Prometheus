# SPDX-License-Identifier: AGPL-3.0-only
"""Portable, offline run workspaces. No target traffic or report sign-off occurs."""

from __future__ import annotations

import hashlib
import html
import json
import os
import platform
import re
import sqlite3
import tempfile
from contextlib import closing
from dataclasses import asdict
from datetime import UTC, datetime
from importlib.resources import files
from pathlib import Path
from typing import Any
from urllib.parse import urlsplit

from prometheus.config import ProgramConfig
from prometheus.engagement_ops.state import safe_text
from prometheus.findings import FindingRecord
from prometheus.intelligence.interpretation import _SavedRows, interpret_surfaces
from prometheus.intelligence.sources import safe_url
from prometheus.intelligence.target import TargetIntelligenceBuilder
from prometheus.local_locks import local_lock
from prometheus.redaction import redact_sensitive_text
from prometheus.report_models import ReportDocument
from prometheus.report_render import _md, render_markdown
from prometheus.run_overview import load_run_overview
from prometheus.scope import create_run_snapshot
from prometheus.workflow_models import ActionPreview


def default_results_root(*, system: str | None = None, home: Path | None = None) -> Path:
    override = os.environ.get("PROMETHEUS_RESULTS_DIR", "").strip()
    if override:
        return Path(override).expanduser()
    if (system or platform.system()) == "Windows":
        return Path(r"D:\PrometheusResults")
    if home is None and platform.system() != "Windows" and os.environ.get("SUDO_USER"):
        import pwd

        try:
            lookup = getattr(pwd, "getpwnam", None)
            if lookup is not None:
                home = Path(lookup(os.environ["SUDO_USER"]).pw_dir)
        except KeyError:
            pass
    return (home or Path.home()) / "Downloads" / "Prometheus-Results"


def _atomic(path: Path, text: str) -> None:
    if path.is_symlink() or path.parent.is_symlink():
        raise ValueError("Results output must not follow symbolic links")
    descriptor, name = tempfile.mkstemp(prefix=".prometheus-", suffix=".tmp", dir=path.parent)
    temporary = Path(name)
    try:
        with os.fdopen(descriptor, "w", encoding="utf-8", newline="\n") as output:
            output.write(text)
        effective_uid = getattr(os, "geteuid", lambda: -1)
        if platform.system() != "Windows" and effective_uid() == 0 and os.environ.get("SUDO_USER"):
            import pwd

            try:
                lookup = getattr(pwd, "getpwnam", None)
                chown = getattr(os, "chown", None)
                if lookup is not None and chown is not None:
                    owner = lookup(os.environ["SUDO_USER"])
                    chown(temporary, owner.pw_uid, owner.pw_gid)
            except KeyError:
                pass
        os.replace(temporary, path)
    finally:
        temporary.unlink(missing_ok=True)


def _json(value: object) -> str:
    # HTML parser must never see a target-controlled closing script element.
    return (
        json.dumps(value, ensure_ascii=True, indent=2)
        .replace("<", "\\u003c")
        .replace(">", "\\u003e")
        .replace("&", "\\u0026")
    )


def _clean(value: Any, pii_patterns: tuple[str, ...]) -> Any:
    if isinstance(value, str):
        if re.fullmatch(r"[0-9a-fA-F]{8}-(?:[0-9a-fA-F]{4}-){3}[0-9a-fA-F]{12}", value):
            return redact_sensitive_text(value, pii_patterns=pii_patterns)
        return safe_text(value, 2000000, pii_patterns)
    if isinstance(value, (tuple, list)):
        return [_clean(item, pii_patterns) for item in value]
    if isinstance(value, dict):
        return {safe_text(str(key), 256, pii_patterns): _clean(item, pii_patterns) for key, item in value.items()}
    return value


def export_workspace(
    database_path: str | Path,
    run_id: str | None = None,
    *,
    data_root: str | Path = "recon_data",
    output_root: str | Path | None = None,
    pii_patterns: tuple[str, ...] = (),
    background_status: dict[str, str] | None = None,
) -> Path:
    """Export a selected saved run, replacing only this run's generated view.

    The snapshot and all report/finding identities are checked before publishing.
    Missing raw captures become visible processing gaps; raw files are never copied.
    Report snapshots stay local review copies, without changing sign-off/export state.
    """
    database_path = Path(database_path)
    overview = load_run_overview(database_path, run_id)
    run_id = overview.run_id
    with closing(sqlite3.connect(database_path.resolve().as_uri() + "?mode=ro", uri=True)) as connection:
        connection.row_factory = sqlite3.Row
        connection.execute("BEGIN")
        row = connection.execute("SELECT * FROM runs WHERE run_id=?", (run_id,)).fetchone()
        if row is None:
            raise ValueError("Saved run not found")
        frozen = json.loads(row["snapshot_json"])
        original_hash = hashlib.sha256(
            json.dumps(frozen["program"], sort_keys=True, separators=(",", ":")).encode()
        ).hexdigest()
        if frozen["scope_hash"] != row["scope_hash"] or original_hash != row["scope_hash"]:
            raise ValueError("Saved scope integrity check failed")
        snapshot = create_run_snapshot(ProgramConfig.model_validate(frozen["program"]))
        if snapshot.program.program_id != row["program_id"]:
            raise ValueError("Saved program does not match the run")
        if snapshot.scope_hash != row["scope_hash"]:
            # Historical profiles can acquire new default fields during parsing.
            # Retain their exact stored hash, but do not interpret their evidence
            # under a newly reconstructed authorization profile.
            return _publish_payload(
                _clean(
                    {
                        "version": 1,
                        "generated_at": datetime.now(UTC).isoformat(),
                        "run": {
                            "id": run_id,
                            "program": snapshot.program.program_name,
                            "program_id": snapshot.program.program_id,
                            "scope_hash": row["scope_hash"],
                            "status": row["status"],
                            "started_at": row["started_at"],
                            "finished_at": row["finished_at"],
                            "stop_reason": row["stop_reason"],
                            "hosts": snapshot.program.scope.in_scope_hosts,
                        },
                        "overview": asdict(overview),
                        "endpoints": [],
                        "findings": [],
                        "reports": [],
                        "analysis": [],
                        "checks": [],
                        "intelligence": [],
                        "assessment_file": "assessment.md",
                        "gaps": [
                            "Historical scope schema differs from the current schema. Metadata-only archive; evidence, findings and reports were not interpreted. The frozen authorization was not rewritten."
                        ],
                    },
                    pii_patterns,
                ),
                [],
                output_root,
                run_id,
            )
        dossier = TargetIntelligenceBuilder(
            _SavedRows(connection), data_root=data_root, pii_patterns=pii_patterns
        ).build(run_id)
        from prometheus.passive_observations import analyze_saved_run

        passive = analyze_saved_run(database_path, run_id, data_root=data_root)
        from prometheus.config import load_app_config
        from prometheus.model_coverage import build_model_coverage

        model_coverage = build_model_coverage(
            database_path, run_id, data_root=Path(data_root), app_config=load_app_config()
        )
        gaps = [f"{gap.category}: {gap.detail}" for gap in dossier.processing_gaps]
        findings = []
        finding_ids = set()
        for record in connection.execute(
            "SELECT * FROM findings WHERE run_id=? ORDER BY created_at, finding_id", (run_id,)
        ):
            try:
                finding = FindingRecord.model_validate_json(record["record_json"])
                if record["scope_hash"] != snapshot.scope_hash:
                    raise ValueError("Finding ledger scope mismatch")
                if (finding.finding_id, finding.run_id, finding.scope_hash, finding.program_id, finding.status) != (
                    record["finding_id"],
                    run_id,
                    snapshot.scope_hash,
                    snapshot.program.program_id,
                    record["status"],
                ):
                    raise ValueError("Finding provenance mismatch")
                target = f"{finding.asset.scheme or 'https'}://{finding.asset.host}"
                if finding.asset.port:
                    target += f":{finding.asset.port}"
                target += finding.asset.path
                snapshot.check_url(target)
                evidence = []
                for evidence_id in finding.evidence_ids:
                    item = connection.execute(
                        "SELECT * FROM evidence WHERE evidence_id=? AND run_id=? AND scope_hash=?",
                        (evidence_id, run_id, snapshot.scope_hash),
                    ).fetchone()
                    if item is None:
                        raise ValueError("Missing finding evidence")
                    evidence.append(
                        {
                            "id": evidence_id,
                            "kind": item["kind"],
                            "state": item["epistemic_state"],
                            "reference": item["source_reference"],
                            "excerpt": item["excerpt"]
                            if item["redaction_status"] in {"redacted", "not_required"}
                            else "Restricted excerpt omitted",
                        }
                    )
                findings.append(
                    {
                        "id": finding.finding_id,
                        "title": finding.title,
                        "status": finding.status,
                        "class": finding.vulnerability_type,
                        "url": safe_url(target),
                        "method": finding.asset.method or "UNKNOWN",
                        "summary": finding.summary,
                        "impact": finding.impact_summary,
                        "severity": finding.severity_suggestion,
                        "severity_rationale": finding.severity_rationale,
                        "remediation": finding.remediation,
                        "missing": finding.missing_evidence,
                        "evidence": evidence,
                        "history": [item.model_dump(mode="json") for item in finding.test_history],
                        "claims": [item.model_dump(mode="json") for item in finding.claims],
                    }
                )
                finding_ids.add(finding.finding_id)
            except ValueError:
                gaps.append("A saved finding could not be validated and was omitted.")
        reports = []
        downloads = []
        for record in connection.execute(
            "SELECT * FROM reports WHERE run_id=? ORDER BY created_at, report_id", (run_id,)
        ):
            try:
                document = ReportDocument.model_validate_json(record["report_json"])
                if record["scope_hash"] != snapshot.scope_hash:
                    raise ValueError("Report ledger scope mismatch")
                if (
                    (document.report_id, document.run_id, document.scope_hash, document.program_id, document.finding_id)
                    != (
                        record["report_id"],
                        run_id,
                        snapshot.scope_hash,
                        snapshot.program.program_id,
                        record["finding_id"],
                    )
                    or document.finding_id not in finding_ids
                    or document.content_hash != record["content_hash"]
                ):
                    raise ValueError("Report provenance mismatch")
                document = document.model_copy(
                    update={
                        "evidence": tuple(
                            item.model_copy(update={"excerpt": None})
                            if item.redaction_status == "restricted_unredacted"
                            else item
                            for item in document.evidence
                        )
                    }
                )
                name = "report-" + hashlib.sha256(document.report_id.encode()).hexdigest()[:20]
                report = _clean(document.model_dump(mode="json", exclude={"inputs"}), pii_patterns)
                report.update(
                    {"ledger_status": record["status"], "markdown_file": name + ".md", "json_file": name + ".json"}
                )
                reports.append(report)
                markdown = (
                    f"> Saved local report snapshot; ledger state: {record['status']}. Not a new sign-off or submission.\n\n"
                    + render_markdown(document)
                )
                downloads.append((name + ".md", safe_text(markdown, 2000000, pii_patterns)))
                downloads.append((name + ".json", _json(report)))
            except ValueError:
                gaps.append("A saved report could not be validated and was omitted.")
        endpoints = [
            {
                "id": ep.endpoint_id,
                "url": safe_url(ep.url),
                "host": ep.host,
                "path": urlsplit(safe_url(ep.url)).path or "/",
                "method": ep.method,
                "parameters": ep.parameters,
                "statuses": ep.statuses,
                "sources": ep.observation_ids,
                "tags": ep.interest_tags,
            }
            for ep in dossier.endpoints
        ]
        checks = []
        for record in connection.execute(
            "SELECT * FROM workflow_actions WHERE run_id=? AND scope_hash=? ORDER BY created_at, action_id",
            (run_id, snapshot.scope_hash),
        ):
            try:
                preview = ActionPreview.model_validate_json(record["preview_json"])
                if (preview.action_id, preview.run_id, preview.scope_hash, preview.action_hash) != (
                    record["action_id"],
                    run_id,
                    snapshot.scope_hash,
                    record["action_hash"],
                ):
                    raise ValueError("Validation action provenance mismatch")
                snapshot.check_url(preview.normalized_url)
                checks.append(
                    {
                        "id": preview.action_id,
                        "validator": preview.validator_id,
                        "method": preview.method,
                        "url": safe_url(preview.normalized_url),
                        "status": record["status"],
                    }
                )
            except ValueError:
                gaps.append("An invalid validation action was omitted.")
        analyses = []
        for record in connection.execute(
            "SELECT analysis_id, source_artifact_id, skill_id, status, model_name, result_json FROM analysis_results WHERE run_id=? AND scope_hash=? ORDER BY created_at, analysis_id",
            (run_id, snapshot.scope_hash),
        ):
            try:
                output = json.loads(record["result_json"]).get("output", {})
                analyses.append(
                    {
                        "id": record["analysis_id"],
                        "artifact": record["source_artifact_id"],
                        "skill": record["skill_id"],
                        "status": record["status"],
                        "model": record["model_name"],
                        "outcome": output.get("outcome", "unavailable"),
                        "title": output.get("title", ""),
                        "summary": output.get("summary", ""),
                        "display_title": analysis_label(
                            record["skill_id"],
                            record["status"],
                            output.get("summary") or output.get("title") or "No reason recorded",
                        ),
                    }
                )
            except (ValueError, AttributeError):
                gaps.append("An invalid analysis result was omitted.")
        payload = _clean(
            {
                "version": 1,
                "generated_at": datetime.now(UTC).isoformat(),
                "run": {
                    "id": run_id,
                    "program": snapshot.program.program_name,
                    "program_id": snapshot.program.program_id,
                    "scope_hash": snapshot.scope_hash,
                    "status": row["status"],
                    "started_at": row["started_at"],
                    "finished_at": row["finished_at"],
                    "stop_reason": row["stop_reason"],
                    "hosts": snapshot.program.scope.in_scope_hosts,
                },
                "overview": asdict(overview),
                "passive": passive.to_dict(),
                "model_coverage": model_coverage,
                "background_job": background_status or {},
                "scope_details": {
                    "Operator": snapshot.program.reviewed_by,
                    "Permission source": snapshot.program.authorization_reference,
                    "Imported or reviewed terms": snapshot.program.activity.rules_of_engagement,
                    "Scope hash": snapshot.scope_hash,
                    "Execution policy hash": snapshot.policy_hash,
                    "Allowed paths": ", ".join(snapshot.program.scope.path_allowlist)
                    or "All paths on the scoped hosts",
                    "Excluded paths": ", ".join(snapshot.program.scope.excluded_paths) or "None recorded",
                    "Excluded hosts": ", ".join(snapshot.program.scope.excluded_hosts) or "None recorded",
                    "Permitted activity": ", ".join(snapshot.program.activity.permitted_classes),
                    "Permission source hash": snapshot.program.rules_source.sha256
                    if snapshot.program.rules_source
                    else "No attached source bytes",
                    "Permission source captured at": snapshot.program.rules_source.captured_at
                    if snapshot.program.rules_source
                    else "No attached source capture",
                    "Permission source version": snapshot.program.rules_source.version
                    if snapshot.program.rules_source
                    else "Not recorded",
                    "Request allowance": str(snapshot.program.limits.maximum_requests),
                    "Requests per second": str(snapshot.program.limits.requests_per_second),
                    "Collection depth": str(snapshot.program.limits.maximum_crawl_depth),
                    "Allowed schemes and ports": ", ".join(snapshot.program.scope.permitted_schemes)
                    + " / "
                    + ", ".join(map(str, snapshot.program.scope.permitted_ports)),
                },
                "endpoints": endpoints,
                "findings": findings,
                "reports": reports,
                "analysis": analyses,
                "checks": checks,
                "intelligence": [
                    asdict(card) for card in interpret_surfaces(dossier, maximum=50, pii_patterns=pii_patterns)
                ],
                "gaps": gaps,
                "assessment_file": "assessment.md",
            },
            pii_patterns,
        )
    return _publish_payload(payload, downloads, output_root, run_id)


def _publish_payload(
    payload: dict, downloads: list[tuple[str, str]], output_root: str | Path | None, canonical_run_id: str
) -> Path:
    # Display redaction must never merge the directories of two different runs.
    payload["storage_key"] = hashlib.sha256(canonical_run_id.encode()).hexdigest()[:20]
    root = Path(output_root) if output_root is not None else default_results_root()
    if root.is_symlink():
        raise ValueError("Results root must not be a symbolic link")
    root.mkdir(parents=True, exist_ok=True)
    directory = root / ("run-" + payload["storage_key"])
    if directory.is_symlink():
        raise ValueError("Run results must not be a symbolic link")
    directory.mkdir(exist_ok=True)
    with local_lock(root / ".catalog.lock"):
        for name, content in downloads:
            _atomic(directory / name, content)
        _atomic(directory / "assessment.json", _json(payload))
        if "passive" in payload:
            _atomic(directory / "passive-observations.json", _json(payload["passive"]))
        _atomic(directory / "assessment.md", _assessment_markdown(payload))
        assets = files("prometheus").joinpath("web_assets")
        page = assets.joinpath("workspace.html").read_text(encoding="utf-8")
        page = page.replace("/*__STYLE__*/", assets.joinpath("workspace.css").read_text(encoding="utf-8"))
        page = page.replace("/*__SCRIPT__*/", assets.joinpath("workspace.js").read_text(encoding="utf-8"))
        page = page.replace("__RUN_DATA__", _json(payload))
        _atomic(directory / "index.html", page)
        _atomic(
            directory / "manifest.json",
            _json(
                {"run": payload["run"], "storage_key": payload["storage_key"], "generated_at": payload["generated_at"]}
            ),
        )
        _write_index(root)
    return directory / "index.html"


def analysis_label(skill: str, status: str, reason: str) -> str:
    label = {
        "xss": "XSS",
        "sqli": "SQLi",
        "csrf": "CSRF",
        "ssrf": "SSRF",
        "api-inventory": "API inventory",
        "nosql": "NoSQL injection",
    }.get(skill, skill.replace("-", " ").replace("_", " ").title())
    state = {"no_candidate": "No candidate", "candidate": "Candidate", "skipped": "Skipped"}.get(
        status, status.replace("_", " ").capitalize()
    )
    return f"{label}: {state} - {reason}"


def _assessment_markdown(data: dict) -> str:
    run = data["run"]
    lines = [
        f"# Prometheus assessment: {_md(run['program'])}",
        "",
        f"Run: {run['id']}",
        f"Status: {run['status']}",
        f"Generated: {data['generated_at']}",
        "",
        "Collection and model analysis are not vulnerability verdicts.",
        "",
        "## Recorded totals",
        "",
    ]
    for key in (
        "requests",
        "pages_fetched",
        "artifacts_saved",
        "endpoints_discovered",
        "analyzed_artifacts",
        "analysis_candidates",
        "verified_findings",
    ):
        lines.append(f"- {key}: {data['overview'][key]}")
    lines.extend(["", "## Scope and permission source", ""])
    lines.extend(f"- {_md(str(key))}: {_md(str(value))}" for key, value in data.get("scope_details", {}).items())
    lines.extend(["", "## Surface understanding", ""])
    for card in data["intelligence"]:
        lines.extend([f"### {_md(card['method'])} {_md(card['url'])}", *[f"- {_md(fact)}" for fact in card["facts"]]])
        for question in card["questions"]:
            lines.append(
                f"- {_md(question['topic'])}: {_md(question['question'])} Needed: {_md(question['missing_evidence'])}"
            )
    lines.extend(["", "## Deterministic passive observations (unverified)", ""])
    for observation in data.get("passive", {}).get("observations", []):
        lines.extend(
            [
                f"- {_md(observation['rule_id'])}: {_md(observation['title'])} ({observation['severity_hint']} hint)",
                f"  - {_md(observation['reason'])}",
                f"  - Artifact: {_md(observation['artifact_id'])}; SHA-256: {observation['artifact_hash']}; location: {_md(observation['location'])}; bytes: {observation['start_byte']}:{observation['end_byte']}",
            ]
        )
    lines.extend(["", "## Model analysis", ""])
    for analysis in data["analysis"]:
        label = analysis.get("display_title") or analysis_label(
            analysis["skill"], analysis["status"], analysis["summary"] or analysis["title"]
        )
        lines.extend(
            [
                f"- {_md(label)}",
                f"  - Outcome: {_md(analysis['outcome'])}; artifact: {_md(analysis['artifact'])}; analysis: {_md(analysis['id'])}",
            ]
        )
    lines.extend(["", "## Findings", ""])
    for finding in data["findings"]:
        lines.extend(
            [
                f"### {_md(finding['title'])}",
                f"Status: {finding['status']}",
                _md(finding["summary"]),
                f"Evidence: {', '.join(item['id'] for item in finding['evidence'])}",
            ]
        )
    if not data["findings"]:
        lines.append("No finding records. Untested areas remain unresolved.")
    lines.extend(["", "## Reports", ""])
    lines.extend(
        f"- {_md(report['title'])}: {report['ledger_status']} ({report['markdown_file']})" for report in data["reports"]
    )
    lines.extend(["", "## Processing gaps", *[f"- {_md(gap)}" for gap in data["gaps"]], ""])
    return "\n".join(lines)


def _write_index(root: Path) -> None:
    entries = []
    for manifest in root.glob("run-*/manifest.json"):
        if manifest.is_symlink() or manifest.parent.is_symlink():
            continue
        try:
            if manifest.stat().st_size > 65536:
                continue
            data = json.loads(manifest.read_text(encoding="utf-8"))
            run = data["run"]
            storage_key = data.get("storage_key") or hashlib.sha256(run["id"].encode()).hexdigest()[:20]
            if (
                not isinstance(storage_key, str)
                or len(storage_key) != 20
                or any(c not in "0123456789abcdef" for c in storage_key)
                or manifest.parent.name != "run-" + storage_key
            ):
                continue
            entries.append(
                (
                    run["started_at"],
                    f'<tr><td><a href="{manifest.parent.name}/index.html">{html.escape(run["program"])}</a></td><td>{html.escape(run["started_at"])}</td><td>{html.escape(run["status"])}</td><td>{html.escape(run["id"])}</td></tr>',
                )
            )
        except (OSError, ValueError, KeyError, TypeError):
            continue
    body = "".join(item[1] for item in sorted(entries, reverse=True))
    _atomic(
        root / "index.html",
        '<!doctype html><html lang="en"><meta charset="utf-8"><meta name="viewport" content="width=device-width,initial-scale=1"><meta http-equiv="Content-Security-Policy" content="default-src \'none\'; style-src \'unsafe-inline\'; base-uri \'none\'; form-action \'none\'"><title>Prometheus Results</title><style>body{background:#101012;color:#f6f5f8;font:16px system-ui;padding:4vw}a{color:#ffb37a}table{width:100%;border-collapse:collapse}td,th{text-align:left;padding:16px;border-bottom:1px solid #3e3c47}h1{color:#ffb37a}</style><h1>Prometheus Results</h1><p>Saved local assessments. Open a run for its evidence, analysis and reports.</p><table><thead><tr><th>Program</th><th>Started</th><th>Run state</th><th>Run ID</th></tr></thead><tbody>'
        + body
        + "</tbody></table></html>",
    )


def publish_cli_workspace(
    database_path: str | Path,
    run_id: str | None = None,
    *,
    data_root: str | Path = "recon_data",
    output_root: str | Path | None = None,
) -> Path | None:
    """Keep export failure visible without replacing a run's outcome or exception."""
    from prometheus import cli

    try:
        path = export_workspace(
            database_path,
            run_id,
            data_root=data_root,
            output_root=output_root,
            pii_patterns=cli.load_app_config().redaction.pii_patterns,
        )
        cli.console.print(f"Results webpage: {path}", markup=False)
        payload = json.loads((path.parent / "assessment.json").read_text(encoding="utf-8"))
        if "passive" in payload:
            cli.console.print(
                f"Passive observations: {len(payload['passive']['observations'])} unverified; {len(payload['passive']['gaps'])} evidence gaps."
            )
        return path
    except (OSError, ValueError, sqlite3.Error, KeyError, TypeError, AttributeError):
        cli.console.print(
            "Results webpage could not be saved. Check the results directory permissions and saved evidence; retry with prometheus results."
        )
        return None


def _run_versions(path: Path) -> dict[str, tuple]:
    """Observe run changes without creating a database or depending on file mtimes."""
    if not path.is_file():
        return {}
    try:
        with closing(sqlite3.connect(path.resolve().as_uri() + "?mode=ro", uri=True)) as connection:
            rows = connection.execute("""SELECT r.run_id, r.status, r.finished_at, r.stop_reason,
                (SELECT COUNT(*) FROM requests WHERE run_id=r.run_id),
                (SELECT COUNT(*) FROM artifacts WHERE run_id=r.run_id),
                (SELECT COUNT(*) FROM endpoints WHERE run_id=r.run_id),
                (SELECT COUNT(*) FROM analysis_results WHERE run_id=r.run_id),
                (SELECT COUNT(*) FROM evidence WHERE run_id=r.run_id),
                (SELECT COUNT(*) FROM findings WHERE run_id=r.run_id),
                (SELECT MAX(updated_at) FROM findings WHERE run_id=r.run_id),
                (SELECT COUNT(*) FROM reports WHERE run_id=r.run_id),
                (SELECT MAX(updated_at) FROM reports WHERE run_id=r.run_id),
                (SELECT COUNT(*) FROM workflow_actions WHERE run_id=r.run_id),
                (SELECT MAX(updated_at) FROM workflow_actions WHERE run_id=r.run_id),
                (SELECT COUNT(*) FROM crawl_events WHERE run_id=r.run_id)
                FROM runs AS r""").fetchall()
            return {row[0]: tuple(row[1:]) for row in rows}
    except (OSError, sqlite3.Error):
        return {}


def install_auto_workspaces(app) -> None:
    """Refresh changed runs when CLI operations finish, stop or raise an error.

    Wrap registered assessment commands, not the lower-level inference or request
    functions: a batch produces a final workspace rather than exporting every chunk.
    Read-only/help/evaluation commands do not generate incidental assessment pages.
    """
    from functools import wraps
    from inspect import signature
    from typing import get_type_hints

    def wrap(callback):
        parameters = signature(callback)

        @wraps(callback)
        def wrapped(*args, **kwargs):
            bound = parameters.bind_partial(*args, **kwargs).arguments
            path = bound.get("database_path", "state/prometheus.sqlite3")
            if not isinstance(path, (str, Path)):
                path = "state/prometheus.sqlite3"
            path = Path(path).resolve()
            before = _run_versions(path)
            try:
                return callback(*args, **kwargs)
            finally:
                after = _run_versions(path)
                raw = bound.get("data_root", "recon_data")
                if not isinstance(raw, (str, Path)):
                    raw = "recon_data"
                for run_id, version in after.items():
                    if before.get(run_id) != version:
                        publish_cli_workspace(path, run_id, data_root=raw)

        # Typer resolves annotation names in the wrapper's namespace. Preserve
        # evaluated original types, including sibling-module contracts.
        wrapped.__annotations__ = get_type_hints(callback)
        return wrapped

    def visit(group, enabled=False):
        for command in group.registered_commands:
            if enabled and command.callback is not None:
                command.callback = wrap(command.callback)
        for registered in group.registered_groups:
            visit(
                registered.typer_instance,
                enabled
                or registered.name
                in {"recon", "assessment", "analysis", "finding", "action", "report", "engagement", "caido"},
            )

    visit(app)
    for command in app.registered_commands:
        if command.name == "analyze" and command.callback is not None:
            command.callback = wrap(command.callback)
