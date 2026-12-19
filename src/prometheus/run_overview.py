# SPDX-License-Identifier: AGPL-3.0-only
"""Read-only, operator-facing summary of a saved assessment run."""

from __future__ import annotations

import json
import sqlite3
from contextlib import closing
from dataclasses import dataclass
from pathlib import Path
from urllib.parse import urlsplit


@dataclass(frozen=True, slots=True)
class RunOverview:
    run_id: str
    status: str
    target_host: str
    allowed_paths: tuple[str, ...]
    requests: int
    pages_fetched: int
    endpoints_discovered: int
    same_host_paths: tuple[str, ...]
    paths_skipped: int
    analysis_records: int
    analysis_candidates: int
    candidate_findings: int
    verified_findings: int
    active_validations: int
    model_attempts: int
    model_timed_out: bool
    model_invalid_output: bool
    model_unavailable: bool
    artifact_ids: tuple[str, ...]
    sql_assessments: tuple[str, ...] = ()
    low_impact_validations: int = 0
    artifacts_saved: int = 0
    findings_needing_review: int = 0
    analyzed_artifacts: int = 0
    insufficient_evidence_results: int = 0


def load_run_overview(database_path: Path, run_id: str | None = None) -> RunOverview:
    """Read metadata only; never load raw artifacts, prompts, or response bodies."""
    if not database_path.is_file():
        raise ValueError("No saved assessment database was found")
    uri = database_path.resolve().as_uri() + "?mode=ro"
    with closing(sqlite3.connect(uri, uri=True)) as connection:
        connection.row_factory = sqlite3.Row
        if run_id is None:
            run = connection.execute(
                "SELECT run_id, status, snapshot_json FROM runs ORDER BY started_at DESC, rowid DESC LIMIT 1"
            ).fetchone()
        else:
            run = connection.execute(
                "SELECT run_id, status, snapshot_json FROM runs WHERE run_id=?", (run_id,)
            ).fetchone()
        if run is None:
            raise ValueError("No saved assessment run was found")
        selected = str(run["run_id"])
        program = json.loads(run["snapshot_json"])["program"]
        hosts = program["scope"]["in_scope_hosts"]
        paths = tuple(program["scope"]["path_allowlist"])

        def count(query: str) -> int:
            return int(connection.execute(query, (selected,)).fetchone()[0])

        artifacts = tuple(
            row[0]
            for row in connection.execute(
                "SELECT artifact_id FROM artifacts WHERE run_id=? ORDER BY retrieved_at, artifact_id", (selected,)
            )
        )
        calls = connection.execute("SELECT status, error FROM llm_calls WHERE run_id=?", (selected,)).fetchall()
        errors = [str(row["error"] or "") for row in calls]
        same_host_paths = tuple(
            sorted(
                {
                    urlsplit(str(row[0])).path or "/"
                    for row in connection.execute("SELECT url FROM endpoints WHERE run_id=?", (selected,))
                    if urlsplit(str(row[0])).hostname == (str(hosts[0]) if hosts else None)
                }
            )
        )
        return RunOverview(
            run_id=selected,
            status=str(run["status"]),
            target_host=str(hosts[0]) if hosts else "unknown",
            allowed_paths=paths,
            requests=count("SELECT COUNT(*) FROM requests WHERE run_id=?"),
            # Imports, derived context and cache reuse are stored evidence,
            # not new target fetches. The crawl journal records actual fetches.
            pages_fetched=count("SELECT COUNT(*) FROM crawl_events WHERE run_id=? AND status='fetched'"),
            artifacts_saved=len(artifacts),
            endpoints_discovered=count("SELECT COUNT(*) FROM endpoints WHERE run_id=?"),
            same_host_paths=same_host_paths,
            paths_skipped=count("SELECT COUNT(*) FROM crawl_events WHERE run_id=? AND status='skipped'"),
            analysis_records=count(
                "SELECT COUNT(*) FROM analysis_results WHERE run_id=? AND status IN ('candidate','no_candidate')"
            ),
            analyzed_artifacts=count(
                "SELECT COUNT(DISTINCT source_artifact_id) FROM analysis_results "
                "WHERE run_id=? AND status IN ('candidate','no_candidate')"
            ),
            insufficient_evidence_results=count(
                "SELECT COUNT(*) FROM analysis_results WHERE run_id=? AND status='no_candidate' AND "
                "CASE WHEN json_valid(result_json) THEN json_extract(result_json,'$.output.outcome') END "
                "= 'INSUFFICIENT_EVIDENCE'"
            ),
            analysis_candidates=count("SELECT COUNT(*) FROM analysis_results WHERE run_id=? AND status='candidate'"),
            candidate_findings=count("SELECT COUNT(*) FROM findings WHERE run_id=?"),
            verified_findings=count("SELECT COUNT(*) FROM findings WHERE run_id=? AND status='verified'"),
            findings_needing_review=count(
                "SELECT COUNT(*) FROM findings WHERE run_id=? "
                "AND status NOT IN ('verified', 'rejected', 'not_reproduced')"
            ),
            active_validations=count(
                "SELECT COUNT(*) FROM requests AS q "
                "JOIN policy_decisions AS p ON p.decision_id=q.policy_decision_id "
                "WHERE q.run_id=? AND q.scope_decision='allowed' "
                "AND p.activity_class='active_validation'"
            ),
            low_impact_validations=count(
                "SELECT COUNT(*) FROM requests AS q "
                "JOIN policy_decisions AS p ON p.decision_id=q.policy_decision_id "
                "WHERE q.run_id=? AND q.scope_decision='allowed' "
                "AND p.activity_class='low_impact_validation'"
            ),
            model_attempts=len(calls),
            model_timed_out=any("ReadTimeout" in error or "timed out" in error for error in errors),
            model_invalid_output=any(row["status"] == "invalid_output" for row in calls),
            model_unavailable=any("ConnectError" in error for error in errors),
            artifact_ids=artifacts,
            sql_assessments=tuple(
                str(r[0])
                for r in connection.execute(
                    "SELECT reason FROM planner_steps WHERE run_id=? AND status='completed' "
                    "AND json_extract(plan_json,'$.tool_name')='sql_syntax_probe_v1' ORDER BY created_at",
                    (selected,),
                )
            ),
        )
