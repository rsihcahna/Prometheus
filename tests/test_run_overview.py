# SPDX-License-Identifier: AGPL-3.0-only
"""Operator-facing summaries are grounded in local run records."""

from dataclasses import replace
from pathlib import Path

import pytest
from typer.testing import CliRunner

from prometheus.cli import app
from prometheus.config import load_program_config
from prometheus.database import Database
from prometheus.run_overview import load_run_overview
from prometheus.scope import create_run_snapshot


def test_results_defaults_to_latest_without_ids_or_network(tmp_path: Path) -> None:
    path = tmp_path / "runs.sqlite3"
    with Database(path) as database:
        snapshot = create_run_snapshot(load_program_config("config/programs/example-program.yaml"))
        database.create_run(snapshot)

    result = CliRunner().invoke(app, ["results", "--details", "--database", str(path)])
    assert result.exit_code == 0, result.output
    assert "0 pages fetched" in result.output
    assert "No model analysis" in result.output
    assert "No active validation" in result.output
    assert "Assessment inconclusive" in result.output
    assert "Vulnerability presence is undetermined" in " ".join(result.output.split())
    assert "No verified vulnerability was found" not in result.output


@pytest.mark.parametrize("analysis_records,verified_findings", [(0, 0), (1, 0), (1, 1)])
def test_results_distinguish_failed_analysis_from_limited_assessment(
    tmp_path: Path,
    monkeypatch,
    analysis_records: int,
    verified_findings: int,
) -> None:
    from prometheus import cli

    path = tmp_path / "runs.sqlite3"
    with Database(path) as database:
        snapshot = create_run_snapshot(load_program_config("config/programs/example-program.yaml"))
        database.create_run(snapshot)
    overview = replace(
        load_run_overview(path),
        status="completed",
        pages_fetched=1,
        allowed_paths=("/login.jsp",),
        endpoints_discovered=33,
        paths_skipped=31,
        model_attempts=4,
        model_invalid_output=True,
        analysis_records=analysis_records,
        verified_findings=verified_findings,
        artifact_ids=("synthetic-artifact",),
    )
    monkeypatch.setattr(cli, "load_run_overview", lambda *_args: overview)
    result = CliRunner().invoke(app, ["results", "--details", "--database", str(path)])
    output = " ".join(result.output.split())
    assert result.exit_code == 0, result.output
    assert "Path scope: /login.jsp" in output
    assert "Crawl completion describes collection only" in output
    assert "No verified vulnerability was found" not in output
    if not analysis_records:
        assert "Assessment inconclusive: model analysis did not complete" in output
        assert "Vulnerability presence is undetermined" in output
        assert "model responses failed local validation" in output
        assert "fallback returned" not in output
    elif not verified_findings:
        assert "Verification: 0 confirmed findings" in output
        assert "Limited assessment; untested paths and vulnerability classes remain unresolved" in output
    else:
        assert "1 verified vulnerabilities" in output


@pytest.mark.parametrize(
    ("active", "low_impact", "expected"),
    [(2, 0, "2 active validation requests."), (0, 3, "3 low-impact validation requests")],
)
def test_results_report_low_impact_validation_separately(
    tmp_path: Path, monkeypatch, active: int, low_impact: int, expected: str
) -> None:
    from prometheus import cli

    path = tmp_path / "runs.sqlite3"
    with Database(path) as database:
        snapshot = create_run_snapshot(load_program_config("config/programs/example-program.yaml"))
        database.create_run(snapshot)
    overview = replace(
        load_run_overview(path),
        status="completed",
        pages_fetched=1,
        analysis_records=1,
        active_validations=active,
        low_impact_validations=low_impact,
    )
    monkeypatch.setattr(cli, "load_run_overview", lambda *_args: overview)
    result = CliRunner().invoke(app, ["results", "--details", "--database", str(path)])
    output = " ".join(result.output.split())
    assert result.exit_code == 0, result.output
    assert expected in output
    assert "No active validation was run." not in output


def test_results_say_no_validation_only_when_neither_class_ran(tmp_path: Path, monkeypatch) -> None:
    from prometheus import cli

    path = tmp_path / "runs.sqlite3"
    with Database(path) as database:
        snapshot = create_run_snapshot(load_program_config("config/programs/example-program.yaml"))
        database.create_run(snapshot)
    overview = replace(load_run_overview(path), status="completed", pages_fetched=1, analysis_records=1)
    monkeypatch.setattr(cli, "load_run_overview", lambda *_args: overview)
    result = CliRunner().invoke(app, ["results", "--details", "--database", str(path)])
    assert "No active validation was run." in " ".join(result.output.split())


def test_analyze_shortcut_reports_missing_saved_page_without_ids(tmp_path: Path) -> None:
    path = tmp_path / "runs.sqlite3"
    with Database(path) as database:
        snapshot = create_run_snapshot(load_program_config("config/programs/example-program.yaml"))
        database.create_run(snapshot)

    result = CliRunner().invoke(app, ["analyze", "--foreground", "--database", str(path)])
    assert result.exit_code == 2
    assert "No saved page" in result.output
    assert "run-id" not in result.output


def test_analyze_advances_past_reused_artifacts_and_limits_only_new_work(tmp_path, monkeypatch):
    from prometheus import cli
    from prometheus.analysis import AnalysisExecution

    path = tmp_path / "resume.sqlite3"
    with Database(path) as database:
        database.create_run(create_run_snapshot(load_program_config("config/programs/example-program.yaml")))
    base = load_run_overview(path)
    ids = tuple(f"fixture-{i}" for i in range(6))
    finished = set(ids[:3])
    visited = []

    def overview(*_args):
        return replace(base, artifact_ids=ids, artifacts_saved=len(ids))

    def analyze_one(**kwargs):
        artifact = kwargs["artifact_id"]
        visited.append(artifact)
        assert kwargs["reuse_completed"] is True
        if artifact in finished:
            return AnalysisExecution("reused", (), 1, 1)
        finished.add(artifact)
        return AnalysisExecution("analyzed", (), 1, 1)

    monkeypatch.setattr(cli, "load_run_overview", overview)
    monkeypatch.setattr(cli, "analysis_run", analyze_one)
    runner = CliRunner()
    first = runner.invoke(cli.app, ["analyze", "--foreground", "--database", str(path), "--max-artifacts", "2"])
    assert first.exit_code == 0, first.output
    assert visited == list(ids[:5])
    assert "3 reused" in first.output
    visited.clear()
    second = runner.invoke(cli.app, ["analyze", "--foreground", "--database", str(path), "--max-artifacts", "2"])
    assert second.exit_code == 0, second.output
    assert visited == list(ids)
    assert finished == set(ids)


def test_analyze_default_processes_more_than_three_saved_artifacts(tmp_path, monkeypatch):
    from prometheus import cli
    from prometheus.analysis import AnalysisExecution

    path = tmp_path / "batch.sqlite3"
    with Database(path) as database:
        database.create_run(create_run_snapshot(load_program_config("config/programs/example-program.yaml")))
    overview = replace(load_run_overview(path), artifact_ids=tuple(f"fixture-{i}" for i in range(22)))
    visited = []
    monkeypatch.setattr(cli, "load_run_overview", lambda *_args: overview)

    def analyze_one(**kwargs):
        visited.append(kwargs["artifact_id"])
        return AnalysisExecution("analyzed", (), 1, 1)

    monkeypatch.setattr(cli, "analysis_run", analyze_one)
    result = CliRunner().invoke(cli.app, ["analyze", "--foreground", "--database", str(path)])
    assert result.exit_code == 0, result.output
    assert len(visited) == 22


def test_analysis_record_duplicates_do_not_inflate_unique_artifact_coverage(tmp_path):
    import json

    path = tmp_path / "coverage.sqlite3"
    with Database(path) as database:
        snapshot = create_run_snapshot(load_program_config("config/programs/example-program.yaml"))
        run = database.create_run(snapshot)
        for index in range(4):
            artifact, _ = database.save_artifact(
                run_id=run,
                scope_hash=snapshot.scope_hash,
                request_id=None,
                content_hash=f"{index:064x}",
                storage_path=f"fixture-{index}.raw",
                media_type="text/html",
                size_bytes=10,
                source_url=f"https://app.example.test/page-{index}",
                normalized_url=f"https://app.example.test/page-{index}",
                parent_artifact_id=None,
                discovery_method="test_fixture",
                depth=0,
            )
            for repeat in range(2):
                with database.transaction() as connection:
                    connection.execute(
                        "INSERT INTO analysis_results(analysis_id,run_id,scope_hash,source_artifact_id,prompt_version,"
                        "status,result_json,source_chunk_ids_json,indicator_signals_json,created_at) "
                        "VALUES(?,?,?,?,?,?,?,?,?,?)",
                        (
                            f"{index}-{repeat}",
                            run,
                            snapshot.scope_hash,
                            artifact,
                            "fixture",
                            "skipped" if index == 3 else "no_candidate",
                            json.dumps({"output": {"outcome": "INSUFFICIENT_EVIDENCE"}}),
                            "[]",
                            "[]",
                            "2026-12-16",
                        ),
                    )
    overview = load_run_overview(path, run)
    assert overview.analysis_records == 6
    assert overview.analyzed_artifacts == 3
    assert overview.insufficient_evidence_results == 6
    result = CliRunner().invoke(app, ["results", "--details", "--database", str(path)])
    assert result.exit_code == 0, result.output
    assert "Artifacts with model results: 3 of 4" in result.output
    assert "6 analysis outcomes need more evidence" in result.output


def test_imported_artifacts_are_not_counted_as_fetched_pages(tmp_path: Path) -> None:
    path = tmp_path / "runs.sqlite3"
    with Database(path) as database:
        snapshot = create_run_snapshot(load_program_config("config/programs/example-program.yaml"))
        run = database.create_run(snapshot)
        database.save_artifact(
            run_id=run,
            scope_hash=snapshot.scope_hash,
            request_id=None,
            content_hash="a" * 64,
            storage_path="synthetic-import.har",
            media_type="application/har+json",
            size_bytes=12,
            source_url="caido://import/fixture",
            normalized_url="caido://import/fixture",
            parent_artifact_id=None,
            discovery_method="caido_har_import",
            depth=0,
        )
    overview = load_run_overview(path, run)
    assert overview.pages_fetched == 0
    assert overview.artifacts_saved == 1
    result = CliRunner().invoke(app, ["results", "--details", "--database", str(path), "--run", run])
    assert result.exit_code == 0
    assert "0 pages fetched" in result.output and "1 artifacts stored" in result.output


def test_actual_fetch_events_and_review_candidates_are_counted_separately(tmp_path: Path) -> None:
    path = tmp_path / "runs.sqlite3"
    with Database(path) as database:
        snapshot = create_run_snapshot(load_program_config("config/programs/example-program.yaml"))
        run = database.create_run(snapshot)
        for i, status in enumerate(
            ("candidate", "needs_review", "test_attempted", "verified", "rejected", "not_reproduced")
        ):
            with database.transaction() as connection:
                connection.execute(
                    "INSERT INTO findings(finding_id,run_id,scope_hash,status,title,record_json,created_at,updated_at) "
                    "VALUES(?,?,?,?,?,?,?,?)",
                    (
                        str(i),
                        run,
                        snapshot.scope_hash,
                        status,
                        "Synthetic metadata fixture",
                        "{}",
                        "2026-12-11",
                        "2026-12-11",
                    ),
                )
        for status in ("fetched", "fetched", "cache_hit", "skipped"):
            database.record_crawl_event(run, snapshot.scope_hash, status, "https://app.example.test/")
    overview = load_run_overview(path, run)
    assert overview.pages_fetched == 2
    assert overview.candidate_findings == 6  # Historical field keeps total-record semantics.
    assert overview.verified_findings == 1
    assert overview.findings_needing_review == 3
    result = CliRunner().invoke(app, ["results", "--details", "--database", str(path), "--run", run])
    assert result.exit_code == 0
    assert "3 unverified candidate findings need review." in " ".join(result.output.split())
