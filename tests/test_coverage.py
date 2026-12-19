# SPDX-License-Identifier: AGPL-3.0-only
"""Coverage closure: discovered endpoints that never reached a verdict are gaps."""

from __future__ import annotations

import hashlib
import json
import uuid

import pytest
from typer.testing import CliRunner

from prometheus.cli import app
from prometheus.config import load_program_config
from prometheus.coverage import BLOCKED, NEVER_TESTED, load_coverage
from prometheus.database import Database
from prometheus.scope import create_run_snapshot

PROGRAM = "config/programs/example-program.yaml"


def _add_endpoint(db, run_id, scope_hash, url, parameters=("id",)):
    db.save_endpoint(
        run_id=run_id,
        scope_hash=scope_hash,
        source_artifact_id=None,
        source_url=url,
        url=url,
        path="/" + url.split("/", 3)[-1].split("?", 1)[0],
        method="GET",
        parameter_names=tuple(parameters),
        discovery_method="link",
        confidence="observed",
    )


def _add_analyzed_artifact(db, run_id, scope_hash, url):
    digest = hashlib.sha256(url.encode()).hexdigest()
    artifact_id, _created = db.save_artifact(
        run_id=run_id,
        scope_hash=scope_hash,
        request_id=None,
        content_hash=digest,
        storage_path=f"raw/{digest}",
        media_type="text/html",
        size_bytes=4,
        source_url=url,
        normalized_url=url,
        parent_artifact_id=None,
        discovery_method="link",
        depth=0,
    )
    db.save_analysis_result(
        analysis_id=str(uuid.uuid4()),
        run_id=run_id,
        scope_hash=scope_hash,
        source_artifact_id=artifact_id,
        model_role=None,
        model_name=None,
        prompt_version="test",
        prompt_hash=None,
        status="no_candidate",
        result_json=None,
        source_chunk_ids=(),
        indicator_signals=[],
        skill_id="xss",
    )
    return artifact_id


def _add_finding(db, run_id, scope_hash, host, path):
    record = {"asset": {"host": host, "path": path}}
    with db.transaction() as connection:
        connection.execute(
            "INSERT INTO findings(finding_id,run_id,scope_hash,status,title,record_json,created_at,updated_at) "
            "VALUES(?,?,?,?,?,?,?,?)",
            (
                str(uuid.uuid4()),
                run_id,
                scope_hash,
                "candidate",
                "Synthetic finding",
                json.dumps(record),
                "2026-12-16",
                "2026-12-16",
            ),
        )


@pytest.fixture
def seeded(tmp_path):
    path = tmp_path / "coverage.sqlite3"
    snapshot = create_run_snapshot(load_program_config(PROGRAM))
    db = Database(path)
    run_id = db.create_run(snapshot)
    scope_hash = snapshot.scope_hash

    _add_endpoint(db, run_id, scope_hash, "https://app.example.test/search?id=1")
    _add_endpoint(db, run_id, scope_hash, "https://app.example.test/profile")
    _add_endpoint(db, run_id, scope_hash, "https://app.example.test/legacy?id=9")
    _add_endpoint(db, run_id, scope_hash, "https://beta.example.test/login", parameters=())

    # Covered by analysis (query differs from the endpoint row; host+path joins).
    _add_analyzed_artifact(db, run_id, scope_hash, "https://app.example.test/search?id=2")
    # Covered by a finding asset, with no analysis row.
    _add_finding(db, run_id, scope_hash, "beta.example.test", "/login")
    # Blocked at crawl time.
    db.record_crawl_event(
        run_id,
        scope_hash,
        "failed",
        "https://app.example.test/legacy?id=9",
        normalized_url="https://app.example.test/legacy?id=9",
        reason="ConnectTimeout: timed out",
    )
    db.close()
    return path, run_id


def test_coverage_gaps_block_clean_closure(seeded) -> None:
    path, run_id = seeded
    report = load_coverage(path, run_id)
    assert report.complete is False
    assert report.endpoints_discovered == 4
    assert report.endpoints_covered == 2
    assert report.endpoints_blocked == 1
    assert report.endpoints_never_tested == 1
    states = {gap.url: gap.state for gap in report.gaps}
    assert states["https://app.example.test/legacy?id=9"] == BLOCKED
    assert states["https://app.example.test/profile"] == NEVER_TESTED
    blocked = next(gap for gap in report.gaps if gap.state == BLOCKED)
    assert "ConnectTimeout" in blocked.note
    assert report.hosts == ("app.example.test", "beta.example.test")
    assert report.skills_exercised == ("xss",)
    assert any("did not reach full coverage" in note for note in report.caveats())


def test_coverage_complete_when_every_endpoint_is_covered(tmp_path) -> None:
    path = tmp_path / "complete.sqlite3"
    snapshot = create_run_snapshot(load_program_config(PROGRAM))
    db = Database(path)
    run_id = db.create_run(snapshot)
    _add_endpoint(db, run_id, snapshot.scope_hash, "https://app.example.test/search?id=1")
    _add_analyzed_artifact(db, run_id, snapshot.scope_hash, "https://app.example.test/search")
    db.close()

    report = load_coverage(path, run_id)
    assert report.complete is True
    assert report.gaps == ()


def test_coverage_with_no_endpoints_says_so(tmp_path) -> None:
    path = tmp_path / "empty.sqlite3"
    snapshot = create_run_snapshot(load_program_config(PROGRAM))
    db = Database(path)
    run_id = db.create_run(snapshot)
    db.close()

    report = load_coverage(path, run_id)
    assert report.complete is True
    assert report.endpoints_discovered == 0
    assert any("No endpoints were discovered" in note for note in report.caveats())


def test_coverage_unknown_run_and_missing_database_are_errors(seeded, tmp_path) -> None:
    path, _run_id = seeded
    with pytest.raises(ValueError, match="run not found"):
        load_coverage(path, "run_does_not_exist")
    with pytest.raises(ValueError, match="database not found"):
        load_coverage(tmp_path / "absent.sqlite3", "anything")


def test_coverage_cli_json_and_require_complete(seeded, tmp_path) -> None:
    path, run_id = seeded
    result = CliRunner().invoke(app, ["recon", "coverage", "--run-id", run_id, "--database", str(path), "--json"])
    assert result.exit_code == 0, result.stdout
    payload = json.loads(result.stdout)
    assert payload["complete"] is False
    assert payload["endpoints_blocked"] == 1
    assert payload["gaps"]

    gated = CliRunner().invoke(
        app,
        ["recon", "coverage", "--run-id", run_id, "--database", str(path), "--require-complete"],
    )
    assert gated.exit_code == 1
    assert "NOT COMPLETE" in gated.stdout
    assert "must not be read as passing" in " ".join(gated.stdout.split())


def test_coverage_cli_unknown_run_exits_two(seeded) -> None:
    path, _run_id = seeded
    result = CliRunner().invoke(app, ["recon", "coverage", "--run-id", "run_does_not_exist", "--database", str(path)])
    assert result.exit_code == 2
    assert "run not found" in result.stdout
