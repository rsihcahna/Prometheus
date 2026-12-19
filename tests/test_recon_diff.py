# SPDX-License-Identifier: AGPL-3.0-only
"""Recon diff is deterministic, scope-bound and read-only."""

from __future__ import annotations

import hashlib
import json

import pytest
from typer.testing import CliRunner

from prometheus.cli import app
from prometheus.config import load_program_config
from prometheus.database import Database
from prometheus.recon_diff import RunSnapshot, diff_runs, diff_snapshots, load_run_snapshot
from prometheus.scope import create_run_snapshot

PROGRAM = "config/programs/example-program.yaml"


def _snapshot(host: str = "app.example.test"):
    program = load_program_config(PROGRAM)
    if host != "app.example.test":
        program = program.model_copy(update={"scope": program.scope.model_copy(update={"in_scope_hosts": (host,)})})
    return create_run_snapshot(program)


def _add_endpoint(db: Database, run_id: str, scope_hash: str, url: str, parameters=("id",)) -> None:
    db.save_endpoint(
        run_id=run_id,
        scope_hash=scope_hash,
        source_artifact_id=None,
        source_url=url,
        url=url,
        path="/" + url.split("/", 3)[-1],
        method="GET",
        parameter_names=tuple(parameters),
        discovery_method="link",
        confidence="observed",
    )


def _add_body(db: Database, run_id: str, scope_hash: str, url: str, content: bytes) -> None:
    db.save_artifact(
        run_id=run_id,
        scope_hash=scope_hash,
        request_id=None,
        content_hash=hashlib.sha256(content).hexdigest(),
        storage_path=f"raw/{hashlib.sha256(content).hexdigest()}",
        media_type="text/html",
        size_bytes=len(content),
        source_url=url,
        normalized_url=url,
        parent_artifact_id=None,
        discovery_method="link",
        depth=0,
    )


@pytest.fixture
def two_runs(tmp_path):
    path = tmp_path / "recon.sqlite3"
    snapshot = _snapshot()
    db = Database(path)
    first = db.create_run(snapshot)
    second = db.create_run(snapshot)
    for run_id in (first, second):
        _add_endpoint(db, run_id, snapshot.scope_hash, "https://app.example.test/search?id=1")
        _add_body(db, run_id, snapshot.scope_hash, "https://app.example.test/search?id=1", b"search page")
    _add_endpoint(db, run_id=first, scope_hash=snapshot.scope_hash, url="https://app.example.test/old")
    _add_endpoint(
        db, run_id=first, scope_hash=snapshot.scope_hash, url="https://legacy.example.test/old", parameters=()
    )
    _add_body(db, run_id=first, scope_hash=snapshot.scope_hash, url="https://legacy.example.test/old", content=b"old")
    _add_endpoint(
        db, run_id=second, scope_hash=snapshot.scope_hash, url="https://app.example.test/new?x=1", parameters=("x",)
    )
    _add_body(
        db, run_id=second, scope_hash=snapshot.scope_hash, url="https://app.example.test/new?x=1", content=b"new page"
    )
    _add_endpoint(
        db, run_id=second, scope_hash=snapshot.scope_hash, url="https://beta.example.test/login", parameters=()
    )
    _add_body(
        db,
        run_id=second,
        scope_hash=snapshot.scope_hash,
        url="https://app.example.test/report",
        content=b"report",
    )
    # The retained body for the shared endpoint changed between the runs.
    _add_body(
        db,
        run_id=second,
        scope_hash=snapshot.scope_hash,
        url="https://app.example.test/search?id=1",
        content=b"changed",
    )
    db.close()
    return path, first, second


def test_diff_reports_new_and_removed_endpoints(two_runs) -> None:
    path, first, second = two_runs
    report = diff_runs(path, first, second)
    assert [item.url for item in report.new_endpoints] == [
        "https://app.example.test/new?x=1",
        "https://beta.example.test/login",
    ]
    assert [item.url for item in report.removed_endpoints] == [
        "https://app.example.test/old",
        "https://legacy.example.test/old",
    ]
    assert report.changed is True


def test_diff_reports_new_parameters_and_hosts(two_runs) -> None:
    path, first, second = two_runs
    report = diff_runs(path, first, second)
    assert ("https://app.example.test/new?x=1", "x") in report.new_parameters
    assert "beta.example.test" in report.new_hosts
    assert "legacy.example.test" in report.gone_hosts


def test_diff_reports_changed_bodies_by_hash(two_runs) -> None:
    path, first, second = two_runs
    report = diff_runs(path, first, second)
    change = next(item for item in report.changed_bodies if item.url == "https://app.example.test/search?id=1")
    assert change.baseline_hash == hashlib.sha256(b"search page").hexdigest()
    assert change.current_hash == hashlib.sha256(b"changed").hexdigest()
    assert any(item.normalized_url == "https://app.example.test/report" for item in report.new_bodies)


def test_diff_with_no_change_is_empty() -> None:
    snapshot = _snapshot()
    left = RunSnapshot("a", snapshot.scope_hash, "completed", (), ())
    right = RunSnapshot("b", snapshot.scope_hash, "completed", (), ())
    report = diff_snapshots(left, right)
    assert report.changed is False
    assert "No structural difference" in " ".join(report.caveats())


def test_diff_refuses_cross_scope_runs(tmp_path) -> None:
    path = tmp_path / "cross.sqlite3"
    left = _snapshot()
    right = _snapshot("other.example.test")
    db = Database(path)
    first = db.create_run(left)
    second = db.create_run(right)
    db.close()
    with pytest.raises(ValueError, match="different scopes"):
        diff_runs(path, first, second)


def test_unknown_run_and_missing_database_are_errors(two_runs, tmp_path) -> None:
    path, first, _second = two_runs
    with pytest.raises(ValueError, match="run not found"):
        load_run_snapshot(path, "run_does_not_exist")
    with pytest.raises(ValueError, match="database not found"):
        load_run_snapshot(tmp_path / "absent.sqlite3", first)


def test_recon_diff_cli_prints_json(two_runs) -> None:
    path, first, second = two_runs
    result = CliRunner().invoke(
        app,
        ["recon", "diff", "--baseline", first, "--current", second, "--database", str(path), "--json"],
    )
    assert result.exit_code == 0, result.stdout
    payload = json.loads(result.stdout)
    assert payload["baseline_run"] == first
    assert payload["current_run"] == second
    assert payload["counts"]["new_endpoints"] == 2
    assert payload["caveats"]


def test_recon_diff_cli_reports_a_scope_mismatch(tmp_path) -> None:
    path = tmp_path / "cross.sqlite3"
    left = _snapshot()
    right = _snapshot("other.example.test")
    db = Database(path)
    first = db.create_run(left)
    second = db.create_run(right)
    db.close()
    result = CliRunner().invoke(
        app,
        ["recon", "diff", "--baseline", first, "--current", second, "--database", str(path)],
    )
    assert result.exit_code == 2
    assert "different scopes" in result.stdout
