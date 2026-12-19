# SPDX-License-Identifier: AGPL-3.0-only
"""Secret scan over retained artifacts is local, read-only and redacted."""

from __future__ import annotations

import hashlib
import json

import pytest
from typer.testing import CliRunner

from prometheus import secret_scan
from prometheus.cli import app
from prometheus.config import load_program_config
from prometheus.database import Database
from prometheus.scope import create_run_snapshot
from prometheus.secret_scan import scan_run, scan_text
from prometheus.storage import ArtifactStore

PROGRAM = "config/programs/example-program.yaml"

# Synthetic values shaped like credentials; none of these are usable secrets.
AWS_KEY = "AKIA1234567890ABCDEF"
GENERIC_SECRET = "s3cr3t-value-that-is-long-enough"
JWT_TOKEN = "eyJhbGciOiJIUzI1NiJ9.eyJzdWIiOiIxMjM0NTY3ODkwIn0.signaturepart"


def _seed(tmp_path, *, artifacts):
    """Create one run plus retained artifacts. Each item: (url, media_type, bytes)."""
    program = load_program_config(PROGRAM)
    snapshot = create_run_snapshot(program)
    db_path = tmp_path / "state.sqlite3"
    data_root = tmp_path / "recon_data"
    db = Database(db_path)
    run_id = db.create_run(snapshot)
    store = ArtifactStore(data_root, program.program_id, run_id)
    artifact_ids = []
    for url, media_type, content in artifacts:
        storage_path, digest = store.save_raw(content, media_type)
        artifact_id, _created = db.save_artifact(
            run_id=run_id,
            scope_hash=snapshot.scope_hash,
            request_id=None,
            content_hash=digest,
            storage_path=storage_path,
            media_type=media_type,
            size_bytes=len(content),
            source_url=url,
            normalized_url=url,
            parent_artifact_id=None,
            discovery_method="link",
            depth=0,
        )
        artifact_ids.append(artifact_id)
    db.close()
    return db_path, data_root, run_id, artifact_ids


def test_scan_text_finds_specific_rules_without_returning_values() -> None:
    text = f'const a = "{AWS_KEY}";\nconst b = "{JWT_TOKEN}";\n'
    matches = scan_text(text)
    by_kind = {match.kind: match for match in matches}
    assert by_kind["aws-access-key-id"].line == 1
    assert by_kind["aws-access-key-id"].value_length == len(AWS_KEY)
    assert by_kind["jwt"].line == 2
    rendered = json.dumps([match.as_dict() for match in matches])
    assert AWS_KEY not in rendered
    assert JWT_TOKEN not in rendered
    assert by_kind["aws-access-key-id"].digest == hashlib.sha256(AWS_KEY.encode()).hexdigest()[:12]


def test_scan_text_finds_generic_assignments_and_rejects_placeholders() -> None:
    text = f'api_key = "{GENERIC_SECRET}"\nsecret = "xxxxxxxxxxxxxxxx"\npassword = "short"\nconst nothing = 42;\n'
    matches = scan_text(text)
    assert [match.kind for match in matches] == ["generic-assignment"]
    assert matches[0].line == 1
    assert GENERIC_SECRET not in json.dumps(matches[0].as_dict())


def test_scan_text_specific_rule_wins_over_the_generic_rule() -> None:
    matches = scan_text(f'api_key: "{AWS_KEY}"\n')
    assert [match.kind for match in matches] == ["aws-access-key-id"]


def test_scan_run_matches_retained_javascript_and_skips_binary(tmp_path) -> None:
    js = f'const cfg = {{api_key: "{AWS_KEY}"}};\n'.encode()
    db_path, data_root, run_id, artifact_ids = _seed(
        tmp_path,
        artifacts=[
            ("https://app.example.test/static/app.js", "application/javascript", js),
            ("https://app.example.test/logo.png", "image/png", AWS_KEY.encode()),
        ],
    )
    report = scan_run(db_path, run_id, data_root=data_root)
    assert report.artifacts_scanned == 1
    assert report.artifacts_skipped == 1
    assert [match.kind for match in report.matches] == ["aws-access-key-id"]
    assert report.matches[0].artifact_id == artifact_ids[0]
    assert report.matches[0].url == "https://app.example.test/static/app.js"
    assert AWS_KEY not in json.dumps(report.as_dict())


def test_scan_run_skips_missing_and_escaping_artifact_paths(tmp_path) -> None:
    program = load_program_config(PROGRAM)
    snapshot = create_run_snapshot(program)
    db_path = tmp_path / "state.sqlite3"
    db = Database(db_path)
    run_id = db.create_run(snapshot)
    for storage_path in ("example-program/missing/raw/deadbeef.raw", "../outside.raw"):
        db.save_artifact(
            run_id=run_id,
            scope_hash=snapshot.scope_hash,
            request_id=None,
            content_hash=hashlib.sha256(storage_path.encode()).hexdigest(),
            storage_path=storage_path,
            media_type="text/javascript",
            size_bytes=10,
            source_url="https://app.example.test/app.js",
            normalized_url="https://app.example.test/app.js",
            parent_artifact_id=None,
            discovery_method="link",
            depth=0,
        )
    db.close()
    report = scan_run(db_path, run_id, data_root=tmp_path / "recon_data")
    assert report.artifacts_scanned == 0
    assert report.artifacts_skipped == 2
    assert report.matches == ()


def test_scan_run_skips_artifact_larger_than_the_byte_budget(tmp_path, monkeypatch) -> None:
    monkeypatch.setattr(secret_scan, "_MAX_ARTIFACT_BYTES", 8)
    db_path, data_root, run_id, _ids = _seed(
        tmp_path,
        artifacts=[("https://app.example.test/app.js", "application/javascript", AWS_KEY.encode())],
    )
    report = scan_run(db_path, run_id, data_root=data_root)
    assert report.artifacts_skipped == 1
    assert report.matches == ()


def test_scan_run_unknown_run_and_missing_database_are_errors(tmp_path) -> None:
    db_path, data_root, run_id, _ids = _seed(tmp_path, artifacts=[])
    with pytest.raises(ValueError, match="run not found"):
        scan_run(db_path, "run_does_not_exist", data_root=data_root)
    with pytest.raises(ValueError, match="database not found"):
        scan_run(tmp_path / "absent.sqlite3", run_id, data_root=data_root)


def test_secret_scan_cli_json_is_redacted(tmp_path) -> None:
    js = f'const token = "{JWT_TOKEN}";\n'.encode()
    db_path, data_root, run_id, _ids = _seed(
        tmp_path,
        artifacts=[("https://app.example.test/app.js", "text/javascript", js)],
    )
    result = CliRunner().invoke(
        app,
        [
            "recon",
            "secret-scan",
            "--run-id",
            run_id,
            "--database",
            str(db_path),
            "--data-root",
            str(data_root),
            "--json",
        ],
    )
    assert result.exit_code == 0, result.stdout
    assert JWT_TOKEN not in result.stdout
    payload = json.loads(result.stdout)
    assert payload["kinds"] == {"jwt": 1}
    assert payload["matches"][0]["url"] == "https://app.example.test/app.js"


def test_secret_scan_cli_human_output_is_redacted(tmp_path) -> None:
    js = f'const token = "{JWT_TOKEN}";\n'.encode()
    db_path, data_root, run_id, _ids = _seed(
        tmp_path,
        artifacts=[("https://app.example.test/app.js", "text/javascript", js)],
    )
    result = CliRunner().invoke(
        app,
        [
            "recon",
            "secret-scan",
            "--run-id",
            run_id,
            "--database",
            str(db_path),
            "--data-root",
            str(data_root),
        ],
    )
    assert result.exit_code == 0, result.stdout
    assert JWT_TOKEN not in result.stdout
    assert "jwt x1" in result.stdout
    assert "lead, not a finding" in result.stdout


def test_secret_scan_cli_unknown_run_exits_two(tmp_path) -> None:
    db_path, data_root, _run_id, _ids = _seed(tmp_path, artifacts=[])
    result = CliRunner().invoke(
        app,
        [
            "recon",
            "secret-scan",
            "--run-id",
            "run_does_not_exist",
            "--database",
            str(db_path),
            "--data-root",
            str(data_root),
        ],
    )
    assert result.exit_code == 2
    assert "run not found" in result.stdout
