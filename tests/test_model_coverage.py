# SPDX-License-Identifier: AGPL-3.0-only
"""Coverage counts saved chunks, never absence of vulnerabilities."""

import json
from pathlib import Path

import pytest
from typer.testing import CliRunner

from prometheus import cli
from prometheus.config import load_app_config
from prometheus.model_coverage import build_model_coverage
from tests.test_surface_interpretation import _artifact
from tests.test_workflow import _setup


def test_unanalyzed_pages_and_chunks_have_explicit_reasons(tmp_path):
    db, snapshot, run, _ = _setup(tmp_path)
    raw = tmp_path / "raw"
    _artifact(
        db, snapshot, run, raw, "https://app.example.test/page", "<p>" + "saved page text " * 500 + "</p>", "text/html"
    )
    path = Path(db.path)
    db.close()
    report = build_model_coverage(path, run, data_root=raw, app_config=load_app_config())
    assert report["pages_total"] == report["pages_not_analyzed"] == 1
    assert report["chunks_total_known"] > 1
    assert report["chunks_analyzed"] == 0
    assert report["chunks_not_analyzed_known"] == report["chunks_total_known"]
    assert report["pages"][0]["reasons"]


def test_no_model_flag_runs_rules_and_exports_without_inference(tmp_path, monkeypatch):
    from prometheus.ollama import OllamaClient

    db, snapshot, run, _ = _setup(tmp_path)
    raw = tmp_path / "raw"
    _artifact(
        db,
        snapshot,
        run,
        raw,
        "https://app.example.test/login",
        '<form method="post"><input type="password"></form>',
        "text/html",
    )
    path = db.path
    db.close()
    monkeypatch.setattr(OllamaClient, "chat", lambda *a, **k: pytest.fail("No-model pass made an inference"))
    result = CliRunner().invoke(
        cli.app, ["analyze", "--run", run, "--database", path, "--data-root", str(raw), "--no-model"]
    )
    assert result.exit_code == 0, result.output
    assert "Passive observations:" in result.output
    assert "not analyzed" in result.output
    reports = list((tmp_path / "generated-results").glob("*/assessment.json"))
    assert len(reports) == 1
    data = json.loads(reports[0].read_text())
    assert data["model_coverage"]["pages_not_analyzed"] == 1


def test_corrupt_source_is_a_gap_not_zero_total_chunks(tmp_path):
    db, snapshot, run, _ = _setup(tmp_path)
    raw = tmp_path / "raw"
    _artifact(db, snapshot, run, raw, "https://app.example.test/", "<p>saved</p>", "text/html")
    path = Path(db.path)
    db.close()
    for p in raw.rglob("*.raw"):
        p.write_bytes(b"corrupt")
    data = build_model_coverage(path, run, data_root=raw, app_config=load_app_config())
    assert data["pages_with_unknown_chunk_count"] == 1
    assert data["pages"][0]["chunks_total"] is None
