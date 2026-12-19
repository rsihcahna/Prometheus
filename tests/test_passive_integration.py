# SPDX-License-Identifier: AGPL-3.0-only
"""The deterministic pass precedes optional model work and remains unverified."""

import json
from pathlib import Path

from prometheus import cli
from prometheus.analysis import AnalysisExecution
from prometheus.result_workspace import export_workspace
from prometheus.run_overview import load_run_overview
from tests.test_surface_interpretation import _artifact
from tests.test_workflow import _setup


def test_passive_pass_precedes_every_model_batch_and_uses_all_saved_artifacts(tmp_path, monkeypatch):
    db, snapshot, run, _ = _setup(tmp_path)
    raw = tmp_path / "raw"
    for index in range(4):
        _artifact(
            db,
            snapshot,
            run,
            raw,
            f"https://app.example.test/page{index}",
            f'<form method="post"><input name="field{index}"></form>',
            "text/html",
        )
    path = Path(db.path)
    db.close()
    calls = []

    def model(**kwargs):
        reports = list((path.parent / "passive_observations").glob("*.json"))
        assert len(reports) == 1
        report = json.loads(reports[0].read_text(encoding="utf-8"))
        assert report["artifacts_checked"] == 4
        assert len(report["observations"]) == 4
        calls.append(kwargs["artifact_id"])
        return AnalysisExecution("analyzed", (), 1, 1)

    monkeypatch.setattr(cli, "analysis_run", model)
    assert cli._analyze_saved_pages(load_run_overview(path, run), database_path=path, data_root=raw, max_artifacts=1)
    assert len(calls) == 1


def test_export_keeps_passive_observations_separate_from_verified_findings(tmp_path):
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
    path = Path(db.path)
    db.close()
    page = export_workspace(path, run, data_root=raw, output_root=tmp_path / "results")
    data = json.loads((page.parent / "assessment.json").read_text(encoding="utf-8"))
    assert len(data["passive"]["observations"]) == 1
    assert data["passive"]["observations"][0]["state"] == "unverified_observation"
    assert data["overview"]["verified_findings"] == 0
    assert (page.parent / "passive-observations.json").is_file()
