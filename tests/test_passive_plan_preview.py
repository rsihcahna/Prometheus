# SPDX-License-Identifier: AGPL-3.0-only
from typer.testing import CliRunner

from prometheus import cli


def test_limits_plan_preview_has_no_fetch_or_worker(tmp_path, monkeypatch):
    monkeypatch.chdir(tmp_path)
    monkeypatch.setattr(
        "prometheus.scan_jobs.spawn_worker", lambda job: (_ for _ in ()).throw(AssertionError("Plan launched worker"))
    )
    result = CliRunner().invoke(
        cli.app,
        [
            "recon",
            "run",
            "--target",
            "https://app.example.test/",
            "--plan-only",
            "--authorized-check",
            "passive",
            "--requests",
            "40",
            "--depth",
            "3",
            "--rate",
            "0.5",
        ],
    )
    assert result.exit_code == 0, result.output
    assert "all validators disabled" in result.output
    assert "requests=40" in result.output and "depth=3" in result.output
    assert not (tmp_path / "state/scan_jobs").exists()
