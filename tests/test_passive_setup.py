# SPDX-License-Identifier: AGPL-3.0-only
"""Setup choices never silently grant detached active-testing authority."""

import json

import pytest
from typer.testing import CliRunner

from prometheus import cli
from prometheus.permission_intake import ScopeReviewRequired
from prometheus.scan_jobs import _source_program, create_job, read_job
from tests.test_url_scope_run import build


def test_confirmation_explains_passive_and_limits_before_job_starts(tmp_path, monkeypatch):
    monkeypatch.chdir(tmp_path)
    jobs = []
    monkeypatch.setattr("prometheus.scan_jobs.spawn_worker", lambda job: jobs.append(job))
    result = CliRunner().invoke(
        cli.app,
        [
            "recon",
            "run",
            "--target",
            "https://app.example.test/",
            "--rules-url",
            "https://rules.example.test/policy",
            "--authorized-check",
            "passive",
            "--requests",
            "40",
            "--depth",
            "3",
            "--rate",
            "0.5",
        ],
        input="y\n",
    )
    assert result.exit_code == 0, result.output
    assert "all validators disabled" in result.output
    assert "requests=40" in result.output and "depth=3" in result.output and "rate=0.5" in result.output
    assert "Confirm this setup?" in result.output
    assert len(jobs) == 1
    assert jobs[0].requested_requests == 40 and jobs[0].requested_depth == 3


def test_declined_confirmation_creates_no_job(tmp_path, monkeypatch):
    monkeypatch.chdir(tmp_path)
    monkeypatch.setattr("prometheus.scan_jobs.spawn_worker", lambda job: pytest.fail("Declined job started"))
    result = CliRunner().invoke(
        cli.app,
        [
            "recon",
            "run",
            "--target",
            "https://app.example.test/",
            "--rules-url",
            "https://rules.example.test/policy",
            "--authorized-check",
            "passive",
        ],
        input="n\n",
    )
    assert result.exit_code == 0, result.output
    assert not list((tmp_path / "state/scan_jobs").glob("*.json"))


def test_explicit_active_choice_queues_a_policy_bound_worker(tmp_path, monkeypatch):
    monkeypatch.chdir(tmp_path)
    dispatched = []
    monkeypatch.setattr("prometheus.scan_jobs.spawn_worker", lambda job: dispatched.append(job))
    result = CliRunner().invoke(
        cli.app,
        [
            "recon",
            "run",
            "--target",
            "https://app.example.test/",
            "--rules-url",
            "https://rules.example.test/policy",
            "--authorized-check",
            "active",
            "--max-actions",
            "20",
            "--yes",
        ],
    )
    assert result.exit_code == 0, result.output
    assert "bounded checks permitted" in result.output
    job = read_job(next((tmp_path / "state/scan_jobs").glob("*.json")))
    assert job.requested_mode == "active" and job.stage == "queued"
    assert job.run_id is None
    assert len(dispatched) == 1
    assert job.maximum_actions == 20


def test_source_without_limits_accepts_requested_future_limits(tmp_path, monkeypatch):
    monkeypatch.chdir(tmp_path)
    body = json.dumps({"in_scope_hosts": ["app.example.test"], "permitted_activities": ["passive_collection"]}).encode()
    monkeypatch.setattr("prometheus.scan_jobs.fetch_permission", lambda *a, **k: (body, ".json"))
    job = create_job(
        "https://app.example.test/", source_url="https://rules.example.test/policy", requests=40, depth=3, rate=0.5
    )
    program = _source_program(job)
    assert program.limits.maximum_requests == 40
    assert program.limits.maximum_crawl_depth == 3
    assert program.limits.requests_per_second == 0.5
    assert not any(program.execution_policy.vulnerability_validation.model_dump().values())


def test_written_caps_and_existing_frozen_profiles_cannot_be_broadened(tmp_path, monkeypatch):
    monkeypatch.chdir(tmp_path)
    body = json.dumps(
        {"in_scope_hosts": ["app.example.test"], "permitted_activities": ["passive_collection"], "maximum_requests": 5}
    ).encode()
    monkeypatch.setattr("prometheus.scan_jobs.fetch_permission", lambda *a, **k: (body, ".json"))
    with pytest.raises(ScopeReviewRequired):
        _source_program(
            create_job("https://app.example.test/", source_url="https://rules.example.test/policy", requests=40)
        )
    original = build("https://app.example.test/")
    with pytest.raises(ScopeReviewRequired):
        _source_program(create_job("https://app.example.test/", program=original, requests=40))
    narrowed = _source_program(
        create_job("https://app.example.test/", program=original, requests=10, depth=0, rate=0.5)
    )
    assert narrowed.limits.maximum_requests == 10 and narrowed.limits.maximum_crawl_depth == 0
    assert original.limits.maximum_requests == 25 and original.limits.maximum_crawl_depth == 1
