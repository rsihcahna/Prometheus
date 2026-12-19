# SPDX-License-Identifier: AGPL-3.0-only
"""Active mode must dispatch existing guarded validators, independently of models."""

import json
from pathlib import Path
from urllib.parse import parse_qs

import httpx
import pytest

from prometheus import cli
from prometheus.program_setup import build_url_scoped_program
from prometheus.scan_jobs import create_job, read_job, run_job


def test_active_worker_reaches_audited_post_probe_without_any_model_result(tmp_path, monkeypatch):
    from prometheus.crawler import ReconCrawler
    from tests.test_workflow import _install_mock_client

    config = cli.load_app_config()
    monkeypatch.chdir(tmp_path)
    monkeypatch.setattr(cli, "load_app_config", lambda: config)
    profile = build_url_scoped_program(
        target="https://app.example.test/",
        rules_url="https://rules.example.test/policy",
        rules_summary="Explicit permission for bounded active web validation on this exact host.",
        operator="fixture-operator",
        authorized_checks=("active",),
    )
    profile = profile.model_copy(
        update={
            "limits": profile.limits.model_copy(update={"requests_per_second": 20.0}),
            "execution_policy": profile.execution_policy.model_copy(
                update={
                    "limits": profile.execution_policy.limits.model_copy(update={"requests_per_host_per_second": 20.0})
                }
            ),
        }
    )
    seen = []

    def handler(request):
        seen.append(request)
        if request.url.path == "/robots.txt":
            return httpx.Response(200, text="User-agent: *\nAllow: /", headers={"content-type": "text/plain"})
        if request.method == "POST":
            values = parse_qs(request.content.decode())
            value = values.get("uid", values.get("passw", [""]))[0]
            return httpx.Response(
                200,
                text="sqlite3.OperationalError: unrecognized token" if "'" in value else "Login failed",
                headers={"content-type": "text/plain"},
            )
        return httpx.Response(
            200,
            text='<form action="/doLogin" method="post"><input name="uid"><input name="passw" type="password"></form>'
            + "".join(f'<a href="/page{i}">Page</a>' for i in range(30)),
            headers={"content-type": "text/html"},
        )

    monkeypatch.setattr(
        cli,
        "ReconCrawler",
        lambda *a, **k: ReconCrawler(
            *a, **k, resolver=lambda h: ("8.8.8.8",), _test_transport=httpx.MockTransport(handler)
        ),
    )
    _install_mock_client(monkeypatch, handler)
    monkeypatch.setattr(cli, "_analyze_saved_pages", lambda *a, **k: pytest.fail("Model work must be optional"))
    job = create_job(
        "https://app.example.test/",
        program=profile,
        authorized_check="active",
        no_analysis=True,
        output_root=tmp_path / "out",
    )
    run_job(job)
    saved = read_job(job.path)
    assert saved.stage == "completed", saved.message
    assert any(request.method == "POST" for request in seen)
    assert sum(request.method == "GET" for request in seen) == 15
    assert len(seen) <= profile.limits.maximum_requests
    report = json.loads((saved.run_webpage.parent / "assessment.json").read_text(encoding="utf-8"))
    assert report["overview"]["active_validations"] >= 3
    assert report["overview"]["verified_findings"] == 0
    assert saved.validation_summary["attempted"] >= 3


def test_active_mode_does_not_upgrade_an_existing_passive_profile(tmp_path, monkeypatch):
    from tests.test_url_scope_run import build

    monkeypatch.chdir(tmp_path)
    profile = build("https://app.example.test/")
    before = profile.model_dump_json()
    monkeypatch.setattr(cli, "ReconCrawler", lambda *a, **k: pytest.fail("Passive profile was escalated"))
    job = create_job(
        "https://app.example.test/",
        program=profile,
        authorized_check="active",
        no_analysis=True,
        output_root=tmp_path / "out",
    )
    run_job(job)
    assert read_job(job.path).stage == "needs_scope_review"
    assert profile.model_dump_json() == before
    assert not Path("state/prometheus.sqlite3").exists()


def test_explicit_source_activity_is_required_before_imported_active_dispatch(tmp_path, monkeypatch):
    from prometheus.scan_jobs import _source_program

    monkeypatch.chdir(tmp_path)
    body = {
        "in_scope_hosts": ["app.example.test"],
        "permitted_activities": ["passive_collection", "low_impact_validation", "active_validation"],
    }
    monkeypatch.setattr("prometheus.scan_jobs.fetch_permission", lambda *a, **k: (json.dumps(body).encode(), ".json"))
    job = create_job(
        "https://app.example.test/",
        source_url="https://rules.example.test/policy",
        authorized_check="active",
        output_root=tmp_path / "out",
    )
    profile = _source_program(job)
    assert profile.execution_policy.vulnerability_validation.sqli_non_destructive
    assert profile.execution_policy.vulnerability_validation.xss_safe_poc
    assert profile.execution_policy.tools.header_security_observation
    assert profile.execution_policy.tools.low_impact_validation
    assert profile.rules_source is not None


def test_enabling_tool_availability_does_not_grant_dangerous_target_permissions():
    from prometheus.mcp_tools.models import load_mcp_config
    from prometheus.verification.contracts import CONTRACTS

    config = cli.load_app_config()
    assert set(config.verification.enabled_skills) == set(CONTRACTS)
    assert config.verification.allow_metacharacter_probes
    assert not config.verification.allow_destructive_checks
    assert not config.verification.allow_state_change
    assert config.verification.owned_lab_only_for_dangerous
    for server in load_mcp_config().servers:
        assert server.enabled and server.reviewed_source and server.pinned_version
        assert all(tool.enabled and tool.expected_schema_hash for tool in server.tools.values())
