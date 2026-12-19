# SPDX-License-Identifier: AGPL-3.0-only
"""User-facing runs default to active; passive is an explicit scoped choice."""

from pathlib import Path

from typer.testing import CliRunner

from prometheus import cli
from prometheus.program_setup import build_url_scoped_program, save_program_profile
from prometheus.scope import create_run_snapshot
from tests.test_url_scope_run import build


def invoke(tmp_path, monkeypatch, flags=(), input=""):
    monkeypatch.chdir(tmp_path)
    queued = []
    monkeypatch.setattr("prometheus.scan_jobs.spawn_worker", lambda job: queued.append(job))
    result = CliRunner().invoke(cli.app, ["recon", "run", "--target", "https://app.example.test/", *flags], input=input)
    return result, queued


def test_default_is_active_without_a_mode_picker(tmp_path, monkeypatch):
    result, queued = invoke(tmp_path, monkeypatch, input="https://rules.example.test/policy\ny\n")
    assert result.exit_code == 0, result.output
    assert len(queued) == 1 and queued[0].requested_mode == "active"
    assert "Assessment mode (" not in result.output
    assert "Mode: active" in result.output


def test_passive_flag_is_the_explicit_opt_out(tmp_path, monkeypatch):
    result, queued = invoke(
        tmp_path, monkeypatch, ("--rules-url", "https://rules.example.test/policy", "--passive", "--yes")
    )
    assert result.exit_code == 0, result.output
    assert len(queued) == 1 and queued[0].requested_mode == "passive"
    assert "all validators disabled" in result.output


def test_conflicting_mode_flags_create_no_job(tmp_path, monkeypatch):
    result, queued = invoke(
        tmp_path,
        monkeypatch,
        ("--rules-url", "https://rules.example.test/policy", "--passive", "--authorized-check", "active", "--yes"),
    )
    assert result.exit_code == 2, result.output
    assert not queued
    assert not list(Path("state/scan_jobs").glob("*.json"))


def test_default_plan_is_active_and_never_launches_a_job(tmp_path, monkeypatch):
    result, queued = invoke(tmp_path, monkeypatch, ("--plan-only",))
    assert result.exit_code == 0, result.output
    assert "Mode: active" in result.output
    assert not queued and not Path("state/scan_jobs").exists()


def test_saved_passive_profile_cannot_silently_override_active_default(tmp_path, monkeypatch):
    profile = build("https://app.example.test/")
    file = save_program_profile(profile, tmp_path / "passive.yaml")
    before = file.read_bytes()
    result, queued = invoke(tmp_path, monkeypatch, ("--program", str(file), "--yes"))
    assert result.exit_code == 2, result.output
    assert "--passive" in result.output and "active" in result.output
    assert not queued and file.read_bytes() == before
    assert not Path("state/prometheus.sqlite3").exists()


def test_passive_flag_narrows_active_profile_for_a_new_run_only(tmp_path, monkeypatch):
    profile = build_url_scoped_program(
        target="https://app.example.test/",
        rules_url="https://rules.example.test/policy",
        rules_summary="Explicit bounded active testing permission.",
        operator="fixture-operator",
        authorized_checks=("active",),
    )
    payload = profile.model_dump(mode="json")
    payload["execution_policy"]["tools"].update(low_impact_validation=True, caido_mcp=True, hexstrike_mcp=True)
    payload["execution_policy"]["enabled_mcp_servers"] = ["caido_mcp", "hexstrike_mcp"]
    payload["execution_policy"]["mcp_tool_allowlist"] = ["caido_mcp/caido_send_request"]
    payload["execution_policy"]["native_tool_allowlist"] = ["katana_endpoints_v1"]
    profile = type(profile).model_validate(payload)
    file = save_program_profile(profile, tmp_path / "active.yaml")
    before = file.read_bytes()
    result, queued = invoke(tmp_path, monkeypatch, ("--program", str(file), "--passive", "--yes"))
    assert result.exit_code == 0, result.output
    selected = queued[0].program
    assert selected.activity.permitted_classes == ("passive_collection",)
    assert not any(selected.execution_policy.vulnerability_validation.model_dump().values())
    assert not selected.execution_policy.tools.header_security_observation
    assert not selected.execution_policy.enabled_mcp_servers
    assert not selected.execution_policy.mcp_tool_allowlist
    assert not selected.execution_policy.native_tool_allowlist
    assert not any(
        value for key, value in selected.execution_policy.tools.model_dump().items() if key != "passive_recon"
    )
    assert selected.scope == profile.scope
    assert create_run_snapshot(selected).scope_hash != create_run_snapshot(profile).scope_hash
    assert file.read_bytes() == before


def test_active_default_reuses_an_active_profile_unchanged(tmp_path, monkeypatch):
    profile = build_url_scoped_program(
        target="https://app.example.test/",
        rules_url="https://rules.example.test/policy",
        rules_summary="Explicit bounded active testing permission.",
        operator="fixture-operator",
        authorized_checks=("active",),
    )
    file = save_program_profile(profile, tmp_path / "active.yaml")
    before = file.read_bytes()
    result, queued = invoke(tmp_path, monkeypatch, ("--program", str(file), "--yes"))
    assert result.exit_code == 0, result.output
    assert queued[0].requested_mode == "active"
    assert create_run_snapshot(queued[0].program).scope_hash == create_run_snapshot(profile).scope_hash
    assert file.read_bytes() == before
