# SPDX-License-Identifier: AGPL-3.0-only
"""Automatic analysis setup never silently grants active-test permission."""

from pathlib import Path
from types import SimpleNamespace

import pytest
from typer.testing import CliRunner

from prometheus import cli
from prometheus.engagement import build_lab_program, create_engagement, load_engagement
from prometheus.program_setup import (
    auto_profile_path,
    build_url_scoped_program,
    load_saved_url_profile,
    save_url_profile,
)
from prometheus.skills import SkillLoader
from prometheus.target_skills import _TRIGGERS, profile_target, select_target_skills

ROOT = Path(__file__).resolve().parents[1]
TARGET = "https://app.example.test/"
RULES = "https://rules.example.test/testing"


@pytest.fixture
def setup_home(tmp_path, monkeypatch):
    monkeypatch.chdir(tmp_path)
    monkeypatch.setenv("PROMETHEUS_HOME", str(tmp_path / "home"))
    monkeypatch.setattr(
        cli,
        "load_app_config",
        lambda: SimpleNamespace(
            crawling=SimpleNamespace(
                include_css=False,
                include_source_maps=False,
                beautify_javascript=False,
                cache_ttl_seconds=0,
                maximum_queued_urls=10,
            )
        ),
    )
    return tmp_path


def test_guided_setup_uses_no_vulnerability_class_choice(setup_home):
    result = CliRunner().invoke(
        cli.app,
        ["recon", "run", "--legacy-setup", "--target", TARGET, "--plan-only"],
        input=f"{RULES}\nGET collection and local evidence analysis are permitted.\nfixture-operator\n\n",
    )
    assert result.exit_code == 0, result.output
    assert "Assessment activity permitted" not in result.output
    assert "Skillfile selection: automatic" in result.output
    profile = load_saved_url_profile(TARGET, root=setup_home / "home/state/programs/auto")
    assert profile.activity.permitted_classes == ("passive_collection",)
    assert not profile.execution_policy.vulnerability_validation.xss_safe_poc
    assert not profile.execution_policy.vulnerability_validation.sqli_non_destructive


@pytest.mark.parametrize("command", [["recon", "run"], ["engagement", "create"], ["engagement", "edit"]])
def test_setup_mode_review_is_available_only_on_recon(command):
    result = CliRunner().invoke(cli.app, [*command, "--help"])
    assert result.exit_code == 0
    assert ("--authorized-check" in result.output) == (command == ["recon", "run"])


def test_retired_choice_option_is_rejected_before_any_profile_is_created(setup_home):
    result = CliRunner().invoke(
        cli.app,
        [
            "engagement",
            "create",
            "--name",
            "fixture",
            "--target",
            "http://127.0.0.1:3000/",
            "--lab",
            "--yes",
            "--authorized-check",
            "active",
        ],
    )
    assert result.exit_code == 2, result.output
    assert "No such option" in result.output
    assert not list(setup_home.rglob("program.yaml"))


def test_reusing_a_reviewed_profile_preserves_its_exact_permissions(setup_home):
    program = build_url_scoped_program(
        target=TARGET,
        rules_url=RULES,
        rules_summary="Existing reviewed fixture policy.",
        operator="fixture-operator",
        authorized_checks=("security_headers", "inert_marker_xss"),
    )
    path = auto_profile_path(TARGET, setup_home / "home/state/programs/auto")
    save_url_profile(program, path)
    before = path.read_bytes()
    result = CliRunner().invoke(cli.app, ["recon", "run", "--legacy-setup", "--target", TARGET, "--plan-only"])
    assert result.exit_code == 0, result.output
    assert "Assessment activity permitted" not in result.output
    assert path.read_bytes() == before
    assert load_saved_url_profile(TARGET, root=path.parent).execution_policy == program.execution_policy


def test_budget_edit_preserves_existing_reviewed_testing_permissions(setup_home):
    program = build_lab_program(
        "http://127.0.0.1:3000/",
        operator="fixture-operator",
        authorized_checks=("security_headers", "inert_marker_xss"),
    )
    original = create_engagement(program, "fixture", operator="fixture-operator", confirm=True)
    result = CliRunner().invoke(cli.app, ["engagement", "edit", "fixture", "--max-requests", "50", "--yes"])
    assert result.exit_code == 0, result.output
    revised = load_engagement("fixture")
    assert revised.program.execution_policy.tools == original.program.execution_policy.tools
    assert (
        revised.program.execution_policy.vulnerability_validation
        == original.program.execution_policy.vulnerability_validation
    )


def test_automatic_mapping_uses_real_category_specific_skillfiles():
    """Triggers must name installed skillfiles, and reviewed metadata must separate classes.

    Classes without a recorded observation stay manual-only. Filling them with a
    copied template makes every page match every class, so selection falls back
    to the alphabet; coverage is therefore asserted per class, not for the whole
    catalog.
    """
    from prometheus.skill_ops.audit import _undiscriminating_groups

    skills = SkillLoader(ROOT / "skills").load_all()
    ids = {skill.skill_id for skill in skills}
    trigger_ids = {skill_id for _feature, skill_ids, _reason in _TRIGGERS for skill_id in skill_ids}
    assert trigger_ids <= ids
    assert _undiscriminating_groups(skills) == []


@pytest.mark.parametrize(
    ("skill_id", "url", "body"),
    [
        ("clickjacking", TARGET, '<iframe title="preview"></iframe>'),
        ("command-injection", TARGET, "subprocess.run(arguments)"),
        ("deserialization", TARGET, "ObjectInputStream input;"),
        ("file-inclusion", TARGET + "?file=manual.txt", "Document viewer"),
        ("header-injection", TARGET, "response.setHeader(name, value)"),
        ("ldap-injection", TARGET, "LDAPException in the directory service"),
        ("logging-monitoring", TARGET, '{"audit_logging": false}'),
        ("mfa", TARGET + "mfa", '<input name="totp">'),
        ("nosql-injection", TARGET, "MongoServerError while reading catalog"),
        ("password-reset", TARGET + "reset-password", "Reset password form"),
        ("resource-consumption", TARGET, "Retry-After: 60"),
        ("sensitive-business-flow", TARGET, '<form><input name="quantity"></form>'),
        ("subdomain-takeover", TARGET, "Unconfigured custom domain"),
        ("xpath-injection", TARGET, "XPathException in document query"),
    ],
)
def test_additional_skillfiles_are_selected_only_from_recorded_facts(skill_id, url, body):
    skills = SkillLoader(ROOT / "skills").load_all()
    selected = select_target_skills(profile_target(url, "text/html", body), skills, maximum=48)
    assert skill_id in {row.skill_id for row in selected}
    assert all(row.reasons for row in selected)


@pytest.mark.parametrize("body", ["Welcome to the service.", "login domain header execution audit password"])
def test_ordinary_or_ambiguous_words_do_not_select_specific_additional_classes(body):
    selected = select_target_skills(profile_target(TARGET, "text/plain", body), SkillLoader(ROOT / "skills").load_all())
    assert selected == ()


def test_all_matching_skillfiles_are_considered_but_only_top_three_are_selected():
    body = (
        '<form enctype="multipart/form-data"><input type="file" name="file">'
        '<input name="quantity"><input name="totp"></form>'
        " ObjectInputStream; MongoServerError; XPathException; subprocess.run(args);"
    )
    profile = profile_target(TARGET + "reset-password", "text/html", body)
    skills = SkillLoader(ROOT / "skills").load_all()
    considered = select_target_skills(profile, skills, maximum=48)
    selected = select_target_skills(profile, skills)
    assert len(considered) > 3
    assert selected == considered[:3]
    assert len(selected) == 3
    assert {"deserialization", "nosql-injection", "xpath-injection", "command-injection", "password-reset"} <= {
        row.skill_id for row in considered
    }


def test_analysis_priority_puts_credential_pages_first(tmp_path):
    # Regression (saved AltoroJ run): retrieval order spent the bounded
    # analysis budget on menu pages fetched before the login page.
    from prometheus.config import load_program_config
    from prometheus.database import Database
    from prometheus.recon_cli import _analysis_priority
    from prometheus.run_overview import load_run_overview
    from prometheus.scope import create_run_snapshot
    from prometheus.storage import ArtifactStore

    program = load_program_config(str(ROOT / "config/programs/example-program.yaml"))
    snapshot = create_run_snapshot(program)
    db_path = tmp_path / "state.sqlite3"
    data_root = tmp_path / "recon_data"
    database = Database(db_path)
    run_id = database.create_run(snapshot)
    store = ArtifactStore(data_root, program.program_id, run_id)
    ids = {}
    pages = [
        (
            "menu",
            "https://app.example.test/index.jsp?content=menu.htm",
            b"<html><body><p>menu links</p></body></html>",
            "2026-12-16T00:00:00+00:00",
        ),
        (
            "login",
            "https://app.example.test/login.jsp",
            b'<html><body><form method="post" action="doLogin">'
            b'<input name="uid"><input type="password" name="passw"></form></body></html>',
            "2026-12-16T00:01:00+00:00",
        ),
    ]
    for label, url, body, when in pages:
        path, digest = store.save_raw(body, "text/html")
        artifact_id, _created = database.save_artifact(
            run_id=run_id,
            scope_hash=snapshot.scope_hash,
            request_id=None,
            content_hash=digest,
            storage_path=path,
            media_type="text/html",
            size_bytes=len(body),
            source_url=url,
            normalized_url=url,
            parent_artifact_id=None,
            discovery_method="link",
            depth=0,
            retrieved_at=when,
        )
        ids[label] = artifact_id
    database.close()

    overview = load_run_overview(db_path, run_id)
    assert overview.artifact_ids[0] == ids["menu"]  # retrieval order
    ordered = _analysis_priority(overview, db_path, data_root)
    assert ordered[0] == ids["login"]
