# SPDX-License-Identifier: AGPL-3.0-only
import hashlib
import json
import sqlite3
from urllib.parse import parse_qs

import httpx
import pytest

from prometheus.sqli import discover_sql_inputs, sql_error_signal, validate_sql_fields
from prometheus.validators import SQLSyntaxProbeValidator


def test_sql_differential_requires_new_database_error_not_generic_http_error():
    assert sql_error_signal("Login failed", "Login failed", 'sqlite3.OperationalError: unrecognized token: "x"')
    assert not sql_error_signal("SQL syntax error", "SQL syntax error", "SQL syntax error")
    assert not sql_error_signal("Login failed", "Login failed", "Internal server error")
    assert not sql_error_signal("Login failed", "Login failed", "Login failed")


@pytest.mark.parametrize(
    "fields",
    [
        (("uid", "real-user"),),
        (("uid", "' OR 1=1--"),),
        (("uid", "SAFE_SQLI_A'"), ("uid", "SAFE_SQLI_A")),
        (("uid", "SAFE_SQLI_A'"), ("pw", "SAFE_SQLI_A'")),
    ],
)
def test_sql_contract_rejects_credentials_arbitrary_payloads_and_duplicate_fields(fields):
    with pytest.raises(ValueError):
        validate_sql_fields(fields)


def test_discovery_finds_post_login_without_model_and_flags_token_forms():
    html = """<form action="/doLogin" method="post"><input name="uid">
    <input name="passw" type="password"></form>
    <form action="/change" method="post"><input type="hidden" name="csrf" value="secret">
    <input name="value"></form><a href="/search?q=books">Search</a>"""
    surfaces, gaps = discover_sql_inputs("https://app.example.test/login", html)
    assert any(s.url.endswith("/doLogin") and s.method == "POST" and s.names == ("uid", "passw") for s in surfaces)
    assert any(s.url.endswith("/search") and s.method == "GET" for s in surfaces)
    assert gaps and all("secret" not in gap for gap in gaps)
    assert not any(s.url.endswith("/change") for s in surfaces)


def test_active_bundle_and_review_policy_preserve_old_profile(tmp_path):
    from prometheus.program_setup import (
        build_url_scoped_program,
        parse_authorized_checks,
        replace_url_profile,
        save_url_profile,
    )

    target = "https://app.example.test/"
    args = dict(
        target=target,
        rules_url="https://example.test/rules",
        rules_summary="Bounded active testing allowed.",
        operator="fixture",
    )
    old = build_url_scoped_program(**args)
    path = tmp_path / "url.yaml"
    save_url_profile(old, path)
    previous = path.read_bytes()
    new = build_url_scoped_program(**args, authorized_checks=parse_authorized_checks("active"))
    assert new.execution_policy.vulnerability_validation.sqli_non_destructive
    replace_url_profile(new, path)
    assert path.read_bytes() != previous
    assert (tmp_path / "history" / f"url-{hashlib.sha256(previous).hexdigest()}.yaml").read_bytes() == previous
    assert old.execution_policy.vulnerability_validation.sqli_non_destructive is False


def test_cli_review_policy_revises_without_requests(tmp_path, monkeypatch):
    from typer.testing import CliRunner

    from prometheus.cli import app
    from prometheus.program_setup import auto_profile_path, load_saved_url_profile

    monkeypatch.chdir(tmp_path)
    common = [
        "recon",
        "run",
        "--legacy-setup",
        "--target",
        "https://app.example.test/",
        "--rules-url",
        "https://example.test/rules",
        "--rules-summary",
        "Bounded active testing allowed.",
        "--operator",
        "fixture",
        "--excluded-paths",
        "",
        "--plan-only",
    ]
    first = CliRunner().invoke(app, common)
    assert first.exit_code == 0, first.output
    second = CliRunner().invoke(app, common)
    assert second.exit_code == 2
    assert "--review-policy" in second.output
    revised = CliRunner().invoke(app, common + ["--review-policy"])
    assert revised.exit_code == 0, revised.output
    assert "No network request was made" in revised.output
    assert not load_saved_url_profile(
        "https://app.example.test/"
    ).execution_policy.vulnerability_validation.sqli_non_destructive
    assert list((auto_profile_path("https://app.example.test/").parent / "history").glob("*.yaml"))


def test_post_sql_probe_requires_frozen_permission_before_network(tmp_path, monkeypatch):
    from prometheus.network import ScopeAwareClient
    from tests.test_workflow import _setup

    db, snapshot, _, _ = _setup(tmp_path, individual_action_approval=False)
    seen = []
    try:
        with ScopeAwareClient(
            snapshot,
            request_observer=lambda e: seen.append(e),
            max_redirects=0,
            resolver=lambda h: pytest.fail("DNS must not run"),
            _test_transport=httpx.MockTransport(lambda r: pytest.fail("HTTP must not run")),
        ) as client:
            with pytest.raises(ValueError):
                client.request("POST", "https://app.example.test/profile", sql_form=(("uid", "SAFE_SQLI_A'"),))
        assert not seen
    finally:
        db.close()


def test_runner_discovers_and_tests_post_form_without_model_candidate(tmp_path, monkeypatch):
    from prometheus.autonomous import AutonomousRunner
    from prometheus.storage import ArtifactStore
    from tests.test_workflow import _install_mock_client, _setup

    db, snapshot, run_id, _ = _setup(tmp_path, individual_action_approval=False, sqli=True)
    store = ArtifactStore(tmp_path / "recon_data", snapshot.program.program_id, run_id)
    html = b'<form action="/profile" method="post"><input name="uid"><input name="passw" type="password"></form>'
    storage_path, digest = store.save_raw(html, "text/html")
    db.save_artifact(
        run_id=run_id,
        scope_hash=snapshot.scope_hash,
        request_id=None,
        content_hash=digest,
        storage_path=storage_path,
        media_type="text/html",
        size_bytes=len(html),
        source_url="https://app.example.test/login",
        normalized_url="https://app.example.test/login",
        parent_artifact_id=None,
        discovery_method="fixture",
        depth=0,
    )
    seen = []

    def handler(request):
        seen.append(request)
        fields = parse_qs(request.content.decode())
        value = fields["uid"][0]
        return httpx.Response(
            200,
            headers={"content-type": "text/plain"},
            text=("sqlite3.OperationalError: unrecognized token" if "'" in value else "Login failed"),
        )

    _install_mock_client(monkeypatch, handler)
    monkeypatch.chdir(tmp_path)
    try:
        result = AutonomousRunner(db, snapshot).run(run_id, maximum_actions=3)
        assert result.attempted == 3, result
        assert len(seen) == 3
        assert any("SQL error differential signal" in r for r in result.sql_results)
        with db.transaction() as c:
            assert (
                c.execute("SELECT COUNT(*) FROM findings WHERE run_id=? AND status='verified'", (run_id,)).fetchone()[0]
                == 0
            )
        AutonomousRunner(db, snapshot).run(run_id, maximum_actions=3)
        # A second observed field can be selected, but the completed field must not be repeated.
        assert not any("'" in parse_qs(r.content.decode()).get("uid", [""])[0] for r in seen[3:])
    finally:
        db.close()


def test_post_body_cannot_change_after_policy_authorization(tmp_path, monkeypatch):
    from prometheus.workflow import ApprovalWorkflow
    from tests.test_workflow import _install_mock_client, _setup

    db, snapshot, _, finding_id = _setup(tmp_path, individual_action_approval=False, sqli=True)
    with db.transaction() as c:
        row = c.execute("SELECT record_json FROM findings WHERE finding_id=?", (finding_id,)).fetchone()
        record = json.loads(row[0])
        record["vulnerability_type"] = "SQLI_POST"
        c.execute("UPDATE findings SET record_json=? WHERE finding_id=?", (json.dumps(record), finding_id))
    seen = []
    _install_mock_client(monkeypatch, lambda r: seen.append(r) or httpx.Response(200, text="ok"))

    class ChangedBody(SQLSyntaxProbeValidator):
        def dispatch(self, client, preview):
            return client.request("POST", preview.normalized_url, sql_form=(("uid", "SAFE_SQLI_A_control"),))

    workflow = ApprovalWorkflow(db, validator=ChangedBody())
    try:
        action = workflow.propose(
            snapshot,
            finding_id=finding_id,
            method="POST",
            target_url="https://app.example.test/profile",
            body_template=(("uid", "SAFE_SQLI_A'"),),
            purpose="Synthetic SQL test",
            expected_impact="Record syntax errors",
            risk="Bounded fixture",
            evidence_plan=("Record response",),
        )
        result = workflow.execute(action.action_id, snapshot=snapshot, operator_identity_label="fixture")
        assert result.status == "blocked"
        assert not seen
    finally:
        db.close()


@pytest.mark.parametrize("parameterized,expected", [(False, True), (True, False)])
def test_sqlite_login_differential_through_audited_workflow(tmp_path, monkeypatch, parameterized, expected):
    from prometheus.workflow import ApprovalWorkflow
    from tests.test_workflow import _install_mock_client, _setup

    db, snapshot, run_id, finding_id = _setup(tmp_path, individual_action_approval=False, sqli=True)
    with db.transaction() as c:
        row = c.execute("SELECT record_json FROM findings WHERE finding_id=?", (finding_id,)).fetchone()
        record = json.loads(row[0])
        record["vulnerability_type"] = "SQLI_POST"
        c.execute("UPDATE findings SET record_json=? WHERE finding_id=?", (json.dumps(record), finding_id))
    sql = sqlite3.connect(":memory:")
    sql.execute("CREATE TABLE users (uid TEXT, passw TEXT)")
    bodies = []

    def handler(request):
        assert request.method == "POST"
        fields = parse_qs(request.content.decode())
        uid, pw = fields["uid"][0], fields["passw"][0]
        bodies.append(request.content)
        try:
            if parameterized:
                sql.execute("SELECT uid FROM users WHERE uid=? AND passw=?", (uid, pw)).fetchall()
            else:
                sql.execute(f"SELECT uid FROM users WHERE uid='{uid}' AND passw='{pw}'").fetchall()
            text = "Login failed"
        except sqlite3.OperationalError as exc:
            text = f"sqlite3.OperationalError: {exc}"
        return httpx.Response(200, headers={"content-type": "text/plain"}, text=text)

    _install_mock_client(monkeypatch, handler)
    workflow = ApprovalWorkflow(db, validator=SQLSyntaxProbeValidator())
    excerpts = []
    try:
        for value in ("SAFE_SQLI_A", "SAFE_SQLI_A_control", "SAFE_SQLI_A'"):
            action = workflow.propose(
                snapshot,
                finding_id=finding_id,
                method="POST",
                target_url="https://app.example.test/profile",
                body_template=(("uid", value), ("passw", "SAFE_SQLI_A")),
                purpose="SQL syntax differential",
                expected_impact="Observe SQL error changes",
                risk="Synthetic invalid login may affect counters",
                evidence_plan=("Capture response",),
            )
            result = workflow.execute(action.action_id, snapshot=snapshot, operator_identity_label="fixture")
            assert result.status == "test_attempted", result
            with db.transaction() as c:
                evidence = c.execute(
                    "SELECT record_json FROM evidence WHERE evidence_id=?", (result.evidence_ids[-1],)
                ).fetchone()
            excerpts.append(json.loads(evidence[0])["excerpt"] or "")
        assert bool(sql_error_signal(*excerpts)) is expected
        assert len(bodies) == 3
        with db.transaction() as c:
            assert (
                c.execute(
                    "SELECT COUNT(*) FROM requests WHERE run_id=? AND policy_decision_id IS NOT NULL", (run_id,)
                ).fetchone()[0]
                == 3
            )
            assert (
                c.execute("SELECT status FROM findings WHERE finding_id=?", (finding_id,)).fetchone()[0] != "verified"
            )
    finally:
        db.close()
        sql.close()
