# SPDX-License-Identifier: AGPL-3.0-only
"""Rules operate on saved fixtures and never produce verified findings."""

import hashlib
import json
from pathlib import Path

import pytest

from prometheus.passive_observations import SavedCapture, analyze_capture
from prometheus.scope import create_run_snapshot
from tests.test_url_scope_run import build

FIXTURE = Path(__file__).parent / "fixtures/passive_observations/capture.json"


def capture(**updates):
    saved = json.loads(FIXTURE.read_text(encoding="utf-8"))
    saved.update(updates)
    body = saved.pop("body").encode()
    return SavedCapture(
        run_id="saved-run",
        artifact_id="saved-artifact",
        artifact_hash=hashlib.sha256(body).hexdigest(),
        body=body,
        location="saved-fixture",
        **saved,
    )


@pytest.mark.parametrize(
    "rule",
    [
        "http_credentials",
        "post_without_csrf_field",
        "session_cookie_flags",
        "missing_csp",
        "missing_frame_options",
        "missing_nosniff",
        "sensitive_path",
        "reflected_input",
    ],
)
def test_each_rule_on_saved_fixture_has_stable_evidence_and_no_verification(rule):
    snapshot = create_run_snapshot(build("http://app.example.test/"))
    first = [item for item in analyze_capture(capture(), snapshot) if item.rule_id == "passive." + rule + ".v1"]
    second = [item for item in analyze_capture(capture(), snapshot) if item.rule_id == "passive." + rule + ".v1"]
    assert first and [item.id for item in first] == [item.id for item in second]
    assert all(item.state == "unverified_observation" for item in first)
    assert all(item.artifact_id == "saved-artifact" and item.artifact_hash for item in first)
    assert all(item.severity_hint in {"informational", "low", "medium"} for item in first)
    assert "synthetic-private-value" not in json.dumps([item.to_dict() for item in first])


def test_hsts_applies_only_to_https_and_unknown_headers_do_not_prove_absence():
    https = create_run_snapshot(build("https://app.example.test/"))
    findings = analyze_capture(capture(url="https://app.example.test/login"), https)
    assert any(item.rule_id == "passive.missing_hsts.v1" for item in findings)
    unknown = analyze_capture(capture(headers_complete=False), create_run_snapshot(build("http://app.example.test/")))
    assert not any("missing_" in item.rule_id for item in unknown)


def test_csrf_field_and_cookie_controls_suppress_corresponding_observations():
    snapshot = create_run_snapshot(build("http://app.example.test/"))
    item = capture(
        body='<form method="post"><input name="csrf_token"><input type="password"></form>',
        headers=[["Set-Cookie", "JSESSIONID=dummy; Secure; HttpOnly; SameSite=Lax"]],
    )
    rows = analyze_capture(item, snapshot)
    assert not any("csrf" in row.rule_id or "cookie_flags" in row.rule_id for row in rows)


def test_reflection_requires_a_recorded_input_not_a_default_or_link():
    snapshot = create_run_snapshot(build("http://app.example.test/"))
    rows = analyze_capture(
        capture(body='<a href="?q=ECHO_CANARY_42">Search</a><input name="uid" value="constant">'), snapshot
    )
    assert not any("reflected" in row.rule_id for row in rows)


def test_recorded_query_echo_in_script_is_reviewable_without_claiming_execution():
    snapshot = create_run_snapshot(build("http://app.example.test/"))
    item = capture(body='<script>const term="ECHO_CANARY_42";</script>')
    rows = [row for row in analyze_capture(item, snapshot) if row.rule_id == "passive.reflected_input.v1"]
    assert len(rows) == 1
    assert rows[0].state == "unverified_observation"
    assert item.body[rows[0].start_byte : rows[0].end_byte] == b'const term="ECHO_CANARY_42";'


def test_out_of_scope_links_and_commented_forms_do_not_create_observations():
    snapshot = create_run_snapshot(build("http://app.example.test/"))
    rows = analyze_capture(
        capture(
            body='<!-- <form method="post"><input type="password"></form> --><a href="http://other.example.test/admin/clients.xls">Other</a>',
            headers_complete=False,
            headers=[],
        ),
        snapshot,
    )
    assert not rows


def test_saved_run_is_read_only_and_rejects_changed_artifact_bytes(tmp_path, monkeypatch):
    import httpx

    from prometheus.passive_observations import analyze_saved_run
    from tests.test_surface_interpretation import _artifact
    from tests.test_workflow import _setup

    db, snapshot, run, _ = _setup(tmp_path)
    raw = tmp_path / "raw"
    _artifact(
        db,
        snapshot,
        run,
        raw,
        "https://app.example.test/login",
        '<form method="post"><input type="password" name="passw"></form><a href="/admin/clients.xls">Download</a>',
        "text/html",
    )
    path = Path(db.path)
    db.close()
    before = path.read_bytes()
    monkeypatch.setattr(httpx.Client, "request", lambda *a, **k: pytest.fail("Passive pass attempted a request"))
    report = analyze_saved_run(path, run, data_root=raw)
    assert report.artifacts_checked == 1
    assert any("csrf" in row.rule_id for row in report.observations)
    assert any("sensitive_path" in row.rule_id for row in report.observations)
    assert not any("missing_" in row.rule_id for row in report.observations)
    assert any("headers were not retained" in gap for gap in report.gaps)
    assert path.read_bytes() == before
    for item in raw.rglob("*.raw"):
        item.write_bytes(b"changed")
    corrupt = analyze_saved_run(path, run, data_root=raw)
    assert not corrupt.observations and corrupt.gaps


def test_recorded_form_submission_can_support_reflection_without_a_new_request():
    snapshot = create_run_snapshot(build("http://app.example.test/"))
    rows = analyze_capture(
        capture(url="http://app.example.test/feedback", submitted_inputs=(("comment", "ECHO_CANARY_42"),)), snapshot
    )
    assert any("reflected_input" in row.rule_id for row in rows)


def test_http_response_does_not_get_an_hsts_observation():
    snapshot = create_run_snapshot(build("http://app.example.test/"))
    assert not any("hsts" in row.rule_id for row in analyze_capture(capture(), snapshot))
