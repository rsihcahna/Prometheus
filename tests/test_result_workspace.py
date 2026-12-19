# SPDX-License-Identifier: AGPL-3.0-only
"""Offline workspace exports use real scoped records and inert embedded data."""

import hashlib
import json
import re
from pathlib import Path

import httpx
import pytest
import typer
from typer.testing import CliRunner

from prometheus import cli
from prometheus.result_workspace import default_results_root, export_workspace
from tests.test_surface_interpretation import _artifact
from tests.test_workflow import _setup


def _payload(path):
    text = path.read_text(encoding="utf-8")
    match = re.search(r'<script id="pw-run-data" type="application/json">(.*?)</script>', text, re.S)
    return text, json.loads(match.group(1))


def test_platform_directories_and_override(monkeypatch, tmp_path):
    monkeypatch.delenv("PROMETHEUS_RESULTS_DIR", raising=False)
    assert str(default_results_root(system="Windows")) == r"D:\PrometheusResults"
    assert default_results_root(system="Linux", home=tmp_path) == tmp_path / "Downloads/Prometheus-Results"
    monkeypatch.setenv("PROMETHEUS_RESULTS_DIR", str(tmp_path / "custom"))
    assert default_results_root() == tmp_path / "custom"


def test_linux_sudo_uses_operator_downloads_and_file_ownership(monkeypatch, tmp_path):
    import os
    import sys
    from types import SimpleNamespace

    from prometheus import result_workspace

    monkeypatch.delenv("PROMETHEUS_RESULTS_DIR", raising=False)
    monkeypatch.setenv("SUDO_USER", "lab-operator")
    monkeypatch.setattr(result_workspace.platform, "system", lambda: "Linux")
    account = SimpleNamespace(pw_dir=str(tmp_path / "operator"), pw_uid=1000, pw_gid=1000)
    monkeypatch.setitem(sys.modules, "pwd", SimpleNamespace(getpwnam=lambda name: account))
    monkeypatch.setattr(os, "geteuid", lambda: 0, raising=False)
    owners = []
    monkeypatch.setattr(os, "chown", lambda path, uid, gid: owners.append((uid, gid)), raising=False)
    assert default_results_root() == tmp_path / "operator/Downloads/Prometheus-Results"
    result_workspace._atomic(tmp_path / "saved.html", "safe report")
    assert owners == [(1000, 1000)]


def test_workspace_has_real_evidence_and_preserves_database(tmp_path):
    db, snapshot, run, _ = _setup(tmp_path)
    raw = tmp_path / "raw"
    _artifact(
        db,
        snapshot,
        run,
        raw,
        "https://app.example.test/login",
        '<form action="/session" method="post"><input name="uid"><input type="password" name="password" value="do-not-export"></form>',
        "text/html",
    )
    path = Path(db.path)
    db.close()
    before = hashlib.sha256(path.read_bytes()).hexdigest()
    page = export_workspace(path, run, data_root=raw, output_root=tmp_path / "results")
    html, data = _payload(page)
    assert data["run"]["id"] == run
    assert any(card["role"] == "credential_form" for card in data["intelligence"])
    assert any(ep["method"] == "POST" and ep["path"] == "/session" for ep in data["endpoints"])
    assert "do-not-export" not in html
    assert "Example Bounty" not in html and "fixtureReport" not in html
    assert "pw-theme" in html and "pw-mode" in html
    assert (page.parent / "assessment.md").is_file()
    assert (page.parent / "assessment.json").is_file()
    assert (page.parent.parent / "index.html").is_file()
    assert hashlib.sha256(path.read_bytes()).hexdigest() == before
    assert export_workspace(path, run, data_root=raw, output_root=page.parent.parent) == page


def test_results_command_generates_html_automatically(monkeypatch, tmp_path):
    db, _snapshot, run, _ = _setup(tmp_path)
    path = db.path
    db.close()
    monkeypatch.setenv("PROMETHEUS_RESULTS_DIR", str(tmp_path / "out"))
    result = CliRunner().invoke(
        cli.app, ["results", "--run", run, "--database", path, "--data-root", str(tmp_path / "raw")]
    )
    assert result.exit_code == 0, result.output
    assert "Results webpage:" in result.output
    assert len(list((tmp_path / "out").glob("*/index.html"))) == 1


def test_unknown_run_cannot_create_a_workspace(tmp_path):
    db, _snapshot, _run, _ = _setup(tmp_path)
    path = db.path
    db.close()
    with pytest.raises(ValueError):
        export_workspace(path, "../escape", output_root=tmp_path / "out")
    assert not (tmp_path / "out").exists()


@pytest.mark.parametrize("fail", [False, True])
def test_automatic_export_after_run_success_or_failure(tmp_path, monkeypatch, fail):
    from prometheus.database import Database
    from prometheus.result_workspace import install_auto_workspaces

    db, snapshot, _run, _finding = _setup(tmp_path)
    path = Path(db.path)
    db.close()
    app = typer.Typer()
    recon = typer.Typer()
    app.add_typer(recon, name="recon")
    created = []

    @recon.command("run")
    def command(database_path: Path = typer.Option(..., "--database")):
        with Database(database_path) as database:
            created.append(database.create_run(snapshot, status="stopped" if fail else "completed"))
        if fail:
            raise RuntimeError("Synthetic interrupted run")

    install_auto_workspaces(app)
    result = CliRunner().invoke(app, ["recon", "run", "--database", str(path)])
    assert (result.exit_code != 0) == fail
    assert "Results webpage:" in result.output
    pages = list((tmp_path / "generated-results").glob("*/index.html"))
    assert len(pages) == 1
    assert _payload(pages[0])[1]["run"]["id"] == created[0]


def test_escaping_run_isolation_and_refresh_preserve_other_pages(tmp_path, monkeypatch):
    db, snapshot, first, _finding = _setup(tmp_path)
    raw = tmp_path / "raw"
    _artifact(
        db,
        snapshot,
        first,
        raw,
        "https://app.example.test/api/orders",
        '{"order_id":1,"note":"</script><script>globalThis.pwned=true</script>"}',
        "application/json",
    )
    second = db.create_run(snapshot, status="created")
    path = db.path
    db.close()

    def no_network(*args, **kwargs):
        raise AssertionError("Workspace export must stay offline")

    monkeypatch.setattr(httpx.Client, "request", no_network)
    out = tmp_path / "out"
    first_page = export_workspace(path, first, data_root=raw, output_root=out)
    first_bytes = first_page.read_bytes()
    second_page = export_workspace(path, second, data_root=raw, output_root=out)
    assert first_page.read_bytes() == first_bytes
    assert _payload(second_page)[1]["run"]["id"] == second
    assert not _payload(second_page)[1]["intelligence"]
    assert "globalThis.pwned" not in first_page.read_text(encoding="utf-8")
    index = (out / "index.html").read_text(encoding="utf-8")
    assert first_page.parent.name in index and second_page.parent.name in index


def test_actual_report_is_available_with_original_ledger_state(tmp_path):
    from prometheus.reports import ReportService
    from tests.test_reports import _complete_inputs, _report_fixture

    db, run, finding, *_ = _report_fixture(tmp_path)
    service = ReportService(db, report_root=tmp_path / "drafts")
    draft = service.create_draft(finding.finding_id, inputs=_complete_inputs())
    path = db.path
    db.close()
    page = export_workspace(path, run, output_root=tmp_path / "out", data_root=tmp_path / "raw")
    text, data = _payload(page)
    assert len(data["reports"]) == 1
    report = data["reports"][0]
    assert report["report_id"] == draft.document.report_id
    assert report["ledger_status"] == "draft"
    assert (page.parent / report["markdown_file"]).is_file()
    assert (page.parent / report["json_file"]).is_file()
    assert "synthetic-report-secret" not in text
    assert "researcher@example.test" not in text


def test_finding_title_cannot_escape_embedded_json(tmp_path):
    db, _snapshot, run, finding = _setup(tmp_path)
    malicious = "</script><script>globalThis.pwned=true</script>"
    with db.transaction() as c:
        row = c.execute("SELECT record_json FROM findings WHERE finding_id=?", (finding,)).fetchone()
        record = json.loads(row[0])
        record["title"] = malicious
        c.execute(
            "UPDATE findings SET title=?, record_json=? WHERE finding_id=?",
            (malicious, json.dumps(record), finding),
        )
    path = db.path
    db.close()
    page = export_workspace(path, run, output_root=tmp_path / "out", data_root=tmp_path / "raw")
    text, data = _payload(page)
    assert data["findings"][0]["title"] == malicious
    assert malicious not in text
    assert r"\u003c/script\u003e" in text


def test_frozen_scope_tampering_cannot_be_exported(tmp_path):
    db, _snapshot, run, _ = _setup(tmp_path)
    with db.transaction() as c:
        row = c.execute("SELECT snapshot_json FROM runs WHERE run_id=?", (run,)).fetchone()
        record = json.loads(row[0])
        record["program"]["program_name"] = "Changed profile"
        c.execute("UPDATE runs SET snapshot_json=? WHERE run_id=?", (json.dumps(record), run))
    path = db.path
    db.close()
    with pytest.raises(ValueError, match="scope integrity"):
        export_workspace(path, run, output_root=tmp_path / "out")
    assert not (tmp_path / "out").exists()


def test_display_redaction_cannot_merge_two_run_directories(tmp_path):
    db, _snapshot, first, _ = _setup(tmp_path)
    with db.transaction() as c:
        frozen = c.execute("SELECT snapshot_json FROM runs WHERE run_id=?", (first,)).fetchone()[0]
    from prometheus.config import ProgramConfig
    from prometheus.scope import create_run_snapshot

    second = db.create_run(create_run_snapshot(ProgramConfig.model_validate(json.loads(frozen)["program"])))
    path = db.path
    db.close()
    patterns = (re.escape(first), re.escape(second))
    one = export_workspace(path, first, output_root=tmp_path / "out", pii_patterns=patterns)
    two = export_workspace(path, second, output_root=tmp_path / "out", pii_patterns=patterns)
    assert one != two
    assert _payload(one)[1]["run"]["id"] == _payload(two)[1]["run"]["id"] == "[REDACTED_PII]"
    assert one.parent.name in (one.parent.parent / "index.html").read_text(encoding="utf-8")
    assert two.parent.name in (two.parent.parent / "index.html").read_text(encoding="utf-8")


def test_historical_profile_gets_metadata_page_without_reinterpreting_scope(tmp_path):
    db, snapshot, _initial_run, _ = _setup(tmp_path)
    run = db.create_run(snapshot)
    with db.transaction() as c:
        frozen = json.loads(c.execute("SELECT snapshot_json FROM runs WHERE run_id=?", (run,)).fetchone()[0])
        # A later optional default changes reconstruction, not the original bytes.
        del frozen["program"]["scope"]["private_lab_hosts"]
        digest = hashlib.sha256(
            json.dumps(frozen["program"], sort_keys=True, separators=(",", ":")).encode()
        ).hexdigest()
        frozen["scope_hash"] = digest
        c.execute("UPDATE runs SET snapshot_json=?, scope_hash=? WHERE run_id=?", (json.dumps(frozen), digest, run))
    path = db.path
    db.close()
    page = export_workspace(path, run, output_root=tmp_path / "out")
    data = _payload(page)[1]
    assert data["run"]["scope_hash"] == digest
    assert not data["findings"] and not data["intelligence"]
    assert "Metadata-only archive" in data["gaps"][0]
