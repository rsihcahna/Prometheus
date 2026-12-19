# SPDX-License-Identifier: AGPL-3.0-only
"""Offline imports retain evidence without granting native execution authority."""

import json

import pytest
from typer.testing import CliRunner

from prometheus.cli import app
from prometheus.config import load_app_config
from prometheus.engagement_ops.planner import choices_for
from prometheus.engagement_ops.state import EngagementStore
from prometheus.native.inventory import NativeReconService, import_native_output
from tests.test_workflow import _setup


def test_import_scope_evidence_duplicates_and_restart(tmp_path):
    from prometheus.database import Database

    db, snapshot, run, _ = _setup(tmp_path, individual_action_approval=False)
    raw = (
        b'{"request":{"endpoint":"https://app.example.test/one?q=secret","method":"GET","source":"https://app.example.test/"}}\n'
        b'{"request":{"endpoint":"https://outside.invalid/two","method":"POST"}}\ninvalid\n'
    )
    try:
        before = EngagementStore(db, snapshot).refresh(run)
        result = import_native_output(
            db, snapshot, run, "katana", raw, target="https://app.example.test/", data_root=tmp_path / "evidence"
        )
        assert result.accepted == 1 and result.excluded == 1 and result.errors == 1
        view = EngagementStore(db, snapshot).read(run)
        assert not any(e["url"].startswith("https://outside.invalid") for e in view.endpoints)
        assert any("one?" in e["url"] for e in view.endpoints)
        assert "secret" not in json.dumps(view.observations)
        assert any(o.get("scope_classification") == "excluded" for o in view.observations)
        assert any(o.get("evidence_ids") == [result.evidence_id] for o in view.observations)
        assert len(view.findings) == len(before.findings)
        count = len(view.observations)
        again = import_native_output(
            db, snapshot, run, "katana", raw, target="https://app.example.test/", data_root=tmp_path / "evidence"
        )
        assert again.evidence_id == result.evidence_id
        assert len(EngagementStore(db, snapshot).read(run).observations) == count
    finally:
        db.close()
    with Database(tmp_path / "workflow.sqlite3") as reopened:
        assert len(EngagementStore(reopened, snapshot).read(run).observations) == count


def test_gau_historical_import_admits_only_in_scope_urls(tmp_path):
    db, snapshot, run, _ = _setup(tmp_path, individual_action_approval=False)
    raw = b"https://app.example.test/legacy/item?id=secretvalue\nhttps://outside.invalid/x\n"
    try:
        result = import_native_output(
            db, snapshot, run, "gau", raw, target="app.example.test", data_root=tmp_path / "evidence"
        )
        assert result.accepted == 1 and result.excluded == 1 and result.errors == 0
        view = EngagementStore(db, snapshot).read(run)
        assert any("legacy/item" in e["url"] for e in view.endpoints)
        assert not any(e["url"].startswith("https://outside.invalid") for e in view.endpoints)
        assert "secretvalue" not in json.dumps(view.observations)
        assert result.status == "imported_unverified"
    finally:
        db.close()


def test_import_rejects_scope_and_stopped_assessment(tmp_path):
    db, snapshot, run, _ = _setup(tmp_path)
    try:
        with pytest.raises(ValueError):
            import_native_output(
                db, snapshot, run, "subfinder", b"", target="outside.invalid", data_root=tmp_path / "evidence"
            )
        db.transition_assessment(run, snapshot, transition="stop", operator_identity_label="fixture", rationale="stop")
        with pytest.raises(ValueError, match="active"):
            import_native_output(
                db, snapshot, run, "subfinder", b"", target="app.example.test", data_root=tmp_path / "evidence"
            )
    finally:
        db.close()


def test_registry_does_not_grant_existing_policy_new_permissions(tmp_path, monkeypatch):
    db, snapshot, run, _ = _setup(tmp_path, individual_action_approval=False)
    monkeypatch.setattr("prometheus.native.tools.run_process", lambda *a, **k: pytest.fail("target launch"))
    try:
        policy_hash = snapshot.policy_hash
        service = NativeReconService(db, snapshot, run, load_app_config().native_tools)
        choices, gaps = choices_for(EngagementStore(db, snapshot).refresh(run), snapshot, native_service=service)
        assert not any(
            c.capability.startswith(("dnsx", "httpx", "subfinder", "katana", "gau", "wafw00f")) for c in choices
        )
        assert any("egress" in g for g in gaps)
        with pytest.raises(ValueError, match="unavailable"):
            service.execute("httpx", {"target": "https://app.example.test/"})
        assert snapshot.policy_hash == policy_hash
        with db.transaction() as conn:
            assert conn.execute("SELECT COUNT(*) FROM policy_decisions WHERE run_id=?", (run,)).fetchone()[0] >= 1
    finally:
        db.close()


def test_foreign_evidence_cannot_be_admitted(tmp_path):
    db, snapshot, run, _ = _setup(tmp_path)
    try:
        with pytest.raises(ValueError, match="evidence"):
            EngagementStore(db, snapshot).admit_native_observation(
                run, {"host": "app.example.test"}, "foreign", "synthetic"
            )
    finally:
        db.close()


def test_native_cli_reports_optional_tools_without_raw_traceback():
    result = CliRunner().invoke(app, ["native", "status"])
    assert result.exit_code == 0, result.output
    assert "subfinder" in result.output and "egress" in result.output
    assert "core application" in result.output.lower()


def test_defaults_preserve_optional_disabled_config():
    cfg = load_app_config().native_tools
    assert not any(getattr(cfg, name).enabled for name in ("subfinder", "dnsx", "httpx", "katana", "gau", "wafw00f"))


def test_dns_history_and_excluded_addresses_do_not_grant_targets(tmp_path):
    db, snapshot, run, _ = _setup(tmp_path)
    try:
        for ip in ("127.0.0.1", "192.0.2.3"):
            import_native_output(
                db,
                snapshot,
                run,
                "dnsx",
                json.dumps({"host": "app.example.test", "a": [ip]}).encode(),
                target="app.example.test",
                data_root=tmp_path / "evidence",
            )
        view = EngagementStore(db, snapshot).read(run)
        dns = [o for o in view.observations if o.get("records")]
        assert len(dns) == 2
        assert all(o["records"][0]["destination_classification"] == "excluded_or_unverified_destination" for o in dns)
        assert all(a["host"] not in {"127.0.0.1", "192.0.2.3"} for a in view.assets)
    finally:
        db.close()


def test_cli_json_inventory_is_machine_readable():
    result = CliRunner().invoke(app, ["native", "status", "--json"])
    assert result.exit_code == 0
    data = json.loads(result.output)
    assert len(data) == 6 and all(not r["execution_available"] for r in data)
    assert {row["tool"] for row in data} == {"subfinder", "dnsx", "httpx", "katana", "gau", "wafw00f"}


def test_cli_import_actual_entrypoint_and_malformed_exit(tmp_path):
    # This route reloads/validates the frozen profile. The older workflow
    # helper's model_copy default has a 20-request program / 100-request policy;
    # use matching limits rather than weakening production configuration checks.
    db, snapshot, run, _ = _setup(tmp_path, maximum_requests=100)
    db.close()
    p = tmp_path / "subdomains.jsonl"
    p.write_bytes(b'{"host":"app.example.test"}\nmalformed\n')
    result = CliRunner().invoke(
        app,
        [
            "native",
            "import-output",
            "--tool",
            "subfinder",
            "--input",
            str(p),
            "--target",
            "app.example.test",
            "--database",
            str(tmp_path / "workflow.sqlite3"),
            "--data-root",
            str(tmp_path / "evidence"),
        ],
    )
    assert result.exit_code == 1 and "parsing_error" in result.output
    assert "no native execution" in result.output.lower()


def test_native_readiness_keeps_independent_planning_functional(tmp_path, monkeypatch):
    import asyncio

    import httpx

    from prometheus.engagement_ops.loop import EngagementLoop
    from tests.test_engagement_loop import LocalPlanner
    from tests.test_workflow import _install_mock_client

    db, snapshot, run, _ = _setup(tmp_path, individual_action_approval=False)
    _install_mock_client(
        monkeypatch, lambda r: httpx.Response(200, headers={"content-type": "text/plain"}, text="fixture")
    )
    try:
        model = LocalPlanner()
        service = NativeReconService(db, snapshot, run, load_app_config().native_tools)
        result = asyncio.run(
            EngagementLoop(
                db, snapshot, model, load_app_config(), native_service=service, data_root=tmp_path / "evidence"
            ).run(run)
        )
        assert not result.failed and result.tool_calls == 1 and result.iterations == 2
        assert all(
            not any(c["capability"].startswith("dnsx") for c in ctx["available_choices"]) for ctx in model.contexts
        )
    finally:
        db.close()


def test_equivalent_input_hostname_has_same_import_identity(tmp_path):
    db, snapshot, run, _ = _setup(tmp_path)
    try:
        raw = b'{"host":"app.example.test"}'
        first = import_native_output(
            db, snapshot, run, "subfinder", raw, target="app.example.test", data_root=tmp_path / "evidence"
        )
        again = import_native_output(
            db, snapshot, run, "subfinder", raw, target="APP.EXAMPLE.TEST.", data_root=tmp_path / "evidence"
        )
        assert first.evidence_id == again.evidence_id
    finally:
        db.close()
