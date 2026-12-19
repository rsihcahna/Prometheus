# SPDX-License-Identifier: AGPL-3.0-only
"""Local evidence interpretation produces review questions, never target actions."""

import json
from pathlib import Path

import httpx
import pytest
from typer.testing import CliRunner

from prometheus import cli
from prometheus.intelligence.interpretation import interpret_surfaces, render_surfaces
from prometheus.intelligence.target import TargetIntelligenceBuilder
from prometheus.storage import ArtifactStore
from tests.test_workflow import _setup


def _artifact(db, snapshot, run, root, url, body, media):
    raw = body.encode()
    path, digest = ArtifactStore(root, snapshot.program.program_id, run).save_raw(raw, media)
    aid, _ = db.save_artifact(
        run_id=run,
        scope_hash=snapshot.scope_hash,
        request_id=None,
        content_hash=digest,
        storage_path=path,
        media_type=media,
        size_bytes=len(raw),
        source_url=url,
        normalized_url=url,
        parent_artifact_id=None,
        discovery_method="owned_saved_fixture",
        depth=0,
    )
    return aid


def test_credential_form_has_evidence_linked_questions_without_guessing_the_database(tmp_path):
    db, snapshot, run, _finding = _setup(tmp_path)
    root = tmp_path / "raw"
    try:
        aid = _artifact(
            db,
            snapshot,
            run,
            root,
            "https://app.example.test/login",
            (
                '<form method="post" action="/session"><input name="username">'
                '<input type="password" name="password" value="never-show-this-password"></form>'
            ),
            "text/html",
        )
        dossier = TargetIntelligenceBuilder(db, data_root=root).build(run)
        cards = interpret_surfaces(dossier)
        card = next(card for card in cards if card.role == "credential_form")
        assert card.url == "https://app.example.test/session"
        assert card.method == "POST"
        assert f"artifact:{aid}" in card.source_refs
        assert card.observation_ids
        assert card.database_context == "unknown"
        text = render_surfaces(cards)
        assert "SQL" in text and "NoSQL" in text
        assert "rate limiting" in text
        assert "never-show-this-password" not in text
        assert "never-show-this-password" not in dossier.model_dump_json()
        assert "not a vulnerability verdict" in text
        assert not card.execution_authorized
    finally:
        db.close()


def test_api_describes_recorded_structure_without_claiming_unauthorized_access(tmp_path):
    db, snapshot, run, _finding = _setup(tmp_path)
    root = tmp_path / "raw"
    try:
        _artifact(
            db,
            snapshot,
            run,
            root,
            "https://app.example.test/api/orders?access_token=private-value",
            json.dumps({"order_id": 7, "owner_id": 2, "email": "private@example.test"}),
            "application/json",
        )
        dossier = TargetIntelligenceBuilder(db, data_root=root).build(run)
        card = next(card for card in interpret_surfaces(dossier) if card.role == "api_data")
        assert "order_id" in " ".join(card.facts)
        assert card.authentication_context == "unknown"
        text = render_surfaces((card,))
        assert "ownership" in text
        assert "private-value" not in text and "private@example.test" not in text
        assert "unauthorized access confirmed" not in text.lower()
        assert not card.execution_authorized
    finally:
        db.close()


def test_login_link_alone_does_not_become_a_credential_form(tmp_path):
    db, snapshot, run, _finding = _setup(tmp_path)
    root = tmp_path / "raw"
    try:
        _artifact(db, snapshot, run, root, "https://app.example.test/", '<a href="/login">Sign in</a>', "text/html")
        cards = interpret_surfaces(TargetIntelligenceBuilder(db, data_root=root).build(run))
        assert not any(card.role == "credential_form" for card in cards)
    finally:
        db.close()


def test_corrupt_artifact_and_excluded_form_do_not_supply_interpretation(tmp_path):
    db, snapshot, run, _finding = _setup(tmp_path)
    root = tmp_path / "raw"
    try:
        _artifact(
            db,
            snapshot,
            run,
            root,
            "https://app.example.test/login",
            ('<form action="https://outside.example.test/session"><input type="password"></form>'),
            "text/html",
        )
        dossier = TargetIntelligenceBuilder(db, data_root=root).build(run)
        assert not any(card.url.startswith("https://outside.example.test") for card in interpret_surfaces(dossier))
        for path in root.rglob("*.raw"):
            path.write_bytes(b"corrupt")
        dossier = TargetIntelligenceBuilder(db, data_root=root).build(run)
        assert not any(card.role == "credential_form" for card in interpret_surfaces(dossier))
        assert any(g.category == "artifact_integrity" for g in dossier.processing_gaps)
    finally:
        db.close()


def test_results_automatically_displays_interpretation_without_model_or_target_calls(tmp_path, monkeypatch):
    from prometheus.ollama import OllamaClient
    from prometheus.verification.engine import VerificationEngine

    db, snapshot, run, _finding = _setup(tmp_path)
    root = tmp_path / "raw"
    try:
        _artifact(
            db,
            snapshot,
            run,
            root,
            "https://app.example.test/login",
            ('<form method="post" action="/session"><input type="password" name="password"></form>'),
            "text/html",
        )
        with db.transaction() as connection:
            before = {
                table: connection.execute(f"SELECT COUNT(*) FROM {table}").fetchone()[0]
                for table in ("requests", "analysis_results", "policy_decisions", "findings")
            }
        database_bytes = Path(db.path).read_bytes()

        def forbidden(*args, **kwargs):
            raise AssertionError("Saved interpretation must not dispatch a model or validation")

        monkeypatch.setattr(OllamaClient, "chat", forbidden)
        monkeypatch.setattr(VerificationEngine, "run", forbidden)
        monkeypatch.setattr(httpx.Client, "request", forbidden)
        result = CliRunner().invoke(
            cli.app, ["results", "--details", "--run", run, "--database", db.path, "--data-root", str(root)]
        )
        assert result.exit_code == 0, result.output
        assert "Surface understanding" in result.output
        assert "credential_form" in result.output
        assert "POST https://app.example.test/session" in result.output
        with db.transaction() as connection:
            after = {table: connection.execute(f"SELECT COUNT(*) FROM {table}").fetchone()[0] for table in before}
        assert after == before
        assert Path(db.path).read_bytes() == database_bytes
    finally:
        db.close()


@pytest.mark.parametrize(
    ("text", "expected"),
    [
        ("SQL syntax error in a saved page", "sql_related_text"),
        ("MongoServerError in a saved page", "nosql_related_text"),
    ],
)
def test_database_related_text_is_linked_to_its_saved_source_without_backend_claim(tmp_path, text, expected):
    db, snapshot, run, _finding = _setup(tmp_path)
    root = tmp_path / "raw"
    try:
        aid = _artifact(
            db,
            snapshot,
            run,
            root,
            "https://app.example.test/login",
            text + ('<form method="post" action="/session"><input type="password" name="password"></form>'),
            "text/html",
        )
        builder = TargetIntelligenceBuilder(db, data_root=root, intelligence_root=tmp_path / "dossier")
        dossier = builder.build(run)
        card = next(card for card in interpret_surfaces(dossier) if card.role == "credential_form")
        assert card.database_context == expected
        builder.save(dossier)
        loaded = builder.load(run)
        assert loaded is not None
        assert any(item.database_context == expected for item in interpret_surfaces(loaded))
        assert f"artifact:{aid}" in card.source_refs
        assert "does not identify the handler's backend" in render_surfaces((card,))
        assert set(card.observation_ids) <= {obs.observation_id for obs in dossier.observations}
    finally:
        db.close()


@pytest.mark.parametrize(
    "body",
    [
        '<!-- <form><input type="password"></form> -->',
        "<script>const example = '<form><input type=\"password\"></form>';</script>",
    ],
)
def test_comment_and_script_example_markup_do_not_become_real_forms(tmp_path, body):
    db, snapshot, run, _finding = _setup(tmp_path)
    root = tmp_path / "raw"
    try:
        _artifact(db, snapshot, run, root, "https://app.example.test/login", body, "text/html")
        cards = interpret_surfaces(TargetIntelligenceBuilder(db, data_root=root).build(run))
        assert not any(card.role == "credential_form" for card in cards)
    finally:
        db.close()


def test_display_budget_and_custom_pii_patterns_are_preserved(tmp_path):
    db, snapshot, run, _finding = _setup(tmp_path)
    root = tmp_path / "raw"
    try:
        _artifact(
            db,
            snapshot,
            run,
            root,
            "https://app.example.test/api/PERSON-ALPHA-123",
            '{"order_id": 7}',
            "application/json",
        )
        dossier = TargetIntelligenceBuilder(db, data_root=root).build(run)
        cards = interpret_surfaces(dossier, pii_patterns=(r"PERSON-[A-Z]+-[0-9]+",))
        text = render_surfaces(cards)
        assert "PERSON-ALPHA-123" not in text
        assert "PERSON-ALPHA-123" not in dossier.to_markdown(pii_patterns=(r"PERSON-[A-Z]+-[0-9]+",))
        small = render_surfaces(cards, maximum_chars=1024)
        assert len(small) <= 1024
        if "Sources:" in small:
            assert all(ref in small for card in cards for ref in card.display_source_refs)
        else:
            assert "omitted" in small
        with pytest.raises(ValueError):
            interpret_surfaces(dossier, maximum=0)
    finally:
        db.close()


def test_captured_200_without_identity_context_is_not_an_access_control_finding(tmp_path):
    from tests.test_intelligence_evidence import request

    db, snapshot, run, _finding = _setup(tmp_path)
    root = tmp_path / "raw"
    try:
        request(db, snapshot, run, "fixture-api", "https://app.example.test/api/orders", status=200)
        cards = interpret_surfaces(TargetIntelligenceBuilder(db, data_root=root).build(run))
        card = next(card for card in cards if card.role == "api_data")
        assert card.authentication_context == "unknown"
        assert "Captured HTTP statuses: 200" in card.facts
        assert "Authentication context is unknown." in card.facts
        assert not card.execution_authorized
    finally:
        db.close()


def test_http_credential_declaration_raises_a_transport_review_question(tmp_path):
    from prometheus.scope import create_run_snapshot

    db, snapshot, _run, _finding = _setup(tmp_path)
    root = tmp_path / "raw"
    try:
        program = snapshot.program.model_copy(
            update={
                "scope": snapshot.program.scope.model_copy(
                    update={"permitted_schemes": ("http", "https"), "permitted_ports": (80, 443)}
                )
            }
        )
        snapshot = create_run_snapshot(program)
        run = db.create_run(snapshot)
        _artifact(
            db,
            snapshot,
            run,
            root,
            "http://app.example.test/login",
            ('<form method="post" action="/session"><input type="password" name="password"></form>'),
            "text/html",
        )
        cards = interpret_surfaces(TargetIntelligenceBuilder(db, data_root=root).build(run))
        card = next(card for card in cards if card.role == "credential_form")
        assert any(question.topic == "Credential transport" for question in card.questions)
        assert "declares an HTTP URL" in render_surfaces((card,))
        assert not card.execution_authorized
    finally:
        db.close()


def test_api_without_identifier_evidence_does_not_get_an_object_ownership_hypothesis(tmp_path):
    db, snapshot, run, _finding = _setup(tmp_path)
    root = tmp_path / "raw"
    try:
        _artifact(db, snapshot, run, root, "https://app.example.test/api/time", '{"time":"noon"}', "application/json")
        card = next(
            card
            for card in interpret_surfaces(TargetIntelligenceBuilder(db, data_root=root).build(run))
            if card.role == "api_data"
        )
        assert all(question.topic != "Object ownership" for question in card.questions)
        assert any(question.topic == "Authentication requirement" for question in card.questions)
    finally:
        db.close()


@pytest.mark.parametrize("with_password", [False, True])
def test_upload_controls_are_interpreted_without_uploading_anything(tmp_path, with_password):
    db, snapshot, run, _finding = _setup(tmp_path)
    root = tmp_path / "raw"
    try:
        password = '<input type="password" name="password">' if with_password else ""
        _artifact(
            db,
            snapshot,
            run,
            root,
            "https://app.example.test/profile",
            (
                '<form method="post" action="/attachments" enctype="multipart/form-data">'
                '<input type="file" name="attachment">' + password + "</form>"
            ),
            "text/html",
        )
        card = next(
            card
            for card in interpret_surfaces(TargetIntelligenceBuilder(db, data_root=root).build(run))
            if card.url == "https://app.example.test/attachments"
        )
        assert card.role == ("credential_form" if with_password else "upload_form")
        assert any(question.topic == "Upload handling" for question in card.questions)
        assert not card.execution_authorized
    finally:
        db.close()
