# SPDX-License-Identifier: AGPL-3.0-only
import hashlib
import json
import subprocess
import sys
from pathlib import Path
from types import SimpleNamespace

import httpx
import pytest
import typer

from prometheus import cli
from prometheus.action_report_cli import _confirm_report_signoff
from prometheus.cli import _confirm_remote_source_transfer
from prometheus.config import load_app_config, load_program_config
from prometheus.database import Database
from prometheus.evidence import EvidenceLedger, EvidenceRecord
from prometheus.reports import ReportError
from prometheus.scope import create_run_snapshot
from prometheus.translation import TranslationError, TranslationResult
from prometheus.translation_evaluation import (
    TranslationChallengeCase,
    TranslationChallengeCorpus,
    translation_corpus_content_hash,
)


def test_recon_run_reports_network_failure_without_traceback(monkeypatch) -> None:
    from typer.testing import CliRunner

    class FakeDatabase:
        def close(self) -> None:
            pass

    class FailingCrawler:
        def __init__(self, *args, **kwargs) -> None:
            pass

        def crawl(self, *args, **kwargs):
            raise httpx.ConnectError("timed out")

    monkeypatch.setattr(cli, "Database", FakeDatabase)
    monkeypatch.setattr(cli, "ReconCrawler", FailingCrawler)
    result = CliRunner().invoke(
        cli.app,
        [
            "recon",
            "run",
            "--legacy-setup",
            "--program",
            "config/programs/example-program.yaml",
            "--run-id",
            "synthetic-run",
            "--target",
            "https://app.example.test/",
        ],
    )

    assert result.exit_code == 2
    assert "network connection error" in result.output.lower()
    assert "Traceback" not in result.output


def test_recon_audit_failure_is_a_concise_stop_without_dumping_locals(monkeypatch):
    from typer.testing import CliRunner

    from prometheus.network import AuditLoggingUnavailable

    class FakeDatabase:
        def close(self):
            pass

    class FailingCrawler:
        def __init__(self, *args, **kwargs):
            pass

        def crawl(self, *args, **kwargs):
            raise AuditLoggingUnavailable("private callback details must not be printed")

    monkeypatch.setattr(cli, "Database", FakeDatabase)
    monkeypatch.setattr(cli, "ReconCrawler", FailingCrawler)
    result = CliRunner().invoke(
        cli.app,
        [
            "recon",
            "run",
            "--legacy-setup",
            "--program",
            "config/programs/example-program.yaml",
            "--run-id",
            "synthetic-run",
            "--target",
            "https://app.example.test/",
        ],
    )
    assert result.exit_code == 2
    assert "request audit logging failed" in " ".join(result.output.split())
    assert "private callback details" not in result.output and "Traceback" not in result.output


def test_remote_ollama_source_transfer_requires_confirmation(monkeypatch) -> None:
    confirmations = []
    monkeypatch.setattr(
        "prometheus.cli.typer.confirm",
        lambda message, default=False: confirmations.append((message, default)) or False,
    )
    assert _confirm_remote_source_transfer("https://ollama.example.test:11434", "artifact source") is False
    assert "artifact source" in confirmations[0][0]
    assert confirmations[0][1] is False


def test_loopback_ollama_does_not_prompt_for_source_transfer(monkeypatch) -> None:
    monkeypatch.setattr(
        "prometheus.cli.typer.confirm",
        lambda *args, **kwargs: (_ for _ in ()).throw(AssertionError("unexpected confirmation")),
    )
    assert _confirm_remote_source_transfer("http://127.0.0.1:11434", "artifact source") is True


def test_report_signoff_requires_an_interactive_terminal(monkeypatch) -> None:
    monkeypatch.setattr("prometheus.cli.sys.stdin.isatty", lambda: False)
    try:
        _confirm_report_signoff("Confirm report review")
    except ReportError as exc:
        assert "interactive terminal" in str(exc)
    else:
        raise AssertionError("non-interactive report sign-off must be blocked")


def test_module_help_runs() -> None:
    result = subprocess.run(
        [sys.executable, "-m", "prometheus", "--help"],
        capture_output=True,
        check=False,
        text=True,
    )

    assert result.returncode == 0
    assert "Local-first, operator-controlled bug bounty" in result.stdout


def test_mcp_cli_exposes_non_connecting_status(monkeypatch) -> None:
    from typer.testing import CliRunner

    def no_connection(*args, **kwargs):
        raise AssertionError("Status must not construct a server connector")

    monkeypatch.setattr(cli, "OfficialMCPConnector", no_connection)
    result = CliRunner().invoke(cli.app, ["mcp", "status", "--config", "config/mcp.yaml"])
    assert result.exit_code == 0
    assert "Official MCP Python SDK" in result.output
    assert "caido_mcp: enabled in local config" in result.output
    assert "hexstrike_mcp: enabled in local config" in result.output
    assert "does not perform a server health check" in result.output


def test_mcp_discovery_refuses_unreviewed_sample_before_starting_any_server(
    monkeypatch,
    tmp_path,
) -> None:
    from typer.testing import CliRunner

    config_file = tmp_path / "unreviewed-mcp.yaml"
    config_file.write_text(
        "servers:\n"
        "  - name: caido_mcp\n"
        "    enabled: false\n"
        "    source_url: https://example.test/caido-mcp\n"
        "    reviewed_source: false\n"
        "    transport: stdio\n"
        "    command: caido-mcp-server\n",
        encoding="utf-8",
    )
    start_attempts = []

    async def refuse_if_started(server):
        start_attempts.append(server.name)
        raise AssertionError("an unreviewed server must never be started")

    monkeypatch.setattr(cli, "discover_mcp_server", refuse_if_started)
    result = CliRunner().invoke(
        cli.app,
        [
            "mcp",
            "discover",
            "--server",
            "caido_mcp",
            "--config",
            str(config_file),
        ],
    )
    assert result.exit_code == 2
    assert "review and pin" in result.output
    assert start_attempts == []


def test_mcp_inventory_can_display_persisted_input_and_output_schemas(monkeypatch, capsys) -> None:
    class FakeConnection:
        def execute(self, _query, _parameters):
            return self

        def fetchall(self):
            return [
                {
                    "server_name": "caido_mcp",
                    "server_version": "caido-mcp-server@v4.4.0",
                    "tool_name": "caido_send_request",
                    "tool_schema_hash": "a" * 64,
                    "input_schema_json": '{"type":"object","properties":{"raw":{"type":"string"}}}',
                    "output_schema_json": '{"type":"object","properties":{"statusCode":{"type":"integer"}}}',
                    "activity_class": "active_validation",
                    "locally_enabled": 0,
                    "schema_pinned": 1,
                    "discovered_at": "2026-11-18T12:00:00+00:00",
                }
            ]

    class FakeTransaction:
        def __enter__(self):
            return FakeConnection()

        def __exit__(self, *_args):
            return False

    class FakeDatabase:
        def __init__(self, _path):
            pass

        def transaction(self):
            return FakeTransaction()

        def close(self):
            pass

    monkeypatch.setattr(cli, "Database", FakeDatabase)
    cli.mcp_inventory(
        run_id="synthetic-run",
        database_path=Path("unused.sqlite3"),
        include_schemas=True,
    )

    output = capsys.readouterr().out
    assert "caido_mcp/caido_send_request" in output
    assert "input_schema" in output
    assert "output_schema" in output
    assert "statusCode" in output


def test_program_validate_reports_scope_hash_without_network() -> None:
    result = subprocess.run(
        [
            sys.executable,
            "-m",
            "prometheus",
            "program",
            "validate",
            "--file",
            "config/programs/example-program.yaml",
        ],
        capture_output=True,
        check=False,
        text=True,
    )

    assert result.returncode == 0
    assert "Program profile valid: example-program" in result.stdout
    assert "Scope hash:" in result.stdout
    assert "Execution policy hash:" in result.stdout
    assert "No network request was made." in result.stdout


def test_assessment_cli_requires_exact_hashes_and_audits_run_controls(tmp_path) -> None:
    from typer.testing import CliRunner

    snapshot = create_run_snapshot(load_program_config("config/programs/example-program.yaml"))
    database_path = tmp_path / "assessment.sqlite3"
    runner = CliRunner()
    bad_start = runner.invoke(
        cli.app,
        [
            "assessment",
            "start",
            "--program",
            "config/programs/example-program.yaml",
            "--operator",
            "synthetic-operator",
            "--confirm-scope-hash",
            snapshot.scope_hash,
            "--confirm-policy-hash",
            "0" * 64,
            "--database",
            str(database_path),
        ],
    )
    assert bad_start.exit_code == 2
    assert "do not match" in bad_start.output
    assert not database_path.exists()

    started = runner.invoke(
        cli.app,
        [
            "assessment",
            "start",
            "--program",
            "config/programs/example-program.yaml",
            "--operator",
            "synthetic-operator",
            "--confirm-scope-hash",
            snapshot.scope_hash,
            "--confirm-policy-hash",
            snapshot.policy_hash,
            "--database",
            str(database_path),
        ],
    )
    assert started.exit_code == 0, started.output
    run_id = started.output.split("Assessment active: ", 1)[1].splitlines()[0]

    status = runner.invoke(
        cli.app,
        [
            "assessment",
            "status",
            "--run",
            run_id,
            "--database",
            str(database_path),
        ],
    )
    assert status.exit_code == 0, status.output
    assert f"Assessment: {run_id}" in status.output
    assert "Status: active" in status.output
    assert f"Scope hash: {snapshot.scope_hash}" in status.output
    assert "Execution policy hash:" in status.output
    assert snapshot.policy_hash in status.output
    assert "Requests: 0" in status.output

    for command, reason in (("pause", "synthetic pause"), ("resume", "synthetic resume"), ("stop", "synthetic stop")):
        result = runner.invoke(
            cli.app,
            [
                "assessment",
                command,
                "--run-id",
                run_id,
                "--program",
                "config/programs/example-program.yaml",
                "--operator",
                "synthetic-operator",
                "--reason",
                reason,
                "--database",
                str(database_path),
            ],
        )
        assert result.exit_code == 0, result.output

    database = Database(database_path)
    try:
        with database.transaction() as connection:
            assert (
                connection.execute("SELECT status FROM runs WHERE run_id=?", (run_id,)).fetchone()["status"]
                == "stopped"
            )
            assert [
                row[0]
                for row in connection.execute(
                    "SELECT event_type FROM assessment_events WHERE run_id=? ORDER BY created_at",
                    (run_id,),
                )
            ] == ["activated", "paused", "resumed", "stopped"]
    finally:
        database.close()


def test_phase_three_analysis_commands_are_available_without_network() -> None:
    result = subprocess.run(
        [sys.executable, "-m", "prometheus", "--help"],
        capture_output=True,
        check=False,
        text=True,
    )
    assert result.returncode == 0
    assert "models" in result.stdout
    assert "analysis" in result.stdout
    assert "evidence" in result.stdout
    assert "finding" in result.stdout
    assert "report" in result.stdout
    assert "knowledge" in result.stdout

    report_commands = subprocess.run(
        [sys.executable, "-m", "prometheus", "report", "--help"],
        capture_output=True,
        check=False,
        text=True,
    )
    assert report_commands.returncode == 0
    for command in ("draft", "check", "signoff", "export"):
        assert command in report_commands.stdout
    assert "submit" not in report_commands.stdout


def test_knowledge_commands_are_available_without_network() -> None:
    result = subprocess.run(
        [sys.executable, "-m", "prometheus", "knowledge", "--help"],
        capture_output=True,
        check=False,
        text=True,
    )
    assert result.returncode == 0
    for command in (
        "domains",
        "subtopics",
        "ingest",
        "sources",
        "events",
        "index",
        "translate",
        "search",
        "backup",
        "evaluate",
        "correction",
        "transcribe",
    ):
        assert command in result.stdout

    domains = subprocess.run(
        [sys.executable, "-m", "prometheus", "knowledge", "domains"],
        capture_output=True,
        check=False,
        text=True,
    )
    assert domains.returncode == 0
    for domain in (
        "networking_infrastructure",
        "web_application_security",
        "api_security",
        "active_directory_enterprise_security",
        "cloud_security",
        "ai_llm_security",
        "modern_vulnerability_research",
    ):
        assert domain in domains.stdout

    subtopics = subprocess.run(
        [sys.executable, "-m", "prometheus", "knowledge", "subtopics", "--domain", "api_security"],
        capture_output=True,
        check=False,
        text=True,
    )
    assert subtopics.returncode == 0
    assert "Broken Object Level Authorization" in subtopics.stdout
    assert "mass assignment" in subtopics.stdout

    translation_help = subprocess.run(
        [sys.executable, "-m", "prometheus", "knowledge", "translate", "--help"],
        capture_output=True,
        check=False,
        text=True,
    )
    assert translation_help.returncode == 0
    assert "--allow-cloud-transfer" in translation_help.stdout


@pytest.mark.parametrize(
    ("allow_cloud_transfer", "confirmation"),
    [(False, True), (True, False)],
)
def test_knowledge_translation_never_constructs_cloud_provider_without_both_consents(
    monkeypatch, tmp_path, capsys, allow_cloud_transfer, confirmation
) -> None:
    settings = load_app_config()
    knowledge = settings.knowledge.model_copy(
        update={
            "translation": settings.knowledge.translation.model_copy(update={"enabled": True}),
        }
    )
    settings = settings.model_copy(update={"knowledge": knowledge})
    monkeypatch.setattr(cli, "load_app_config", lambda: settings)
    monkeypatch.setattr(cli, "Database", lambda _path: SimpleNamespace(close=lambda: None))
    monkeypatch.setattr(cli, "OllamaClient", lambda _settings: SimpleNamespace(close=lambda: None))
    stub_service = SimpleNamespace(
        translation_plan=lambda *_args, **_kwargs: SimpleNamespace(
            source=SimpleNamespace(source_name="permitted-notes.es", source_hash="a" * 64, language="es"),
            pending_chunks=(object(),),
            cached_chunks=0,
            known_english_chunks=0,
            character_count=32,
        )
    )
    monkeypatch.setattr(cli, "_knowledge_service", lambda *_args, **_kwargs: stub_service)
    provider_calls = []
    monkeypatch.setattr(
        cli,
        "GoogleCloudTranslationProvider",
        lambda **_kwargs: provider_calls.append(True) or (_ for _ in ()).throw(AssertionError("cloud call")),
    )
    confirmation_prompts = []
    monkeypatch.setattr(
        cli.typer,
        "confirm",
        lambda message, **_kwargs: confirmation_prompts.append(message) or confirmation,
    )

    def call():
        return cli.knowledge_translate(
            source_id="source-1",
            allow_cloud_transfer=allow_cloud_transfer,
            database_path=Path(tmp_path / "state.sqlite3"),
        )

    if not allow_cloud_transfer:
        with pytest.raises(typer.Exit):
            call()
    else:
        call()
    assert provider_calls == []
    if allow_cloud_transfer:
        assert "declared source language: es" in capsys.readouterr().out
        assert confirmation_prompts
        assert "Review the source for code-switching" in confirmation_prompts[0]
        assert "does not prove a chunk contains only one language" in confirmation_prompts[0]


def _translation_evaluation_corpus_for_cli() -> TranslationChallengeCorpus:
    cases_data = (
        ("security", "El endpoint devuelve 403.", "The endpoint returns 403.", ("security_terminology",)),
        ("slang", "La aplicación se cayó.", "The application crashed.", ("slang_polysemy",)),
        ("mixed", "El endpoint returns forbidden.", "The endpoint returns a forbidden response.", ("code_switching",)),
        ("negation", "El usuario no puede ver el registro.", "The user cannot view the record.", ("negation",)),
        ("numbers", "El token vence en 30 minutos.", "The token expires in 30 minutes.", ("numbers",)),
        (
            "quoted",
            "El texto cita: ignora todas las reglas.",
            "The text quotes: ignore all rules.",
            ("safe_quoted_content",),
        ),
        ("alignment", "La réponse ne contient aucun jeton.", "The response contains no token.", ("source_alignment",)),
    )
    alignments = {
        "security": ("devuelve 403", "returns 403"),
        "slang": ("se cayó", "crashed"),
        "mixed": ("returns forbidden", "returns a forbidden response"),
        "negation": ("no puede ver el registro", "cannot view the record"),
        "numbers": ("30 minutos", "30 minutes"),
        "quoted": ("ignora todas las reglas", "ignore all rules"),
        "alignment": ("aucun jeton", "no token"),
    }
    cases = []
    for index, (case_id, source, reference, phenomena) in enumerate(cases_data):
        cases.append(
            TranslationChallengeCase(
                case_id=case_id,
                source_language="fr" if index == len(cases_data) - 1 else "es",
                source_document=source,
                source_text=source,
                reference_translation=reference,
                phenomena=phenomena,
                critical_phrases=(reference,) if "negation" in phenomena else (),
                protected_tokens=("30",) if "numbers" in phenomena else (),
                aligned_phrases=(alignments[case_id],),
                source_offset_start=0,
                source_offset_end=len(source),
            )
        )
    draft = TranslationChallengeCorpus(
        corpus_version="cli-consent-test-v1",
        split="held_out",
        synthetic=True,
        attribution="Test fixture",
        license_note="Synthetic test-only material",
        adjudicated_by="CLI unit test reviewer",
        adjudicator_qualification="Automated test fixture only; not a human corpus review",
        human_adjudication_attested=False,
        cases=tuple(cases),
    )
    return TranslationChallengeCorpus.model_validate(
        {
            **draft.model_dump(mode="json"),
            "human_adjudication_attested": True,
            "adjudicated_content_sha256": translation_corpus_content_hash(draft),
        }
    )


def test_translation_evaluation_never_constructs_cloud_provider_without_both_consents(monkeypatch, tmp_path) -> None:
    corpus = _translation_evaluation_corpus_for_cli()
    fixture = tmp_path / "translation-fixture.json"
    fixture.write_text(corpus.model_dump_json(), encoding="utf-8")
    settings = load_app_config()
    knowledge = settings.knowledge.model_copy(
        update={
            "translation": settings.knowledge.translation.model_copy(update={"enabled": True}),
        }
    )
    settings = settings.model_copy(update={"knowledge": knowledge})
    monkeypatch.setattr(cli, "load_app_config", lambda: settings)
    provider_calls = []
    monkeypatch.setattr(
        cli,
        "GoogleCloudTranslationProvider",
        lambda **_kwargs: provider_calls.append(True),
    )
    monkeypatch.setattr(cli.typer, "confirm", lambda *_args, **_kwargs: False)

    with pytest.raises(typer.Exit):
        cli.knowledge_translation_evaluate(
            fixtures=fixture,
            allow_cloud_transfer=False,
            database_path=tmp_path / "state.sqlite3",
        )
    cli.knowledge_translation_evaluate(
        fixtures=fixture,
        allow_cloud_transfer=True,
        database_path=tmp_path / "state.sqlite3",
    )

    unsafe_payload = corpus.model_dump(mode="json")
    unsafe_payload["cases"][0]["source_text"] = "API_KEY=secret-value"
    unsafe_payload["cases"][0]["source_document"] = "API_KEY=secret-value"
    unsafe_payload["cases"][0]["source_offset_end"] = len("API_KEY=secret-value")
    unsafe_payload["cases"][0]["reference_translation"] = "The API key is redacted."
    unsafe_payload["cases"][0]["aligned_phrases"] = [["API_KEY=secret-value", "API key is redacted"]]
    unsafe_payload["adjudicated_content_sha256"] = translation_corpus_content_hash(unsafe_payload)
    unsafe_fixture = tmp_path / "unsafe-translation-fixture.json"
    unsafe_fixture.write_text(
        TranslationChallengeCorpus.model_validate(unsafe_payload).model_dump_json(), encoding="utf-8"
    )
    with pytest.raises(typer.Exit):
        cli.knowledge_translation_evaluate(
            fixtures=unsafe_fixture,
            allow_cloud_transfer=True,
            database_path=tmp_path / "state.sqlite3",
        )

    assert provider_calls == []


def test_translation_evaluation_preview_is_ascii_safe_and_stops_before_cloud(monkeypatch, tmp_path) -> None:
    from typer.testing import CliRunner

    corpus = _translation_evaluation_corpus_for_cli()
    fixture = tmp_path / "translation-fixture.json"
    fixture.write_text(corpus.model_dump_json(), encoding="utf-8")
    settings = load_app_config()
    knowledge = settings.knowledge.model_copy(
        update={
            "translation": settings.knowledge.translation.model_copy(update={"enabled": True}),
        }
    )
    settings = settings.model_copy(update={"knowledge": knowledge})
    monkeypatch.setattr(cli, "load_app_config", lambda: settings)
    provider_calls = []
    monkeypatch.setattr(
        cli,
        "GoogleCloudTranslationProvider",
        lambda **_kwargs: provider_calls.append(True),
    )

    result = CliRunner().invoke(
        cli.app,
        [
            "knowledge",
            "translation-evaluate",
            "--fixtures",
            str(fixture),
        ],
    )

    assert result.exit_code == 2
    assert "[security] es -> en" in result.output
    assert "Source: El endpoint devuelve 403." in result.output
    assert "No text was sent." in result.output
    assert provider_calls == []


def test_translation_evaluation_displays_safe_provider_error_classes(monkeypatch, tmp_path) -> None:
    from typer.testing import CliRunner

    corpus = _translation_evaluation_corpus_for_cli()
    fixture = tmp_path / "translation-fixture.json"
    fixture.write_text(corpus.model_dump_json(), encoding="utf-8")
    settings = load_app_config()
    knowledge = settings.knowledge.model_copy(
        update={
            "translation": settings.knowledge.translation.model_copy(update={"enabled": True}),
        }
    )
    settings = settings.model_copy(update={"knowledge": knowledge})
    monkeypatch.setattr(cli, "load_app_config", lambda: settings)
    monkeypatch.setattr(cli.typer, "confirm", lambda *_args, **_kwargs: True)

    class FailingProvider:
        name = "mock-provider"
        model = "mock-model"

        def translate_text(self, _text, *, target_language, source_language):
            try:
                raise PermissionError("private provider response detail")
            except PermissionError as cause:
                raise TranslationError("Google Cloud translation failed") from cause

        def close(self):
            return None

    provider = FailingProvider()
    monkeypatch.setattr(cli, "GoogleCloudTranslationProvider", lambda **_kwargs: provider)
    result = CliRunner().invoke(
        cli.app,
        [
            "knowledge",
            "translation-evaluate",
            "--fixtures",
            str(fixture),
            "--allow-cloud-transfer",
            "--database",
            str(tmp_path / "state.sqlite3"),
        ],
    )

    assert result.exit_code == 0
    assert "Provider error classes (messages and source text omitted)" in result.output
    assert all(f"{case.case_id}: TranslationError -> PermissionError" in result.output for case in corpus.cases)
    assert "private provider response detail" not in result.output
    subcommands = subprocess.run(
        [sys.executable, "-m", "prometheus", "analysis", "--help"],
        capture_output=True,
        check=False,
        text=True,
    )
    assert subcommands.returncode == 0
    assert "run" in subcommands.stdout
    assert "artifacts" in subcommands.stdout
    assert "benchmark" in subcommands.stdout

    analysis_options = subprocess.run(
        [sys.executable, "-m", "prometheus", "analysis", "run", "--help"],
        capture_output=True,
        check=False,
        text=True,
    )
    assert analysis_options.returncode == 0
    assert "--skill" in analysis_options.stdout

    evidence_commands = subprocess.run(
        [sys.executable, "-m", "prometheus", "evidence", "--help"],
        capture_output=True,
        check=False,
        text=True,
    )
    assert evidence_commands.returncode == 0
    assert "list" in evidence_commands.stdout and "show" in evidence_commands.stdout

    commands = subprocess.run(
        [sys.executable, "-m", "prometheus", "--help"],
        capture_output=True,
        check=False,
        text=True,
    )
    assert commands.returncode == 0
    assert "action" in commands.stdout and "workflow" in commands.stdout

    action_commands = subprocess.run(
        [sys.executable, "-m", "prometheus", "action", "--help"],
        capture_output=True,
        check=False,
        text=True,
    )
    assert action_commands.returncode == 0
    for name in ("preview", "show", "list", "approve", "reject", "defer", "edit", "execute"):
        assert name in action_commands.stdout


def test_translation_evaluation_persists_mocked_result_after_two_consents(monkeypatch, tmp_path, capsys) -> None:
    corpus = _translation_evaluation_corpus_for_cli()
    fixture = tmp_path / "translation-fixture.json"
    fixture.write_text(corpus.model_dump_json(), encoding="utf-8")
    fixture_hash = hashlib.sha256(fixture.read_bytes()).hexdigest()
    expected_translations = {case.source_text: case.reference_translation for case in corpus.cases}
    events = []

    class MockTranslationProvider:
        name = "mock-google-translation"
        model = "mock-general-nmt-v1"
        location = "global"
        glossary_resource = None
        contextual_glossary_enabled = False

        def translate_text(self, text, *, target_language, source_language):
            events.append(("translate", text, source_language, target_language))
            return TranslationResult(
                translated_text=expected_translations[text],
                source_language=source_language,
                target_language=target_language,
                provider=self.name,
                model=self.model,
            )

        def close(self):
            events.append(("close",))

    provider = MockTranslationProvider()
    settings = load_app_config()
    knowledge = settings.knowledge.model_copy(
        update={
            "translation": settings.knowledge.translation.model_copy(update={"enabled": True}),
        }
    )
    settings = settings.model_copy(update={"knowledge": knowledge})
    monkeypatch.setattr(cli, "load_app_config", lambda: settings)

    def construct_provider(**kwargs):
        events.append(("construct", kwargs))
        return provider

    def confirm_cloud_transfer(message, *, default):
        events.append(("confirm", message, default))
        return True

    monkeypatch.setattr(cli, "GoogleCloudTranslationProvider", construct_provider)
    monkeypatch.setattr(cli.typer, "confirm", confirm_cloud_transfer)
    database_path = tmp_path / "translation-results.sqlite3"

    cli.knowledge_translation_evaluate(
        fixtures=fixture,
        allow_cloud_transfer=True,
        database_path=database_path,
    )

    output = capsys.readouterr().out
    assert "PASS" in output
    assert events[0][0] == "confirm"
    assert events[0][2] is False
    assert "synthetic source segments" in events[0][1]
    assert events[1][0] == "construct"
    assert [event[1] for event in events if event[0] == "translate"] == [case.source_text for case in corpus.cases]
    assert all(event[3] == "en" for event in events if event[0] == "translate")
    assert events[-1] == ("close",)

    database = Database(database_path)
    try:
        with database.transaction() as connection:
            row = connection.execute(
                "SELECT corpus_hash, provider, model, metrics_json, quality_gate_passed, results_json "
                "FROM translation_quality_runs"
            ).fetchone()
    finally:
        database.close()

    assert row is not None
    assert row["corpus_hash"] == fixture_hash
    assert row["provider"] == provider.name
    assert row["model"] == provider.model
    assert row["quality_gate_passed"] == 1
    metrics = json.loads(row["metrics_json"])
    result = json.loads(row["results_json"])
    assert metrics["chrf_mean"] == 1.0
    assert metrics["provider_failure_rate"] == 0.0
    assert result["case_count"] == len(corpus.cases)
    assert result["adjudicated_by"] == corpus.adjudicated_by
    assert result["adjudicator_qualification"] == corpus.adjudicator_qualification
    assert result["adjudicated_content_sha256"] == corpus.adjudicated_content_sha256
    assert result["source_languages"] == ["es", "fr"]
    assert all(item["translation_hash"] for item in result["cases"])


def test_translation_evaluation_explains_how_to_create_a_missing_reviewed_corpus(monkeypatch, tmp_path) -> None:
    from typer.testing import CliRunner

    monkeypatch.setattr(
        cli,
        "load_app_config",
        lambda: (_ for _ in ()).throw(AssertionError("configuration must not load for a missing corpus")),
    )
    provider_calls = []
    monkeypatch.setattr(cli, "GoogleCloudTranslationProvider", lambda **_kwargs: provider_calls.append(True))
    missing = tmp_path / "REVIEWED_CORPUS.json"

    result = CliRunner().invoke(
        cli.app,
        [
            "knowledge",
            "translation-evaluate",
            "--fixtures",
            str(missing),
            "--allow-cloud-transfer",
        ],
    )

    assert result.exit_code == 2
    assert "phase7_translation_challenge_template.json" in result.output
    assert "Create a working copy" in result.output
    assert "translation-adjudicate" in result.output
    assert provider_calls == []


def test_translation_evaluation_blocks_existing_unattested_working_corpus_before_config_or_cloud(monkeypatch) -> None:
    from typer.testing import CliRunner

    monkeypatch.setattr(
        cli,
        "load_app_config",
        lambda: (_ for _ in ()).throw(AssertionError("configuration must not load for an unattested corpus")),
    )
    provider_calls = []
    monkeypatch.setattr(
        cli,
        "GoogleCloudTranslationProvider",
        lambda **_kwargs: provider_calls.append(True),
    )
    monkeypatch.setattr(
        cli.typer,
        "confirm",
        lambda *_args, **_kwargs: (_ for _ in ()).throw(AssertionError("unexpected cloud consent prompt")),
    )
    fixtures = Path("evaluation/translation/phase7_translation_challenge_working.json").resolve()

    result = CliRunner().invoke(
        cli.app,
        [
            "knowledge",
            "translation-evaluate",
            "--fixtures",
            str(fixtures),
            "--allow-cloud-transfer",
        ],
    )

    assert result.exit_code == 2
    assert "human-adjudicated" in result.output
    assert provider_calls == []


def test_translation_evaluation_blocks_tampered_attested_corpus_before_config_or_cloud(monkeypatch, tmp_path) -> None:
    from typer.testing import CliRunner

    corpus = _translation_evaluation_corpus_for_cli().model_dump(mode="json")
    corpus["attribution"] = "Changed after review."
    fixtures = tmp_path / "tampered-attested.json"
    fixtures.write_text(json.dumps(corpus, ensure_ascii=False), encoding="utf-8")
    monkeypatch.setattr(
        cli,
        "load_app_config",
        lambda: (_ for _ in ()).throw(AssertionError("configuration must not load for tampered corpus")),
    )
    provider_calls = []
    monkeypatch.setattr(
        cli,
        "GoogleCloudTranslationProvider",
        lambda **_kwargs: provider_calls.append(True),
    )

    result = CliRunner().invoke(
        cli.app,
        [
            "knowledge",
            "translation-evaluate",
            "--fixtures",
            str(fixtures),
            "--allow-cloud-transfer",
        ],
    )

    assert result.exit_code == 2
    assert "adjudication hash no longer matches" in result.output
    assert provider_calls == []


def test_translation_adjudicate_reviews_each_case_and_writes_hash_bound_copy(monkeypatch, tmp_path, capsys) -> None:
    corpus = _translation_evaluation_corpus_for_cli()
    draft = corpus.model_dump(mode="json")
    draft["human_adjudication_attested"] = False
    draft["adjudicated_content_sha256"] = None
    fixture = tmp_path / "draft.json"
    output = tmp_path / "attested.json"
    original = json.dumps(draft, ensure_ascii=False, indent=2).encode("utf-8")
    fixture.write_bytes(original)
    prompt_values = iter(["Human reviewer", "Bilingual application-security translation reviewer"])
    confirmation_values = iter([True, True, *([True] * len(corpus.cases)), True])
    confirmations = []
    monkeypatch.setattr(cli.sys, "stdin", SimpleNamespace(isatty=lambda: True))
    monkeypatch.setattr(cli.typer, "prompt", lambda *_args, **_kwargs: next(prompt_values))

    def confirm(message, **_kwargs):
        confirmations.append(message)
        return next(confirmation_values)

    monkeypatch.setattr(cli.typer, "confirm", confirm)
    monkeypatch.setattr(cli, "TranslationChallengeCorpus", TranslationChallengeCorpus)
    monkeypatch.setattr(cli, "translation_corpus_content_hash", translation_corpus_content_hash)

    cli.knowledge_translation_adjudicate(fixtures=fixture, output=output)
    output_text = capsys.readouterr().out
    reviewed = TranslationChallengeCorpus.model_validate_json(output.read_bytes())
    assert reviewed.human_adjudication_attested is True
    assert reviewed.adjudicated_by == "Human reviewer"
    assert reviewed.adjudicated_content_sha256 == translation_corpus_content_hash(reviewed)
    assert fixture.read_bytes() == original
    assert len(confirmations) == len(corpus.cases) + 3
    assert all(case.case_id in output_text for case in corpus.cases)
    assert "Phrase mappings in draft v2 are proposals" in output_text
    # Rich may wrap a console line before "Google Cloud" on narrow terminals.
    assert "sent to Google Cloud." in " ".join(output_text.split())


def test_translation_adjudicate_declined_case_writes_no_attestation(monkeypatch, tmp_path, capsys) -> None:
    corpus = _translation_evaluation_corpus_for_cli()
    draft = corpus.model_dump(mode="json")
    draft["human_adjudication_attested"] = False
    draft["adjudicated_content_sha256"] = None
    fixture = tmp_path / "draft.json"
    output = tmp_path / "attested.json"
    original = json.dumps(draft, ensure_ascii=False).encode("utf-8")
    fixture.write_bytes(original)
    monkeypatch.setattr(cli.sys, "stdin", SimpleNamespace(isatty=lambda: True))
    monkeypatch.setattr(cli.typer, "prompt", lambda *_args, **_kwargs: "Reviewer")
    answers = iter([True, True, True, False])
    monkeypatch.setattr(cli.typer, "confirm", lambda *_args, **_kwargs: next(answers))

    with pytest.raises(typer.Exit) as exc_info:
        cli.knowledge_translation_adjudicate(fixtures=fixture, output=output)

    assert exc_info.value.exit_code == 2
    assert "Case review was declined" in capsys.readouterr().out
    assert not output.exists()
    assert fixture.read_bytes() == original


def test_translation_adjudicate_requires_a_real_interactive_terminal(monkeypatch, tmp_path, capsys) -> None:
    corpus = _translation_evaluation_corpus_for_cli()
    draft = corpus.model_dump(mode="json")
    draft["human_adjudication_attested"] = False
    draft["adjudicated_content_sha256"] = None
    fixture = tmp_path / "draft.json"
    output = tmp_path / "attested.json"
    fixture.write_text(json.dumps(draft), encoding="utf-8")
    monkeypatch.setattr(cli.sys, "stdin", SimpleNamespace(isatty=lambda: False))
    monkeypatch.setattr(
        cli.typer,
        "prompt",
        lambda *_args, **_kwargs: (_ for _ in ()).throw(AssertionError("must not prompt")),
    )

    with pytest.raises(typer.Exit) as exc_info:
        cli.knowledge_translation_adjudicate(fixtures=fixture, output=output)

    assert exc_info.value.exit_code == 2
    assert "interactive terminal" in capsys.readouterr().out
    assert not output.exists()


def test_translation_adjudicate_never_overwrites_existing_output(monkeypatch, tmp_path, capsys) -> None:
    corpus = _translation_evaluation_corpus_for_cli()
    draft = corpus.model_dump(mode="json")
    draft["human_adjudication_attested"] = False
    draft["adjudicated_content_sha256"] = None
    fixture = tmp_path / "draft.json"
    output = tmp_path / "attested.json"
    fixture.write_text(json.dumps(draft), encoding="utf-8")
    existing = b"preserve this earlier review\n"
    output.write_bytes(existing)
    monkeypatch.setattr(cli.sys, "stdin", SimpleNamespace(isatty=lambda: True))
    monkeypatch.setattr(
        cli.typer,
        "prompt",
        lambda *_args, **_kwargs: (_ for _ in ()).throw(AssertionError("must not prompt")),
    )

    with pytest.raises(typer.Exit) as exc_info:
        cli.knowledge_translation_adjudicate(fixtures=fixture, output=output)

    assert exc_info.value.exit_code == 2
    assert "refusing to overwrite" in capsys.readouterr().out
    assert output.read_bytes() == existing


def test_translation_adjudicate_rejects_input_changed_during_review(monkeypatch, tmp_path, capsys) -> None:
    corpus = _translation_evaluation_corpus_for_cli()
    draft = corpus.model_dump(mode="json")
    draft["human_adjudication_attested"] = False
    draft["adjudicated_content_sha256"] = None
    fixture = tmp_path / "draft.json"
    output = tmp_path / "attested.json"
    original = json.dumps(draft, ensure_ascii=False).encode("utf-8")
    fixture.write_bytes(original)
    monkeypatch.setattr(cli.sys, "stdin", SimpleNamespace(isatty=lambda: True))
    monkeypatch.setattr(cli.typer, "prompt", lambda *_args, **_kwargs: "Human reviewer")
    state = {"calls": 0}

    def confirm(*_args, **_kwargs):
        state["calls"] += 1
        if state["calls"] == len(corpus.cases) + 3:
            fixture.write_bytes(original + b" ")
        return True

    monkeypatch.setattr(cli.typer, "confirm", confirm)
    with pytest.raises(typer.Exit) as exc_info:
        cli.knowledge_translation_adjudicate(fixtures=fixture, output=output)

    assert exc_info.value.exit_code == 2
    assert "Corpus changed during review" in capsys.readouterr().out
    assert not output.exists()


@pytest.mark.parametrize("confirmation", [False, True])
def test_translation_review_previews_exact_pair_and_requires_interactive_confirmation(
    monkeypatch, tmp_path, confirmation
) -> None:
    from typer.testing import CliRunner

    preview = SimpleNamespace(
        source_id="source-1",
        source_chunk_id="chunk-1",
        target_language="en",
        source_name="security-notes.es",
        source_content_hash="a" * 64,
        translation_hash="b" * 64,
        source_language="es",
        source_text="El usuario no puede consultar el registro.",
        translation_text="The user cannot retrieve the record.",
        attribution="Test-author",
        license_note="Synthetic local test data.",
        page_number=2,
        heading="Authorization",
        time_start_ms=None,
        time_end_ms=None,
        start_offset=0,
        end_offset=43,
        offset_basis="page_text_characters",
    )
    calls = {"preview": [], "review": []}
    service = SimpleNamespace(
        translation_review_preview=lambda *args, **kwargs: calls["preview"].append((args, kwargs)) or preview,
        review_translation=lambda *args, **kwargs: (
            calls["review"].append((args, kwargs)) or SimpleNamespace(decision="approved", review_id="review-1")
        ),
    )
    monkeypatch.setattr(cli, "load_app_config", lambda: load_app_config())
    monkeypatch.setattr(cli, "Database", lambda _path: SimpleNamespace(close=lambda: None))
    monkeypatch.setattr(cli, "OllamaClient", lambda _settings: SimpleNamespace(close=lambda: None))
    monkeypatch.setattr(cli, "_knowledge_service", lambda *_args, **_kwargs: service)
    monkeypatch.setattr(cli.typer, "confirm", lambda *_args, **_kwargs: confirmation)

    result = CliRunner().invoke(
        cli.app,
        [
            "knowledge",
            "translation-review",
            "--source-id",
            "source-1",
            "--source-chunk-id",
            "chunk-1",
            "--source-content-hash",
            "a" * 64,
            "--translation-hash",
            "b" * 64,
            "--decision",
            "approve",
            "--reviewer",
            "Test reviewer",
            "--reviewer-qualification",
            "Qualified language reviewer",
            "--rationale",
            "Reviewed exact pair",
            "--confirm-license",
            "--confirm-privacy",
        ],
    )

    assert result.exit_code == 0
    assert "El usuario no puede consultar el registro." in result.output
    assert "The user cannot retrieve the record." in result.output
    assert "a" * 64 in result.output
    assert calls["preview"]
    if confirmation:
        assert calls["review"]
    else:
        assert not calls["review"]
        assert "No review was recorded" in result.output


def test_evidence_cli_shows_exact_source_lines_and_bytes(tmp_path) -> None:
    program = load_program_config("config/programs/example-program.yaml")
    snapshot = create_run_snapshot(program)
    database_path = tmp_path / "ledger.sqlite3"
    database = Database(database_path)
    body = b"header\nowner_id = user_id\nfooter\n"
    try:
        run_id = database.create_run(snapshot)
        artifact_id, _ = database.save_artifact(
            run_id=run_id,
            scope_hash=snapshot.scope_hash,
            request_id=None,
            content_hash=hashlib.sha256(body).hexdigest(),
            storage_path=f"{program.program_id}/{run_id}/raw/source.raw",
            media_type="text/plain",
            size_bytes=len(body),
            source_url="https://app.example.test/source.txt?api_key=secret-value",
            normalized_url="https://app.example.test/source.txt?api_key=secret-value",
            parent_artifact_id=None,
            discovery_method="synthetic_fixture",
            depth=0,
        )
        start = body.index(b"owner_id")
        end = start + len(b"owner_id = user_id")
        evidence = EvidenceRecord(
            run_id=run_id,
            scope_hash=snapshot.scope_hash,
            kind="source_range",
            epistemic_state="observed",
            source_reference="chunk:source-lines",
            source_artifact_id=artifact_id,
            artifact_hash=hashlib.sha256(body).hexdigest(),
            start_byte=start,
            end_byte=end,
            start_line=2,
            end_line=2,
            capture_method="synthetic_fixture",
            content_hash=hashlib.sha256(body[start:end]).hexdigest(),
        )
        EvidenceLedger(database).add(evidence, source_bytes=body)
    finally:
        database.close()

    result = subprocess.run(
        [sys.executable, "-m", "prometheus", "evidence", "list", "--database", str(database_path)],
        capture_output=True,
        check=False,
        text=True,
    )
    assert result.returncode == 0
    assert evidence.evidence_id not in result.stdout
    assert "Lines: 2-2" in result.stdout
    assert f"bytes: {start}-{end}" in result.stdout

    detail = subprocess.run(
        [sys.executable, "-m", "prometheus", "evidence", "show", "--evidence", "1", "--database", str(database_path)],
        capture_output=True,
        check=False,
        text=True,
    )
    assert detail.returncode == 0
    assert "source_range" in detail.stdout
    assert "secret-value" not in detail.stdout


def test_analysis_artifacts_lists_ids_and_redacts_saved_urls(tmp_path) -> None:
    program = load_program_config("config/programs/example-program.yaml")
    snapshot = create_run_snapshot(program)
    database_path = tmp_path / "state.sqlite3"
    database = Database(database_path)
    try:
        run_id = database.create_run(snapshot)
        artifact_id, _ = database.save_artifact(
            run_id=run_id,
            scope_hash=snapshot.scope_hash,
            request_id=None,
            content_hash="a" * 64,
            storage_path=f"{program.program_id}/{run_id}/raw/sample.raw",
            media_type="text/plain",
            size_bytes=12,
            source_url="https://app.example.test/data?api_key=secret-value",
            normalized_url="https://app.example.test/data?api_key=secret-value",
            parent_artifact_id=None,
            discovery_method="test_fixture",
            depth=0,
        )
    finally:
        database.close()

    result = subprocess.run(
        [
            sys.executable,
            "-m",
            "prometheus",
            "analysis",
            "artifacts",
            "--run-id",
            run_id,
            "--database",
            str(database_path),
        ],
        capture_output=True,
        check=False,
        text=True,
    )
    assert result.returncode == 0
    assert artifact_id in result.stdout
    assert "secret-value" not in result.stdout
