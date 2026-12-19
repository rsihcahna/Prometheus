# SPDX-License-Identifier: AGPL-3.0-only
from __future__ import annotations

import hashlib
import json
import re

import httpx
import pytest

from prometheus.analysis import AnalysisEngine, AnalysisError, AnalysisFailed
from prometheus.config import AppConfig, RedactionConfig, load_app_config, load_program_config
from prometheus.database import Database
from prometheus.knowledge_base.models import KnowledgeCitation
from prometheus.models import ArtifactRecord
from prometheus.ollama import OllamaClient
from prometheus.reports import ReportInputs, ReportService
from prometheus.scope import create_run_snapshot


def test_rag_windows_preserve_queries_citations_prompts_and_job_order():
    """Compare window=1 to window=8 through the actual analysis engine."""
    base = load_app_config()
    text = "".join(f"fetch('/api/profile?user_id={i}');\n" for i in range(40))
    source = _source("fixture", "0" * 64, text)
    observations = []
    for batch_size in (1, 8):
        data = base.model_dump()
        data["analysis"].update(chunk_max_tokens=32, chunk_overlap_tokens=0)
        data["model_loading"]["retrieval_batch_size"] = batch_size
        app_config = AppConfig.model_validate(data)
        state = {"resident": None, "loads": 0}
        queries, prompts = [], []

        def handler(request, state=state, prompts=prompts):
            path = request.url.path
            if path == "/api/version":
                return httpx.Response(200, json={"version": "fixture"})
            if path == "/api/ps":
                return httpx.Response(
                    200, json={"models": [] if state["resident"] is None else [{"name": state["resident"]}]}
                )
            body = json.loads(request.content)
            if path == "/api/generate":
                state["resident"] = None
                return httpx.Response(200, json={"done": True})
            assert state["resident"] in {None, body["model"]}
            state["loads"] += int(state["resident"] is None)
            state["resident"] = body["model"]
            if path == "/api/embed":
                payload = {"model": body["model"], "embeddings": [[1.0, 0.0]]}
            else:
                prompt = body["messages"][-1]["content"]
                prompts.append(prompt)
                payload = {
                    "model": body["model"],
                    "message": {"content": _response_for_prompt(prompt, candidate=False)},
                }
            if body["keep_alive"] == 0:
                state["resident"] = None
            return httpx.Response(200, json=payload)

        with OllamaClient(app_config.ollama, _test_transport=httpx.MockTransport(handler)) as client:

            def retrieve(query, queries=queries, app_config=app_config):
                client.embed(app_config.models.embeddings.model, query)
                queries.append(query)
                return (
                    KnowledgeCitation(
                        chunk_id=f"{len(queries):064x}",
                        source_id="fixture-reference",
                        source_name="reference.txt",
                        source_path="fixture/reference.txt",
                        source_hash="b" * 64,
                        domain="web_application_security",
                        attribution="Owned fixture",
                        license_note="Synthetic local test",
                        start_offset=0,
                        end_offset=29,
                        offset_basis="source_text_characters",
                        excerpt="Check object-level ownership.",
                        score=1.0,
                    ),
                )

            execution = AnalysisEngine(app_config, client, knowledge_retriever=retrieve).analyze_source(
                source, text.encode(), skill_id="idor"
            )
            assert state["resident"] is None
            assert len(execution.records) > 8
            observations.append(
                (
                    queries,
                    prompts,
                    [r.knowledge_citations for r in execution.records],
                    [r.source_chunk_ids for r in execution.records],
                    state["loads"],
                )
            )
    assert observations[0][:4] == observations[1][:4]
    jobs = len(observations[0][0])
    assert observations[0][4] == 2 * jobs
    assert observations[1][4] == 2 * ((jobs + 7) // 8)


def _response_for_prompt(prompt: str, *, candidate: bool = True) -> str:
    chunk_id = re.search(r"Chunk ID: ([a-f0-9]+)", prompt).group(1)
    payload = {
        "candidate_detected": candidate,
        "outcome": "CANDIDATE" if candidate else "NO_BUG_FOUND",
        "title": "Potential identifier authorization gap" if candidate else "No candidate identified",
        "vulnerability_type": "IDOR_BOLA" if candidate else "unknown",
        "summary": "Synthetic source refers to an object identifier; impact is not established.",
        "confidence_label": "low",
        "confidence_score": 0.2,
        "confidence_rationale": "A deterministic indicator is only a selection signal.",
        "claims": (
            [
                {
                    "claim_id": "C-1",
                    "text": "The source uses an object identifier in an API route.",
                    "chunk_ids": [chunk_id],
                    "epistemic_state": "inferred",
                }
            ]
            if candidate
            else []
        ),
        "missing_evidence": ["Authorized test evidence"],
    }
    return json.dumps(payload)


def _source(run_id: str, scope_hash: str, text: str, artifact_id: str = "artifact-analysis") -> ArtifactRecord:
    import hashlib

    return ArtifactRecord(
        artifact_id=artifact_id,
        run_id=run_id,
        scope_hash=scope_hash,
        content_hash=hashlib.sha256(text.encode()).hexdigest(),
        original_url="https://app.example.test/app.js",
        normalized_url="https://app.example.test/app.js",
        media_type="application/javascript",
        size_bytes=len(text.encode()),
        storage_path="example/run/raw/app.raw",
    )


def _page_source(run_id: str, scope_hash: str, text: str, *, artifact_id: str = "artifact-page") -> ArtifactRecord:
    return ArtifactRecord(
        artifact_id=artifact_id,
        run_id=run_id,
        scope_hash=scope_hash,
        content_hash=hashlib.sha256(text.encode()).hexdigest(),
        original_url="https://app.example.test/login",
        normalized_url="https://app.example.test/login",
        media_type="text/html",
        size_bytes=len(text.encode()),
        storage_path="example/run/raw/login.raw",
    )


@pytest.fixture
def resumable_analysis(tmp_path, request):
    """Real persistence with a mock local model; no target requests."""
    app = load_app_config()
    database = Database(tmp_path / "resume.sqlite3")
    snapshot = create_run_snapshot(load_program_config("config/programs/example-program.yaml"))
    run = database.create_run(snapshot)
    text = getattr(request, "param", "".join(f"fetch('/api/profile?user_id={i}');\n" for i in range(40)))
    source = _source(run, snapshot.scope_hash, text)
    artifact, _ = database.save_artifact(
        run_id=run,
        scope_hash=snapshot.scope_hash,
        request_id=None,
        content_hash=source.content_hash,
        storage_path=source.storage_path,
        media_type=source.media_type,
        size_bytes=source.size_bytes,
        source_url=source.original_url,
        normalized_url=source.normalized_url,
        parent_artifact_id=None,
        discovery_method="test_fixture",
        depth=0,
    )
    source = source.model_copy(update={"artifact_id": artifact})
    state = {"chats": 0, "fail_at": None, "invalid_at": None, "candidate": False}

    def handler(request):
        if request.url.path == "/api/version":
            return httpx.Response(200, json={"version": "fixture"})
        payload = json.loads(request.content)
        state["chats"] += 1
        if state["chats"] == state["fail_at"]:
            raise httpx.ReadTimeout("fixture interruption", request=request)
        prompt = payload["messages"][-1]["content"]
        content = (
            "not json"
            if state["chats"] == state["invalid_at"]
            else _response_for_prompt(prompt, candidate=state["candidate"])
        )
        return httpx.Response(
            200,
            json={
                "model": payload["model"],
                "message": {"role": "assistant", "content": content},
            },
        )

    client = OllamaClient(app.ollama, _test_transport=httpx.MockTransport(handler))
    state["handler"] = handler
    try:
        yield app, database, source, text.encode(), client, state
    finally:
        client.close()
        database.close()


def test_reusing_matching_saved_analysis_makes_no_new_model_calls_or_rows(resumable_analysis):
    app, database, source, body, client, state = resumable_analysis
    engine = AnalysisEngine(app, client, database=database)
    first = engine.analyze_source(source, body, skill_id="idor", allow_fallback=False)
    calls = state["chats"]
    second = engine.analyze_source(source, body, skill_id="idor", allow_fallback=False, reuse_completed=True)
    assert second.status == "reused"
    assert second.records == first.records
    assert len(second.reused_analysis_ids) == len(first.records)
    assert state["chats"] == calls
    with database.transaction() as connection:
        assert connection.execute("SELECT COUNT(*) FROM analysis_results").fetchone()[0] == len(first.records)


def test_prompt_version_is_part_of_the_saved_artifact_cache_key(resumable_analysis, monkeypatch):
    import prometheus.analysis as module

    app, database, source, body, client, state = resumable_analysis
    engine = AnalysisEngine(app, client, database=database)
    engine.analyze_source(source, body, skill_id="idor", allow_fallback=False, reuse_completed=True)
    before = state["chats"]
    monkeypatch.setattr(module, "PROMPT_VERSION", module.PROMPT_VERSION + "-cache-fixture")
    changed = engine.analyze_source(source, body, skill_id="idor", allow_fallback=False, reuse_completed=True)
    assert not changed.reused_analysis_ids and state["chats"] > before
    current = state["chats"]
    reused = engine.analyze_source(source, body, skill_id="idor", allow_fallback=False, reuse_completed=True)
    assert reused.reused_analysis_ids and state["chats"] == current
    with pytest.raises(AnalysisError, match="content hash"):
        engine.analyze_source(source, b"changed", reuse_completed=True)


def test_interrupted_analysis_reuses_completed_jobs_and_retries_missing_jobs(resumable_analysis):
    app, database, source, body, client, state = resumable_analysis
    data = app.model_dump()
    data["analysis"].update(chunk_max_tokens=32, chunk_overlap_tokens=0)
    engine = AnalysisEngine(AppConfig.model_validate(data), client, database=database)
    state["fail_at"] = 2
    with pytest.raises(AnalysisFailed):
        engine.analyze_source(source, body, skill_id="idor", allow_fallback=False)
    state["fail_at"] = None
    result = engine.analyze_source(source, body, skill_id="idor", allow_fallback=False, reuse_completed=True)
    assert len(result.records) > 1
    assert len(result.reused_analysis_ids) == 1
    assert state["chats"] == len(result.records) + 1
    with database.transaction() as connection:
        assert connection.execute("SELECT COUNT(*) FROM analysis_results").fetchone()[0] == len(result.records)


def test_changed_model_options_and_explicit_reanalysis_do_not_reuse_old_results(resumable_analysis):
    app, database, source, body, client, state = resumable_analysis
    first = AnalysisEngine(app, client, database=database).analyze_source(source, body, skill_id="idor")
    data = app.model_dump()
    data["analysis"]["temperature"] += 0.1
    engine = AnalysisEngine(AppConfig.model_validate(data), client, database=database)
    second = engine.analyze_source(source, body, skill_id="idor", reuse_completed=True)
    assert not second.reused_analysis_ids
    assert second.records[0].analysis_id != first.records[0].analysis_id
    third = engine.analyze_source(source, body, skill_id="idor", reuse_completed=False)
    assert not third.reused_analysis_ids
    assert state["chats"] == len(first.records) + len(second.records) + len(third.records)


def test_candidate_without_its_finding_is_not_treated_as_completed(resumable_analysis):
    app, database, source, body, client, state = resumable_analysis
    state["candidate"] = True
    engine = AnalysisEngine(app, client, database=database)
    engine.analyze_source(source, body, skill_id="idor")
    with database.transaction() as connection:
        connection.execute("DELETE FROM findings")
    result = engine.analyze_source(source, body, skill_id="idor", reuse_completed=True)
    assert not result.reused_analysis_ids


def test_analyze_cli_reuses_saved_jobs_and_force_reanalysis_is_explicit(resumable_analysis, tmp_path, monkeypatch):
    from types import SimpleNamespace

    from typer.testing import CliRunner

    from prometheus import cli
    from prometheus.storage import ArtifactStore

    app_config, database, source, body, _client, state = resumable_analysis
    with database.transaction() as connection:
        program = connection.execute("SELECT program_id FROM runs WHERE run_id=?", (source.run_id,)).fetchone()[0]
    root = tmp_path / "artifacts"
    storage_path, _digest = ArtifactStore(root, program, source.run_id).save_raw(body, source.media_type)
    with database.transaction() as connection:
        connection.execute(
            "UPDATE artifacts SET storage_path=? WHERE artifact_id=?", (storage_path, source.artifact_id)
        )
    monkeypatch.setattr(cli, "load_app_config", lambda: app_config)
    monkeypatch.setattr(
        cli, "OllamaClient", lambda config: OllamaClient(config, _test_transport=httpx.MockTransport(state["handler"]))
    )
    monkeypatch.setattr(cli, "_knowledge_service", lambda *args: SimpleNamespace(list_sources=lambda: ()))
    command = ["analyze", "--foreground", "--run", source.run_id, "--database", database.path, "--data-root", str(root)]
    runner = CliRunner()
    first = runner.invoke(cli.app, command)
    assert first.exit_code == 0, first.output
    calls = state["chats"]
    assert calls > 0
    second = runner.invoke(cli.app, command)
    assert second.exit_code == 0, second.output
    assert "1 reused" in second.output
    assert state["chats"] == calls
    with database.transaction() as connection:
        assert connection.execute("SELECT COUNT(*) FROM analysis_results").fetchone()[0] == calls
    third = runner.invoke(cli.app, command + ["--reanalyze"])
    assert third.exit_code == 0, third.output
    assert state["chats"] == 2 * calls


@pytest.mark.parametrize("resumable_analysis", ["console.log('welcome');"], indirect=True)
def test_deterministic_skips_do_not_append_duplicate_records(resumable_analysis):
    app_config, database, source, body, client, state = resumable_analysis
    engine = AnalysisEngine(app_config, client, database=database)
    for _ in range(2):
        assert engine.analyze_source(source, body, reuse_completed=True).status == "skipped"
    assert state["chats"] == 0
    with database.transaction() as connection:
        assert connection.execute("SELECT COUNT(*) FROM analysis_results").fetchone()[0] == 1


def test_changed_retrieved_knowledge_invalidates_reuse(resumable_analysis):
    app_config, database, source, body, client, state = resumable_analysis
    reference = {"excerpt": "Check ownership.", "hash": "b" * 64}

    def retrieve(_query):
        return (
            KnowledgeCitation(
                chunk_id="c" * 64,
                source_id="fixture-reference",
                source_name="reference.txt",
                source_path="fixture/reference.txt",
                source_hash=reference["hash"],
                domain="web_application_security",
                attribution="Owned fixture",
                license_note="Synthetic local test",
                start_offset=0,
                end_offset=40,
                offset_basis="source_text_characters",
                excerpt=reference["excerpt"],
                score=1.0,
            ),
        )

    engine = AnalysisEngine(app_config, client, database=database, knowledge_retriever=retrieve)
    engine.analyze_source(source, body, skill_id="idor")
    calls = state["chats"]
    assert engine.analyze_source(source, body, skill_id="idor", reuse_completed=True).status == "reused"
    assert state["chats"] == calls
    reference.update(excerpt="Compare authorized identity contexts.", hash="d" * 64)
    result = engine.analyze_source(source, body, skill_id="idor", reuse_completed=True)
    assert result.status == "analyzed" and not result.reused_analysis_ids
    assert state["chats"] > calls


def test_validated_repair_response_is_reusable_without_repeating_the_failure(resumable_analysis):
    app_config, database, source, body, client, state = resumable_analysis
    state["invalid_at"] = 1
    engine = AnalysisEngine(app_config, client, database=database)
    engine.analyze_source(source, body, skill_id="idor", allow_fallback=False)
    calls = state["chats"]
    assert calls >= 2
    result = engine.analyze_source(source, body, skill_id="idor", allow_fallback=False, reuse_completed=True)
    assert result.status == "reused"
    assert state["chats"] == calls


@pytest.mark.parametrize("media_type", ["text/html", "application/javascript"])
def test_automatic_analysis_processes_only_top_three_skills_without_dispatching_checks(monkeypatch, media_type):
    from prometheus.skills import SkillLoader
    from prometheus.target_skills import profile_target, select_target_skills
    from prometheus.verification.engine import VerificationEngine

    text = (
        "subprocess.run(arguments); ObjectInputStream; MongoServerError; XPathException; "
        'response.setHeader(name, value); {"audit_logging": false}'
    )
    source = _page_source("automatic-analysis", "a" * 64, text).model_copy(update={"media_type": media_type})
    profile = profile_target(source.normalized_url, media_type, text)
    skills = SkillLoader("skills").load_all()
    considered = select_target_skills(profile, skills, maximum=48)
    expected = select_target_skills(profile, skills)
    assert len(considered) > 3
    assert expected == considered[:3]
    prompts = []

    def forbidden(*args, **kwargs):
        pytest.fail("Analyzing saved evidence must not dispatch an active verification")

    monkeypatch.setattr(VerificationEngine, "run", forbidden)

    def handler(request):
        if request.url.path == "/api/version":
            return httpx.Response(200, json={"version": "fixture"})
        if request.url.path == "/api/ps":
            return httpx.Response(200, json={"models": []})
        if request.url.path == "/api/generate":
            return httpx.Response(200, json={"done": True})
        payload = json.loads(request.content)
        prompt = payload["messages"][-1]["content"]
        prompts.append(prompt)
        return httpx.Response(
            200,
            json={
                "model": payload["model"],
                "message": {"role": "assistant", "content": _response_for_prompt(prompt, candidate=False)},
            },
        )

    config = load_app_config()
    with OllamaClient(config.ollama, _test_transport=httpx.MockTransport(handler)) as client:
        execution = AnalysisEngine(config, client).analyze_source(source, text.encode())
    assert execution.status == "analyzed"
    assert {record.skill_id for record in execution.records} == {row.skill_id for row in expected}
    assert len(prompts) == len(execution.records) == len(expected)
    assert all(record.status == "no_candidate" for record in execution.records)


def test_analysis_redacts_prompt_validates_citations_and_persists_calls(tmp_path) -> None:
    base_config = load_app_config()
    app = AppConfig.model_validate(
        {
            **base_config.model_dump(),
            "redaction": {"pii_patterns": [r"PERSON-[A-Z]+-[0-9]+"]},
        }
    )
    source_text = (
        "fetch('/api/profile?user_id=7');\n"
        "// Authorization: Bearer very-secret-token-value\n"
        "if (owner_id === user_id) return profile;\n"
        "// contact label: PERSON-ALPHA-123"
    )
    seen_prompts: list[str] = []
    seen_system_prompts: list[str] = []
    response_queue = ["not json"]

    def handler(request: httpx.Request) -> httpx.Response:
        if request.url.path == "/api/version":
            return httpx.Response(200, json={"version": "0.9.0-test"})
        payload = json.loads(request.content)
        assert payload["think"] is False
        user_prompt = payload["messages"][-1]["content"]
        assert "For non-candidate outcomes, return an empty claims array" in user_prompt
        assert "confidence_score must be between 0 and 1" in user_prompt
        seen_system_prompts.append(payload["messages"][0]["content"])
        seen_prompts.append(user_prompt)
        if response_queue:
            content = response_queue.pop(0)
        else:
            content = _response_for_prompt(user_prompt)
        return httpx.Response(
            200,
            json={
                "model": payload["model"],
                "message": {"role": "assistant", "content": content},
                "prompt_eval_count": 90,
                "eval_count": 35,
                "total_duration": 500000000,
            },
        )

    program = load_program_config("config/programs/example-program.yaml")
    snapshot = create_run_snapshot(program)
    database = Database(tmp_path / "phase3.sqlite3")
    run_id = database.create_run(snapshot)
    text_hash = _source("unused", snapshot.scope_hash, source_text).content_hash
    artifact_id, _ = database.save_artifact(
        run_id=run_id,
        scope_hash=snapshot.scope_hash,
        request_id=None,
        content_hash=text_hash,
        storage_path="example/run/raw/app.raw",
        media_type="application/javascript",
        size_bytes=len(source_text.encode()),
        source_url="https://app.example.test/app.js",
        normalized_url="https://app.example.test/app.js",
        parent_artifact_id=None,
        discovery_method="test_fixture",
        depth=0,
    )
    source = _source(run_id, snapshot.scope_hash, source_text, artifact_id)
    ollama = OllamaClient(app.ollama, _test_transport=httpx.MockTransport(handler))
    try:
        engine = AnalysisEngine(app, ollama, database=database)
        # Keep this repair/citation test scoped to one expert override; automatic
        # catalog scheduling is exercised separately for HTML and JavaScript.
        result = engine.analyze_source(source, source_text.encode(), skill_id="idor")
        assert result.status == "analyzed"
        assert len(result.records) == 1
        record = result.records[0]
        assert record.status == "candidate"
        assert record.output.claims[0].chunk_ids == record.source_chunk_ids
        assert record.output.claims[0].epistemic_state == "inferred"
        assert not hasattr(record.output, "verified")
        assert len(seen_prompts) == 2  # bounded repair after malformed JSON
        assert all("very-secret-token-value" not in prompt for prompt in seen_prompts)
        assert all("PERSON-ALPHA-123" not in prompt for prompt in seen_prompts)
        assert all("Selected skill: idor version 0.2.0" in prompt for prompt in seen_prompts)
        assert all("Skill name/type: Insecure Direct Object Reference" in prompt for prompt in seen_prompts)
        assert all("BEGIN UNTRUSTED SKILL REFERENCE" in prompt for prompt in seen_prompts)
        assert all("Global safety" in prompt and "takes precedence" in prompt for prompt in seen_system_prompts)
        with database.transaction() as connection:
            calls = connection.execute(
                "SELECT status, prompt_text, response_text, prompt_tokens, completion_tokens "
                "FROM llm_calls WHERE run_id = ? ORDER BY created_at, attempt",
                (run_id,),
            ).fetchall()
            results = connection.execute(
                "SELECT status, result_json, skill_id, skill_version, skill_hash "
                "FROM analysis_results WHERE run_id = ?",
                (run_id,),
            ).fetchall()
            findings = connection.execute(
                "SELECT finding_id, status, skill_id, skill_version, skill_hash, record_json "
                "FROM findings WHERE run_id=?",
                (run_id,),
            ).fetchall()
            evidence = connection.execute(
                "SELECT kind, epistemic_state, start_line, end_line, artifact_hash FROM evidence WHERE run_id=?",
                (run_id,),
            ).fetchall()
        assert len(calls) == 2
        assert {row["status"] for row in calls} == {"invalid_output", "validated"}
        assert all("very-secret-token-value" not in row["prompt_text"] for row in calls)
        assert all("PERSON-ALPHA-123" not in row["prompt_text"] for row in calls)
        assert all(row["prompt_tokens"] == 90 and row["completion_tokens"] == 35 for row in calls)
        assert len(results) == 1 and results[0]["status"] == "candidate"
        assert results[0]["skill_id"] == "idor"
        assert results[0]["skill_version"] == "0.2.0"
        assert len(results[0]["skill_hash"]) == 64
        assert len(findings) == 1 and findings[0]["status"] == "candidate"
        assert findings[0]["skill_hash"] == record.skill_hash
        assert record.output.claims[0].claim_id in findings[0]["record_json"]
        assert len(evidence) == 1 and evidence[0]["kind"] == "source_range"
        assert evidence[0]["epistemic_state"] == "observed"
        assert evidence[0]["artifact_hash"] == source.content_hash
    finally:
        ollama.close()
        database.close()


def test_explicit_manual_skill_analyzes_source_without_generic_signal() -> None:
    app = load_app_config()
    body = b"db.query(make_query(request_body))"
    seen: list[str] = []

    def handler(request: httpx.Request) -> httpx.Response:
        if request.url.path == "/api/version":
            return httpx.Response(200, json={"version": "test"})
        payload = json.loads(request.content)
        seen.append(payload["messages"][-1]["content"])
        return httpx.Response(
            200,
            json={
                "model": payload["model"],
                "message": {"role": "assistant", "content": _response_for_prompt(seen[-1], candidate=False)},
            },
        )

    ollama = OllamaClient(app.ollama, _test_transport=httpx.MockTransport(handler))
    try:
        result = AnalysisEngine(app, ollama).analyze_source(
            _source("test-run", "0" * 64, body.decode()), body, skill_id="sql-injection"
        )
        assert result.status == "analyzed"
        assert len(result.records) == 1
        assert result.records[0].skill_id == "sql-injection"
        assert "Selected skill: sql-injection" in seen[0]
    finally:
        ollama.close()


def test_saved_html_page_selects_skillfiles_without_an_upfront_choice() -> None:
    app = load_app_config()
    html = (
        '<html><body><form method="post" action="/login">'
        '<input name="username"><input type="password" name="password">'
        '<input type="hidden" name="csrf_token" value="x"></form>'
        '<script>document.cookie; fetch("/api/profile?user_id=7");</script></body></html>'
    )
    seen: list[str] = []

    def handler(request: httpx.Request) -> httpx.Response:
        if request.url.path == "/api/version":
            return httpx.Response(200, json={"version": "test"})
        payload = json.loads(request.content)
        seen.append(payload["messages"][-1]["content"])
        return httpx.Response(
            200,
            json={
                "model": payload["model"],
                "message": {"role": "assistant", "content": _response_for_prompt(seen[-1], candidate=False)},
            },
        )

    source = _page_source("test-run", "0" * 64, html)
    ollama = OllamaClient(app.ollama, _test_transport=httpx.MockTransport(handler))
    try:
        result = AnalysisEngine(app, ollama).analyze_source(source, html.encode())
        assert result.status == "analyzed"
        assert result.auto_selected_skills
        # The password field is the specific fact on this login page, so the
        # credential classes take the bounded slots ahead of generic xss
        # metadata guidance.
        assert "sql-injection" in result.auto_selected_skills
        assert "csrf" in result.auto_selected_skills
        assert len(result.auto_selected_skills) == 3
        assert {record.skill_id for record in result.records} == set(result.auto_selected_skills)
        assert all("Selected skill:" in prompt for prompt in seen)
    finally:
        ollama.close()


def test_explicit_skill_overrides_target_based_selection() -> None:
    app = load_app_config()
    html = '<form method="post"><input name="q"><input type="hidden" name="csrf_token"></form>'

    def handler(request: httpx.Request) -> httpx.Response:
        if request.url.path == "/api/version":
            return httpx.Response(200, json={"version": "test"})
        payload = json.loads(request.content)
        prompt = payload["messages"][-1]["content"]
        return httpx.Response(
            200,
            json={
                "model": payload["model"],
                "message": {"role": "assistant", "content": _response_for_prompt(prompt, candidate=False)},
            },
        )

    source = _page_source("test-run", "0" * 64, html)
    ollama = OllamaClient(app.ollama, _test_transport=httpx.MockTransport(handler))
    try:
        result = AnalysisEngine(app, ollama).analyze_source(source, html.encode(), skill_id="sql-injection")
        assert result.auto_selected_skills == ()
        assert {record.skill_id for record in result.records} == {"sql-injection"}
    finally:
        ollama.close()


def test_primary_failure_uses_configured_backup_sequentially() -> None:
    app = load_app_config()
    calls: list[str] = []

    def handler(request: httpx.Request) -> httpx.Response:
        if request.url.path == "/api/version":
            return httpx.Response(200, json={"version": "0.9.0-test"})
        payload = json.loads(request.content)
        calls.append(payload["model"])
        if payload["model"] == app.models.chat.primary:
            return httpx.Response(404, json={"error": "model not found"})
        prompt = payload["messages"][-1]["content"]
        return httpx.Response(
            200,
            json={
                "model": payload["model"],
                "message": {"role": "assistant", "content": _response_for_prompt(prompt)},
            },
        )

    text = "GET /api/profile?user_id=7 owner_id authorization"
    source = _source("run-x", "c" * 64, text)
    client = OllamaClient(app.ollama, _test_transport=httpx.MockTransport(handler))
    try:
        outcome = AnalysisEngine(app, client).analyze_source(source, text.encode())
        assert outcome.records[0].model_role == "fallback"
        assert calls == [app.models.chat.primary, app.models.chat.fallback]
    finally:
        client.close()


def test_schema_retry_explains_high_confidence_and_outcome_claim_rules() -> None:
    app = load_app_config()
    seen_prompts: list[str] = []

    def handler(request: httpx.Request) -> httpx.Response:
        if request.url.path == "/api/version":
            return httpx.Response(200, json={"version": "test"})
        payload = json.loads(request.content)
        assert payload["format"]["properties"]["confidence_label"]["enum"] == [
            "low",
            "medium",
        ]
        prompt = payload["messages"][-1]["content"]
        seen_prompts.append(prompt)
        if len(seen_prompts) == 1:
            invalid = json.loads(_response_for_prompt(prompt, candidate=False))
            invalid["confidence_label"] = "high"
            invalid["candidate_detected"] = True
            invalid["outcome"] = "INSUFFICIENT_EVIDENCE"
            content = json.dumps(invalid)
        else:
            assert '"high" is not allowed' in prompt
            assert "Set candidate_detected true only for CANDIDATE" in prompt
            assert "NO_BUG_FOUND and INSUFFICIENT_EVIDENCE require an empty claims array" in prompt
            content = _response_for_prompt(prompt, candidate=False)
        return httpx.Response(
            200,
            json={
                "model": payload["model"],
                "message": {"role": "assistant", "content": content},
            },
        )

    source_text = "GET /api/profile?user_id=7 owner_id authorization"
    client = OllamaClient(app.ollama, _test_transport=httpx.MockTransport(handler))
    try:
        result = AnalysisEngine(app, client).analyze_source(
            _source("run-repair", "a" * 64, source_text),
            source_text.encode(),
            allow_fallback=False,
        )
        assert result.records[0].status == "no_candidate"
        assert len(seen_prompts) == 2
    finally:
        client.close()


def test_deterministic_keywords_never_become_a_verified_finding() -> None:
    app = load_app_config()
    text = "GET /api/profile?user_id=7 owner_id authorization"

    def handler(request: httpx.Request) -> httpx.Response:
        if request.url.path == "/api/version":
            return httpx.Response(200, json={"version": "0.9.0-test"})
        payload = json.loads(request.content)
        user_prompt = payload["messages"][-1]["content"]
        return httpx.Response(
            200,
            json={
                "model": payload["model"],
                "message": {"role": "assistant", "content": _response_for_prompt(user_prompt)},
            },
        )

    source = _source("run-y", "d" * 64, text)
    client = OllamaClient(app.ollama, _test_transport=httpx.MockTransport(handler))
    try:
        outcome = AnalysisEngine(app, client).analyze_source(source, text.encode())
        assert outcome.records[0].status == "candidate"
        assert outcome.records[0].output.candidate_detected is True
        assert "verified" not in outcome.records[0].model_dump_json()
    finally:
        client.close()


def test_source_without_indicators_is_skipped_without_an_ollama_request() -> None:
    app = load_app_config()

    def unexpected_request(request: httpx.Request) -> httpx.Response:
        raise AssertionError(f"unexpected Ollama request: {request.url}")

    text = "const greeting = 'hello world';\nconsole.log(greeting);"
    source = _source("run-no-indicator", "e" * 64, text)
    client = OllamaClient(app.ollama, _test_transport=httpx.MockTransport(unexpected_request))
    try:
        result = AnalysisEngine(app, client).analyze_source(source, text.encode())
        assert result.status == "skipped"
        assert result.chunks_considered == 1
        assert result.chunks_selected == 0
        assert result.skipped_reason
    finally:
        client.close()


def test_indicators_without_a_matching_skill_do_not_call_ollama() -> None:
    app = load_app_config()

    def unexpected_request(request: httpx.Request) -> httpx.Response:
        raise AssertionError(f"unexpected Ollama request: {request.url}")

    text = "GET /api/catalog?category=books"
    source = _source("run-no-skill", "f" * 64, text)
    client = OllamaClient(app.ollama, _test_transport=httpx.MockTransport(unexpected_request))
    try:
        result = AnalysisEngine(app, client).analyze_source(source, text.encode())
        assert result.status == "skipped"
        assert result.chunks_selected == 0
        assert "no configured skillfile" in result.skipped_reason
    finally:
        client.close()


def test_redaction_patterns_reject_invalid_regex() -> None:
    import pytest
    from pydantic import ValidationError

    with pytest.raises(ValidationError):
        RedactionConfig(pii_patterns=("[broken",))


def test_rag_context_is_cited_in_reports_but_never_counts_as_finding_evidence(tmp_path) -> None:
    app = load_app_config()
    program = load_program_config("config/programs/example-program.yaml")
    snapshot = create_run_snapshot(program)
    database = Database(tmp_path / "rag-analysis.sqlite3")
    run_id = database.create_run(snapshot)
    text = "GET /api/profile?user_id=7 owner_id authorization"
    artifact_id, _ = database.save_artifact(
        run_id=run_id,
        scope_hash=snapshot.scope_hash,
        request_id=None,
        content_hash=hashlib.sha256(text.encode()).hexdigest(),
        storage_path="example/run/raw/app.raw",
        media_type="application/javascript",
        size_bytes=len(text.encode()),
        source_url="https://app.example.test/app.js",
        normalized_url="https://app.example.test/app.js",
        parent_artifact_id=None,
        discovery_method="test_fixture",
        depth=0,
    )
    source = _source(run_id, snapshot.scope_hash, text, artifact_id)
    citation = KnowledgeCitation(
        chunk_id="a" * 64,
        source_id="synthetic-knowledge-source",
        source_name="licensed-training-video.srt",
        source_path="knowledge/sources/modern_vulnerability_research/source.srt",
        source_hash="b" * 64,
        domain="modern_vulnerability_research",
        attribution="Synthetic licensed publisher",
        license_note="Permitted for local research",
        language="en",
        time_start_ms=2500,
        time_end_ms=5000,
        start_offset=10,
        end_offset=70,
        offset_basis="subtitle_file_characters",
        excerpt="Authorization decisions must be checked for each object.",
        score=0.92,
    )
    seen_prompts: list[str] = []

    def handler(request: httpx.Request) -> httpx.Response:
        if request.url.path == "/api/ps":
            return httpx.Response(200, json={"models": []})
        if request.url.path == "/api/generate":
            return httpx.Response(200, json={"done": True})
        if request.url.path == "/api/version":
            return httpx.Response(200, json={"version": "0.9.0-test"})
        payload = json.loads(request.content)
        prompt = payload["messages"][-1]["content"]
        seen_prompts.append(prompt)
        return httpx.Response(
            200,
            json={
                "model": payload["model"],
                "message": {"role": "assistant", "content": _response_for_prompt(prompt)},
            },
        )

    client = OllamaClient(app.ollama, _test_transport=httpx.MockTransport(handler))
    try:
        result = AnalysisEngine(
            app,
            client,
            database=database,
            knowledge_retriever=lambda _query: (citation,),
        ).analyze_source(source, text.encode())
        record = result.records[0]
        assert record.knowledge_citations == (citation,)
        assert "BEGIN UNTRUSTED KNOWLEDGE REFERENCES" in seen_prompts[0]
        assert citation.chunk_id in seen_prompts[0]
        assert record.output.claims[0].chunk_ids == record.source_chunk_ids
        assert citation.chunk_id not in record.output.claims[0].chunk_ids

        with database.transaction() as connection:
            finding_id = connection.execute("SELECT finding_id FROM findings WHERE run_id=?", (run_id,)).fetchone()[0]
        report = ReportService(database, report_root=tmp_path / "reports").create_draft(
            finding_id, inputs=ReportInputs()
        )
        assert report.document.knowledge_references[0].chunk_id == citation.chunk_id
        markdown = report.markdown_path.read_text(encoding="utf-8")
        assert "Supplemental knowledge references (not evidence)" in markdown
        assert "time: 2500-5000 ms" in markdown
        assert "subtitle\\_file\\_characters 10-70" in markdown
        assert "Permitted for local research" in markdown
    finally:
        client.close()
        database.close()


def test_analysis_rejects_knowledge_chunk_as_a_finding_citation() -> None:
    app = load_app_config()
    text = "GET /api/profile?user_id=7 owner_id authorization"
    source = _source("run-rag-negative", "c" * 64, text)
    knowledge_chunk_id = "f" * 64
    calls = []

    def handler(request: httpx.Request) -> httpx.Response:
        if request.url.path == "/api/ps":
            return httpx.Response(200, json={"models": []})
        if request.url.path == "/api/generate":
            return httpx.Response(200, json={"done": True})
        if request.url.path == "/api/version":
            return httpx.Response(200, json={"version": "0.9.0-test"})
        payload = json.loads(request.content)
        prompt = payload["messages"][-1]["content"]
        calls.append(prompt)
        invalid = json.loads(_response_for_prompt(prompt))
        invalid["claims"][0]["chunk_ids"] = [knowledge_chunk_id]
        return httpx.Response(
            200,
            json={
                "model": payload["model"],
                "message": {"role": "assistant", "content": json.dumps(invalid)},
            },
        )

    citation = KnowledgeCitation(
        chunk_id=knowledge_chunk_id,
        source_id="synthetic-source",
        source_name="reference.md",
        source_path="knowledge/sources/reference.md",
        source_hash="b" * 64,
        domain="web_application_security",
        attribution="Synthetic source",
        license_note="Test-only",
        start_offset=0,
        end_offset=40,
        offset_basis="source_text_characters",
        excerpt="Object authorization must be checked.",
        score=0.9,
    )
    client = OllamaClient(app.ollama, _test_transport=httpx.MockTransport(handler))
    try:
        engine = AnalysisEngine(
            app,
            client,
            knowledge_retriever=lambda _query: (citation,),
        )
        with pytest.raises(AnalysisFailed, match="no configured model returned"):
            engine.analyze_source(source, text.encode(), allow_fallback=False)
        assert calls
        assert all(knowledge_chunk_id in prompt for prompt in calls)
        assert all("Knowledge-reference chunk IDs cannot support a claim" in prompt for prompt in calls)
    finally:
        client.close()
