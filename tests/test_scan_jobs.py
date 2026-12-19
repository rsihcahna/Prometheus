# SPDX-License-Identifier: AGPL-3.0-only
"""Background jobs detach safely and leave all detailed output in saved pages."""

from pathlib import Path

import httpx
import pytest
from typer.testing import CliRunner

from prometheus import cli
from prometheus.scan_jobs import create_job, read_job, run_job
from tests.test_url_scope_run import build


def test_cli_asks_only_for_source_and_returns_without_scanning(tmp_path, monkeypatch):
    monkeypatch.chdir(tmp_path)
    calls = []
    monkeypatch.setattr("prometheus.scan_jobs.spawn_worker", lambda job: calls.append(job.id))
    result = CliRunner().invoke(
        cli.app,
        ["recon", "run", "--target", "https://app.example.test/"],
        input="https://rules.example.test/policy\ny\n",
    )
    assert result.exit_code == 0, result.output
    assert len(calls) == 1
    assert "URL accepted" in result.output and "estimate" in result.output
    for text in ("operator label", "path patterns", "Scope hash", "policy hash", "Summarize", "Start?"):
        assert text not in result.output
    assert not Path("state/prometheus.sqlite3").exists()


def test_source_review_stops_before_any_target_request(tmp_path, monkeypatch):
    monkeypatch.chdir(tmp_path)
    monkeypatch.setattr(
        "prometheus.scan_jobs.fetch_permission", lambda *a, **k: (b"General product marketing", ".html")
    )
    monkeypatch.setattr(cli, "ReconCrawler", lambda *a, **k: pytest.fail("No target crawl without a mapped scope"))
    job = create_job(
        "https://app.example.test/", source_url="https://rules.example.test/policy", output_root=tmp_path / "out"
    )
    run_job(job)
    saved = read_job(job.path)
    assert saved.stage == "needs_scope_review"
    assert saved.run_id is None
    assert saved.webpage.is_file()
    assert "Needs scope review" in saved.webpage.read_text(encoding="utf-8")


def test_background_profile_cannot_enable_validation(tmp_path, monkeypatch):
    monkeypatch.chdir(tmp_path)
    profile = build("https://app.example.test/")
    policy = profile.execution_policy.model_copy(
        update={
            "vulnerability_validation": profile.execution_policy.vulnerability_validation.model_copy(
                update={"sqli_non_destructive": True}
            )
        }
    )
    profile = profile.model_copy(update={"execution_policy": policy})
    with pytest.raises(ValueError, match="collection"):
        create_job("https://app.example.test/", program=profile, output_root=tmp_path / "out")


def test_cancelled_job_does_not_fetch_source_or_target(tmp_path, monkeypatch):
    monkeypatch.chdir(tmp_path)
    monkeypatch.setattr(
        "prometheus.scan_jobs.fetch_permission", lambda *a, **k: pytest.fail("Cancelled job fetched source")
    )
    job = create_job(
        "https://app.example.test/", source_url="https://rules.example.test/policy", output_root=tmp_path / "out"
    )
    job.path.with_suffix(".cancel").touch()
    run_job(job)
    assert read_job(job.path).stage == "cancelled"


def test_imported_rules_collect_through_the_existing_guarded_client(tmp_path, monkeypatch):
    import json

    from prometheus.crawler import ReconCrawler

    config = cli.load_app_config()
    monkeypatch.chdir(tmp_path)
    monkeypatch.setattr(cli, "load_app_config", lambda: config)
    body = json.dumps(
        {"in_scope_hosts": ["app.example.test"], "permitted_activities": ["passive_collection"], "maximum_requests": 2}
    ).encode()
    monkeypatch.setattr("prometheus.scan_jobs.fetch_permission", lambda *a, **k: (body, ".json"))
    requests = []

    def handler(request):
        requests.append(request)
        text = (
            "User-agent: *\nAllow: /\n"
            if request.url.path == "/robots.txt"
            else '<form action="/session" method="post"><input type="password" name="passw"></form>'
        )
        return httpx.Response(
            200, text=text, headers={"content-type": "text/plain" if request.url.path == "/robots.txt" else "text/html"}
        )

    monkeypatch.setattr(
        cli,
        "ReconCrawler",
        lambda *a, **k: ReconCrawler(
            *a, **k, resolver=lambda h: ("8.8.8.8",), _test_transport=httpx.MockTransport(handler)
        ),
    )
    job = create_job(
        "https://app.example.test/",
        source_url="https://rules.example.test/policy",
        no_analysis=True,
        output_root=tmp_path / "out",
    )
    run_job(job)
    saved = read_job(job.path)
    assert saved.stage == "completed", saved.message
    assert len(requests) == 2 and all(request.method == "GET" for request in requests)
    assert saved.program.rules_source is not None
    assert saved.run_webpage.is_file()
    assert "run-" in saved.webpage.read_text(encoding="utf-8")
    data = json.loads((saved.run_webpage.parent / "assessment.json").read_text(encoding="utf-8"))
    assert data["scope_details"]["Permission source"] == "https://rules.example.test/policy"
    assert data["scope_details"]["Execution policy hash"]
    assert data["overview"]["active_validations"] == 0


def test_spawn_is_detached_without_shell_or_terminal_streams(tmp_path, monkeypatch):
    import subprocess
    from types import SimpleNamespace

    from prometheus.scan_jobs import spawn_worker

    monkeypatch.chdir(tmp_path)
    calls = []
    monkeypatch.setattr(
        subprocess, "Popen", lambda argv, **options: calls.append((argv, options)) or SimpleNamespace(pid=42)
    )
    job = create_job(
        "https://app.example.test/", source_url="https://rules.example.test/policy", output_root=tmp_path / "out"
    )
    spawn_worker(job)
    args, options = calls[0]
    assert args[1:3] == ["-m", "prometheus.scan_jobs"]
    assert "shell" not in options
    assert options["stdin"] == options["stdout"] == options["stderr"] == subprocess.DEVNULL
    assert options.get("creationflags") or options.get("start_new_session")


def test_default_saved_analysis_queues_without_a_model_call(tmp_path, monkeypatch):
    from prometheus.ollama import OllamaClient
    from tests.test_surface_interpretation import _artifact
    from tests.test_workflow import _setup

    db, snapshot, run, _ = _setup(tmp_path)
    raw = tmp_path / "raw"
    _artifact(db, snapshot, run, raw, "https://app.example.test/", "<p>Saved evidence</p>", "text/html")
    path = Path(db.path)
    db.close()
    monkeypatch.chdir(tmp_path)
    calls = []
    monkeypatch.setattr("prometheus.scan_jobs.spawn_worker", lambda job: calls.append(job))
    monkeypatch.setattr(OllamaClient, "chat", lambda *a, **k: pytest.fail("Model call blocked before worker starts"))
    result = CliRunner().invoke(cli.app, ["analyze", "--run", run, "--database", str(path), "--data-root", str(raw)])
    assert result.exit_code == 0, result.output
    assert len(calls) == 1 and calls[0].kind == "analysis"
    assert "Analysis queued" in result.output
    assert "no_candidate" not in result.output


def test_model_lock_cancellation_preserves_collection(tmp_path, monkeypatch):
    from prometheus.local_locks import local_lock

    with pytest.raises(InterruptedError):
        with local_lock(tmp_path / "model.lock", cancelled=lambda: True):
            pytest.fail("Cancelled model queue acquired a slot")


def test_remembered_source_is_reused_without_repeating_setup(tmp_path, monkeypatch):
    monkeypatch.chdir(tmp_path)
    previous = create_job(
        "https://app.example.test/", source_url="https://rules.example.test/policy", output_root=tmp_path / "out"
    )
    calls = []
    monkeypatch.setattr("prometheus.scan_jobs.spawn_worker", lambda job: calls.append(job))
    result = CliRunner().invoke(
        cli.app, ["recon", "run", "--target", previous.target, "--authorized-check", "passive", "--yes"]
    )
    assert result.exit_code == 0, result.output
    assert "Permission source URL:" not in result.output
    assert calls[0].source_url == previous.source_url
    assert calls[0].program is None  # Source must be fetched and mapped afresh.


def test_interrupted_worker_is_not_automatically_replayed(tmp_path, monkeypatch):
    from prometheus.scan_jobs import _save

    monkeypatch.chdir(tmp_path)
    job = create_job(
        "https://app.example.test/", source_url="https://rules.example.test/policy", output_root=tmp_path / "out"
    )
    job.stage = "gathering"
    _save(job)
    monkeypatch.setattr(
        "prometheus.scan_jobs.fetch_permission", lambda *a, **k: pytest.fail("Interrupted job replayed")
    )
    run_job(job)
    assert read_job(job.path).stage == "failed"
    assert "no collection was replayed" in read_job(job.path).message


def test_source_and_requested_path_intersection_never_expands():
    from prometheus.permission_intake import ScopeReviewRequired
    from prometheus.scan_jobs import _intersect_paths

    assert _intersect_paths(("/shop/*",), ("/shop/safe/*",)) == ("/shop/safe/*",)
    assert _intersect_paths(("/shop/item",), ("/shop/*",)) == ("/shop/item",)
    with pytest.raises(ScopeReviewRequired):
        _intersect_paths(("/shop/*",), ("/admin/*",))


def test_compact_results_keeps_metadata_on_webpage(tmp_path, monkeypatch):
    from tests.test_workflow import _setup

    db, snapshot, run, _ = _setup(tmp_path)
    path = db.path
    db.close()
    result = CliRunner().invoke(
        cli.app, ["results", "--run", run, "--database", path, "--data-root", str(tmp_path / "raw")]
    )
    assert result.exit_code == 0, result.output
    assert "Results webpage:" in result.output
    assert snapshot.scope_hash not in result.output
    assert snapshot.policy_hash not in result.output
    assert "Scope hash" not in result.output and "no_candidate" not in result.output


def test_analysis_labels_use_class_outcome_and_reason():
    from prometheus.result_workspace import _clean, analysis_label

    assert analysis_label("xss", "no_candidate", "No source evidence") == "XSS: No candidate - No source evidence"
    assert analysis_label("sqli", "candidate", "Requires review") == "SQLi: Candidate - Requires review"
    identifier = "30805499-9167-4e67-8fd1-4607f150ea9d"
    assert _clean(identifier, ()) == identifier
