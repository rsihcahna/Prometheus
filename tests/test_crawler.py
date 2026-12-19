# SPDX-License-Identifier: AGPL-3.0-only
from __future__ import annotations

import hashlib
from pathlib import Path

import httpx
import pytest

from prometheus.config import load_program_config
from prometheus.crawler import ReconCrawler
from prometheus.database import Database
from prometheus.network import AuditLoggingUnavailable
from prometheus.scope import create_run_snapshot

PROGRAM_PATH = "config/programs/example-program.yaml"
PUBLIC_IP = "93.184.216.34"


def make_crawler(tmp_path: Path, handler, *, program=None, include_css=False):
    selected = program or load_program_config(PROGRAM_PATH)
    faster_limits = selected.limits.model_copy(update={"requests_per_second": 20.0})
    faster_policy = selected.execution_policy.model_copy(
        update={
            "limits": selected.execution_policy.limits.model_copy(
                update={
                    "requests_per_host_per_second": 20.0,
                }
            ),
        }
    )
    selected = selected.model_copy(
        update={
            "limits": faster_limits,
            "execution_policy": faster_policy,
        }
    )
    database = Database(tmp_path / "state.sqlite3")
    crawler = ReconCrawler(
        create_run_snapshot(selected),
        database,
        data_root=tmp_path / "recon_data",
        resolver=lambda host: [PUBLIC_IP],
        _test_transport=httpx.MockTransport(handler),
        include_css=include_css,
    )
    return crawler, database


def run_crawl(crawler: ReconCrawler, start_url: str):
    snapshot = crawler.snapshot
    return crawler.crawl(
        start_url,
        operator_identity_label="synthetic-operator",
        confirmed_scope_hash=snapshot.scope_hash,
        confirmed_policy_hash=snapshot.policy_hash,
    )


def test_mocked_crawl_saves_provenance_extracts_endpoints_and_skips_out_of_scope(tmp_path) -> None:
    requested: list[str] = []
    pages = {
        "/robots.txt": (200, "text/plain", b"User-agent: *\nAllow: /\n"),
        "/": (
            200,
            "text/html; charset=utf-8",
            b"""<a href='/about?page=2'>about</a>
<a href='https://outside.example.test/private'>outside</a>
<script src='/assets/app.js'></script>
<form action='/lookup?region=us' method='get'><input name='account_id'></form>
""",
        ),
        "/about?page=2": (200, "text/html", b"<p>About</p>"),
        "/assets/app.js": (
            200,
            "application/javascript",
            b"fetch('/api/v1/items?id=7');\n//# sourceMappingURL=app.js.map\n",
        ),
        "/assets/app.js.map": (200, "application/json", b'{"version":3,"sources":[]}'),
    }

    def handler(request: httpx.Request) -> httpx.Response:
        requested.append(str(request.url))
        status, content_type, body = pages[request.url.raw_path.decode()]
        return httpx.Response(status, headers={"content-type": content_type}, content=body)

    crawler, database = make_crawler(tmp_path, handler)
    try:
        summary = run_crawl(crawler, "https://app.example.test/")

        assert summary.status == "completed"
        assert summary.requested_urls == 5
        assert summary.fetched_urls == 5
        assert summary.skipped_urls >= 1
        assert summary.artifacts_saved == 5
        assert summary.endpoints_saved >= 5
        assert not any("outside.example.test" in url for url in requested)
        assert {"https://app.example.test/", "https://app.example.test/assets/app.js"} <= set(requested)

        with database.transaction() as connection:
            events = connection.execute(
                "SELECT status, reason, url FROM crawl_events WHERE run_id = ?",
                (summary.run_id,),
            ).fetchall()
            endpoint_paths = {
                row[0] for row in connection.execute("SELECT path FROM endpoints WHERE run_id = ?", (summary.run_id,))
            }
            artifacts = connection.execute(
                "SELECT artifact_id, storage_path, content_hash, media_type FROM artifacts WHERE run_id = ?",
                (summary.run_id,),
            ).fetchall()
            provenance_count = connection.execute(
                "SELECT COUNT(*) FROM artifact_provenance WHERE run_id = ?", (summary.run_id,)
            ).fetchone()[0]
            requests = connection.execute(
                "SELECT status_code, response_bytes, response_hash, response_headers_json, policy_decision_id "
                "FROM requests WHERE run_id = ? AND scope_decision = 'allowed'",
                (summary.run_id,),
            ).fetchall()
            decisions = connection.execute(
                "SELECT decision_id, allowed FROM policy_decisions WHERE run_id=?",
                (summary.run_id,),
            ).fetchall()

        assert any(row["status"] == "skipped" and "outside.example.test" in row["url"] for row in events)
        assert "/lookup" in endpoint_paths
        assert "/api/v1/items" in endpoint_paths
        assert len(artifacts) == 5
        assert provenance_count == 5
        assert len(requests) == 5
        assert all(row["policy_decision_id"] for row in requests)
        assert len(decisions) == 5 and all(row["allowed"] == 1 for row in decisions)
        assert all(row["status_code"] == 200 and row["response_hash"] for row in requests)
        assert all(row["response_bytes"] is not None and row["response_headers_json"] for row in requests)
        for artifact in artifacts:
            body_path = tmp_path / "recon_data" / artifact["storage_path"]
            body = body_path.read_bytes()
            assert len(body) > 0
            assert artifact["content_hash"]

        raw_js = next(row for row in artifacts if row["media_type"] == "application/javascript")
        raw_path = tmp_path / "recon_data" / raw_js["storage_path"]
        assert raw_path.read_bytes() == pages["/assets/app.js"][2]
        with database.transaction() as connection:
            variant = connection.execute(
                "SELECT storage_path, content_hash FROM artifact_variants WHERE artifact_id = ? AND variant_kind = 'beautified'",
                (raw_js["artifact_id"],),
            ).fetchone()
        assert variant is not None
        assert (tmp_path / "recon_data" / variant["storage_path"]).read_bytes() != raw_path.read_bytes()
    finally:
        database.close()


def test_duplicate_bodies_are_stored_once_with_distinct_provenance(tmp_path) -> None:
    requests: list[str] = []
    same_body = b"<a href='/copy'>copy</a>"

    def handler(request: httpx.Request) -> httpx.Response:
        requests.append(request.url.path)
        if request.url.path == "/robots.txt":
            return httpx.Response(200, headers={"content-type": "text/plain"}, text="User-agent: *\nAllow: /\n")
        return httpx.Response(200, headers={"content-type": "text/html"}, content=same_body)

    crawler, database = make_crawler(tmp_path, handler)
    try:
        summary = run_crawl(crawler, "https://app.example.test/")
        with database.transaction() as connection:
            provenance = connection.execute(
                "SELECT COUNT(*) FROM artifact_provenance WHERE normalized_url IN (?, ?)",
                ("https://app.example.test/", "https://app.example.test/copy"),
            ).fetchone()[0]
            duplicate_artifacts = connection.execute(
                "SELECT COUNT(*) FROM artifacts WHERE run_id = ? AND content_hash = ?",
                (summary.run_id, hashlib.sha256(same_body).hexdigest()),
            ).fetchone()[0]
        assert len(requests) == 3
        assert duplicate_artifacts == 1
        assert provenance == 2
        assert summary.duplicate_bodies >= 1
    finally:
        database.close()


def test_disabled_passive_recon_is_denied_before_any_request(tmp_path) -> None:
    calls = []
    program = load_program_config(PROGRAM_PATH)
    program = program.model_copy(
        update={
            "execution_policy": program.execution_policy.model_copy(
                update={
                    "tools": program.execution_policy.tools.model_copy(update={"passive_recon": False}),
                }
            ),
        }
    )
    crawler, database = make_crawler(
        tmp_path,
        lambda request: calls.append(request) or httpx.Response(200, text="unexpected"),
        program=program,
    )
    try:
        with pytest.raises(AuditLoggingUnavailable):
            run_crawl(crawler, "https://app.example.test/")
        assert calls == []
        with database.transaction() as connection:
            decisions = connection.execute("SELECT allowed, rationale FROM policy_decisions").fetchall()
            requests = connection.execute("SELECT COUNT(*) FROM requests").fetchone()[0]
        assert len(decisions) == 1 and decisions[0]["allowed"] == 0
        assert "disabled" in decisions[0]["rationale"].lower()
        assert requests == 0
    finally:
        database.close()


def test_cache_reuses_scoped_artifacts_without_a_second_target_fetch(tmp_path) -> None:
    calls: list[str] = []

    def handler(request: httpx.Request) -> httpx.Response:
        calls.append(str(request.url))
        if request.url.path == "/robots.txt":
            body = b"User-agent: *\nAllow: /\n"
            content_type = "text/plain"
        else:
            body = b"<html>cached</html>"
            content_type = "text/html"
        return httpx.Response(200, headers={"content-type": content_type}, content=body)

    crawler, database = make_crawler(tmp_path, handler)
    try:
        first = run_crawl(crawler, "https://app.example.test/")
        second = run_crawl(crawler, "https://app.example.test/")

        assert first.fetched_urls == 2
        assert second.cache_hits == 2
        assert second.fetched_urls == 0
        assert len(calls) == 2
    finally:
        database.close()


def test_frozen_policy_budget_stops_crawl_and_preserves_collected_artifacts(tmp_path):
    calls = []
    program = load_program_config(PROGRAM_PATH)
    program = program.model_copy(
        update={
            "limits": program.limits.model_copy(update={"maximum_requests": 6}),
            "execution_policy": program.execution_policy.model_copy(
                update={"limits": program.execution_policy.limits.model_copy(update={"max_requests_per_run": 3})}
            ),
        }
    )

    def handler(request):
        calls.append(str(request.url))
        if request.url.path == "/robots.txt":
            return httpx.Response(200, headers={"content-type": "text/plain"}, text="User-agent: *\nAllow: /\n")
        return httpx.Response(
            200,
            headers={"content-type": "text/html"},
            text=f"<p>{request.url.path}</p>" + "".join(f"<a href='/page/{number}'>page</a>" for number in range(5)),
        )

    crawler, database = make_crawler(tmp_path, handler, program=program)
    try:
        summary = run_crawl(crawler, "https://app.example.test/")
        assert summary.status == "stopped"
        assert "budget" in summary.stop_reason
        assert len(calls) == summary.requested_urls == 3
        assert summary.artifacts_saved == 3
        with database.transaction() as connection:
            run = connection.execute(
                "SELECT status, stop_reason FROM runs WHERE run_id=?", (summary.run_id,)
            ).fetchone()
            artifacts = connection.execute(
                "SELECT storage_path FROM artifacts WHERE run_id=?", (summary.run_id,)
            ).fetchall()
            allowed = connection.execute(
                "SELECT COUNT(*) FROM requests WHERE run_id=? AND scope_decision='allowed'", (summary.run_id,)
            ).fetchone()[0]
        assert run["status"] == "stopped" and "budget" in run["stop_reason"]
        assert allowed == 3
        assert all((tmp_path / "recon_data" / item["storage_path"]).is_file() for item in artifacts)
    finally:
        database.close()


def test_crawler_reuses_confirmed_active_assessment_without_reconfirming_hashes(tmp_path) -> None:
    calls: list[str] = []

    def handler(request: httpx.Request) -> httpx.Response:
        calls.append(str(request.url))
        if request.url.path == "/robots.txt":
            return httpx.Response(200, headers={"content-type": "text/plain"}, text="User-agent: *\nAllow: /\n")
        return httpx.Response(200, headers={"content-type": "text/html"}, text="<p>fixture</p>")

    crawler, database = make_crawler(tmp_path, handler)
    snapshot = crawler.snapshot
    try:
        run_id = database.create_run(snapshot)
        database.activate_assessment(
            run_id,
            snapshot,
            operator_identity_label="synthetic-operator",
            confirmed_scope_hash=snapshot.scope_hash,
            confirmed_policy_hash=snapshot.policy_hash,
        )

        summary = crawler.crawl("https://app.example.test/", run_id=run_id)

        assert summary.run_id == run_id
        assert summary.status == "completed"
        assert calls
        with database.transaction() as connection:
            run_count = connection.execute("SELECT COUNT(*) FROM runs").fetchone()[0]
            status = connection.execute("SELECT status FROM runs WHERE run_id=?", (run_id,)).fetchone()["status"]
            request_count = connection.execute("SELECT COUNT(*) FROM requests WHERE run_id=?", (run_id,)).fetchone()[0]
        assert run_count == 1
        assert status == "active"
        assert request_count == summary.requested_urls
    finally:
        database.close()


def test_owned_crawl_can_keep_assessment_active_for_post_crawl_validation(tmp_path) -> None:
    def handler(request: httpx.Request) -> httpx.Response:
        if request.url.path == "/robots.txt":
            return httpx.Response(200, headers={"content-type": "text/plain"}, text="User-agent: *\nAllow: /\n")
        return httpx.Response(200, headers={"content-type": "text/html"}, text="<p>fixture</p>")

    crawler, database = make_crawler(tmp_path, handler)
    try:
        summary = crawler.crawl(
            "https://app.example.test/",
            operator_identity_label="synthetic-operator",
            confirmed_scope_hash=crawler.snapshot.scope_hash,
            confirmed_policy_hash=crawler.snapshot.policy_hash,
            keep_assessment_active=True,
        )

        assert summary.status == "completed"
        with database.transaction() as connection:
            status = connection.execute("SELECT status FROM runs WHERE run_id=?", (summary.run_id,)).fetchone()[
                "status"
            ]
        assert status == "active"
        assert database.finish_active_assessment(summary.run_id, status="completed", reason="api_key=local-secret")
        with database.transaction() as connection:
            finished = connection.execute(
                "SELECT status, stop_reason FROM runs WHERE run_id=?", (summary.run_id,)
            ).fetchone()
        assert finished["status"] == "completed"
        assert "local-secret" not in finished["stop_reason"]

        paused_run = database.create_run(crawler.snapshot)
        database.activate_assessment(
            paused_run,
            crawler.snapshot,
            operator_identity_label="synthetic-operator",
            confirmed_scope_hash=crawler.snapshot.scope_hash,
            confirmed_policy_hash=crawler.snapshot.policy_hash,
        )
        database.transition_assessment(
            paused_run,
            crawler.snapshot,
            transition="pause",
            operator_identity_label="synthetic-operator",
            rationale="fixture pause",
        )
        assert not database.finish_active_assessment(paused_run, status="completed")
        with database.transaction() as connection:
            paused_status = connection.execute("SELECT status FROM runs WHERE run_id=?", (paused_run,)).fetchone()[
                "status"
            ]
        assert paused_status == "paused"
    finally:
        database.close()


def test_crawler_cannot_attach_to_paused_or_stopped_assessment(tmp_path) -> None:
    calls: list[str] = []
    crawler, database = make_crawler(
        tmp_path,
        lambda request: (
            calls.append(str(request.url))
            or httpx.Response(200, headers={"content-type": "text/plain"}, text="unexpected")
        ),
    )
    snapshot = crawler.snapshot
    try:
        run_id = database.create_run(snapshot)
        database.activate_assessment(
            run_id,
            snapshot,
            operator_identity_label="synthetic-operator",
            confirmed_scope_hash=snapshot.scope_hash,
            confirmed_policy_hash=snapshot.policy_hash,
        )
        database.transition_assessment(
            run_id,
            snapshot,
            transition="pause",
            operator_identity_label="synthetic-operator",
            rationale="fixture pause",
        )

        with pytest.raises(ValueError, match="active assessment"):
            crawler.crawl("https://app.example.test/", run_id=run_id)

        assert calls == []
    finally:
        database.close()
