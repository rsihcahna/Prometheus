# SPDX-License-Identifier: AGPL-3.0-only
"""Safety boundaries of the closed callback acceptance fixture."""

import http.client
import importlib.util
import json
import ssl
import sys
from pathlib import Path
from urllib.parse import urlencode

import httpx
import pytest

ROOT = Path(__file__).resolve().parents[1]


@pytest.fixture
def qa():
    spec = importlib.util.spec_from_file_location(
        "callback_loopback_acceptance", ROOT / "tools/qa/callback_loopback_acceptance.py"
    )
    assert spec and spec.loader
    module = importlib.util.module_from_spec(spec)
    sys.modules[spec.name] = module
    spec.loader.exec_module(module)
    return module


@pytest.mark.parametrize(
    "url",
    [
        "https://example.test:1234/observe/loopback-fixture-012345abcdef",
        "https://localhost:1234/observe/loopback-fixture-012345abcdef",
        "https://127.0.0.1:1235/observe/loopback-fixture-012345abcdef",
        "http://127.0.0.1:1234/observe/loopback-fixture-012345abcdef",
        "https://user@127.0.0.1:1234/observe/loopback-fixture-012345abcdef",
        "https://127.0.0.1:1234/observe/loopback-fixture-012345abcdef?extra=1",
        "https://127.0.0.1:1234/observe/loopback-fixture-012345abcdef#fragment",
        "https://127.0.0.1:1234/other/loopback-fixture-012345abcdef",
        "https://127.0.0.1:1234/observe/loopback-fixture-012345abcdef-extra",
        "https://127.0.0.1:1234/observe/selfcheck-012345abcdef",
        "https://127.0.0.1:1234/observe/%6coopback-fixture-012345abcdef",
        "https://127.0.0.1:1234/observe/../observe/loopback-fixture-012345abcdef",
        "https://127.0.0.1:bad/observe/loopback-fixture-012345abcdef",
        "\nhttps://127.0.0.1:1234/observe/loopback-fixture-012345abcdef",
    ],
)
def test_target_refuses_any_callback_except_its_own_exact_listener(qa, url):
    with pytest.raises(ValueError):
        qa.callback_path(url, 1234)


def test_target_accepts_only_complete_generated_probe_marker(qa):
    path = "/observe/loopback-fixture-012345abcdef"
    assert qa.callback_path("https://127.0.0.1:1234" + path, 1234) == path


def test_existing_output_is_never_reused_or_modified(qa, tmp_path):
    output = tmp_path / "evidence"
    output.mkdir()
    prior = output / "sentinel"
    prior.write_text("prior evidence", encoding="utf-8")
    with pytest.raises(FileExistsError):
        qa.reserve_output(output)
    assert list(output.iterdir()) == [prior]
    assert prior.read_text(encoding="utf-8") == "prior evidence"


def test_tls_fixture_needs_explicit_trust_and_preserves_installed_bundle(qa, tmp_path):
    pytest.importorskip("cryptography")
    import certifi

    original = Path(certifi.where()).read_bytes()
    cert, key, trust = qa.prepare_tls(tmp_path)
    with qa.callback_listener(cert, key, "hit") as fixture:
        url = f"https://127.0.0.1:{fixture.server_port}/records"
        with httpx.Client(trust_env=False, timeout=3) as client:
            with pytest.raises(httpx.ConnectError):
                client.get(url)
        context = ssl.create_default_context(cafile=str(trust / "certifi/cacert.pem"))
        with httpx.Client(verify=context, trust_env=False, timeout=3) as client:
            response = client.get(url)
        assert response.status_code == 200
        assert json.loads(response.text) == []
    assert not fixture._acceptance_thread.is_alive()
    assert Path(certifi.where()).read_bytes() == original


def test_denied_case_rejects_fabricated_pass_with_target_traffic(qa):
    verdict = {"outcome": "blocked", "rationale": "policy denied", "observations": []}
    assert not qa.check_case("policy-denied", 2, verdict, [{"kind": "target"}])["passed"]


def test_live_target_refuses_external_or_control_destinations_without_forwarding(qa, tmp_path):
    pytest.importorskip("cryptography")
    cert, key, _ = qa.prepare_tls(tmp_path)
    log = qa.EventLog()
    with qa.callback_listener(cert, key, "hit", log) as callback:
        with qa.target_listener(callback.server_port, cert, "hit", log) as target:
            connection = http.client.HTTPConnection("127.0.0.1", target.server_port, timeout=3)
            try:
                for destination in (
                    "https://example.test/observe/loopback-fixture-012345abcdef",
                    f"https://127.0.0.1:{callback.server_port}/observe/selfcheck-" + "0" * 32,
                    f"https://127.0.0.1:{callback.server_port}/records",
                ):
                    connection.request("GET", "/item?" + urlencode({"url": destination}))
                    response = connection.getresponse()
                    response.read()
                    assert response.status == 400
            finally:
                connection.close()
    assert [event["kind"] for event in log.snapshot()] == ["rejected-target"] * 3


def test_no_hit_requires_live_healthy_control_and_two_polls(qa):
    verdict = {"outcome": "not_vulnerable", "observations": [{"status": 200, "error": None, "callback_hits": []}]}
    assert not qa.check_case("no-hit", 0, verdict, [{"kind": "target"}])["passed"]
