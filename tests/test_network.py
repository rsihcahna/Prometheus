# SPDX-License-Identifier: AGPL-3.0-only
from __future__ import annotations

import gzip

import httpx
import pytest

from prometheus.config import load_program_config
from prometheus.network import (
    AuditLoggingUnavailable,
    ClientStopped,
    ContentEncodingNotAllowed,
    ContentTypeNotAllowed,
    PinnedHTTPTransport,
    RateLimitSignal,
    RequestBudgetExceeded,
    ResponseTooLarge,
    ScopeAwareClient,
    ServiceUnstable,
)
from prometheus.scope import ScopeViolation, create_run_snapshot

PROGRAM_PATH = "config/programs/example-program.yaml"
PUBLIC_IP = "93.184.216.34"


def client_for(handler, resolver, *, program=None, observer=None):
    selected_program = program or load_program_config(PROGRAM_PATH)
    transport = httpx.MockTransport(handler)
    return ScopeAwareClient(
        create_run_snapshot(selected_program),
        resolver=resolver,
        _test_transport=transport,
        request_observer=observer or (lambda event: None),
    )


def test_out_of_scope_host_is_blocked_before_dns_or_http() -> None:
    resolved: list[str] = []
    requested: list[str] = []
    events = []

    def resolver(host: str) -> list[str]:
        resolved.append(host)
        return [PUBLIC_IP]

    def handler(request: httpx.Request) -> httpx.Response:
        requested.append(str(request.url))
        return httpx.Response(200, headers={"content-type": "text/html"}, text="ok")

    with client_for(handler, resolver, observer=events.append) as client:
        with pytest.raises(ScopeViolation):
            client.get("https://sibling.example.test/")

    assert resolved == []
    assert requested == []
    assert events[0].stage == "blocked"


def test_non_global_dns_answer_is_blocked_before_http() -> None:
    requested: list[str] = []

    def handler(request: httpx.Request) -> httpx.Response:
        requested.append(str(request.url))
        return httpx.Response(200, headers={"content-type": "text/html"}, text="ok")

    with client_for(handler, lambda host: ["127.0.0.1"]) as client:
        with pytest.raises(ScopeViolation, match="non-public"):
            client.get("https://app.example.test/")

    assert requested == []


def test_private_lab_exception_is_exact_and_does_not_allow_public_dns() -> None:
    base = load_program_config(PROGRAM_PATH)
    scope = base.scope.model_copy(update={"private_lab_hosts": ("app.example.test",)})
    program = base.model_copy(update={"scope": scope})

    def handler(request: httpx.Request) -> httpx.Response:
        return httpx.Response(200, headers={"content-type": "text/plain"}, text="lab")

    with client_for(handler, lambda host: ["127.0.0.1"], program=program) as client:
        assert client.get("https://app.example.test/").text == "lab"

    with client_for(handler, lambda host: [PUBLIC_IP], program=program) as client:
        with pytest.raises(ScopeViolation, match="private lab host"):
            client.get("https://app.example.test/")


def test_redirect_to_out_of_scope_host_is_checked_before_second_request() -> None:
    requested: list[str] = []
    resolved: list[str] = []

    def handler(request: httpx.Request) -> httpx.Response:
        requested.append(str(request.url))
        return httpx.Response(302, headers={"location": "https://outside.example.test/"})

    def resolver(host: str) -> list[str]:
        resolved.append(host)
        return [PUBLIC_IP]

    with client_for(handler, resolver) as client:
        with pytest.raises(ScopeViolation):
            client.get("https://app.example.test/")

    assert requested == ["https://app.example.test/"]
    assert resolved == ["app.example.test"]


def test_in_scope_redirect_rechecks_dns_and_returns_final_response() -> None:
    requested: list[str] = []
    resolved: list[str] = []

    def handler(request: httpx.Request) -> httpx.Response:
        requested.append(str(request.url))
        if request.url.path == "/start":
            return httpx.Response(302, headers={"location": "/final"})
        return httpx.Response(200, headers={"content-type": "text/html; charset=utf-8"}, text="done")

    def resolver(host: str) -> list[str]:
        resolved.append(host)
        return [PUBLIC_IP]

    with client_for(handler, resolver) as client:
        response = client.get("https://app.example.test/start")

    assert response.status_code == 200
    assert response.text == "done"
    assert requested == ["https://app.example.test/start", "https://app.example.test/final"]
    assert resolved == ["app.example.test", "app.example.test"]


def test_http_methods_and_response_content_type_are_bounded() -> None:
    def handler(request: httpx.Request) -> httpx.Response:
        return httpx.Response(200, headers={"content-type": "application/octet-stream"}, content=b"x")

    with client_for(handler, lambda host: [PUBLIC_IP]) as client:
        with pytest.raises(ContentTypeNotAllowed):
            client.get("https://app.example.test/")
        with pytest.raises(ValueError, match="GET and HEAD"):
            client.request("POST", "https://app.example.test/")


def test_response_size_and_sensitive_request_headers_are_blocked() -> None:
    program = load_program_config(PROGRAM_PATH)
    limits = program.limits.model_copy(update={"maximum_response_bytes": 3})
    program = program.model_copy(update={"limits": limits})

    def handler(request: httpx.Request) -> httpx.Response:
        return httpx.Response(200, headers={"content-type": "text/plain"}, content=b"four")

    with client_for(handler, lambda host: [PUBLIC_IP], program=program) as client:
        with pytest.raises(ResponseTooLarge):
            client.get("https://app.example.test/")

    with client_for(handler, lambda host: [PUBLIC_IP]) as client:
        with pytest.raises(ScopeViolation, match="approval workflow"):
            client.get("https://app.example.test/", headers={"Authorization": "Bearer example"})


def test_compressed_response_is_rejected() -> None:
    def handler(request: httpx.Request) -> httpx.Response:
        return httpx.Response(
            200,
            headers={"content-type": "text/plain", "content-encoding": "gzip"},
            content=gzip.compress(b"compressed content"),
        )

    with client_for(handler, lambda host: [PUBLIC_IP]) as client:
        with pytest.raises(ContentEncodingNotAllowed):
            client.get("https://app.example.test/")


@pytest.mark.parametrize("method", ["GET", "POST"])
def test_pinned_transport_uses_the_validated_numeric_address(monkeypatch, method) -> None:
    import prometheus.network as network_module

    connected: list[tuple] = []
    tls_hostnames: list[str] = []
    sent_headers: list[tuple[str, str]] = []
    sent_bodies = []

    class FakeSocket:
        def settimeout(self, timeout: float) -> None:
            pass

        def connect(self, address: tuple) -> None:
            connected.append(address)

        def close(self) -> None:
            pass

    class FakeTLSContext:
        def wrap_socket(self, sock, *, server_hostname: str):
            tls_hostnames.append(server_hostname)
            return sock

    class FakeResponse:
        status = 200

        def getheaders(self):
            return [("Content-Type", "text/plain"), ("Content-Length", "2")]

        def read(self, amount: int) -> bytes:
            assert amount == 101
            return b"ok"

    class FakeConnection:
        def __init__(self, host: str, port: int, timeout: float) -> None:
            self.sock = None

        def putrequest(self, method: str, target: str, **kwargs) -> None:
            assert method in {"GET", "POST"}
            assert target == "/path"

        def putheader(self, name: str, value: str) -> None:
            sent_headers.append((name, value))

        def endheaders(self, body=None) -> None:
            sent_bodies.append(body)

        def getresponse(self) -> FakeResponse:
            return FakeResponse()

        def close(self) -> None:
            pass

    monkeypatch.setattr(network_module.socket, "socket", lambda family, kind: FakeSocket())
    monkeypatch.setattr(network_module.http.client, "HTTPConnection", FakeConnection)
    monkeypatch.setattr(network_module.ssl, "create_default_context", FakeTLSContext)
    request = httpx.Request(
        method,
        "https://app.example.test/path",
        content=b"uid=SAFE_SQLI_A%27" if method == "POST" else None,
        extensions={
            "prometheus_sql_form": method == "POST",
            "prometheus_pinned_addresses": (PUBLIC_IP,),
            "prometheus_timeout": 10,
            "prometheus_max_response_bytes": 100,
            "prometheus_excluded_ip_ranges": (),
        },
    )

    response = PinnedHTTPTransport().handle_request(request)

    assert response.content == b"ok"
    assert connected == [(PUBLIC_IP, 443)]
    assert tls_hostnames == ["app.example.test"]
    assert ("Host", "app.example.test") in sent_headers
    if method == "POST":
        assert b"uid=SAFE_SQLI_A%27" in sent_bodies
        assert ("Content-Type", "application/x-www-form-urlencoded") in sent_headers
        assert ("Content-Length", "18") in sent_headers

    oversized_request = httpx.Request(
        "GET",
        "https://app.example.test/path",
        extensions={
            "prometheus_pinned_addresses": (PUBLIC_IP,),
            "prometheus_timeout": 10,
            "prometheus_max_response_bytes": 1,
            "prometheus_excluded_ip_ranges": (),
        },
    )
    with pytest.raises(ResponseTooLarge):
        PinnedHTTPTransport().handle_request(oversized_request)


def test_pinned_transport_allows_a_bodyless_probe_post(monkeypatch) -> None:
    import prometheus.network as network_module

    sent_headers: list[tuple[str, str]] = []
    sent_bodies: list[bytes | None] = []

    class FakeSocket:
        def settimeout(self, timeout: float) -> None:
            pass

        def connect(self, address: tuple) -> None:
            pass

        def close(self) -> None:
            pass

    class FakeTLSContext:
        def wrap_socket(self, sock, *, server_hostname: str):
            return sock

    class FakeResponse:
        status = 200

        def getheaders(self):
            return [("Content-Type", "text/plain"), ("Content-Length", "2")]

        def read(self, amount: int) -> bytes:
            return b"ok"

    class FakeConnection:
        def __init__(self, host: str, port: int, timeout: float) -> None:
            self.sock = None

        def putrequest(self, method: str, target: str, **kwargs) -> None:
            assert method == "POST"

        def putheader(self, name: str, value: str) -> None:
            sent_headers.append((name, value))

        def endheaders(self, body=None) -> None:
            sent_bodies.append(body)

        def getresponse(self) -> FakeResponse:
            return FakeResponse()

        def close(self) -> None:
            pass

    monkeypatch.setattr(network_module.socket, "socket", lambda family, kind: FakeSocket())
    monkeypatch.setattr(network_module.http.client, "HTTPConnection", FakeConnection)
    monkeypatch.setattr(network_module.ssl, "create_default_context", FakeTLSContext)
    request = httpx.Request(
        "POST",
        "https://app.example.test/path",
        extensions={
            "prometheus_probe": True,
            "prometheus_pinned_addresses": (PUBLIC_IP,),
            "prometheus_timeout": 10,
            "prometheus_max_response_bytes": 100,
            "prometheus_excluded_ip_ranges": (),
        },
    )

    response = PinnedHTTPTransport().handle_request(request)

    assert response.content == b"ok"
    assert ("Content-Length", "0") in sent_headers
    assert not any(name.casefold() == "content-type" for name, _value in sent_headers)
    assert sent_bodies == [b""]


def test_missing_audit_observer_fails_before_dns_or_http() -> None:
    resolved: list[str] = []
    requested: list[str] = []

    def handler(request: httpx.Request) -> httpx.Response:
        requested.append(str(request.url))
        return httpx.Response(200, headers={"content-type": "text/html"}, text="ok")

    client = ScopeAwareClient(
        create_run_snapshot(load_program_config(PROGRAM_PATH)),
        resolver=lambda host: resolved.append(host) or [PUBLIC_IP],
        _test_transport=httpx.MockTransport(handler),
    )
    try:
        with pytest.raises(AuditLoggingUnavailable):
            client.get("https://app.example.test/")
    finally:
        client.close()
    assert resolved == []
    assert requested == []


@pytest.mark.parametrize(
    "failure", [RequestBudgetExceeded("run request budget is exhausted"), ValueError("audit unavailable")]
)
def test_observer_budget_signal_is_distinct_from_logging_failure_and_sends_nothing(failure):
    resolved = []
    requested = []

    def observer(event):
        raise failure

    with client_for(
        lambda request: requested.append(request) or httpx.Response(200, text="unexpected"),
        lambda host: resolved.append(host) or [PUBLIC_IP],
        observer=observer,
    ) as client:
        expected = RequestBudgetExceeded if isinstance(failure, RequestBudgetExceeded) else AuditLoggingUnavailable
        with pytest.raises(expected):
            client.get("https://app.example.test/")
    assert resolved == requested == []


def test_budget_exception_after_dispatch_remains_an_audit_failure():
    sent = []

    def observer(event):
        if event.stage == "completed":
            raise RequestBudgetExceeded("unexpected post-request callback error")

    with (
        client_for(
            lambda request: (
                sent.append(request) or httpx.Response(200, headers={"content-type": "text/plain"}, text="ok")
            ),
            lambda host: [PUBLIC_IP],
            observer=observer,
        ) as client,
        pytest.raises(AuditLoggingUnavailable),
    ):
        client.get("https://app.example.test/")
    assert len(sent) == 1


def test_request_audit_redacts_sensitive_query_values() -> None:
    events = []

    def handler(request: httpx.Request) -> httpx.Response:
        return httpx.Response(200, headers={"content-type": "text/plain"}, text="ok")

    with client_for(handler, lambda host: [PUBLIC_IP], observer=events.append) as client:
        client.get("https://app.example.test/search?api_key=top-secret&term=public")

    assert events[-1].stage == "completed"
    assert all("top-secret" not in event.url and "top-secret" not in event.normalized_url for event in events)
    assert "term=public" in events[-1].url


def test_request_budget_counts_redirect_hops() -> None:
    program = load_program_config(PROGRAM_PATH)
    small_limit = program.limits.model_copy(update={"maximum_requests": 1})
    program = program.model_copy(update={"limits": small_limit})
    requested: list[str] = []

    def handler(request: httpx.Request) -> httpx.Response:
        requested.append(str(request.url))
        return httpx.Response(302, headers={"location": "/again"})

    with client_for(handler, lambda host: [PUBLIC_IP], program=program) as client:
        with pytest.raises(RequestBudgetExceeded):
            client.get("https://app.example.test/")

    assert len(requested) == 1


def test_per_host_rate_limit_delays_the_next_request(monkeypatch) -> None:
    import prometheus.network as network_module

    now = 0.0
    sleeps: list[float] = []
    requests: list[str] = []

    def fake_monotonic() -> float:
        return now

    def fake_sleep(duration: float) -> None:
        nonlocal now
        sleeps.append(duration)
        now += duration

    monkeypatch.setattr(network_module.time, "monotonic", fake_monotonic)
    monkeypatch.setattr(network_module.time, "sleep", fake_sleep)

    def handler(request: httpx.Request) -> httpx.Response:
        requests.append(str(request.url))
        return httpx.Response(200, headers={"content-type": "text/html"}, text="ok")

    with client_for(handler, lambda host: [PUBLIC_IP]) as client:
        client.get("https://app.example.test/one")
        client.get("https://app.example.test/two")

    assert len(requests) == 2
    assert sleeps == [1.0]


def test_rate_limit_and_repeated_server_errors_stop_requests() -> None:
    def rate_limited(request: httpx.Request) -> httpx.Response:
        return httpx.Response(429, headers={"content-type": "text/plain"}, text="slow down")

    with client_for(rate_limited, lambda host: [PUBLIC_IP]) as client:
        with pytest.raises(RateLimitSignal):
            client.get("https://app.example.test/")
        with pytest.raises(ClientStopped):
            client.get("https://app.example.test/again")

    def failing(request: httpx.Request) -> httpx.Response:
        return httpx.Response(503, headers={"content-type": "text/plain"}, text="unavailable")

    program = load_program_config(PROGRAM_PATH)
    limits = program.limits.model_copy(update={"requests_per_second": 20.0})
    program = program.model_copy(update={"limits": limits})
    with client_for(failing, lambda host: [PUBLIC_IP], program=program) as client:
        client.get("https://app.example.test/one")
        client.get("https://app.example.test/two")
        with pytest.raises(ServiceUnstable):
            client.get("https://app.example.test/three")
        with pytest.raises(ClientStopped):
            client.get("https://app.example.test/four")
