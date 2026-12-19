# SPDX-License-Identifier: AGPL-3.0-only
"""Callback polling stays on the operator-configured origin and stays bounded."""

import httpx
import pytest

from prometheus.verification import callback as callback_module
from prometheus.verification.callback import CallbackOriginError, poll, self_check
from prometheus.verification.models import CallbackProfile

BASE = "https://callback.example.test"


class RecordingStream(httpx.SyncByteStream):
    def __init__(self, chunks, *, fail_after=False):
        self.chunks = chunks
        self.fail_after = fail_after
        self.read_chunks = 0
        self.closed = False

    def __iter__(self):
        for chunk in self.chunks:
            self.read_chunks += 1
            yield chunk
        if self.fail_after:
            raise AssertionError("Response body read beyond its boundary")

    def close(self):
        self.closed = True


def _profile(poll_url: str | None = f"{BASE}/poll") -> CallbackProfile:
    return CallbackProfile(base_url=BASE, token="probe-token", poll_url=poll_url)


def _refuse(request: httpx.Request) -> httpx.Response:
    raise AssertionError(f"unexpected callback request to {request.url}")


@pytest.mark.parametrize(
    ("base_url", "token", "expected"),
    [
        (BASE, "probe-token", f"{BASE}/probe-token"),
        (f"{BASE}/cb%2Fgroup/", "probe-token", f"{BASE}/cb%2Fgroup/probe-token"),
        ("https://fa\u00df.example.test/cb/", "probe-token", "https://xn--fa-hia.example.test/cb/probe-token"),
        ("https://callback.example.test:443/", "probe-token", f"{BASE}/probe-token"),
        (BASE, "a" * 128, f"{BASE}/" + "a" * 128),
    ],
)
def test_probe_url_uses_the_profile_marker_and_preserves_the_encoded_base(base_url, token, expected):
    assert callback_module.probe_url(CallbackProfile(base_url, token)) == expected


@pytest.mark.parametrize(
    "token", ["", ".", "..", "../escape", "a/b", "a%2Fb", 'a"b', "a&b", "a b", "a\nb", "\u00e9", "a" * 129]
)
def test_probe_url_rejects_unsafe_or_unbounded_markers_before_client_setup(monkeypatch, token):
    def forbidden(**kwargs):
        pytest.fail("Invalid callback markers must not construct a client")

    monkeypatch.setattr(callback_module, "_client", forbidden)
    with pytest.raises(ValueError, match="callback marker"):
        callback_module.probe_url(CallbackProfile(BASE, token, f"{BASE}/poll"))


@pytest.mark.parametrize("suffix", ["?mode=1", "?", "#route", "#"])
def test_callback_base_query_and_fragment_are_rejected_before_any_client(monkeypatch, suffix):
    def forbidden(**kwargs):
        pytest.fail("Ambiguous callback bases must not construct a client")

    monkeypatch.setattr(callback_module, "_client", forbidden)
    profile = CallbackProfile(BASE + suffix, "probe-token", f"{BASE}/poll")
    with pytest.raises(ValueError, match="callback base"):
        callback_module.probe_url(profile)
    with pytest.raises(ValueError, match="callback base"):
        callback_module.poll_checked(profile)
    assert self_check(profile) is False


def test_poll_accepts_a_path_on_the_configured_origin() -> None:
    seen: list[str] = []

    def handler(request: httpx.Request) -> httpx.Response:
        seen.append(str(request.url))
        return httpx.Response(200, json=["record probe-token"])

    assert poll(_profile(), transport=httpx.MockTransport(handler)) == ("record probe-token",)
    assert seen == [f"{BASE}/poll"]


@pytest.mark.parametrize(
    "payload",
    [
        '["probe-token-extra"]',
        '[{"path":"/other-probe-token"}]',
        '{"records":["probe-token0"]}',
        '{"path":"/0probe-token"}',
        "GET /probe-token.other HTTP/1.1",
        '["/probe-token%32"]',
        '["probe-token\u00e9"]',
        '["probe-token\u0301"]',
        '["probe-token~other"]',
        '["probe-token+other"]',
    ],
)
def test_poll_does_not_credit_a_different_overlapping_marker(payload):
    transport = httpx.MockTransport(lambda request: httpx.Response(200, text=payload))
    assert poll(_profile(), transport=transport) == ()
    assert callback_module.poll_checked(_profile(), transport=transport) == ()


@pytest.mark.parametrize(
    ("payload", "expected"),
    [
        ('["probe-token"]', ("probe-token",)),
        (
            '[{"request":"https://callback.example.test/probe-token?trace=1"}]',
            ("https://callback.example.test/probe-token?trace=1",),
        ),
        ('{"records":["GET /probe-token HTTP/1.1"]}', ("GET /probe-token HTTP/1.1",)),
        ('{"token":"probe-token"}', ("probe-token",)),
        ("observed (probe-token) on callback", ("observed (probe-token) on callback",)),
        ("probe-token-extra then probe-token", ("probe-token-extra then probe-token",)),
    ],
)
def test_poll_preserves_complete_markers_in_existing_record_forms(payload, expected):
    transport = httpx.MockTransport(lambda request: httpx.Response(200, text=payload))
    assert poll(_profile(), transport=transport) == expected
    assert callback_module.poll_checked(_profile(), transport=transport) == expected


@pytest.mark.parametrize(
    ("record", "expected"),
    [("probeXtoken", ()), ("GET /probe.token HTTP/1.1", ("GET /probe.token HTTP/1.1",))],
)
def test_poll_matches_marker_punctuation_literally(record, expected):
    profile = CallbackProfile(BASE, "probe.token", f"{BASE}/poll")
    transport = httpx.MockTransport(lambda request: httpx.Response(200, text=record))
    assert callback_module.poll_checked(profile, transport=transport) == expected


def test_poll_filters_overlapping_markers_without_changing_evidence_order():
    payload = '["probe-token-extra","record probe-token","0probe-token","probe-token"]'
    transport = httpx.MockTransport(lambda request: httpx.Response(200, text=payload))
    assert callback_module.poll_checked(_profile(), transport=transport) == ("record probe-token", "probe-token")


def test_empty_marker_never_matches_a_callback_record():
    assert callback_module._hits_from_payload('["record"]', "") == ()


def test_self_check_requires_a_complete_control_marker(monkeypatch):
    monkeypatch.setattr(callback_module.secrets, "token_hex", lambda size: "c" * 32)
    markers = []

    def handler(request):
        if request.url.path == "/poll":
            return httpx.Response(200, json=[markers[0] + "-other"])
        markers.append(request.url.path.lstrip("/"))
        return httpx.Response(200)

    assert self_check(_profile(), transport=httpx.MockTransport(handler)) is False
    assert len(markers) == 1


@pytest.mark.parametrize(
    "poll_url",
    [
        "https://evil.example.test/poll",
        "http://callback.example.test/poll",
        "https://callback.example.test:8443/poll",
        "https://user:secret@callback.example.test/poll",
        "file:///tmp/callback",
    ],
)
def test_poll_rejects_a_url_outside_the_configured_origin(poll_url: str) -> None:
    with pytest.raises(CallbackOriginError):
        poll(_profile(poll_url), transport=httpx.MockTransport(_refuse))


def test_self_check_rejects_a_foreign_poll_origin_without_network() -> None:
    assert self_check(_profile("https://evil.example.test/poll"), transport=httpx.MockTransport(_refuse)) is False


@pytest.mark.parametrize(
    ("base_url", "poll_url"),
    [
        (BASE, "https://callback.example.test:0/poll"),
        ("https://callback.example.test:0", f"{BASE}/poll"),
        ("https://callback.example.test:0", "https://callback.example.test:0/poll"),
        ("https://[invalid", f"{BASE}/poll"),
        (BASE, "https://[invalid/poll"),
        (BASE, "https://callback.example.test\uff1a443/poll"),
        ("https://[v1.callback]", "https://[v1.callback]/poll"),
        (BASE, "https://callback.example.test/\npoll"),
        ("https://fa\u00df.example.test", "https://fass.example.test/poll"),
        ("https://fass.example.test", "https://fa\u00df.example.test/poll"),
    ],
)
def test_invalid_callback_urls_are_rejected_before_client_setup(monkeypatch, base_url, poll_url):
    def forbidden(**kwargs):
        pytest.fail("Invalid callback configuration must not create an HTTP client")

    monkeypatch.setattr(callback_module, "_client", forbidden)
    profile = CallbackProfile(base_url, "probe-token", poll_url)
    with pytest.raises(CallbackOriginError):
        poll(profile)
    with pytest.raises(CallbackOriginError):
        callback_module.poll_checked(profile)
    assert self_check(profile) is False


@pytest.mark.parametrize(
    ("base_url", "poll_url"),
    [
        ("http://callback.example.test", "http://callback.example.test:80/poll"),
        (BASE, "https://callback.example.test:443/poll"),
        ("http://[2001:db8::1]", "http://[2001:db8::1]:80/poll"),
        ("https://callback.example.test:8443", "https://callback.example.test:8443/poll"),
        ("https://fa\u00df.example.test", "https://xn--fa-hia.example.test/poll"),
        ("https://xn--fa-hia.example.test", "https://fa\u00df.example.test/poll"),
    ],
)
def test_callback_origin_preserves_valid_transport_authorities(base_url, poll_url):
    seen = []

    def handler(request):
        seen.append(request.url)
        return httpx.Response(200, json=["record probe-token"])

    profile = CallbackProfile(base_url, "probe-token", poll_url)
    assert callback_module.poll_checked(profile, transport=httpx.MockTransport(handler)) == ("record probe-token",)
    assert len(seen) == 1 and seen[0] == httpx.URL(poll_url)


def test_poll_does_not_follow_redirects() -> None:
    calls: list[str] = []

    def handler(request: httpx.Request) -> httpx.Response:
        calls.append(str(request.url))
        return httpx.Response(302, headers={"Location": "https://evil.example.test/steal"})

    assert poll(_profile(), transport=httpx.MockTransport(handler)) == ()
    assert calls == [f"{BASE}/poll"]


def test_poll_reads_at_most_64_kib() -> None:
    body = b"x" * 70_000 + b"probe-token"
    assert poll(_profile(), transport=httpx.MockTransport(lambda _: httpx.Response(200, content=body))) == ()
    within = b"probe-token " + b"x" * 70_000
    assert poll(_profile(), transport=httpx.MockTransport(lambda _: httpx.Response(200, content=within))) == (
        "probe-token " + "x" * (65_536 - len("probe-token ")),
    )


def test_poll_ignores_proxy_environment(monkeypatch) -> None:
    monkeypatch.setenv("HTTPS_PROXY", "http://proxy.example.test:8080")
    seen: list[httpx.Request] = []

    def handler(request: httpx.Request) -> httpx.Response:
        seen.append(request)
        return httpx.Response(200, json=[])

    assert poll(_profile(), transport=httpx.MockTransport(handler)) == ()
    assert seen[0].url.host == "callback.example.test"


def test_self_check_requires_a_visible_fresh_request() -> None:
    markers = []
    requests: list[str] = []

    def handler(request: httpx.Request) -> httpx.Response:
        requests.append(str(request.url))
        if request.url.path == "/poll":
            return httpx.Response(200, json=markers)
        markers.append(request.url.path.lstrip("/"))
        return httpx.Response(200)

    assert self_check(_profile(), transport=httpx.MockTransport(handler)) is True
    assert len(markers) == 1
    assert requests == [f"{BASE}/{markers[0]}", f"{BASE}/poll"]


def test_self_check_without_a_poll_url_is_false() -> None:
    assert self_check(_profile(None), transport=httpx.MockTransport(_refuse)) is False


@pytest.mark.parametrize("status", [200, 302, 404])
def test_self_check_closes_marker_response_without_reading_its_body(status):
    markers = []
    stream = RecordingStream([], fail_after=True)
    calls = []

    def handler(request):
        calls.append(str(request.url))
        if request.url.path == "/poll":
            return httpx.Response(200, json=markers)
        markers.append(request.url.path.lstrip("/"))
        return httpx.Response(
            status,
            headers={"Location": "https://outside.example.test/", "Content-Length": "1000000000"},
            stream=stream,
        )

    assert self_check(_profile(), transport=httpx.MockTransport(handler)) is True
    assert stream.closed and stream.read_chunks == 0
    assert len(markers) == 1
    assert calls == [f"{BASE}/{markers[0]}", f"{BASE}/poll"]


def test_poll_closes_at_exact_byte_limit_without_reading_another_chunk():
    stream = RecordingStream([b"probe-token " + b"x" * (65_536 - 12)], fail_after=True)
    result = poll(_profile(), transport=httpx.MockTransport(lambda request: httpx.Response(200, stream=stream)))
    assert len(result) == 1 and len(result[0].encode()) == 65_536
    assert stream.read_chunks == 1 and stream.closed


@pytest.mark.parametrize("encoding", ["gzip", "deflate"])
def test_poll_rejects_encoded_bodies_before_reading_or_decompressing(encoding):
    import gzip

    stream = RecordingStream([gzip.compress(b"probe-token " + b"x" * 100_000)])
    result = poll(
        _profile(),
        transport=httpx.MockTransport(
            lambda request: httpx.Response(200, headers={"Content-Encoding": encoding}, stream=stream)
        ),
    )
    assert result == () and stream.read_chunks == 0 and stream.closed


def test_self_check_and_poll_request_identity_encoding():
    headers = []
    markers = []

    def handler(request):
        headers.append(request.headers.get("accept-encoding"))
        if request.url.path != "/poll":
            markers.append(request.url.path.lstrip("/"))
        return httpx.Response(200, json=markers if request.url.path == "/poll" else [])

    assert self_check(_profile(), transport=httpx.MockTransport(handler)) is True
    assert headers == ["identity", "identity"]


def test_poll_read_error_closes_stream_and_returns_no_hits():
    class FailingStream(RecordingStream):
        def __iter__(self):
            yield b"probe-token "
            raise httpx.ReadError("synthetic interrupted body")

    stream = FailingStream([])
    result = poll(_profile(), transport=httpx.MockTransport(lambda request: httpx.Response(200, stream=stream)))
    assert result == () and stream.closed


def test_stale_self_check_record_cannot_satisfy_a_later_check():
    markers = []

    def handler(request):
        if request.url.path == "/poll":
            return httpx.Response(200, json=[markers[0]])
        markers.append(request.url.path.lstrip("/"))
        return httpx.Response(200)

    transport = httpx.MockTransport(handler)
    assert self_check(_profile(), transport=transport) is True
    assert self_check(_profile(), transport=transport) is False
    assert len(markers) == 2 and markers[0] != markers[1]


@pytest.mark.parametrize("token", ["level", "selfcheck"])
def test_self_check_markers_are_independent_of_the_probe_token(token):
    markers = []
    profile = CallbackProfile(BASE, token, f"{BASE}/poll")

    def handler(request):
        if request.url.path == "/poll":
            return httpx.Response(200, json=markers)
        markers.append(request.url.path.lstrip("/"))
        return httpx.Response(200)

    transport = httpx.MockTransport(handler)
    assert self_check(profile, transport=transport) is True
    assert token not in markers[0]
    assert poll(profile, transport=transport) == ()


def test_empty_probe_token_cannot_pass_self_check():
    assert self_check(CallbackProfile(BASE, "", f"{BASE}/poll"), transport=httpx.MockTransport(_refuse)) is False


def test_self_check_fails_closed_when_independent_marker_generation_cannot_succeed(monkeypatch):
    monkeypatch.setattr(callback_module.secrets, "token_hex", lambda size: "a" * 32)
    profile = CallbackProfile(BASE, "aaaa", f"{BASE}/poll")
    assert self_check(profile, transport=httpx.MockTransport(_refuse)) is False


def test_checked_poll_distinguishes_valid_empty_records_from_unavailable_response():
    assert (
        callback_module.poll_checked(
            _profile(), transport=httpx.MockTransport(lambda request: httpx.Response(200, json=[]))
        )
        == ()
    )
    with pytest.raises(callback_module.CallbackUnavailable):
        callback_module.poll_checked(_profile(), transport=httpx.MockTransport(lambda request: httpx.Response(503)))


@pytest.mark.parametrize("invalid", [b"\xff", b"\x80", b"\xe2\x82", b"\xc0\xaf", b"\xed\xa0\x80", b"\xf4\x90\x80\x80"])
@pytest.mark.parametrize("marker", [b"unrelated", b"probe-token"])
def test_invalid_utf8_cannot_establish_a_callback_hit_or_absence(invalid, marker):
    streams = []

    def handler(request):
        body = b'["record ' + marker + b'","metadata ' + invalid + b'"]'
        stream = RecordingStream([body])
        streams.append(stream)
        return httpx.Response(200, stream=stream)

    transport = httpx.MockTransport(handler)
    with pytest.raises(callback_module.CallbackUnavailable):
        callback_module.poll_checked(_profile(), transport=transport)
    assert poll(_profile(), transport=transport) == ()
    assert len(streams) == 2 and all(stream.closed for stream in streams)


@pytest.mark.parametrize("invalid", [b"\xff", b"\xe2\x82", b"\xed\xa0\x80"])
def test_self_check_does_not_trust_a_control_marker_in_corrupt_utf8(invalid):
    controls = []

    def handler(request):
        if request.url.path == "/poll":
            return httpx.Response(200, content=b'["' + controls[0].encode() + b'","' + invalid + b'"]')
        controls.append(request.url.path.lstrip("/"))
        return httpx.Response(200)

    assert self_check(_profile(), transport=httpx.MockTransport(handler)) is False
    assert len(controls) == 1


@pytest.mark.parametrize("as_json", [False, True])
def test_valid_unicode_and_split_utf8_are_preserved(as_json):
    text = " " * (4093 if as_json else 4095) + "é 🧪 \ufffd /probe-token"
    payload = (('["' + text + '"]') if as_json else text).encode("utf-8")
    assert payload[4095:4097] == b"\xc3\xa9"
    stream = RecordingStream([payload[:4096], payload[4096:]])
    hits = callback_module.poll_checked(
        _profile(), transport=httpx.MockTransport(lambda request: httpx.Response(200, stream=stream))
    )
    assert hits == (text,)
    assert stream.read_chunks == 2 and stream.closed


def test_checked_poll_cannot_infer_absence_from_a_response_at_the_read_boundary():
    stream = RecordingStream([b"x" * 65_536], fail_after=True)
    with pytest.raises(callback_module.CallbackUnavailable):
        callback_module.poll_checked(
            _profile(), transport=httpx.MockTransport(lambda request: httpx.Response(200, stream=stream))
        )
    assert stream.read_chunks == 1 and stream.closed
