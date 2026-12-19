# SPDX-License-Identifier: AGPL-3.0-only
"""Bounded out-of-band callback observation.

This is not target traffic: it polls the operator-owned callback service that the
target is expected to contact. It never follows redirects, ignores proxy
environment settings, reads at most 64 KiB, and treats the probe token as the
only match criterion.

Poll responses must use identity encoding so decompression cannot bypass the
read bound, and valid UTF-8 so corrupted text cannot establish hits or absence.
Self-check response bodies are never read; only the poll record
proves that the self-check request was observed.

The callback service is the one documented exception to the single scope-aware
client rule: it is not the assessed target, so it cannot be checked against the
target scope. Instead every URL must share the exact origin (scheme, host and
port) of the operator-configured callback base URL; anything else is rejected.
"""

from __future__ import annotations

import json
import secrets
from dataclasses import replace
from urllib.parse import urlsplit

import httpx

from prometheus.verification.models import CallbackProfile

_MAX_BYTES = 65_536


class CallbackConfigurationError(ValueError):
    """Callback configuration cannot identify one bounded marker URL."""


class CallbackOriginError(CallbackConfigurationError):
    """Raised when a callback URL leaves the operator-configured origin."""


class CallbackUnavailable(RuntimeError):
    """Callback records could not be read; absence must not be inferred."""


def _origin(url: str) -> tuple[str, str, int]:
    try:
        parsed = urlsplit(url)
        port = parsed.port
        # Validate with the transport's parser before constructing any client.
        # urllib can normalize controls or accept hosts HTTPX cannot send to.
        transport_url = httpx.URL(url)
    except (ValueError, httpx.InvalidURL):
        raise CallbackOriginError("callback URL is malformed or unsupported") from None
    if (
        parsed.scheme not in {"http", "https"}
        or not parsed.hostname
        or parsed.username is not None
        or parsed.password is not None
    ):
        raise CallbackOriginError("callback URL must be an HTTP(S) origin without credentials")
    if port == 0:
        raise CallbackOriginError("callback URL port must be between 1 and 65535")
    return (
        parsed.scheme,
        # Use the ASCII wire host: Unicode case-folding can merge distinct
        # IDNA authorities that the transport will contact separately.
        transport_url.raw_host.decode("ascii").lower(),
        port if port is not None else (443 if parsed.scheme == "https" else 80),
    )


def probe_url(callback: CallbackProfile) -> str:
    """Construct the canonical URL for this profile's single correlation marker."""
    token = callback.token
    if (
        not 1 <= len(token) <= 128
        or token in {".", ".."}
        or not token.isascii()
        or any(not (character.isalnum() or character in "-._~") for character in token)
    ):
        raise CallbackConfigurationError(
            "callback marker must be 1-128 ASCII URL-unreserved characters, excluding dot segments"
        )
    _origin(callback.base_url)
    if "?" in callback.base_url or "#" in callback.base_url:
        raise CallbackConfigurationError("callback base URL must have no query or fragment")
    base = httpx.URL(callback.base_url)
    return str(base.copy_with(raw_path=base.raw_path.rstrip(b"/") + b"/" + token.encode("ascii")))


def _approved_poll_url(callback: CallbackProfile) -> str | None:
    """Return the poll URL only when it shares the configured callback origin."""
    probe_url(callback)
    if not callback.poll_url:
        return None
    if _origin(callback.poll_url) != _origin(callback.base_url):
        raise CallbackOriginError("callback poll URL must use the configured callback origin")
    return callback.poll_url


def _client(*, timeout_seconds: float, transport: httpx.BaseTransport | None = None) -> httpx.Client:
    return httpx.Client(
        follow_redirects=False,
        timeout=timeout_seconds,
        trust_env=False,
        transport=transport,
    )


def _marker_boundary(character: str) -> bool:
    """Recognize separators in the supported record and URL field syntax."""
    return character.isspace() or character in "/?#&=;,:\"'<>()[]{}\\"


def _has_marker(text: str, token: str) -> bool:
    if not token:
        return False
    start = text.find(token)
    while start >= 0:
        end = start + len(token)
        if (start == 0 or _marker_boundary(text[start - 1])) and (end == len(text) or _marker_boundary(text[end])):
            return True
        start = text.find(token, start + 1)
    return False


def _hits_from_payload(payload: str, token: str) -> tuple[str, ...]:
    try:
        decoded = json.loads(payload)
    except (TypeError, ValueError):
        decoded = None
    candidates: list[str] = []
    if isinstance(decoded, list):
        for item in decoded:
            if isinstance(item, dict):
                candidates.extend(str(value) for value in item.values())
            else:
                candidates.append(str(item))
    elif isinstance(decoded, dict):
        for value in decoded.values():
            if isinstance(value, list):
                candidates.extend(str(item) for item in value)
            else:
                candidates.append(str(value))
    else:
        candidates.append(payload)
    return tuple(text for text in candidates if _has_marker(text, token))


def _fetch(
    callback: CallbackProfile,
    *,
    timeout_seconds: float,
    transport: httpx.BaseTransport | None = None,
    require_complete: bool = False,
) -> str | None:
    url = _approved_poll_url(callback)
    if url is None:
        return None
    try:
        with (
            _client(timeout_seconds=timeout_seconds, transport=transport) as client,
            client.stream(
                "GET", url, headers={"Accept": "application/json", "Accept-Encoding": "identity"}
            ) as response,
        ):
            if response.status_code != 200 or response.headers.get(
                "content-encoding", "identity"
            ).strip().casefold() not in {"", "identity"}:
                return None
            chunks: list[bytes] = []
            total = 0
            for chunk in response.iter_bytes(chunk_size=4096):
                remaining = _MAX_BYTES - total
                chunks.append(chunk[:remaining])
                total += min(len(chunk), remaining)
                if total >= _MAX_BYTES:
                    if require_complete:
                        # Do not pull another chunk to test EOF. At the read
                        # boundary, completeness and hence absence are unknown.
                        return None
                    break
    except httpx.HTTPError:
        return None
    try:
        return b"".join(chunks).decode("utf-8")
    except UnicodeDecodeError:
        return None


def poll_checked(
    callback: CallbackProfile,
    *,
    timeout_seconds: float = 3.0,
    transport: httpx.BaseTransport | None = None,
) -> tuple[str, ...]:
    """Read matching records, raising when an absence decision would be unsafe."""
    if not callback.token:
        raise CallbackUnavailable("callback polling requires a nonempty correlation token")
    payload = _fetch(callback, timeout_seconds=timeout_seconds, transport=transport, require_complete=True)
    if payload is None:
        raise CallbackUnavailable("callback poll response was unavailable or unsupported")
    return _hits_from_payload(payload, callback.token)


def poll(
    callback: CallbackProfile,
    *,
    timeout_seconds: float = 3.0,
    transport: httpx.BaseTransport | None = None,
) -> tuple[str, ...]:
    """Legacy observation-only convenience; absence decisions must use poll_checked."""
    if not callback.token:
        return ()
    payload = _fetch(callback, timeout_seconds=timeout_seconds, transport=transport)
    return () if payload is None else _hits_from_payload(payload, callback.token)


def _self_check_marker(probe_token: str) -> str | None:
    if not probe_token:
        return None
    prefix = "selfcheck-" if probe_token not in "selfcheck-" else ""
    # Keep control records distinct even for unusual operator-supplied tokens.
    # A bounded retry fails closed if a safe independent marker is unavailable.
    for _ in range(256):
        marker = prefix + secrets.token_hex(16)
        if probe_token not in marker:
            return marker
    return None


def self_check(
    callback: CallbackProfile,
    *,
    timeout_seconds: float = 3.0,
    transport: httpx.BaseTransport | None = None,
) -> bool:
    """Confirm the poller can see a fresh request before absence is trusted.

    Use a fresh 128-bit random marker independent of the probe token. A record
    from an earlier self-check cannot establish current visibility.
    """
    try:
        if _approved_poll_url(callback) is None:
            return False
        marker = _self_check_marker(callback.token)
        if marker is None:
            return False
        with (
            _client(timeout_seconds=timeout_seconds, transport=transport) as client,
            client.stream("GET", probe_url(replace(callback, token=marker)), headers={"Accept-Encoding": "identity"}),
        ):
            # The service only needs to observe the request. Reading the reply
            # adds no evidence and could buffer an arbitrarily large body.
            pass
    except (CallbackConfigurationError, httpx.HTTPError):
        return False
    payload = _fetch(callback, timeout_seconds=timeout_seconds, transport=transport)
    if payload is None:
        return False
    return bool(_hits_from_payload(payload, marker))
