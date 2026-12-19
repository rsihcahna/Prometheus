# SPDX-License-Identifier: AGPL-3.0-only
"""The sole outbound HTTP path: scope, DNS, redirect, rate, and size guarded."""

from __future__ import annotations

import fnmatch
import hashlib
import http.client
import ipaddress
import socket
import ssl
import threading
import time
import uuid
from collections.abc import Callable, Mapping
from dataclasses import dataclass
from datetime import UTC, datetime
from typing import TYPE_CHECKING, Any, Protocol
from urllib.parse import urlencode

import httpx

from prometheus.scope import (
    NormalizedURL,
    RunScopeSnapshot,
    ScopeViolation,
    redact_url_for_log,
    resolve_and_validate,
    resolve_redirect,
    validate_public_addresses,
)

if TYPE_CHECKING:
    from types import TracebackType


class RequestBudgetExceeded(RuntimeError):
    """The program profile's request budget is exhausted."""


class RateLimitSignal(RuntimeError):
    """The target returned a rate-limit response; the client must stop."""


class ServiceUnstable(RuntimeError):
    """Repeated server failures indicate the target may be unstable."""


class ClientStopped(RuntimeError):
    """A terminal safety signal has stopped this client instance."""


class AuthorizationDecision(Protocol):
    """Read-only policy decision consumed by a verification probe."""

    @property
    def allowed(self) -> bool: ...

    @property
    def validator_id(self) -> str | None: ...

    @property
    def method(self) -> str | None: ...

    @property
    def target_url(self) -> str | None: ...


class ResponseTooLarge(RuntimeError):
    """The response exceeded the configured byte cap."""


class ContentTypeNotAllowed(RuntimeError):
    """The response MIME type is outside the program's configured allowlist."""


class ContentEncodingNotAllowed(RuntimeError):
    """Compressed responses are rejected to keep byte limits meaningful."""


class AuditLoggingUnavailable(RuntimeError):
    """Outbound traffic is blocked unless request events can be persisted."""


class _LoggedScopeViolation(ScopeViolation):
    """A redirect destination was logged as blocked; do not relabel its prior hop."""


@dataclass(frozen=True, slots=True)
class RequestEvent:
    stage: str
    request_id: str
    scope_hash: str
    method: str
    url: str
    normalized_url: str
    host: str
    started_at: str
    request_headers: Mapping[str, str] | None = None
    request_body_hash: str | None = None
    status_code: int | None = None
    response_bytes: int | None = None
    response_hash: str | None = None
    response_headers: Mapping[str, str] | None = None
    elapsed_ms: int | None = None
    reason: str | None = None


def _utc_now() -> str:
    return datetime.now(UTC).isoformat()


_PINNED_ADDRESSES_EXTENSION = "prometheus_pinned_addresses"
_TIMEOUT_EXTENSION = "prometheus_timeout"
_MAX_BYTES_EXTENSION = "prometheus_max_response_bytes"
_EXCLUDED_RANGES_EXTENSION = "prometheus_excluded_ip_ranges"


class PinnedHTTPTransport(httpx.BaseTransport):
    """HTTP/1.1 transport that connects only to addresses checked by the caller.

    The hostname remains in the HTTP Host header and TLS SNI/certificate check;
    the TCP socket connects to a numeric, already-vetted address to avoid a DNS
    re-resolution between policy validation and connection establishment.
    """

    def handle_request(self, request: httpx.Request) -> httpx.Response:
        probe_mode = bool(request.extensions.get("prometheus_probe", False))
        if probe_mode:
            from prometheus.probe_contracts import MAX_PROBE_BODY_BYTES

            if request.method not in {"GET", "HEAD", "POST", "PUT", "PATCH", "DELETE", "OPTIONS"}:
                raise ScopeViolation("unsupported verification method")
            if len(request.content) > MAX_PROBE_BODY_BYTES:
                raise ScopeViolation("verification body exceeds its bounded size")
            if (
                request.method not in {"GET", "HEAD"}
                and len(request.content)
                and not request.extensions.get("prometheus_probe_content_type")
            ):
                raise ScopeViolation("verification body requires a content type")
        elif request.method == "POST" and request.extensions.get("prometheus_sql_form", False):
            from urllib.parse import parse_qsl

            from prometheus.sqli import validate_sql_fields

            if len(request.content) > 4096 or request.url.query:
                raise ScopeViolation("SQL form exceeds its bounded request contract")
            validate_sql_fields(tuple(parse_qsl(request.content.decode("ascii"), keep_blank_values=True)))
        elif request.method not in {"GET", "HEAD"} or request.extensions.get("prometheus_sql_form", False):
            raise ScopeViolation("Phase 1 network client permits GET and HEAD only")
        addresses = request.extensions.get(_PINNED_ADDRESSES_EXTENSION)
        if not isinstance(addresses, tuple) or not addresses:
            raise ScopeViolation("network request is missing validated DNS addresses")
        excluded_ranges = request.extensions.get(_EXCLUDED_RANGES_EXTENSION, ())
        addresses = validate_public_addresses(
            request.url.host,
            addresses,
            tuple(excluded_ranges),
            private_lab=bool(request.extensions.get("prometheus_private_lab", False)),
        )
        timeout = float(request.extensions.get(_TIMEOUT_EXTENSION, 15.0))
        max_bytes = int(request.extensions.get(_MAX_BYTES_EXTENSION, 2_000_000))
        host = request.url.host
        port = request.url.port or (443 if request.url.scheme == "https" else 80)
        connected_socket: socket.socket | None = None
        last_error: OSError | None = None
        for address_text in addresses:
            address = ipaddress.ip_address(address_text)
            family = socket.AF_INET6 if address.version == 6 else socket.AF_INET
            raw_socket = socket.socket(family, socket.SOCK_STREAM)
            try:
                raw_socket.settimeout(timeout)
                sockaddr: tuple[Any, ...]
                if address.version == 6:
                    sockaddr = (address.compressed, port, 0, 0)
                else:
                    sockaddr = (address.compressed, port)
                raw_socket.connect(sockaddr)
                connected_socket = raw_socket
                if request.url.scheme == "https":
                    context = ssl.create_default_context()
                    connected_socket = context.wrap_socket(raw_socket, server_hostname=host)
                break
            except (OSError, ssl.SSLError) as exc:
                last_error = exc
                raw_socket.close()
                connected_socket = None

        if connected_socket is None:
            raise httpx.ConnectError(
                f"could not connect to a validated address for {host}: {last_error}", request=request
            )

        connection = http.client.HTTPConnection(host, port, timeout=timeout)
        connection.sock = connected_socket
        try:
            target = request.url.raw_path.decode("ascii") or "/"
            connection.putrequest(request.method, target, skip_host=True, skip_accept_encoding=True)
            host_header = request.url.netloc.decode("ascii")
            if probe_mode and request.headers.get("host"):
                host_header = request.headers["host"]
            connection.putheader("Host", host_header)
            if not probe_mode or "connection" not in request.headers:
                connection.putheader("Connection", "close")
            connection.putheader("Accept-Encoding", "identity")
            if probe_mode:
                from prometheus.probe_contracts import HEADER_ALLOWLIST

                self._write_safe_headers(
                    connection,
                    request.headers,
                    allowed=HEADER_ALLOWLIST,
                )
                if request.method not in {"GET", "HEAD"}:
                    body = request.content
                    if body:
                        content_type = (
                            request.extensions.get("prometheus_probe_content_type") or "application/octet-stream"
                        )
                        connection.putheader("Content-Type", content_type)
                    connection.putheader("Content-Length", str(len(body)))
                    connection.endheaders(body)
                else:
                    connection.endheaders()
            else:
                self._write_safe_headers(
                    connection,
                    request.headers,
                    allow_authorization=bool(request.extensions.get("prometheus_allow_authorization", False)),
                )
                if request.extensions.get("prometheus_sql_form", False):
                    body = request.content
                    connection.putheader("Content-Type", "application/x-www-form-urlencoded")
                    connection.putheader("Content-Length", str(len(body)))
                    connection.endheaders(body)
                else:
                    connection.endheaders()
            response = connection.getresponse()
            response_headers = response.getheaders()
            content_lengths = [value for key, value in response_headers if key.lower() == "content-length"]
            transfer_encodings = [value for key, value in response_headers if key.lower() == "transfer-encoding"]
            if (
                len(content_lengths) > 1
                or len(transfer_encodings) > 1
                or (content_lengths and transfer_encodings)
                or any(value.strip().lower() != "chunked" for value in transfer_encodings)
            ):
                raise httpx.RemoteProtocolError("ambiguous response framing headers", request=request)
            content_encodings = [
                value.strip().lower() for key, value in response_headers if key.lower() == "content-encoding"
            ]
            if any(value not in {"", "identity"} for value in content_encodings):
                raise ContentEncodingNotAllowed("compressed responses are not allowed")
            if content_lengths:
                try:
                    raw_length = content_lengths[-1].strip()
                    if not raw_length.isascii() or not raw_length.isdecimal():
                        raise ValueError("Content-Length must be an unsigned decimal integer")
                    announced_length = int(raw_length)
                except ValueError as exc:
                    raise httpx.RemoteProtocolError("invalid Content-Length", request=request) from exc
                if announced_length < 0 or announced_length > max_bytes:
                    raise ResponseTooLarge(f"response exceeds {max_bytes} bytes")
            body = b"" if request.method == "HEAD" else response.read(max_bytes + 1)
            if len(body) > max_bytes:
                raise ResponseTooLarge(f"response exceeds {max_bytes} bytes")
            return httpx.Response(
                status_code=response.status,
                headers=response_headers,
                content=body,
                request=request,
            )
        except (OSError, ssl.SSLError, http.client.HTTPException) as exc:
            raise httpx.RemoteProtocolError(str(exc), request=request) from exc
        finally:
            connection.close()

    @staticmethod
    def _write_safe_headers(
        connection: http.client.HTTPConnection,
        headers: httpx.Headers,
        *,
        allow_authorization: bool = False,
        allowed: frozenset[str] | set[str] | None = None,
    ) -> None:
        permitted = set(allowed) if allowed is not None else {"accept", "accept-language", "user-agent"}
        if allow_authorization:
            permitted.add("authorization")
        for name, value in headers.multi_items():
            normalized_name = name.lower()
            if normalized_name in {"host", "content-length", "content-type"}:
                # Set exactly once by the request writer, never by a caller.
                continue
            if normalized_name not in permitted:
                continue
            if "\r" in value or "\n" in value:
                raise ScopeViolation("request header contains a line break")
            connection.putheader(name, value)


class ScopeAwareClient:
    """Small synchronous client which validates every request and redirect hop."""

    def __init__(
        self,
        scope: RunScopeSnapshot,
        *,
        resolver: Callable[[str], tuple[str, ...] | list[str]] | None = None,
        _test_transport: httpx.BaseTransport | None = None,
        max_redirects: int = 5,
        request_observer: Callable[[RequestEvent], None] | None = None,
        requests_per_second: float | None = None,
        concurrency_override: int | None = None,
        return_redirects: bool = False,
    ) -> None:
        if type(max_redirects) is not int or not 0 <= max_redirects <= 10:
            raise ValueError("max_redirects must be an integer between 0 and 10")
        if concurrency_override is not None and not 1 <= concurrency_override <= 10:
            raise ValueError("concurrency_override must be between 1 and 10")
        self.scope = scope
        self._resolver = resolver
        self._request_observer = request_observer
        # Only tests should substitute HTTPX's transport; production defaults to
        # the address-pinning transport above.
        self._transport = _test_transport if _test_transport is not None else PinnedHTTPTransport()
        self._client = httpx.Client(
            transport=self._transport,
            follow_redirects=False,
            timeout=scope.program.limits.request_timeout_seconds,
            trust_env=False,
        )
        self._max_redirects = max_redirects
        self._return_redirects = bool(return_redirects)
        if requests_per_second is not None and requests_per_second <= 0:
            raise ValueError("requests_per_second must be positive")
        self._requests_per_second = min(
            scope.program.limits.requests_per_second,
            requests_per_second if requests_per_second is not None else scope.program.limits.requests_per_second,
        )
        self._request_count = 0
        self._consecutive_server_errors = 0
        self._stopped_reason: str | None = None
        self._safety_lock = threading.Lock()
        self._request_lock = threading.Lock()
        self._rate_lock = threading.Lock()
        self._host_next_request: dict[str, float] = {}
        self._concurrency = threading.BoundedSemaphore(concurrency_override or scope.program.limits.concurrency)

    @property
    def requests_made(self) -> int:
        with self._request_lock:
            return self._request_count

    @property
    def stopped_reason(self) -> str | None:
        with self._safety_lock:
            return self._stopped_reason

    def stop(self, reason: str) -> None:
        """Trip this client's kill switch; all subsequent requests fail closed."""
        normalized = reason.strip()
        if not normalized:
            raise ValueError("stop reason cannot be empty")
        with self._safety_lock:
            if self._stopped_reason is None:
                self._stopped_reason = normalized[:500]

    def request(
        self,
        method: str,
        url: str,
        *,
        headers: Mapping[str, str] | None = None,
        sql_form: tuple[tuple[str, str], ...] | None = None,
        body: bytes | None = None,
        content_type: str | None = None,
        validator_id: str | None = None,
        action_class: str | None = None,
        authorization: AuthorizationDecision | None = None,
    ) -> httpx.Response:
        """Send one bounded request through scope, DNS and audit checks.

        Verification probes must supply a validator id and a deterministic
        authorization decision. Legacy GET/HEAD and the SQL form probe keep
        their narrower contracts. Every redirect is rechecked. Missing audit
        observation, exhausted limits, unsafe destination or a stop condition
        prevents network use.
        """
        if self._request_observer is None:
            raise AuditLoggingUnavailable("request audit observer is required before network access")
        with self._safety_lock:
            if self._stopped_reason is not None:
                raise ClientStopped(f"client is stopped: {self._stopped_reason}")
        normalized_method = method.upper()
        form_body = None
        probe_headers_allowed: frozenset[str] | None = None
        probe_content_type: str | None = None
        audit_headers: dict[str, str] = {}
        if validator_id is not None:
            from prometheus.probe_contracts import (
                HEADER_ALLOWLIST,
                MAX_PROBE_BODY_BYTES,
                check_probe_request,
            )

            if authorization is None or not getattr(authorization, "allowed", False):
                raise ScopeViolation("verification probe is missing its authorization decision")
            if getattr(authorization, "validator_id", None) != validator_id:
                raise ScopeViolation("authorization decision names a different validator")
            if getattr(authorization, "method", "").upper() != normalized_method:
                raise ScopeViolation("authorization decision names a different method")
            if getattr(authorization, "target_url", None) != url:
                raise ScopeViolation("authorization decision names a different target")
            check_probe_request(
                validator_id=validator_id,
                method=normalized_method,
                headers=tuple((headers or {}).items()),
                body=body,
                content_type=content_type,
            )
            if len(body or b"") > MAX_PROBE_BODY_BYTES:
                raise ScopeViolation("probe body exceeds its bounded size")
            form_body = body
            probe_content_type = content_type
            probe_headers_allowed = HEADER_ALLOWLIST
        elif normalized_method == "POST" and sql_form is not None:
            from prometheus.policy import PolicyEngine
            from prometheus.sqli import validate_sql_fields

            validate_sql_fields(sql_form)
            if self._max_redirects != 0:
                raise ValueError("SQL form probes require redirects disabled")
            decision = PolicyEngine(self.scope).evaluate(
                tool_name="sql_syntax_probe_v1",
                action_class="active_validation",
                target_url=url,
                method="POST",
                request_budget_cost=1,
            )
            if not decision.allowed:
                raise ScopeViolation(decision.reason)
            form_body = urlencode(sql_form).encode("ascii")
        elif sql_form is not None:
            raise ValueError("SQL form body requires POST")
        elif normalized_method not in {"GET", "HEAD"}:
            raise ValueError("Phase 1 network client permits GET and HEAD only")
        safe_headers = self._validate_request_headers(
            headers or {},
            probe=probe_headers_allowed is not None,
        )
        if probe_headers_allowed is not None:
            from prometheus.probe_contracts import SENSITIVE_HEADERS

            audit_headers = {
                key: "<redacted>" if key.casefold() in SENSITIVE_HEADERS else value
                for key, value in safe_headers.items()
            }
        else:
            audit_headers = dict(safe_headers)
        try:
            current = self.scope.check_url(url)
        except ScopeViolation as exc:
            self._emit_blocked(normalized_method, url, str(exc))
            raise
        visited: set[str] = set()

        with self._concurrency:
            for hop in range(self._max_redirects + 1):
                if current.url in visited:
                    self._emit_blocked(normalized_method, current.url, "redirect loop detected")
                    raise ScopeViolation("redirect loop detected")
                visited.add(current.url)
                request_id = str(uuid.uuid4())
                started = _utc_now()
                started_clock = time.monotonic()
                self._emit(
                    RequestEvent(
                        stage="started",
                        request_id=request_id,
                        scope_hash=self.scope.scope_hash,
                        method=normalized_method,
                        url=redact_url_for_log(current.url),
                        normalized_url=redact_url_for_log(current.url),
                        host=current.host,
                        request_headers=audit_headers,
                        request_body_hash=hashlib.sha256(form_body).hexdigest() if form_body is not None else None,
                        started_at=started,
                    )
                )
                response: httpx.Response | None = None
                try:
                    addresses = resolve_and_validate(
                        current.host,
                        resolver=self._resolver,
                        excluded_ranges=self.scope.program.scope.excluded_ip_ranges,
                        private_lab=current.host in self.scope.program.scope.private_lab_hosts,
                    )
                    self._reserve_request(current.host)
                    request = httpx.Request(
                        normalized_method,
                        current.url,
                        headers=safe_headers,
                        content=form_body,
                        extensions={
                            "prometheus_sql_form": form_body is not None and validator_id is None,
                            "prometheus_probe": validator_id is not None,
                            "prometheus_probe_content_type": probe_content_type,
                            _PINNED_ADDRESSES_EXTENSION: addresses,
                            _TIMEOUT_EXTENSION: self.scope.program.limits.request_timeout_seconds,
                            _MAX_BYTES_EXTENSION: self.scope.program.limits.maximum_response_bytes,
                            _EXCLUDED_RANGES_EXTENSION: self.scope.program.scope.excluded_ip_ranges,
                            "prometheus_private_lab": current.host in self.scope.program.scope.private_lab_hosts,
                        },
                    )
                    response = self._client.send(request, follow_redirects=False, stream=True)

                    if response.status_code in {301, 302, 303, 307, 308}:
                        location = response.headers.get("location")
                        if location:
                            if self._return_redirects:
                                self._check_response(response, method=normalized_method)
                                self._emit_response(
                                    request_id, current, normalized_method, started, started_clock, response
                                )
                                return response
                            self._emit_response(
                                request_id, current, normalized_method, started, started_clock, response
                            )
                            response.close()
                            if hop >= self._max_redirects:
                                raise ScopeViolation("maximum redirect count exceeded")
                            redirected = resolve_redirect(current.url, location)
                            try:
                                current = self.scope.check_url(redirected)
                            except ScopeViolation as exc:
                                self._emit_blocked(normalized_method, redirected, str(exc))
                                raise _LoggedScopeViolation(str(exc)) from exc
                            continue

                    self._check_response(response, method=normalized_method)
                    self._emit_response(request_id, current, normalized_method, started, started_clock, response)
                    return response
                except BaseException as exc:
                    # Keep the event log fail-closed: the callback itself may raise and
                    # then the request cannot proceed to another hop.
                    if not isinstance(exc, (AuditLoggingUnavailable, _LoggedScopeViolation)):
                        stage = "blocked" if isinstance(exc, (ScopeViolation, RequestBudgetExceeded)) else "failed"
                        safe_response_headers = None
                        if response is not None:
                            safe_response_headers = {
                                name: response.headers[name]
                                for name in ("content-type", "content-length", "etag", "last-modified", "cache-control")
                                if name in response.headers
                            }
                        self._emit(
                            RequestEvent(
                                stage=stage,
                                request_id=request_id,
                                scope_hash=self.scope.scope_hash,
                                method=normalized_method,
                                url=redact_url_for_log(current.url),
                                normalized_url=redact_url_for_log(current.url),
                                host=current.host,
                                started_at=started,
                                elapsed_ms=max(0, int((time.monotonic() - started_clock) * 1000)),
                                status_code=response.status_code if response is not None else None,
                                response_headers=safe_response_headers,
                                reason=f"{type(exc).__name__}: {exc}",
                            )
                        )
                    raise

        raise ScopeViolation("request could not be completed")

    def _emit(self, event: RequestEvent) -> None:
        observer = self._request_observer
        if observer is None:
            raise AuditLoggingUnavailable("request audit observer is required before network access")
        try:
            observer(event)
        except RequestBudgetExceeded as exc:
            if event.stage == "started":
                raise
            raise AuditLoggingUnavailable("request audit event could not be persisted; request blocked") from exc
        except Exception as exc:
            raise AuditLoggingUnavailable("request audit event could not be persisted; request blocked") from exc

    def _emit_blocked(self, method: str, url: str, reason: str) -> None:
        try:
            normalized = self.scope.check_url(url)
            safe_url, safe_host = normalized.url, normalized.host
        except Exception:
            safe_url = redact_url_for_log(url)
            try:
                from urllib.parse import urlsplit

                safe_host = (urlsplit(url).hostname or "<unknown>").lower()
            except ValueError:
                safe_host = "<unknown>"
        self._emit(
            RequestEvent(
                stage="blocked",
                request_id=str(uuid.uuid4()),
                scope_hash=self.scope.scope_hash,
                method=method,
                url=redact_url_for_log(safe_url),
                normalized_url=redact_url_for_log(safe_url),
                host=safe_host,
                started_at=_utc_now(),
                reason=reason,
            )
        )

    def _emit_response(
        self,
        request_id: str,
        current: NormalizedURL,
        method: str,
        started: str,
        started_clock: float,
        response: httpx.Response,
    ) -> None:
        selected = {
            name.lower(): response.headers[name]
            for name in ("content-type", "content-length", "etag", "last-modified", "cache-control")
            if name in response.headers
        }
        content = response.content if response.is_closed else b""
        self._emit(
            RequestEvent(
                stage="completed",
                request_id=request_id,
                scope_hash=self.scope.scope_hash,
                method=method,
                url=redact_url_for_log(current.url),
                normalized_url=redact_url_for_log(current.url),
                host=current.host,
                started_at=started,
                status_code=response.status_code,
                response_bytes=len(content),
                response_hash=hashlib.sha256(content).hexdigest() if content else None,
                response_headers=selected,
                elapsed_ms=max(0, int((time.monotonic() - started_clock) * 1000)),
            )
        )

    def get(self, url: str, *, headers: Mapping[str, str] | None = None) -> httpx.Response:
        return self.request("GET", url, headers=headers)

    def head(self, url: str, *, headers: Mapping[str, str] | None = None) -> httpx.Response:
        return self.request("HEAD", url, headers=headers)

    def _reserve_request(self, host: str) -> None:
        with self._request_lock:
            limit = self.scope.program.limits.maximum_requests
            if self._request_count >= limit:
                raise RequestBudgetExceeded(f"program request budget of {limit} is exhausted")
            self._request_count += 1

        interval = 1.0 / self._requests_per_second
        with self._rate_lock:
            now = time.monotonic()
            scheduled = self._host_next_request.get(host, now)
            wait_seconds = max(0.0, scheduled - now)
            self._host_next_request[host] = max(now, scheduled) + interval
        if wait_seconds:
            time.sleep(wait_seconds)

    def _check_response(self, response: httpx.Response, *, method: str = "GET") -> None:
        maximum = self.scope.program.limits.maximum_response_bytes
        if response.status_code == 429:
            response.close()
            with self._safety_lock:
                self._stopped_reason = "target returned HTTP 429"
            raise RateLimitSignal("target returned HTTP 429; further requests are stopped")
        with self._safety_lock:
            if 500 <= response.status_code <= 599:
                self._consecutive_server_errors += 1
                repeated_server_error = self._consecutive_server_errors >= 3
                if repeated_server_error:
                    self._stopped_reason = "three consecutive server errors"
            else:
                self._consecutive_server_errors = 0
                repeated_server_error = False
        if repeated_server_error:
            response.close()
            raise ServiceUnstable("three consecutive server errors; further requests are stopped")
        content_encoding = response.headers.get("content-encoding", "identity").strip().lower()
        if content_encoding not in {"", "identity"}:
            response.close()
            raise ContentEncodingNotAllowed(f"compressed response encoding {content_encoding!r} is not allowed")
        if response.status_code == 101:
            # A WebSocket upgrade has no HTTP body; reading would block.
            return
        declared = response.headers.get("content-length")
        if declared and declared.isdigit() and int(declared) > maximum:
            response.close()
            raise ResponseTooLarge(f"response exceeds {maximum} bytes")
        response.read()
        if len(response.content) > maximum:
            response.close()
            raise ResponseTooLarge(f"response exceeds {maximum} bytes")
        if method.upper() == "HEAD" or response.status_code in {204, 205, 304} or not response.content:
            return
        content_type = response.headers.get("content-type", "").split(";", 1)[0].strip().lower()
        patterns = self.scope.program.limits.allowed_content_types
        if not content_type or not any(fnmatch.fnmatchcase(content_type, item) for item in patterns):
            response.close()
            raise ContentTypeNotAllowed(f"response content type {content_type or '<missing>'!r} is not allowed")

    @staticmethod
    def _validate_request_headers(
        headers: Mapping[str, str],
        *,
        probe: bool = False,
    ) -> dict[str, str]:
        if probe:
            from prometheus.probe_contracts import HEADER_ALLOWLIST

            allowed = set(HEADER_ALLOWLIST)
        else:
            allowed = {"accept", "accept-language", "user-agent"}
        result: dict[str, str] = {}
        for name, value in headers.items():
            normalized_name = str(name).lower()
            if normalized_name not in allowed:
                raise ScopeViolation(
                    f"request header {name!r} is unavailable before the approval workflow is implemented"
                )
            if not isinstance(value, str) or "\r" in value or "\n" in value:
                raise ScopeViolation("request header values must be strings without line breaks")
            result[str(name)] = value
        return result

    def probe_request(
        self,
        *,
        validator_id: str,
        action_class: str,
        method: str,
        url: str,
        headers: tuple[tuple[str, str], ...] = (),
        body: bytes | None = None,
        content_type: str | None = None,
        authorization: AuthorizationDecision,
    ) -> httpx.Response:
        """Send one authorized verification probe within the frozen scope."""
        return self.request(
            method,
            url,
            headers=dict(headers),
            body=body,
            content_type=content_type,
            validator_id=validator_id,
            action_class=action_class,
            authorization=authorization,
        )

    def close(self) -> None:
        self._client.close()

    def __enter__(self) -> ScopeAwareClient:
        return self

    def __exit__(
        self,
        exc_type: type[BaseException] | None,
        exc_value: BaseException | None,
        traceback: TracebackType | None,
    ) -> None:
        self.close()
