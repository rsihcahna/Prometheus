# SPDX-License-Identifier: AGPL-3.0-only
"""Bounded, passive crawler whose only target traffic uses ScopeAwareClient."""

from __future__ import annotations

import hashlib
import json
import re
from collections import deque
from dataclasses import dataclass
from pathlib import Path
from urllib.parse import urlsplit, urlunsplit
from urllib.robotparser import RobotFileParser

import httpx

from prometheus.config import CrawlConfig
from prometheus.database import Database
from prometheus.extraction import Endpoint, extract_html, extract_javascript
from prometheus.network import (
    AuditLoggingUnavailable,
    ClientStopped,
    ContentTypeNotAllowed,
    RateLimitSignal,
    RequestBudgetExceeded,
    RequestEvent,
    ScopeAwareClient,
    ServiceUnstable,
)
from prometheus.policy import PolicyEngine
from prometheus.scope import RunScopeSnapshot, ScopeViolation, redact_url_for_log
from prometheus.storage import ArtifactStore


@dataclass(frozen=True, slots=True)
class CrawlSummary:
    run_id: str
    status: str
    requested_urls: int
    fetched_urls: int
    skipped_urls: int
    artifacts_saved: int
    endpoints_saved: int
    duplicate_bodies: int
    cache_hits: int
    stop_reason: str | None = None


@dataclass(slots=True)
class _QueuedURL:
    url: str
    parent_url: str | None
    parent_artifact_id: str | None
    depth: int
    discovery_method: str


class _CollectionAllocationReached(RequestBudgetExceeded):
    """Collection's sub-budget is complete; the frozen run budget is unchanged."""


class ReconCrawler:
    """Collect bounded in-scope pages through the shared scope-aware client."""

    def __init__(
        self,
        snapshot: RunScopeSnapshot,
        database: Database,
        *,
        data_root: str | Path = "recon_data",
        resolver=None,
        _test_transport: httpx.BaseTransport | None = None,
        include_css: bool | None = None,
        include_source_maps: bool = True,
        beautify_javascript: bool = True,
        cache_ttl_seconds: int = 3600,
        maximum_queued_urls: int = 1000,
        on_request=None,
        should_stop=None,
        maximum_collection_requests: int | None = None,
    ) -> None:
        self.snapshot = snapshot
        self.database = database
        self.data_root = Path(data_root).resolve()
        self.resolver = resolver
        self._test_transport = _test_transport
        self.on_request = on_request
        self.should_stop = should_stop
        if maximum_collection_requests is not None and (
            type(maximum_collection_requests) is not int
            or not 1 <= maximum_collection_requests <= snapshot.program.limits.maximum_requests
        ):
            raise ValueError("Collection allocation must be within the frozen request budget")
        self.maximum_collection_requests = maximum_collection_requests
        self.settings = CrawlConfig(
            include_css=False if include_css is None else include_css,
            include_source_maps=include_source_maps,
            beautify_javascript=beautify_javascript,
            cache_ttl_seconds=cache_ttl_seconds,
            maximum_queued_urls=maximum_queued_urls,
        )

    def crawl(
        self,
        start_url: str,
        *,
        operator_identity_label: str | None = None,
        confirmed_scope_hash: str | None = None,
        confirmed_policy_hash: str | None = None,
        run_id: str | None = None,
        keep_assessment_active: bool = False,
    ) -> CrawlSummary:
        """Collect permitted URLs and persist request/artifact provenance.

        A new run needs exact operator-confirmed hashes. A supplied run ID must
        already be active under this unchanged snapshot.
        """
        program = self.snapshot.program
        if "passive_collection" not in program.activity.permitted_classes:
            raise ScopeViolation("program profile does not permit passive_collection")
        start = self.snapshot.check_url(start_url)
        owns_run = run_id is None
        if run_id is None:
            if not operator_identity_label or confirmed_scope_hash is None or confirmed_policy_hash is None:
                raise ValueError("new crawls require operator identity and exact scope/policy confirmation")
            run_id = self.database.create_run(self.snapshot, status="created")
            self.database.activate_assessment(
                run_id,
                self.snapshot,
                operator_identity_label=operator_identity_label,
                confirmed_scope_hash=confirmed_scope_hash,
                confirmed_policy_hash=confirmed_policy_hash,
            )
        else:
            self.database.require_active_assessment(run_id, self.snapshot)
        store = ArtifactStore(self.data_root, program.program_id, run_id)
        counters = {"fetched": 0, "skipped": 0, "artifacts": 0, "endpoints": 0, "duplicates": 0, "cache_hits": 0}
        stop_reason: str | None = None
        status = "completed"
        last_completed_request_id: list[str | None] = [None]

        request_observer = self.database.request_observer(
            run_id,
            self.snapshot.scope_hash,
            maximum_requests=min(
                program.limits.maximum_requests,
                program.execution_policy.limits.max_requests_per_run,
            ),
            minimum_interval_seconds=1.0
            / min(
                program.limits.requests_per_second,
                program.execution_policy.limits.requests_per_host_per_second,
            ),
            policy_engine=PolicyEngine(self.snapshot),
            tool_name="passive_recon",
            action_class="passive_collection",
        )

        collection_requests = 0

        def observer(event: RequestEvent) -> None:
            nonlocal collection_requests
            if (
                event.stage == "started"
                and self.maximum_collection_requests is not None
                and collection_requests >= self.maximum_collection_requests
            ):
                raise _CollectionAllocationReached(
                    "Collection allocation reached; remaining run budget reserved for validation"
                )
            request_observer(event)
            if event.stage == "started":
                collection_requests += 1
            if self.on_request is not None:
                self.on_request(event)
            if event.stage == "completed":
                last_completed_request_id[0] = event.request_id

        client = ScopeAwareClient(
            self.snapshot,
            resolver=self.resolver,
            _test_transport=self._test_transport,
            request_observer=observer,
            requests_per_second=min(
                program.limits.requests_per_second,
                program.execution_policy.limits.requests_per_host_per_second,
            ),
        )
        try:
            if self.should_stop is not None and self.should_stop():
                raise ClientStopped("operator requested stop before collection")
            robots_by_origin = {
                self._origin_key(start.url): self._read_robots(
                    start.url, run_id, client, store, counters, last_completed_request_id
                )
            }
            queue: deque[_QueuedURL] = deque([_QueuedURL(start.url, None, None, 0, "start")])
            queued = {start.url}
            while queue:
                if self.should_stop is not None and self.should_stop():
                    stop_reason = "operator requested stop"
                    status = "stopped"
                    break
                if (
                    self.maximum_collection_requests is not None
                    and collection_requests >= self.maximum_collection_requests
                ):
                    stop_reason = "Collection allocation reached; remaining run budget reserved for validation"
                    break
                item = queue.popleft()
                try:
                    normalized = self.snapshot.check_url(item.url)
                except ScopeViolation as exc:
                    self._skip(run_id, item, str(exc), counters)
                    continue
                origin = self._origin_key(normalized.url)
                if origin not in robots_by_origin:
                    robots_by_origin[origin] = self._read_robots(
                        normalized.url, run_id, client, store, counters, last_completed_request_id
                    )
                if not self._robots_allowed(robots_by_origin[origin], normalized.url):
                    self._skip(
                        run_id,
                        item,
                        "disallowed by robots.txt crawl instructions",
                        counters,
                        normalized_url=normalized.url,
                    )
                    continue
                if self._excluded_asset(normalized.path):
                    self._skip(run_id, item, "excluded asset type", counters, normalized_url=normalized.url)
                    continue
                cached = self.database.cache_get(self.snapshot.scope_hash, normalized.url)
                if cached:
                    body = self._read_cached_body(
                        cached["artifact"]["storage_path"], cached["artifact"]["content_hash"]
                    )
                    cached_headers = json.loads(cached["response_headers_json"])
                    cached_final_url = self.snapshot.check_url(cached["final_url"]).url
                    artifact_id, created = self.database.save_artifact(
                        run_id=run_id,
                        scope_hash=self.snapshot.scope_hash,
                        request_id=None,
                        content_hash=cached["artifact"]["content_hash"],
                        storage_path=cached["artifact"]["storage_path"],
                        media_type=cached["artifact"]["media_type"],
                        size_bytes=len(body),
                        source_url=redact_url_for_log(item.url),
                        normalized_url=redact_url_for_log(normalized.url),
                        parent_artifact_id=item.parent_artifact_id,
                        discovery_method=item.discovery_method,
                        depth=item.depth,
                    )
                    counters["artifacts"] += int(created)
                    counters["duplicates"] += int(not created)
                    counters["cache_hits"] += 1
                    self.database.record_crawl_event(
                        run_id,
                        self.snapshot.scope_hash,
                        "cache_hit",
                        redact_url_for_log(item.url),
                        normalized_url=redact_url_for_log(normalized.url),
                        parent_url=redact_url_for_log(item.parent_url) if item.parent_url else None,
                        depth=item.depth,
                        discovery_method=item.discovery_method,
                    )
                    self._process_content(
                        body,
                        cached_headers.get("content-type", ""),
                        cached_final_url,
                        artifact_id,
                        item,
                        queue,
                        queued,
                        run_id,
                        store,
                        counters,
                    )
                    continue

                self.database.record_crawl_event(
                    run_id,
                    self.snapshot.scope_hash,
                    "queued",
                    redact_url_for_log(item.url),
                    normalized_url=redact_url_for_log(normalized.url),
                    parent_url=redact_url_for_log(item.parent_url) if item.parent_url else None,
                    depth=item.depth,
                    discovery_method=item.discovery_method,
                )
                try:
                    previous_request_id = last_completed_request_id[0]
                    response = client.get(
                        normalized.url,
                        headers={
                            "accept": "text/html,application/xhtml+xml,application/javascript,text/javascript,text/plain,application/json,text/css"
                        },
                    )
                except _CollectionAllocationReached as exc:
                    stop_reason = str(exc)
                    break
                except (RequestBudgetExceeded, RateLimitSignal, ServiceUnstable, ClientStopped) as exc:
                    stop_reason = str(exc)
                    status = "stopped"
                    self.database.record_crawl_event(
                        run_id,
                        self.snapshot.scope_hash,
                        "stopped",
                        redact_url_for_log(item.url),
                        normalized_url=redact_url_for_log(normalized.url),
                        depth=item.depth,
                        discovery_method=item.discovery_method,
                        reason=stop_reason,
                    )
                    break
                except (ScopeViolation, ContentTypeNotAllowed) as exc:
                    self._skip(run_id, item, str(exc), counters, normalized_url=normalized.url)
                    continue
                except AuditLoggingUnavailable:
                    raise
                except Exception as exc:
                    self.database.record_crawl_event(
                        run_id,
                        self.snapshot.scope_hash,
                        "failed",
                        redact_url_for_log(item.url),
                        normalized_url=redact_url_for_log(normalized.url),
                        depth=item.depth,
                        discovery_method=item.discovery_method,
                        reason=f"{type(exc).__name__}: {exc}",
                    )
                    continue

                if not 200 <= response.status_code < 300:
                    self.database.record_crawl_event(
                        run_id,
                        self.snapshot.scope_hash,
                        "skipped",
                        redact_url_for_log(item.url),
                        normalized_url=redact_url_for_log(normalized.url),
                        depth=item.depth,
                        discovery_method=item.discovery_method,
                        reason=f"HTTP status {response.status_code}",
                    )
                    counters["skipped"] += 1
                    continue
                response_url = self.snapshot.check_url(str(response.request.url))
                body = bytes(response.content)
                content_type = response.headers.get("content-type", "")
                media_type = content_type.split(";", 1)[0].strip().lower()
                request_id = (
                    last_completed_request_id[0] if last_completed_request_id[0] != previous_request_id else None
                )
                path, digest = store.save_raw(body, media_type)
                artifact_id, created = self.database.save_artifact(
                    run_id=run_id,
                    scope_hash=self.snapshot.scope_hash,
                    request_id=request_id,
                    content_hash=digest,
                    storage_path=path,
                    media_type=media_type or None,
                    size_bytes=len(body),
                    source_url=redact_url_for_log(item.url),
                    normalized_url=redact_url_for_log(response_url.url),
                    parent_artifact_id=item.parent_artifact_id,
                    discovery_method=item.discovery_method,
                    depth=item.depth,
                )
                counters["fetched"] += 1
                counters["artifacts"] += int(created)
                counters["duplicates"] += int(not created)
                self.database.record_crawl_event(
                    run_id,
                    self.snapshot.scope_hash,
                    "fetched",
                    redact_url_for_log(item.url),
                    normalized_url=redact_url_for_log(response_url.url),
                    parent_url=redact_url_for_log(item.parent_url) if item.parent_url else None,
                    depth=item.depth,
                    discovery_method=item.discovery_method,
                )
                safe_headers = self._safe_response_headers(response.headers)
                if self.settings.cache_ttl_seconds > 0:
                    self.database.cache_put(
                        scope_hash=self.snapshot.scope_hash,
                        normalized_url=normalized.url,
                        artifact_id=artifact_id,
                        artifact_run_id=run_id,
                        status_code=response.status_code,
                        final_url=redact_url_for_log(response_url.url),
                        response_headers=safe_headers,
                        ttl_seconds=self.settings.cache_ttl_seconds,
                    )
                self._process_content(
                    body, content_type, response_url.url, artifact_id, item, queue, queued, run_id, store, counters
                )
            if owns_run:
                if status == "stopped":
                    self.database.system_transition_if_active(
                        run_id,
                        self.snapshot,
                        transition="stop",
                        rationale=stop_reason or "passive crawl reached a stop condition",
                    )
                elif not keep_assessment_active:
                    self.database.finish_run(run_id, status, stop_reason)
            elif status == "stopped":
                self.database.system_transition_if_active(
                    run_id,
                    self.snapshot,
                    transition="stop",
                    rationale=stop_reason or "passive crawl reached a stop condition",
                )
        except BaseException as exc:
            if owns_run:
                self.database.finish_run(run_id, "failed", f"{type(exc).__name__}: {exc}")
            else:
                self.database.system_transition_if_active(
                    run_id,
                    self.snapshot,
                    transition="pause",
                    rationale=f"passive crawl error: {type(exc).__name__}; operator review required",
                )
            raise
        finally:
            client.close()
        return CrawlSummary(
            run_id=run_id,
            status=status,
            requested_urls=collection_requests,
            fetched_urls=counters["fetched"],
            skipped_urls=counters["skipped"],
            artifacts_saved=counters["artifacts"],
            endpoints_saved=counters["endpoints"],
            duplicate_bodies=counters["duplicates"],
            cache_hits=counters["cache_hits"],
            stop_reason=stop_reason,
        )

    def _read_robots(
        self,
        start_url: str,
        run_id: str,
        client: ScopeAwareClient,
        store: ArtifactStore,
        counters: dict,
        last_completed_request_id: list[str | None],
    ) -> RobotFileParser | None:
        parts = urlsplit(start_url)
        robots_url = urlunsplit((parts.scheme, parts.netloc, "/robots.txt", "", ""))
        try:
            normalized = self.snapshot.check_url(robots_url)
        except ScopeViolation as exc:
            self.database.record_crawl_event(
                run_id,
                self.snapshot.scope_hash,
                "skipped",
                redact_url_for_log(robots_url),
                depth=0,
                discovery_method="robots",
                reason=str(exc),
            )
            counters["skipped"] += 1
            return None
        cached = self.database.cache_get(self.snapshot.scope_hash, normalized.url)
        headers: dict[str, str] = {}
        body = b""
        request_id = None
        if cached:
            body = self._read_cached_body(cached["artifact"]["storage_path"], cached["artifact"]["content_hash"])
            headers = json.loads(cached["response_headers_json"])
            counters["cache_hits"] += 1
            artifact_id, created = self.database.save_artifact(
                run_id=run_id,
                scope_hash=self.snapshot.scope_hash,
                request_id=None,
                content_hash=cached["artifact"]["content_hash"],
                storage_path=cached["artifact"]["storage_path"],
                media_type=cached["artifact"]["media_type"],
                size_bytes=len(body),
                source_url=redact_url_for_log(normalized.url),
                normalized_url=redact_url_for_log(normalized.url),
                parent_artifact_id=None,
                discovery_method="robots",
                depth=0,
            )
            counters["artifacts"] += int(created)
            counters["duplicates"] += int(not created)
            self.database.record_crawl_event(
                run_id,
                self.snapshot.scope_hash,
                "cache_hit",
                redact_url_for_log(normalized.url),
                normalized_url=redact_url_for_log(normalized.url),
                depth=0,
                discovery_method="robots",
            )
        else:
            try:
                previous_request_id = last_completed_request_id[0]
                response = client.get(normalized.url, headers={"accept": "text/plain"})
            except (RequestBudgetExceeded, RateLimitSignal, ServiceUnstable, ClientStopped):
                return None
            except (ScopeViolation, ContentTypeNotAllowed):
                return None
            if not 200 <= response.status_code < 300:
                return None
            body = bytes(response.content)
            headers = self._safe_response_headers(response.headers)
            request_id = last_completed_request_id[0] if last_completed_request_id[0] != previous_request_id else None
            path, digest = store.save_raw(body, headers.get("content-type", "text/plain"))
            artifact_id, created = self.database.save_artifact(
                run_id=run_id,
                scope_hash=self.snapshot.scope_hash,
                request_id=request_id,
                content_hash=digest,
                storage_path=path,
                media_type="text/plain",
                size_bytes=len(body),
                source_url=redact_url_for_log(normalized.url),
                normalized_url=redact_url_for_log(normalized.url),
                parent_artifact_id=None,
                discovery_method="robots",
                depth=0,
            )
            counters["fetched"] += 1
            counters["artifacts"] += int(created)
            self.database.record_crawl_event(
                run_id,
                self.snapshot.scope_hash,
                "fetched",
                redact_url_for_log(normalized.url),
                normalized_url=redact_url_for_log(normalized.url),
                depth=0,
                discovery_method="robots",
            )
            if self.settings.cache_ttl_seconds > 0:
                self.database.cache_put(
                    scope_hash=self.snapshot.scope_hash,
                    normalized_url=normalized.url,
                    artifact_id=artifact_id,
                    artifact_run_id=run_id,
                    status_code=response.status_code,
                    final_url=normalized.url,
                    response_headers=headers,
                    ttl_seconds=self.settings.cache_ttl_seconds,
                )
        parser = RobotFileParser()
        parser.set_url(normalized.url)
        parser.parse(body.decode("utf-8", errors="replace").splitlines())
        return parser

    @staticmethod
    def _robots_allowed(parser: RobotFileParser | None, url: str) -> bool:
        return parser is None or parser.can_fetch("*", url)

    @staticmethod
    def _origin_key(url: str) -> tuple[str, str, int | None]:
        parts = urlsplit(url)
        return parts.scheme.lower(), (parts.hostname or "").lower(), parts.port

    def _process_content(
        self,
        body: bytes,
        content_type: str,
        url: str,
        artifact_id: str,
        item: _QueuedURL,
        queue: deque,
        queued: set[str],
        run_id: str,
        store: ArtifactStore,
        counters: dict,
    ) -> None:
        media_type = content_type.split(";", 1)[0].strip().lower()
        text = self._decode_text(body, content_type)
        if media_type in {"text/html", "application/xhtml+xml"}:
            extracted = extract_html(url, text, include_css=self.settings.include_css)
        elif media_type in {"application/javascript", "text/javascript"} or urlsplit(url).path.lower().endswith(".js"):
            extracted = extract_javascript(url, text)
            if self.settings.beautify_javascript:
                self._save_beautified(body, text, artifact_id, store, run_id)
        else:
            return
        for endpoint in extracted.endpoints:
            self._save_endpoint(endpoint, artifact_id, url, run_id, counters)
        for resource in extracted.resources:
            if resource.discovery_method == "source_map" and not self.settings.include_source_maps:
                continue
            try:
                normalized = self.snapshot.check_url(resource.url)
            except ScopeViolation as exc:
                self._skip(
                    run_id,
                    _QueuedURL(resource.url, url, artifact_id, item.depth + 1, resource.discovery_method),
                    str(exc),
                    counters,
                )
                continue
            if self._excluded_asset(normalized.path):
                self._skip(
                    run_id,
                    _QueuedURL(resource.url, url, artifact_id, item.depth + 1, resource.discovery_method),
                    "excluded asset type",
                    counters,
                    normalized_url=normalized.url,
                )
                continue
            if item.depth >= self.snapshot.program.limits.maximum_crawl_depth:
                self._skip(
                    run_id,
                    _QueuedURL(resource.url, url, artifact_id, item.depth + 1, resource.discovery_method),
                    "maximum crawl depth reached",
                    counters,
                    normalized_url=normalized.url,
                )
                continue
            if normalized.url in queued:
                continue
            if len(queued) >= self.settings.maximum_queued_urls:
                self._skip(
                    run_id,
                    _QueuedURL(resource.url, url, artifact_id, item.depth + 1, resource.discovery_method),
                    "maximum queued URL limit reached",
                    counters,
                    normalized_url=normalized.url,
                )
                continue
            queued.add(normalized.url)
            queue.append(_QueuedURL(normalized.url, url, artifact_id, item.depth + 1, resource.discovery_method))

    def _save_endpoint(
        self, endpoint: Endpoint, artifact_id: str, source_url: str, run_id: str, counters: dict
    ) -> None:
        url = redact_url_for_log(endpoint.url)
        parsed = urlsplit(url)
        before = self._endpoint_exists(run_id, url, endpoint.method, endpoint.discovery_method)
        self.database.save_endpoint(
            run_id=run_id,
            scope_hash=self.snapshot.scope_hash,
            source_artifact_id=artifact_id,
            source_url=redact_url_for_log(source_url),
            url=url,
            path=parsed.path or "/",
            method=endpoint.method,
            parameter_names=endpoint.parameter_names,
            discovery_method=endpoint.discovery_method,
            confidence=endpoint.confidence,
            source_line=endpoint.source_line,
            source_byte=endpoint.source_byte,
        )
        if not before:
            counters["endpoints"] += 1

    def _endpoint_exists(self, run_id: str, url: str, method: str | None, discovery: str) -> bool:
        with self.database.transaction() as connection:
            return (
                connection.execute(
                    "SELECT 1 FROM endpoints WHERE run_id=? AND url=? AND method IS ? AND discovery_method=?",
                    (run_id, url, method, discovery),
                ).fetchone()
                is not None
            )

    def _skip(
        self, run_id: str, item: _QueuedURL, reason: str, counters: dict, *, normalized_url: str | None = None
    ) -> None:
        counters["skipped"] += 1
        self.database.record_crawl_event(
            run_id,
            self.snapshot.scope_hash,
            "skipped",
            redact_url_for_log(item.url),
            normalized_url=redact_url_for_log(normalized_url) if normalized_url else None,
            parent_url=redact_url_for_log(item.parent_url) if item.parent_url else None,
            depth=item.depth,
            discovery_method=item.discovery_method,
            reason=reason,
        )

    def _excluded_asset(self, path: str) -> bool:
        suffix = Path(path).suffix.lower().lstrip(".")
        excluded = {item.lower().lstrip("*.") for item in self.snapshot.program.scope.excluded_asset_types}
        return bool(suffix and suffix in excluded)

    def _read_cached_body(self, storage_path: str, expected_hash: str) -> bytes:
        candidate = (self.data_root / storage_path).resolve()
        if self.data_root != candidate and self.data_root not in candidate.parents:
            raise RuntimeError("cached artifact path escapes the configured data root")
        body = candidate.read_bytes()
        if hashlib.sha256(body).hexdigest() != expected_hash:
            raise RuntimeError("cached artifact content does not match its recorded hash")
        return body

    @staticmethod
    def _safe_response_headers(headers) -> dict[str, str]:
        selected = ("content-type", "content-length", "etag", "last-modified", "cache-control")
        return {name: headers[name] for name in selected if name in headers}

    @staticmethod
    def _decode_text(body: bytes, content_type: str) -> str:
        match = re.search(r"charset\s*=\s*['\"]?([A-Za-z0-9._-]+)", content_type, re.IGNORECASE)
        encoding = match.group(1) if match else "utf-8"
        try:
            return body.decode(encoding, errors="replace")
        except LookupError:
            return body.decode("utf-8", errors="replace")

    def _save_beautified(self, raw: bytes, text: str, artifact_id: str, store: ArtifactStore, run_id: str) -> None:
        import jsbeautifier

        beautified_text = jsbeautifier.beautify(text, {"indent_size": 2})
        derived = beautified_text.encode("utf-8")
        if derived == raw:
            derived = (beautified_text + "\n// Derived beautified copy\n").encode("utf-8")
        raw_hash = hashlib.sha256(raw).hexdigest()
        path, digest = store.save_variant(raw_hash, derived)
        self.database.save_artifact_variant(
            artifact_id=artifact_id,
            run_id=run_id,
            scope_hash=self.snapshot.scope_hash,
            variant_kind="beautified",
            content_hash=digest,
            storage_path=path,
            size_bytes=len(derived),
        )
