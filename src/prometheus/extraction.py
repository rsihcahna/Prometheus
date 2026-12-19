# SPDX-License-Identifier: AGPL-3.0-only
"""Read-only extraction of links, forms, and likely client-side API routes."""

from __future__ import annotations

import re
from dataclasses import dataclass
from html.parser import HTMLParser
from urllib.parse import parse_qsl, urljoin, urlsplit


@dataclass(frozen=True, slots=True)
class Resource:
    url: str
    discovery_method: str
    source_line: int | None = None


@dataclass(frozen=True, slots=True)
class Endpoint:
    url: str
    path: str
    method: str | None
    parameter_names: tuple[str, ...]
    discovery_method: str
    source_line: int | None = None
    source_byte: int | None = None
    confidence: str = "observed"
    context_features: tuple[str, ...] = ()


@dataclass(frozen=True, slots=True)
class ExtractionResult:
    resources: tuple[Resource, ...]
    endpoints: tuple[Endpoint, ...]


def _candidate_url(base_url: str, value: str | None) -> str | None:
    if not value:
        return None
    value = value.strip()
    if not value or value.startswith(("#", "javascript:", "data:", "mailto:", "tel:")):
        return None
    resolved = urljoin(base_url, value)
    if urlsplit(resolved).scheme not in {"http", "https"}:
        return None
    return resolved


def _endpoint(url: str, method: str | None, discovery: str, line: int | None, *, confidence="observed") -> Endpoint:
    parsed = urlsplit(url)
    keys = tuple(dict.fromkeys(key for key, _ in parse_qsl(parsed.query, keep_blank_values=True)))
    return Endpoint(
        url=url,
        path=parsed.path or "/",
        method=method,
        parameter_names=keys,
        discovery_method=discovery,
        source_line=line,
        confidence=confidence,
    )


class _HTMLExtractor(HTMLParser):
    def __init__(self, base_url: str, include_css: bool) -> None:
        super().__init__(convert_charrefs=True)
        self.base_url = base_url
        self.include_css = include_css
        self.resources: list[Resource] = []
        self.endpoints: list[Endpoint] = []
        self._form: dict | None = None
        self._inline_script: tuple[int, list[str]] | None = None

    def handle_starttag(self, tag: str, attrs) -> None:
        attributes = {name.lower(): value for name, value in attrs if name}
        line, _ = self.getpos()
        if tag == "a":
            url = _candidate_url(self.base_url, attributes.get("href"))
            if url:
                self.resources.append(Resource(url, "link", line))
                self.endpoints.append(_endpoint(url, "GET", "link", line))
        elif tag == "script":
            src = _candidate_url(self.base_url, attributes.get("src"))
            if src:
                self.resources.append(Resource(src, "script_reference", line))
                self.endpoints.append(_endpoint(src, "GET", "script_reference", line))
            else:
                self._inline_script = (line, [])
        elif tag == "link":
            rels = set((attributes.get("rel") or "").lower().split())
            if "stylesheet" in rels and self.include_css:
                url = _candidate_url(self.base_url, attributes.get("href"))
                if url:
                    self.resources.append(Resource(url, "stylesheet", line))
        elif tag == "form":
            action = _candidate_url(self.base_url, attributes.get("action")) or self.base_url
            method = (attributes.get("method") or "get").strip().upper()
            if method not in {"GET", "POST"}:
                method = None
            self._form = {"url": action, "method": method, "names": [], "line": line, "features": set()}
        elif self._form is not None and tag in {"input", "textarea", "select", "button"}:
            if tag == "input":
                input_type = (attributes.get("type") or "").strip().casefold()
                if input_type == "password":
                    self._form["features"].add("credential_form")
                elif input_type == "file":
                    self._form["features"].add("upload_form")
            name = attributes.get("name")
            if name and name not in self._form["names"]:
                self._form["names"].append(name)

    def handle_startendtag(self, tag: str, attrs) -> None:
        self.handle_starttag(tag, attrs)
        if tag in {"script", "form"}:
            self.handle_endtag(tag)

    def handle_data(self, data: str) -> None:
        if self._inline_script is not None:
            self._inline_script[1].append(data)

    def handle_endtag(self, tag: str) -> None:
        if tag == "script" and self._inline_script is not None:
            start_line, chunks = self._inline_script
            self.endpoints.extend(
                _shift_line(item, start_line - 1)
                for item in extract_javascript(self.base_url, "".join(chunks)).endpoints
            )
            self._inline_script = None
        elif tag == "form" and self._form is not None:
            form = self._form
            query_names = [key for key, _ in parse_qsl(urlsplit(form["url"]).query, keep_blank_values=True)]
            self.endpoints.append(
                Endpoint(
                    url=form["url"],
                    path=urlsplit(form["url"]).path or "/",
                    method=form["method"],
                    parameter_names=tuple(dict.fromkeys((*query_names, *form["names"]))),
                    context_features=tuple(sorted(form["features"])),
                    discovery_method="form",
                    source_line=form["line"],
                    confidence="observed",
                )
            )
            self._form = None


def _shift_line(endpoint: Endpoint, delta: int) -> Endpoint:
    return Endpoint(
        endpoint.url,
        endpoint.path,
        endpoint.method,
        endpoint.parameter_names,
        endpoint.discovery_method,
        endpoint.source_line + delta if endpoint.source_line else None,
        endpoint.source_byte,
        endpoint.confidence,
    )


def extract_html(base_url: str, text: str, *, include_css: bool = False) -> ExtractionResult:
    parser = _HTMLExtractor(base_url, include_css)
    parser.feed(text)
    parser.close()
    resources = _deduplicate_resources(parser.resources)
    endpoints = _deduplicate_endpoints(parser.endpoints)
    return ExtractionResult(resources, endpoints)


def _deduplicate_resources(resources: list[Resource]) -> tuple[Resource, ...]:
    seen: set[tuple[str, str]] = set()
    result = []
    for resource in resources:
        key = resource.url, resource.discovery_method
        if key not in seen:
            seen.add(key)
            result.append(resource)
    return tuple(result)


def _deduplicate_endpoints(endpoints: list[Endpoint]) -> tuple[Endpoint, ...]:
    seen: set[tuple[str, str | None, str]] = set()
    result = []
    for endpoint in endpoints:
        key = endpoint.url, endpoint.method, endpoint.discovery_method
        if key not in seen:
            seen.add(key)
            result.append(endpoint)
    return tuple(result)


_SOURCE_MAP = re.compile(r"sourceMappingURL\s*=\s*([^\s*]+)")
_FETCH = re.compile(r"\bfetch\s*\(\s*(['\"])(.*?)\1", re.IGNORECASE | re.DOTALL)
_XHR = re.compile(
    r"\.open\s*\(\s*(['\"])(GET|POST|PUT|PATCH|DELETE|HEAD)\1\s*,\s*(['\"])(.*?)\3", re.IGNORECASE | re.DOTALL
)
_AXIOS = re.compile(r"\baxios\.(get|post|put|patch|delete|head)\s*\(\s*(['\"])(.*?)\2", re.IGNORECASE | re.DOTALL)
_ROOT_LITERAL = re.compile(r"(['\"])(/(?:[^'\"\\]|\\.)*)\1")
_FETCH_OPTIONS_METHOD = re.compile(
    r"^\s*,\s*\{[^}]*?\bmethod\s*:\s*(['\"])(GET|POST|PUT|PATCH|DELETE|HEAD)\1",
    re.IGNORECASE | re.DOTALL,
)


def extract_javascript(base_url: str, text: str) -> ExtractionResult:
    resources: list[Resource] = []
    endpoints: list[Endpoint] = []
    for match in _SOURCE_MAP.finditer(text):
        candidate = _candidate_url(base_url, match.group(1))
        if candidate:
            resources.append(Resource(candidate, "source_map", text.count("\n", 0, match.start()) + 1))

    matched_spans: set[tuple[int, int]] = set()
    for pattern, method_getter, group_index, discovery in (
        (_FETCH, lambda _m: "GET", 2, "javascript_fetch"),
        (_XHR, lambda m: m.group(2).upper(), 4, "javascript_xhr"),
        (_AXIOS, lambda m: m.group(1).upper(), 3, "javascript_client"),
    ):
        for match in pattern.finditer(text):
            literal = match.group(group_index)
            url = _candidate_url(base_url, literal)
            if url:
                method = method_getter(match)
                if pattern is _FETCH:
                    option_match = _FETCH_OPTIONS_METHOD.match(text[match.end() : match.end() + 500])
                    if option_match:
                        method = option_match.group(2).upper()
                endpoints.append(_endpoint(url, method, discovery, text.count("\n", 0, match.start()) + 1))
                matched_spans.add(match.span())

    for match in _ROOT_LITERAL.finditer(text):
        if any(start <= match.start() and match.end() <= end for start, end in matched_spans):
            continue
        literal = match.group(2).replace("\\/", "/")
        url = _candidate_url(base_url, literal)
        if url:
            endpoints.append(
                _endpoint(url, None, "javascript_route", text.count("\n", 0, match.start()) + 1, confidence="inferred")
            )
    return ExtractionResult(_deduplicate_resources(resources), _deduplicate_endpoints(endpoints))
