# SPDX-License-Identifier: AGPL-3.0-only
"""Conservative import of explicit collection rules from a user-selected source."""

from __future__ import annotations

import fnmatch
import json
import re
from dataclasses import dataclass
from html.parser import HTMLParser
from urllib.parse import urlsplit

from prometheus.config import ScopeConfig
from prometheus.program_setup import validate_written_rules_url
from prometheus.providers import ProviderHTTPClient
from prometheus.scope import normalize_url


class ScopeReviewRequired(ValueError):
    """The source cannot be converted into an unambiguous collection policy."""


@dataclass(frozen=True)
class ImportedPermission:
    summary: str
    excluded_paths: tuple[str, ...] = ()
    excluded_hosts: tuple[str, ...] = ()
    allowed_paths: tuple[str, ...] = ()
    requests_per_second: float = 1.0
    maximum_requests: int = 25
    source_maximum_requests: int | None = None
    source_requests_per_second: float | None = None
    source_maximum_depth: int | None = None
    permitted_activities: tuple[str, ...] = ("passive_collection",)


class _VisibleText(HTMLParser):
    def __init__(self):
        super().__init__()
        self.skip = []
        self.parts = []

    def handle_starttag(self, tag, attrs):
        attributes = dict(attrs)
        if (
            tag in {"script", "style", "head", "nav"}
            or "hidden" in attributes
            or attributes.get("aria-hidden") == "true"
        ):
            self.skip.append(tag)
        if not self.skip and tag in {"p", "div", "li", "tr", "h1", "h2", "h3", "br"}:
            self.parts.append("\n")

    def handle_endtag(self, tag):
        if self.skip:
            if tag == self.skip[-1]:
                self.skip.pop()
        elif tag in {"p", "div", "li", "tr", "h1", "h2", "h3"}:
            self.parts.append("\n")

    def handle_data(self, data):
        if not self.skip:
            self.parts.append(data)


def interpret_permission(target: str, content: bytes, extension: str) -> ImportedPermission:
    """Recognize explicit, labeled rules; never derive permission from marketing.

    Unsupported layouts and prose restrictions remain review work. Explicit
    activity classes are retained; active dispatch additionally requires the
    operator's active mode selection and a frozen executable policy.
    """
    if not 1 <= len(content) <= 1_000_000:
        raise ScopeReviewRequired("Permission source is empty or exceeds the import limit.")
    try:
        text = content.decode("utf-8-sig")
        if text.lstrip().startswith("{"):
            mapping = json.loads(text)
        else:
            if extension in {".html", ".htm"}:
                parser = _VisibleText()
                parser.feed(text)
                text = "".join(parser.parts)
            mapping = _labeled_mapping(text)
        return _validate_mapping(target, mapping)
    except (UnicodeError, ValueError, TypeError, KeyError, RecursionError) as exc:
        if isinstance(exc, ScopeReviewRequired):
            raise
        raise ScopeReviewRequired("Permission source has an unsupported or inconsistent scope format.") from exc


def _labeled_mapping(text: str) -> dict:
    if re.search(
        r"(?i)(?:no|not permitted|prohibited|not allowed|do not).{0,50}(?:crawl|automat|collect)|(?:crawl|automat|collect).{0,50}(?:prohibited|not allowed|not permitted)",
        text,
    ):
        raise ScopeReviewRequired("The source contains a collection restriction requiring review.")
    labels = {
        "in scope": "in_scope_hosts",
        "in-scope hosts": "in_scope_hosts",
        "permitted activities": "permitted_activities",
        "excluded paths": "excluded_paths",
        "out of scope": "out_of_scope",
        "allowed paths": "allowed_paths",
        "requests per second": "requests_per_second",
        "maximum requests": "maximum_requests",
        "maximum crawl depth": "maximum_crawl_depth",
    }
    mapping: dict = {}
    active = None
    for line in (part.strip() for part in text.splitlines()):
        if not line:
            continue
        heading, colon, value = line.partition(":")
        key = labels.get(heading.strip().casefold())
        if key is None and re.search(
            r"(?i)except|exclud|out.of.scope|only|authenticat|limit|prohibit|must|shall", line
        ):
            raise ScopeReviewRequired("Additional source conditions require scope review.")
        if key:
            active = key
            value = value.strip() if colon else ""
        elif active in {"in_scope_hosts", "out_of_scope", "allowed_paths", "excluded_paths"}:
            value = line
            key = active
        else:
            # Unmapped prose cannot silently supply permission or exclusions.
            if re.search(r"(?i)except|exclud|out.of.scope|only|authenticat|limit|prohibit|must|shall", line):
                raise ScopeReviewRequired("Additional source conditions require scope review.")
            active = None
            continue
        if not value:
            continue
        if key in {"requests_per_second", "maximum_requests", "maximum_crawl_depth"}:
            mapping[key] = float(value) if key == "requests_per_second" else int(value)
            active = None
        else:
            values = [part.strip() for part in value.split(",") if part.strip()]
            if key == "out_of_scope":
                for part in values:
                    mapped = "excluded_paths" if part.startswith("/") else "excluded_hosts"
                    mapping.setdefault(mapped, []).append(part)
            else:
                mapping.setdefault(key, []).extend(values)
            if key == "permitted_activities":
                active = None
    return mapping


def _validate_mapping(target: str, mapping: dict) -> ImportedPermission:
    keys = {
        "in_scope_hosts",
        "permitted_activities",
        "excluded_hosts",
        "excluded_paths",
        "allowed_paths",
        "requests_per_second",
        "maximum_requests",
        "maximum_crawl_depth",
    }
    if not isinstance(mapping, dict) or set(mapping) - keys:
        raise ScopeReviewRequired("The source includes unsupported conditions requiring scope review.")
    for field in ("in_scope_hosts", "permitted_activities", "excluded_hosts", "excluded_paths", "allowed_paths"):
        value = mapping.get(field, [])
        if not isinstance(value, list) or len(value) > 200 or not all(isinstance(item, str) for item in value):
            raise ScopeReviewRequired("Source scope lists are not supported.")
    normalized = normalize_url(target)
    if normalized.host not in mapping.get("in_scope_hosts", []):
        raise ScopeReviewRequired("The source does not explicitly list this exact target host in scope.")
    activities = {value.strip().casefold().replace(" ", "_") for value in mapping.get("permitted_activities", [])}
    if activities - {
        "passive_collection",
        "passive_get_collection",
        "get_crawling",
        "low_impact_validation",
        "active_validation",
    }:
        raise ScopeReviewRequired("The source's activity terms need scope review.")
    if not activities & {"passive_collection", "passive_get_collection", "get_crawling"}:
        raise ScopeReviewRequired("The source does not explicitly permit passive collection.")
    if any(fnmatch.fnmatchcase(normalized.host, host) for host in mapping.get("excluded_hosts", [])):
        raise ScopeReviewRequired("The requested host is excluded by the source.")
    rate = mapping.get("requests_per_second", 1.0)
    budget = mapping.get("maximum_requests", 25)
    depth = mapping.get("maximum_crawl_depth")
    if depth is not None and (type(depth) is not int or not 0 <= depth <= 30):
        raise ScopeReviewRequired("The source has an unsupported depth limit.")
    if type(rate) not in {int, float} or not 0 < rate <= 20 or type(budget) is not int or not 1 <= budget <= 100000:
        raise ScopeReviewRequired("The source has unsupported request limits.")
    scope = ScopeConfig(
        in_scope_hosts=(normalized.host,),
        path_allowlist=tuple(mapping.get("allowed_paths", [])),
        excluded_paths=tuple(mapping.get("excluded_paths", [])),
        excluded_hosts=tuple(mapping.get("excluded_hosts", [])),
    )
    allowed = scope.path_allowlist
    if allowed and not any(fnmatch.fnmatchcase(normalized.path, path) for path in allowed):
        raise ScopeReviewRequired("The starting path is outside the source's allowed paths.")
    if any(fnmatch.fnmatchcase(normalized.path, path) for path in scope.excluded_paths):
        raise ScopeReviewRequired("The starting path is excluded by the source.")
    return ImportedPermission(
        summary="Imported explicit "
        + ", ".join(sorted(activities))
        + " permission for "
        + normalized.host
        + "; source restrictions retained; no unlisted activity inferred.",
        excluded_paths=scope.excluded_paths,
        excluded_hosts=scope.excluded_hosts,
        allowed_paths=allowed,
        requests_per_second=min(1.0, float(rate)),
        maximum_requests=min(25, budget),
        source_maximum_requests=mapping.get("maximum_requests"),
        source_requests_per_second=float(mapping["requests_per_second"]) if "requests_per_second" in mapping else None,
        source_maximum_depth=depth,
        permitted_activities=tuple(
            value
            for value in ("passive_collection", "low_impact_validation", "active_validation")
            if value == "passive_collection" or value in activities
        ),
    )


def fetch_permission(url: str, *, audit, resolver=None, transport=None) -> tuple[bytes, str]:
    """One audited, pinned public HTTPS source GET; no redirects, cookies or crawl."""
    url = validate_written_rules_url(url)
    parsed = urlsplit(url)
    if parsed.port not in {None, 443}:
        raise ScopeReviewRequired("Permission source must use public HTTPS on port 443.")
    audit({"stage": "started", "url": url})
    with ProviderHTTPClient(
        f"https://{parsed.netloc}", resolver=resolver, _test_transport=transport, maximum_response_bytes=1_000_000
    ) as client:
        response = client.get(url, headers={"accept": "text/html,application/json,text/plain"})
        audit({"stage": "completed", "url": url, "status": response.status_code, "bytes": len(response.content)})
        if response.status_code != 200:
            raise ScopeReviewRequired("Permission source could not be retrieved successfully.")
        media = response.headers.get("content-type", "").split(";", 1)[0].strip().casefold()
        extension = {
            "text/html": ".html",
            "application/xhtml+xml": ".html",
            "application/json": ".json",
            "text/plain": ".txt",
        }.get(media)
        if extension is None:
            raise ScopeReviewRequired("Permission source content type needs manual scope review.")
        return response.content, extension
