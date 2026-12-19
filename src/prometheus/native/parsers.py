# SPDX-License-Identifier: AGPL-3.0-only
"""Bounded native output parsers; records are observations, never vulnerabilities."""

from __future__ import annotations

import ipaddress
import json
from dataclasses import dataclass
from urllib.parse import parse_qsl, urlsplit

from prometheus.engagement_ops.state import digest, safe_text
from prometheus.native.tools import CONTRACTS, canonical_target
from prometheus.scope import normalize_url


@dataclass(frozen=True)
class ParseResult:
    observations: tuple[dict, ...]
    errors: tuple[str, ...]
    duplicates: int = 0


def _text(value, maximum=300):
    if not isinstance(value, str) or len(value) > maximum or any(ord(c) < 32 for c in value):
        raise ValueError("Unsupported string field")
    return safe_text(value, maximum)


def _strings(value, maximum=100):
    if not isinstance(value, list) or len(value) > maximum:
        raise ValueError("Unsupported array field")
    return [_text(x) for x in value]


def _url(value):
    if not isinstance(value, str) or any(ord(c) <= 32 for c in value):
        raise ValueError("Invalid URL field")
    return normalize_url(value).url


def _gau_record(line: str) -> dict:
    """One historical-archive URL line. Only absolute HTTP(S) URLs are admitted."""
    value = line.strip()
    if not value.startswith(("http://", "https://")):
        raise ValueError("Historical URL line is not an absolute HTTP(S) URL")
    url = _url(value)
    return {
        "tool": "gau",
        "epistemic_state": "unverified",
        "url": url,
        "host": urlsplit(url).hostname,
        "method": "UNKNOWN",
        "parameters": list(dict.fromkeys(k for k, _ in parse_qsl(urlsplit(url).query)))[:100],
        "historical_observation": True,
    }


def _record(tool: str, row: dict) -> dict:
    if not isinstance(row, dict):
        raise ValueError("Expected output object")
    out = {"tool": tool, "epistemic_state": "unverified"}
    if tool == "subfinder":
        out["host"] = canonical_target(tool, row["host"])
        out["discovery_source"] = _text(row["source"]) if "source" in row else None
        out["sources"] = _strings(row["sources"]) if "sources" in row else []
        out["resolution_status"] = "not_tested"
    elif tool == "dnsx":
        out["host"] = canonical_target(tool, row["host"])
        records = []
        for key, family in (("a", 4), ("aaaa", 6)):
            for value in _strings(row.get(key, [])):
                addr = ipaddress.ip_address(value)
                if addr.version != family:
                    raise ValueError("Wrong address family")
                records.append({"type": key.upper(), "value": str(addr)})
        records.extend(
            {"type": "CNAME", "value": canonical_target("dnsx", value)} for value in _strings(row.get("cname", []))
        )
        status = row.get("status_code")
        if not records and status is None:
            raise ValueError("Missing DNS records or explicit status")
        out.update(
            records=records,
            resolution_status=_text(status) if status is not None else "answer_observed",
            resolver=_strings(row["resolver"]) if "resolver" in row else [],
            source_timestamp=_text(row["timestamp"]) if "timestamp" in row else None,
        )
    elif tool == "httpx":
        url = _url(row["url"])
        out.update(
            url=url, host=urlsplit(url).hostname, original_input=_text(row["input"], 4096) if "input" in row else None
        )
        status = row.get("status_code")
        failed = row.get("failed")
        if status is not None and (type(status) is not int or not 100 <= status <= 599):
            raise ValueError("Invalid HTTP status")
        if status is None and failed is not True and "error" not in row:
            raise ValueError("Missing HTTP outcome")
        out.update(
            status_code=status,
            method="UNKNOWN",
            connection_status="failed" if failed or "error" in row else "response_observed",
            content_type=_text(row["content_type"]) if "content_type" in row else None,
            title=_text(row["title"], 1000) if "title" in row else None,
            server=_text(row["webserver"]) if "webserver" in row else None,
            technologies=_strings(row.get("tech", [])),
            redirect_location=_text(row["location"], 4096) if "location" in row else None,
        )
    elif tool == "katana":
        req = row["request"]
        if not isinstance(req, dict):
            raise ValueError("Invalid crawler request")
        url = _url(req["endpoint"])
        method = req.get("method", "UNKNOWN")
        if method not in {"GET", "HEAD", "POST", "PUT", "PATCH", "DELETE", "OPTIONS", "UNKNOWN"}:
            raise ValueError("Invalid discovered method")
        out.update(
            url=url,
            host=urlsplit(url).hostname,
            method=method,
            parameters=list(dict.fromkeys(k for k, _ in parse_qsl(urlsplit(url).query)))[:100],
            source_url=_url(req["source"]) if req.get("source") else None,
            discovery_context=_text(req["tag"]) if "tag" in req else None,
        )
    else:
        url = _url(row["url"])
        detected = row["detected"]
        if type(detected) is not bool:
            raise ValueError("WAF detection must be explicit boolean")
        firewall = row.get("firewall")
        candidate = _text(firewall) if firewall not in {None, "None", "", "Unknown"} else None
        out.update(
            url=url,
            host=urlsplit(url).hostname,
            method="UNKNOWN",
            waf_detected=detected,
            waf_candidate=candidate if detected else None,
            uncertainty="Fingerprint observation only; absence is not a vulnerability or security guarantee",
        )
    return out


def parse_output(tool: str, content: bytes, *, maximum_bytes=2_000_000, maximum_records=1000) -> ParseResult:
    """Parse JSONL (WAFW00F: JSON array; gau: one absolute URL per line); errors never echo payloads."""
    if tool not in CONTRACTS:
        raise ValueError("Unsupported native tool")
    if not 1 <= maximum_records <= 2000 or not 1 <= maximum_bytes <= 2_000_000:
        raise ValueError("Invalid native parser limits")
    if len(content) > maximum_bytes:
        raise ValueError("Native output exceeds capture limit")
    try:
        text = content.decode("utf-8", errors="strict")
    except UnicodeError:
        return ParseResult((), ("Native output is not valid UTF-8",))
    if not text.strip():
        return ParseResult((), ())
    errors, observations, seen = [], [], set()
    duplicates = 0
    if tool == "wafw00f":
        try:
            rows = json.loads(text)
            if not isinstance(rows, list):
                raise ValueError("Expected JSON array")
        except (ValueError, RecursionError):
            return ParseResult((), ("WAFW00F output does not match the reviewed JSON array format",))
    else:
        rows = text.splitlines()
    for index, row in enumerate(rows, 1):
        if index > maximum_records:
            errors.append("Native output record limit reached; remaining records were not admitted")
            break
        try:
            if tool == "gau":
                if not row.strip():
                    continue
                record = _gau_record(row)
            else:
                if tool != "wafw00f":
                    if not row.strip():
                        continue
                    row = json.loads(row)
                record = _record(tool, row)
            key = digest(record)
            if key in seen:
                duplicates += 1
            else:
                seen.add(key)
                observations.append({**record, "line": index})
        except (ValueError, KeyError, TypeError, AttributeError, RecursionError):
            errors.append(f"Native output record {index} is malformed or unsupported; original bytes retained")
    return ParseResult(tuple(observations), tuple(errors), duplicates)
