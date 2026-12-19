# SPDX-License-Identifier: AGPL-3.0-only
"""Deterministic observations from immutable saved bytes. No model or HTTP client."""

from __future__ import annotations

import base64
import hashlib
import json
import re
import sqlite3
from contextlib import closing
from dataclasses import asdict, dataclass, field
from datetime import datetime
from html.parser import HTMLParser
from http.cookies import SimpleCookie
from pathlib import Path
from typing import Any
from urllib.parse import parse_qsl, urljoin, urlsplit

import typer

from prometheus.config import ProgramConfig
from prometheus.engagement_ops.state import safe_text
from prometheus.intelligence.sources import safe_url
from prometheus.scope import RunScopeSnapshot
from prometheus.storage import ArtifactStore

RULE_VERSION = "passive-v1"
_SESSION = re.compile(
    r"(?i)(?:^|[_.-])(?:j?session(?:id)?|phpsessid|sess(?:id)?|sid|auth(?:entication)?|access_token)(?:$|[_.-])"
)
_SENSITIVE = re.compile(
    r"(?i)(?:\.(?:xls|xlsx|bak|sql|old)(?:$|/)|(?:^|/)(?:admin|backup|backups|\.git|swagger|swagger-ui|api-docs)(?:$|/)|(?:^|/)(?:openapi|swagger)\.(?:json|ya?ml)$)"
)
_SECRET = re.compile(r"(?i)pass|token|session|secret|auth|api.?key|csrf|xsrf")


@dataclass(frozen=True)
class SavedCapture:
    run_id: str
    artifact_id: str
    artifact_hash: str
    body: bytes
    url: str
    method: str = "GET"
    headers: tuple[tuple[str, str], ...] = ()
    headers_complete: bool = False
    location: str = "artifact body"
    request_id: str | None = None
    provenance_id: str | None = None
    submitted_inputs: tuple[tuple[str, str], ...] = ()
    body_hash: str | None = None
    encoding: str = "utf-8"
    html: bool = True


@dataclass(frozen=True)
class PassiveObservation:
    id: str
    rule_id: str
    severity_hint: str
    title: str
    reason: str
    run_id: str
    artifact_id: str
    artifact_hash: str
    url: str
    location: str
    request_id: str | None
    provenance_id: str | None
    start_byte: int | None
    end_byte: int | None
    metadata_hash: str | None = None
    state: str = "unverified_observation"

    def to_dict(self) -> dict:
        return asdict(self)


@dataclass
class PassiveReport:
    run_id: str
    scope_hash: str
    observations: list[PassiveObservation] = field(default_factory=list)
    artifacts_checked: int = 0
    captures_checked: int = 0
    gaps: list[str] = field(default_factory=list)
    rule_version: str = RULE_VERSION

    def to_dict(self) -> dict:
        return asdict(self)


class _Page(HTMLParser):
    def __init__(self, text: str, encoding: str):
        super().__init__(convert_charrefs=True)
        self.text, self.encoding = text, encoding
        self.lines = [0]
        for match in re.finditer("\n", text):
            self.lines.append(match.end())
        self.forms: list[dict[str, Any]] = []
        self.links: list[tuple[str, int, int]] = []
        self.echoes: list[tuple[str, int, int]] = []
        self.form: dict[str, Any] | None = None
        self.script_depth = 0

    def position(self) -> int:
        line, column = self.getpos()
        return self.lines[line - 1] + column

    def handle_starttag(self, tag, attrs):
        attrs = dict(attrs)
        start = self.position()
        end = start + len(self.get_starttag_text() or "")
        if tag in {"script", "style"}:
            self.script_depth += 1
        if tag == "form":
            self.form = {
                "action": attrs.get("action") or "",
                "method": (attrs.get("method") or "GET").upper(),
                "password": False,
                "names": [],
                "start": start,
                "end": end,
            }
        if tag in {"input", "textarea", "select", "button"} and self.form is not None:
            self.form["password"] |= tag == "input" and str(attrs.get("type", "")).casefold() == "password"
            if attrs.get("name"):
                self.form["names"].append(attrs["name"])
        for name in ("href", "src", "action", "formaction"):
            if attrs.get(name):
                self.links.append((attrs[name], start, end))
        if tag == "input" and attrs.get("value"):
            self.echoes.append((attrs["value"], start, end))

    def handle_endtag(self, tag):
        if tag in {"script", "style"}:
            self.script_depth = max(0, self.script_depth - 1)
        if tag == "form" and self.form is not None:
            self.form["end"] = self.position() + len("</form>")
            self.forms.append(self.form)
            self.form = None

    def handle_data(self, data):
        if data.strip():
            start = self.position()
            end = self.text.find("<", start)
            self.echoes.append((data, start, end if end >= 0 else len(self.text)))


def analyze_capture(capture: SavedCapture, snapshot: RunScopeSnapshot) -> list[PassiveObservation]:
    if hashlib.sha256(capture.body).hexdigest() != (capture.body_hash or capture.artifact_hash):
        raise ValueError("Passive source bytes do not match their capture hash")
    snapshot.check_url(capture.url)
    text = capture.body.decode(capture.encoding, errors="strict") if capture.html else ""
    page = _Page(text, capture.encoding)
    if capture.html:
        page.feed(text)
        page.close()
    rows = {}

    def add(rule, title, reason, severity="low", start=None, end=None, url=None, key="", metadata=None):
        public_url = safe_url(url or capture.url)
        location = capture.location
        first = len(text[:start].encode(capture.encoding)) if start is not None else None
        last = len(text[:end].encode(capture.encoding)) if end is not None else None
        if capture.body_hash is not None:
            if first is not None:
                location += f"; decoded response bytes {first}:{last}"
            first = last = None
        metadata_hash = (
            hashlib.sha256(json.dumps(metadata, sort_keys=True).encode()).hexdigest() if metadata is not None else None
        )
        rule_id = f"passive.{rule}.v1"
        identity = json.dumps(
            (
                capture.run_id,
                capture.artifact_id,
                capture.artifact_hash,
                rule_id,
                location,
                public_url,
                first,
                last,
                key,
                metadata_hash,
            ),
            sort_keys=True,
        )
        identifier = "passive_" + hashlib.sha256(identity.encode()).hexdigest()[:32]
        rows[identifier] = PassiveObservation(
            identifier,
            rule_id,
            severity,
            title,
            reason,
            capture.run_id,
            capture.artifact_id,
            capture.artifact_hash,
            public_url,
            location,
            capture.request_id,
            capture.provenance_id,
            first,
            last,
            metadata_hash,
        )

    for form in page.forms:
        action = urljoin(capture.url, form["action"])
        try:
            snapshot.check_url(action)
        except ValueError:
            continue
        if form["password"] and urlsplit(action).scheme == "http":
            add(
                "http_credentials",
                "Credential form declares HTTP submission",
                "Saved HTML declares a password control and an HTTP action. No credentials were submitted; transport behavior is unverified.",
                "medium",
                form["start"],
                form["end"],
                action,
            )
        names = [re.sub(r"[^a-z]", "", name.casefold()) for name in form["names"]]
        if form["method"] == "POST" and not any(
            any(
                token in name
                for token in ("csrf", "xsrf", "authenticitytoken", "requestverificationtoken", "antiforgery", "nonce")
            )
            for name in names
        ):
            add(
                "post_without_csrf_field",
                "POST form has no recognizable anti-CSRF field",
                "No recognizable anti-CSRF field occurs in this saved form. SameSite, Origin checks, custom headers, JavaScript tokens and server enforcement remain unknown.",
                "low",
                form["start"],
                form["end"],
                action,
            )
    for url, start, end in [(capture.url, None, None), *page.links]:
        target = urljoin(capture.url, url)
        try:
            snapshot.check_url(target)
        except ValueError:
            continue
        if _SENSITIVE.search(urlsplit(target).path):
            add(
                "sensitive_path",
                "Sensitive-looking path discovered",
                "An in-scope path name suggests administrative, backup, spreadsheet or API-documentation content. A link is not proof that the resource is accessible or discloses data.",
                "informational",
                start,
                end,
                target,
            )
    headers = [(str(name).casefold(), str(value)) for name, value in capture.headers]
    present = {name for name, _value in headers}
    if capture.headers_complete:
        for rule, name, label in [
            ("missing_csp", "content-security-policy", "Content-Security-Policy"),
            ("missing_frame_options", "x-frame-options", "X-Frame-Options"),
            ("missing_nosniff", "x-content-type-options", "X-Content-Type-Options"),
        ]:
            if name not in present:
                add(
                    rule,
                    f"Saved response has no {label} header",
                    "The complete saved header collection lacks this header. This is a hardening observation; alternative controls and exploitability are unverified.",
                    metadata=headers,
                    key=name,
                )
        if urlsplit(capture.url).scheme == "https" and "strict-transport-security" not in present:
            add(
                "missing_hsts",
                "Saved HTTPS response has no HSTS header",
                "The complete saved HTTPS header collection lacks Strict-Transport-Security. Browser preload state and other routes remain unknown.",
                metadata=headers,
                key="strict-transport-security",
            )
    for name, value in headers:
        if name != "set-cookie":
            continue
        cookies = SimpleCookie()
        try:
            cookies.load(value)
        except Exception:
            continue
        for cookie_name, cookie in cookies.items():
            if not _SESSION.search(cookie_name):
                continue
            missing = [
                label
                for flag, label in [("httponly", "HttpOnly"), ("secure", "Secure"), ("samesite", "SameSite")]
                if not cookie[flag]
            ]
            if missing:
                # Cookie values are hashed transiently for provenance, never exported.
                add(
                    "session_cookie_flags",
                    "Session-like cookie lacks recorded flags",
                    "A session-like Set-Cookie declaration lacks "
                    + ", ".join(missing)
                    + ". Cookie role and impact require review; no value is included.",
                    key=cookie_name,
                    metadata=headers,
                )
    inputs = (*parse_qsl(urlsplit(capture.url).query, keep_blank_values=True), *capture.submitted_inputs)
    for name, value in inputs:
        if _SECRET.search(name) or len(value) < 4 or len(value) > 2048 or "[REDACTED" in value:
            continue
        for echoed, start, end in page.echoes:
            if value in echoed:
                add(
                    "reflected_input",
                    "Recorded input also occurs in the saved response",
                    "A recorded query or submitted form input occurs in saved response text (including script/style text) or a response input value. This is a reflection candidate; causality, encoding and executable context are not established.",
                    "low",
                    start,
                    end,
                    key=safe_text(name, 80),
                )
                break
    return sorted(rows.values(), key=lambda row: (row.rule_id, row.id))


def analyze_saved_run(
    database_path: str | Path,
    run_id: str,
    *,
    data_root: str | Path = "recon_data",
    maximum_artifacts: int = 1000,
    maximum_bytes: int = 32_000_000,
) -> PassiveReport:
    """Read a stable SQLite snapshot and hash-check every supporting raw artifact."""
    if not 1 <= maximum_artifacts <= 1000 or not 1 <= maximum_bytes <= 64_000_000:
        raise ValueError("Passive analysis bounds are invalid")
    with closing(sqlite3.connect(Path(database_path).resolve().as_uri() + "?mode=ro", uri=True)) as connection:
        connection.row_factory = sqlite3.Row
        connection.execute("BEGIN")
        run = connection.execute("SELECT * FROM runs WHERE run_id=?", (run_id,)).fetchone()
        if run is None:
            raise ValueError("Unknown saved run")
        frozen = json.loads(run["snapshot_json"])
        snapshot = RunScopeSnapshot(
            ProgramConfig.model_validate(frozen["program"]),
            frozen["scope_hash"],
            datetime.fromisoformat(frozen["snapshot_created_at"]),
        )
        if snapshot.scope_hash != run["scope_hash"] or snapshot.program.program_id != run["program_id"]:
            raise ValueError("Saved run scope provenance mismatch")
        report = PassiveReport(run_id, snapshot.scope_hash)
        artifacts = connection.execute(
            "SELECT * FROM artifacts WHERE run_id=? AND scope_hash=? ORDER BY retrieved_at, artifact_id",
            (run_id, snapshot.scope_hash),
        ).fetchall()
        consumed = 0
        for index, artifact in enumerate(artifacts):
            if index >= maximum_artifacts or consumed + artifact["size_bytes"] > maximum_bytes:
                report.gaps.append(f"Artifact/byte budget: {len(artifacts) - index} saved artifacts were not checked.")
                break
            try:
                if artifact["size_bytes"] > 2_000_000:
                    raise ValueError("Artifact exceeds the per-source byte bound")
                store = ArtifactStore(data_root, snapshot.program.program_id, run_id)
                path = store._resolve(artifact["storage_path"])
                if path.stat().st_size != artifact["size_bytes"]:
                    raise ValueError("Artifact size mismatch")
                raw = store.read(artifact["storage_path"])
                if hashlib.sha256(raw).hexdigest() != artifact["content_hash"]:
                    raise ValueError("Artifact hash mismatch")
                consumed += len(raw)
                report.artifacts_checked += 1
                imported = connection.execute(
                    "SELECT import_id FROM caido_imports WHERE run_id=? AND scope_hash=? AND artifact_id=?",
                    (run_id, snapshot.scope_hash, artifact["artifact_id"]),
                ).fetchone()
                if imported:
                    captures = _har_captures(connection, run_id, snapshot, artifact, raw, imported[0], report)
                else:
                    captures = _artifact_captures(connection, run_id, snapshot, artifact, raw, report)
                for capture in captures:
                    report.observations.extend(analyze_capture(capture, snapshot))
                    report.captures_checked += 1
                    if not capture.headers_complete:
                        report.gaps.append(
                            f"artifact:{capture.artifact_id}: complete security/cookie headers were not retained; absence rules cannot be evaluated."
                        )
            except (OSError, ValueError, UnicodeError, RecursionError, KeyError, TypeError, AttributeError):
                report.gaps.append(
                    f"artifact:{artifact['artifact_id']}: unavailable, corrupt, unsupported or out-of-scope source; no observations were inferred from it."
                )
        report.observations = sorted(
            {row.id: row for row in report.observations}.values(), key=lambda row: (row.rule_id, row.id)
        )
        report.gaps = list(dict.fromkeys(report.gaps))
        return report


def _artifact_captures(connection, run_id, snapshot, artifact, raw, report):
    captures = []
    sources = connection.execute(
        "SELECT * FROM artifact_provenance WHERE artifact_id=? AND run_id=? AND scope_hash=?",
        (artifact["artifact_id"], run_id, snapshot.scope_hash),
    ).fetchall()
    if not sources:
        report.gaps.append(f"artifact:{artifact['artifact_id']}: no same-run source provenance.")
    for source in sources:
        snapshot.check_url(source["normalized_url"])
        request = None
        if source["request_id"]:
            request = connection.execute(
                "SELECT * FROM requests WHERE request_id=? AND run_id=? AND scope_hash=? AND scope_decision='allowed'",
                (source["request_id"], run_id, snapshot.scope_hash),
            ).fetchone()
            if (
                request is None
                or request["normalized_url"] != source["normalized_url"]
                or request["response_hash"] != artifact["content_hash"]
            ):
                raise ValueError("Artifact/request provenance mismatch")
        metadata = json.loads(request["response_headers_json"] or "{}") if request else {}
        # Legacy crawl rows retained an allowlist, not the full header collection.
        # Never convert a missing database key into a missing security control.
        headers = tuple((str(key), str(value)) for key, value in metadata.items() if not key.startswith("__"))
        media = artifact["media_type"] or ""
        captures.append(
            SavedCapture(
                run_id,
                artifact["artifact_id"],
                artifact["content_hash"],
                raw,
                source["normalized_url"],
                method=request["method"] if request else "GET",
                headers=headers,
                headers_complete=False,
                location="artifact_provenance:" + source["provenance_id"],
                request_id=source["request_id"],
                provenance_id=source["provenance_id"],
                html="html" in media,
            )
        )
    return captures


def _har_captures(connection, run_id, snapshot, artifact, raw, import_id, report):
    from prometheus.caido import _safe_url

    payload = json.loads(raw)
    entries = payload["log"]["entries"]
    captures = []
    for ordinal, entry in enumerate(entries[:2000]):
        record = connection.execute(
            "SELECT * FROM caido_entries WHERE import_id=? AND run_id=? AND scope_hash=? AND ordinal=? AND scope_decision='in_scope'",
            (import_id, run_id, snapshot.scope_hash, ordinal),
        ).fetchone()
        if record is None:
            continue
        request, response = entry["request"], entry["response"]
        normalized = snapshot.check_url(request["url"])
        if (
            record["url"] not in {normalized.url, _safe_url(normalized.url, ())}
            or request["method"].upper() != record["method"]
            or response["status"] != record["response_status"]
        ):
            report.gaps.append(
                f"artifact:{artifact['artifact_id']}: HAR entry {ordinal} metadata/redaction could not be reconciled; entry skipped."
            )
            continue
        content = response.get("content", {})
        body = content.get("text", "")
        body = base64.b64decode(body, validate=True) if content.get("encoding") == "base64" else body.encode("utf-8")
        if len(body) > 2_000_000:
            report.gaps.append(f"artifact:{artifact['artifact_id']}: HAR response {ordinal} exceeds the byte bound.")
            continue
        headers = tuple((row["name"], row["value"]) for row in response.get("headers", []))
        post_data = request.get("postData", {})
        inputs = tuple((row["name"], row["value"]) for row in post_data.get("params", []))
        if not inputs and post_data.get("mimeType", "").split(";", 1)[0].lower() == "application/x-www-form-urlencoded":
            inputs = tuple(parse_qsl(post_data.get("text", ""), keep_blank_values=True, max_num_fields=128))
        captures.append(
            SavedCapture(
                run_id,
                artifact["artifact_id"],
                artifact["content_hash"],
                body,
                request["url"],
                method=request["method"],
                headers=headers,
                headers_complete="headers" in response,
                location=f"HAR import:{import_id}/log.entries[{ordinal}].response",
                submitted_inputs=inputs,
                body_hash=hashlib.sha256(body).hexdigest(),
                html="html" in content.get("mimeType", ""),
            )
        )
    return captures


def passive_command(
    run_id: str = typer.Option(..., "--run"),
    database_path: Path = typer.Option(Path("state/prometheus.sqlite3"), "--database"),
    data_root: Path = typer.Option(Path("recon_data"), "--data-root"),
    output: Path | None = typer.Option(None, "--output"),
) -> None:
    """Derive unverified passive observations from saved evidence; no model or HTTP."""
    from prometheus import cli
    from prometheus.result_workspace import _atomic, _clean

    try:
        report = analyze_saved_run(database_path, run_id, data_root=data_root)
        path = output or Path("state/passive_observations") / (
            hashlib.sha256(run_id.encode()).hexdigest()[:20] + ".json"
        )
        path.parent.mkdir(parents=True, exist_ok=True)
        _atomic(path, json.dumps(_clean(report.to_dict(), cli.load_app_config().redaction.pii_patterns), indent=2))
    except (OSError, ValueError, sqlite3.Error) as exc:
        cli.console.print("Saved passive analysis could not be completed; check source integrity and scope.")
        raise typer.Exit(code=2) from exc
    cli.console.print(
        f"Passive observations: {len(report.observations)} unverified; {report.artifacts_checked} artifacts checked; {len(report.gaps)} evidence gaps."
    )
    cli.console.print(f"Passive report: {path}", markup=False)
