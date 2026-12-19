# SPDX-License-Identifier: AGPL-3.0-only
"""Local scan of retained artifacts for credential-shaped strings.

JavaScript bundles and saved pages routinely embed keys, tokens and private keys.
This module reads artifacts that are already on disk, reports where a
credential-shaped value appears, and never prints the value itself: the output
carries the kind, the line, the value length and a SHA-256 prefix so an operator
can correlate with the retained artifact. No match is a finding, and no value is
ever written to a log, report or prompt from here.

It makes no network request, resolves no name and writes nothing.
"""

from __future__ import annotations

import hashlib
import re
import sqlite3
from dataclasses import dataclass
from pathlib import Path

from prometheus.storage import ArtifactStore

_MAX_ARTIFACT_BYTES = 5 * 1024 * 1024
_TEXT_EXTENSIONS = (".js", ".mjs", ".json", ".html", ".htm", ".txt", ".css", ".map", ".xml")
_TEXT_MEDIA_PREFIXES = ("text/",)
_TEXT_MEDIA_TYPES = {"application/javascript", "application/json", "application/xml", "application/xhtml+xml"}

_PLACEHOLDERS = {
    "changeme",
    "change_me",
    "example",
    "examples",
    "placeholder",
    "replace_me",
    "your_api_key",
    "your-api-key",
    "your_secret",
    "your-secret",
    "xxxxxxxxxxxxxxxx",
}


@dataclass(frozen=True, slots=True)
class SecretRule:
    kind: str
    pattern: re.Pattern[str]
    confidence: str


RULES: tuple[SecretRule, ...] = (
    SecretRule("aws-access-key-id", re.compile(r"\bAKIA[0-9A-Z]{16}\b"), "high"),
    SecretRule(
        "private-key-block",
        re.compile(r"-----BEGIN (?:RSA |EC |OPENSSH |DSA |PGP )?PRIVATE KEY-----"),
        "high",
    ),
    SecretRule("github-token", re.compile(r"\bgh[pousr]_[A-Za-z0-9]{36,}\b"), "high"),
    SecretRule("slack-token", re.compile(r"\bxox[baprs]-[A-Za-z0-9-]{10,}\b"), "high"),
    SecretRule("google-api-key", re.compile(r"\bAIza[0-9A-Za-z_-]{35}\b"), "high"),
    SecretRule("stripe-key", re.compile(r"\b(?:sk|rk)_(?:live|test)_[A-Za-z0-9]{16,}\b"), "high"),
    SecretRule(
        "jwt",
        re.compile(r"\beyJ[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{5,}\b"),
        "medium",
    ),
)

_GENERIC_ASSIGNMENT = re.compile(
    r"(?i)\b(?:api[_-]?key|secret|client[_-]?secret|access[_-]?token|auth[_-]?token|password|passwd)\b"
    r"\s*[:=]\s*['\"]([A-Za-z0-9_\-./+=]{16,})['\"]"
)


@dataclass(frozen=True, slots=True)
class SecretMatch:
    """A redacted location. The matched value is never retained in this record."""

    artifact_id: str
    url: str | None
    kind: str
    confidence: str
    line: int
    value_length: int
    digest: str

    def as_dict(self) -> dict[str, object]:
        return {
            "artifact_id": self.artifact_id,
            "url": self.url,
            "kind": self.kind,
            "confidence": self.confidence,
            "line": self.line,
            "value_length": self.value_length,
            "sha256_prefix": self.digest,
        }


@dataclass(frozen=True, slots=True)
class SecretScanReport:
    run_id: str
    artifacts_scanned: int
    artifacts_skipped: int
    matches: tuple[SecretMatch, ...]

    @property
    def kinds(self) -> dict[str, int]:
        counts: dict[str, int] = {}
        for match in self.matches:
            counts[match.kind] = counts.get(match.kind, 0) + 1
        return dict(sorted(counts.items()))

    def caveats(self) -> tuple[str, ...]:
        notes = [
            "A match is a lead, not a finding: the value may be a fixture, a public identifier or already revoked.",
            "Values are redacted. Read the retained artifact locally if the exact string matters.",
        ]
        if self.artifacts_skipped:
            notes.append(
                f"{self.artifacts_skipped} artifact(s) were skipped for size or media type; the scan is not exhaustive."
            )
        return tuple(notes)

    def as_dict(self) -> dict[str, object]:
        return {
            "run_id": self.run_id,
            "artifacts_scanned": self.artifacts_scanned,
            "artifacts_skipped": self.artifacts_skipped,
            "match_count": len(self.matches),
            "kinds": self.kinds,
            "matches": [item.as_dict() for item in self.matches],
            "caveats": list(self.caveats()),
        }


def _digest_prefix(value: str) -> str:
    return hashlib.sha256(value.encode("utf-8")).hexdigest()[:12]


def _line_of(text: str, offset: int) -> int:
    return text.count("\n", 0, offset) + 1


def _acceptable_generic(value: str) -> bool:
    return value.casefold() not in _PLACEHOLDERS and len(set(value)) >= 4


def scan_text(
    text: str,
    *,
    artifact_id: str = "artifact",
    url: str | None = None,
) -> tuple[SecretMatch, ...]:
    """Return redacted matches in a bounded, deterministic order."""
    matches: list[SecretMatch] = []
    for rule in RULES:
        for found in rule.pattern.finditer(text):
            value = found.group(0)
            matches.append(
                SecretMatch(
                    artifact_id=artifact_id,
                    url=url,
                    kind=rule.kind,
                    confidence=rule.confidence,
                    line=_line_of(text, found.start()),
                    value_length=len(value),
                    digest=_digest_prefix(value),
                )
            )
    for found in _GENERIC_ASSIGNMENT.finditer(text):
        value = found.group(1)
        if not _acceptable_generic(value):
            continue
        matches.append(
            SecretMatch(
                artifact_id=artifact_id,
                url=url,
                kind="generic-assignment",
                confidence="medium",
                line=_line_of(text, found.start()),
                value_length=len(value),
                digest=_digest_prefix(value),
            )
        )
    matches.sort(key=lambda item: (item.line, item.kind, item.digest))
    # A specific rule and the generic assignment rule can both fire on one
    # value (for example `api_key = "AKIA..."`); keep the specific kind.
    deduplicated: list[SecretMatch] = []
    seen: set[tuple[int, str]] = set()
    for match in matches:
        key = (match.line, match.digest)
        if key in seen:
            continue
        seen.add(key)
        deduplicated.append(match)
    return tuple(deduplicated)


def _is_text_artifact(media_type: str | None, storage_path: str) -> bool:
    if media_type:
        normalized = media_type.split(";", 1)[0].strip().lower()
        if normalized.startswith(_TEXT_MEDIA_PREFIXES) or normalized in _TEXT_MEDIA_TYPES:
            return True
        if normalized and not normalized.startswith("text/"):
            return False
    return storage_path.lower().endswith(_TEXT_EXTENSIONS)


def scan_run(database_path: str | Path, run_id: str, *, data_root: str | Path) -> SecretScanReport:
    """Scan text-like artifacts of one retained run. Read-only, no network."""
    path = Path(database_path)
    if not path.is_file():
        raise ValueError(f"database not found: {path}")
    store = ArtifactStore(data_root, "unused", "unused")
    uri = f"file:{path.resolve().as_posix()}?mode=ro"
    connection = sqlite3.connect(uri, uri=True)
    connection.row_factory = sqlite3.Row
    matches: list[SecretMatch] = []
    scanned = 0
    skipped = 0
    try:
        known = connection.execute("SELECT 1 FROM runs WHERE run_id=?", (run_id,)).fetchone()
        if known is None:
            raise ValueError(f"run not found: {run_id}")
        rows = connection.execute(
            "SELECT a.artifact_id AS artifact_id, a.storage_path AS storage_path, "
            "a.media_type AS media_type, a.size_bytes AS size_bytes, "
            "(SELECT p.normalized_url FROM artifact_provenance AS p "
            " WHERE p.artifact_id = a.artifact_id AND p.run_id = a.run_id "
            " ORDER BY p.retrieved_at, p.provenance_id LIMIT 1) AS normalized_url "
            "FROM artifacts AS a WHERE a.run_id=? ORDER BY a.artifact_id",
            (run_id,),
        ).fetchall()
    except sqlite3.DatabaseError as exc:
        raise ValueError(f"could not read {path}: {exc}") from exc
    finally:
        connection.close()
    for row in rows:
        media_type = row["media_type"]
        storage_path = str(row["storage_path"])
        if int(row["size_bytes"]) > _MAX_ARTIFACT_BYTES or not _is_text_artifact(media_type, storage_path):
            skipped += 1
            continue
        try:
            body = store.read(storage_path)
        except (OSError, ValueError):
            skipped += 1
            continue
        if len(body) > _MAX_ARTIFACT_BYTES:
            # The recorded size disagrees with the retained bytes; trust the bytes.
            skipped += 1
            continue
        scanned += 1
        text = body.decode("utf-8", errors="replace")
        matches.extend(scan_text(text, artifact_id=str(row["artifact_id"]), url=row["normalized_url"]))
    return SecretScanReport(
        run_id=run_id,
        artifacts_scanned=scanned,
        artifacts_skipped=skipped,
        matches=tuple(matches),
    )
