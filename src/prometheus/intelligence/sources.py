# SPDX-License-Identifier: AGPL-3.0-only
"""Bounded, read-only projection of existing ledgers and immutable artifacts.

No URL here is fetched. Imported declarations never alter scope or execution
state. Source paths and authentication values never enter distilled records.
"""

from __future__ import annotations

import hashlib
import json
import re
import time
from collections import OrderedDict
from collections.abc import Iterable
from dataclasses import dataclass, field
from datetime import datetime
from pathlib import Path
from typing import Literal
from urllib.parse import parse_qsl, urljoin, urlsplit, urlunsplit

from prometheus.config import ProgramConfig
from prometheus.engagement_ops.state import safe_text
from prometheus.evidence import EvidenceRecord
from prometheus.extraction import extract_html, extract_javascript
from prometheus.intelligence.records import (
    BrowserEvidence,
    DossierHypothesis,
    EvidenceSource,
    IntelligenceGap,
    IntelligenceLimits,
    IntelligenceObservation,
    stable_id,
)
from prometheus.scope import RunScopeSnapshot, ScopeViolation, normalize_url
from prometheus.storage import ArtifactStore

_NAME = re.compile(r"^[A-Za-z_$][A-Za-z0-9_.\[\]$-]{0,79}$")
_ID = re.compile(r"^(?:id|[A-Za-z][A-Za-z0-9_]*(?:_id|Id|_uuid|Uuid|_slug))$")
_SECRET = re.compile(r"(?i)(?:token|password|secret|cookie|authorization|credential|session)")
_TEMPLATE = re.compile(r"\bfetch\s*\(\s*`([^`\r\n]{1,2000})`")
_INTERPOLATION = re.compile(r"\$\{([A-Za-z_$][A-Za-z0-9_$]{0,79})\}")
_FORM_FIELDS = re.compile(r"\bJSON\.stringify\s*\(\s*\{([^{}]{0,2000})\}")


def bounded_json(raw: str | bytes):
    """Reject ambiguous duplicate keys and structures beyond extraction bounds."""

    def pairs(items):
        result = {}
        for key, value in items:
            if key in result:
                raise ValueError("duplicate JSON member")
            result[key] = value
        return result

    value = json.loads(raw, object_pairs_hook=pairs)
    pending = [(value, 0)]
    visited = 0
    while pending:
        item, depth = pending.pop()
        visited += 1
        if depth > 16 or visited > 10000:
            raise ValueError("JSON extraction depth/node budget exceeded")
        if isinstance(item, dict):
            pending.extend((v, depth + 1) for v in item.values())
        elif isinstance(item, list):
            pending.extend((v, depth + 1) for v in item)
    return value


def clean_name(value: object) -> str | None:
    """Keep field names, never arbitrary values or credential-bearing strings."""
    return value if isinstance(value, str) and _NAME.fullmatch(value) and not _SECRET.search(value) else None


def safe_url(value: str) -> str:
    """Use canonical origin/path only; discard every query value and fragment."""
    parsed = urlsplit(normalize_url(value).url)
    reference_path = re.sub(r"%7B([A-Za-z_$][A-Za-z0-9_$]{0,79})%7D", r"{\1}", parsed.path or "/", flags=re.I)
    parts = reference_path.split("/")
    for i in range(1, len(parts)):
        if _SECRET.fullmatch(parts[i - 1]):
            parts[i] = "[REDACTED]"
    url = urlunsplit((parsed.scheme, parsed.netloc, "/".join(parts), "", ""))
    if len(url) > 2048:
        raise ValueError("source URL exceeds the intelligence limit")
    return safe_text(url, 2048)


def endpoint_identity(method: str, url: str) -> str:
    return stable_id("endpoint", method, safe_url(url))


def json_structure(
    payload: object, *, maximum: int = 80
) -> tuple[tuple[str, ...], dict[str, set[str]], tuple[str, ...], bool]:
    """Extract bounded structural names and transient identifier digests, no values."""
    keys: set[str] = set()
    identifiers: dict[str, set[str]] = {}
    pending = [(payload, 0, "")]
    locations = set()
    truncated = False
    visited = 0
    while pending and visited < 400:
        item, depth, pointer = pending.pop()
        visited += 1
        if depth > 5:
            truncated = True
            continue
        if isinstance(item, dict):
            truncated = truncated or len(item) > 80
            for key, value in list(item.items())[:80]:
                name = clean_name(key)
                if name:
                    keys.add(name)
                    if _ID.fullmatch(name) and type(value) in (str, int):
                        token = str(value)
                        if len(token) <= 128:
                            identifiers.setdefault(name, set()).add(hashlib.sha256(token.encode()).hexdigest())
                            locations.add(pointer + "/" + name.replace("~", "~0").replace("/", "~1"))
                if not _SECRET.search(str(key)):
                    pending.append((value, depth + 1, pointer + "/" + name if name else pointer + "/?"))
        elif isinstance(item, list):
            truncated = truncated or len(item) > 20
            pending.extend((value, depth + 1, pointer + "/" + str(i)) for i, value in enumerate(item[:20]))
    return (
        tuple(sorted(keys)[:maximum]),
        identifiers,
        tuple(sorted(locations))[:80],
        bool(truncated or pending or len(keys) > maximum),
    )


def headers(value: object) -> dict[str, str]:
    """Read only a tiny metadata allowlist; authentication values are discarded."""
    pairs: Iterable[tuple[object, object]]
    if isinstance(value, dict):
        pairs = value.items()
    elif isinstance(value, list):
        pairs = ((i.get("name"), i.get("value")) for i in value[:100] if isinstance(i, dict))
    else:
        pairs = ()
    return {
        str(k).lower(): str(v)[:2048]
        for k, v in pairs
        if str(k).lower() in {"content-type", "location", "referer", "server", "x-powered-by"}
    }


@dataclass
class EvidenceCollection:
    snapshot: RunScopeSnapshot
    run_id: str
    observations: list[IntelligenceObservation] = field(default_factory=list)
    gaps: list[IntelligenceGap] = field(default_factory=list)
    hypotheses: list[DossierHypothesis] = field(default_factory=list)
    # Transient comparison material is deliberately absent from dossier JSON.
    identifiers: dict[str, dict[str, set[str]]] = field(default_factory=dict)
    declarations: list[tuple[str, str, str, str]] = field(default_factory=list)
    counts: dict[str, int] = field(default_factory=dict)
    bytes_read: int = 0
    bytes_processed: int = 0
    cache_hits: int = 0

    def gap(self, category: str, detail: str, *refs: str) -> None:
        candidate = IntelligenceGap(category=category, detail=detail, source_refs=refs[:8])
        if candidate not in self.gaps and len(self.gaps) < 100:
            self.gaps.append(candidate)


class SavedEvidenceReader:
    """Per-builder bounded cache, invalidated by physical file identity/stat data."""

    def __init__(self, database, data_root: Path, limits: IntelligenceLimits, pii_patterns=()):
        self.database = database
        self.data_root = data_root
        self.limits = limits
        self.pii_patterns = pii_patterns
        self._cache: OrderedDict[tuple, bytes] = OrderedDict()
        self._cache_size = 0

    def read(self, run_id: str, *, max_artifacts: int = 100) -> EvidenceCollection:
        """Project the run's frozen scope and same-run rows without changing them."""
        if type(max_artifacts) is not int or not 0 <= max_artifacts <= 1000:
            raise ValueError("max_artifacts must be between 0 and 1000")
        started = time.monotonic()
        with self.database.transaction() as con:
            run = con.execute("SELECT * FROM runs WHERE run_id=?", (run_id,)).fetchone()
            if run is None:
                raise ValueError("unknown run_id")
            frozen = bounded_json(run["snapshot_json"])
            snapshot = RunScopeSnapshot(
                ProgramConfig.model_validate(frozen["program"]),
                frozen["scope_hash"],
                datetime.fromisoformat(frozen["snapshot_created_at"]),
            )
            if snapshot.scope_hash != run["scope_hash"] or snapshot.program.program_id != run["program_id"]:
                raise ValueError("run snapshot provenance is inconsistent")
            result = EvidenceCollection(snapshot, run_id)
            rows = {}
            for table, order in [
                ("requests", "started_at,request_id"),
                ("endpoints", "created_at,endpoint_id"),
                ("artifacts", "retrieved_at,artifact_id"),
                ("artifact_provenance", "retrieved_at,provenance_id"),
                ("caido_entries", "import_id,ordinal"),
                ("caido_imports", "imported_at,import_id"),
                ("evidence", "created_at,evidence_id"),
                ("findings", "created_at,finding_id"),
            ]:
                result.counts[table] = con.execute(
                    f"SELECT COUNT(*) FROM {table} WHERE run_id=? AND scope_hash=?", (run_id, snapshot.scope_hash)
                ).fetchone()[0]
                columns = con.execute(f"PRAGMA table_info({table})").fetchall()
                # SQLite applies these limits before copying TEXT into Python.
                # An oversized row becomes an explicit gap, never truncated facts.
                expressions = [
                    f"CASE WHEN length({c[1]})>131072 THEN NULL ELSE {c[1]} END AS {c[1]}" if c[2] == "TEXT" else c[1]
                    for c in columns
                ]
                oversize = " OR ".join(f"length({c[1]})>131072" for c in columns if c[2] == "TEXT")
                bounded = [
                    dict(r)
                    for r in con.execute(
                        f"SELECT {','.join(expressions)},({oversize}) AS oversized FROM {table} WHERE run_id=? AND scope_hash=? ORDER BY {order} LIMIT ?",
                        (run_id, snapshot.scope_hash, self.limits.rows_per_source),
                    ).fetchall()
                ]
                rows[table] = [row for row in bounded if not row.pop("oversized")]
                if len(rows[table]) != len(bounded):
                    result.gap(
                        "metadata_budget", f"{table} contains oversized metadata rows; those records were not analysed."
                    )
                if result.counts[table] > len(rows[table]):
                    result.gap(
                        "row_budget", f"{table} exceeds the bounded projection; remaining records are not analysed."
                    )
        request_ids = {r["request_id"] for r in rows["requests"]}
        requests_by_id = {r["request_id"]: r for r in rows["requests"]}
        artifacts = {r["artifact_id"]: r for r in rows["artifacts"]}
        imports = {r["import_id"]: r for r in rows["caido_imports"] if r["artifact_id"] in artifacts}
        for row in rows["requests"]:
            if self._expired(started, result):
                break
            if row["scope_decision"] != "allowed":
                continue
            meta = self._json(row.get("response_headers_json"), {}, result, "request:" + row["request_id"])
            self._add(
                result,
                "request",
                row["request_id"],
                row["normalized_url"],
                row["method"],
                kind="http",
                status=row["status_code"],
                timestamp=row["started_at"],
                content_hash=row["response_hash"],
                metadata=headers(meta),
                request_id=row["request_id"],
            )
        for row in rows["endpoints"]:
            if self._expired(started, result):
                break
            aid = row["source_artifact_id"]
            if aid and aid not in artifacts:
                result.gap(
                    "foreign_reference", "Endpoint source artifact is unavailable in the same run.", row["endpoint_id"]
                )
                continue
            names = self._json(row["parameter_names_json"], [], result, row["endpoint_id"])
            if not isinstance(names, list):
                result.gap("malformed_metadata", "Endpoint parameters must be an array.", row["endpoint_id"])
                names = []
            self._add(
                result,
                "endpoint",
                row["endpoint_id"],
                row["url"],
                row["method"] or "UNKNOWN",
                kind="endpoint_reference",
                artifact_id=aid,
                parameters=names,
                location=f"line:{row['source_line']}" if row["source_line"] else None,
                timestamp=row["created_at"],
            )
        caido_lookup = {}
        for row in rows["caido_entries"]:
            imported = imports.get(row["import_id"])
            if not imported:
                result.gap(
                    "foreign_reference", "Caido import artifact is unavailable in the same run.", row["entry_id"]
                )
                continue
            caido_lookup[(row["import_id"], row["ordinal"])] = row
            # Proxy request IDs are opaque upstream identifiers, not local IDs.
            self._add(
                result,
                "caido",
                row["entry_id"],
                row["url"],
                row["method"],
                kind="http",
                status=row["response_status"],
                artifact_id=imported["artifact_id"],
                import_id=row["import_id"],
                location=f"log.entries[{row['ordinal']}]",
                sequence_group=row["import_id"],
                ordinal=row["ordinal"],
            )
        provenance: dict[str, list[dict]] = {}
        for row in rows["artifact_provenance"]:
            if row["artifact_id"] in artifacts:
                provenance.setdefault(row["artifact_id"], []).append(row)
        har_imports = {r["artifact_id"]: r["import_id"] for r in imports.values()}
        browser_documents = []
        for index, row in enumerate(rows["artifacts"]):
            if index >= max_artifacts:
                result.gap("artifact_budget", "Additional saved artifacts were not analysed.")
                break
            if self._expired(started, result):
                break
            media = (row["media_type"] or "").lower()
            if not any(m in media for m in ("json", "javascript", "html")):
                continue
            raw = self._bytes(row, result)
            if raw is None:
                continue
            try:
                text = raw.decode("utf-8-sig")
                payload = bounded_json(text) if "json" in media else None
            except (UnicodeError, ValueError, RecursionError):
                result.gap("artifact_parse", "Saved artifact is not supported UTF-8/JSON.", row["artifact_id"])
                continue
            if row["artifact_id"] in har_imports:
                self._har(result, row, payload, har_imports[row["artifact_id"]], caido_lookup)
            elif media == "application/vnd.prometheus.browser+json":
                browser_documents.append((row, payload))
            else:
                sources = provenance.get(row["artifact_id"], [])
                if not sources:
                    result.gap("missing_provenance", "Artifact has no same-run source provenance.", row["artifact_id"])
                for source in sources[:60]:
                    rid = source["request_id"]
                    if rid and rid not in request_ids:
                        result.gap(
                            "foreign_reference", "Artifact request is unavailable in this run.", row["artifact_id"]
                        )
                        continue
                    linked = requests_by_id.get(rid)
                    if linked and (
                        linked["normalized_url"] != source["normalized_url"]
                        or linked["response_hash"]
                        and linked["response_hash"] != row["content_hash"]
                    ):
                        result.gap(
                            "artifact_integrity",
                            "Artifact provenance conflicts with its recorded HTTP exchange.",
                            row["artifact_id"],
                        )
                        continue
                    source = {**source, "request_method": linked["method"] if linked else "UNKNOWN"}
                    self._artifact(result, row, source, text, payload, media)
        valid_evidence = []
        for row in rows["evidence"]:
            try:
                record = EvidenceRecord.model_validate_json(row["record_json"])
                if (
                    record.evidence_id != row["evidence_id"]
                    or record.run_id != run_id
                    or record.scope_hash != snapshot.scope_hash
                    or record.request_id != row["request_id"]
                    or record.source_artifact_id != row["artifact_id"]
                    or record.request_id
                    and record.request_id not in request_ids
                    or record.source_artifact_id
                    and record.source_artifact_id not in artifacts
                ):
                    raise ValueError("invalid evidence provenance")
                valid_evidence.append(row)
            except ValueError:
                result.gap("foreign_reference", "Evidence record has inconsistent provenance.", row["evidence_id"])
        evidence_ids = {r["evidence_id"] for r in valid_evidence}
        self._authz_annotations(result, valid_evidence)
        for row, payload in browser_documents:
            self._browser(result, row, payload, request_ids)
        for row in rows["findings"]:
            if row["status"] not in {"candidate", "needs_review", "test_proposed", "awaiting_approval"}:
                continue
            record = self._json(row["record_json"], {}, result, row["finding_id"])
            if not isinstance(record, dict):
                continue
            refs = record.get("evidence_ids", [])
            if (
                record.get("run_id") != run_id
                or record.get("scope_hash") != snapshot.scope_hash
                or not isinstance(refs, list)
                or not all(isinstance(x, str) and x in evidence_ids for x in refs)
            ):
                result.gap(
                    "foreign_reference", "Finding references unvalidated or foreign evidence.", row["finding_id"]
                )
                continue
            result.hypotheses.append(
                DossierHypothesis(
                    finding_id=row["finding_id"],
                    status=row["status"],
                    evidence_ids=tuple(refs[:30]),
                    skill_id=row["skill_id"],
                    skill_version=row["skill_version"],
                    summary=safe_text(row["title"], 200, self.pii_patterns),
                    missing_prerequisites=tuple(
                        safe_text(v, 160, self.pii_patterns) for v in record.get("missing_evidence", [])[:8]
                    ),
                )
            )
        return result

    def _expired(self, started: float, result: EvidenceCollection) -> bool:
        if time.monotonic() - started > self.limits.processing_seconds:
            result.gap("time_budget", "Extraction stopped at its configured time budget; context is incomplete.")
            return True
        return False

    @staticmethod
    def _json(raw, default, result, ref):
        try:
            return bounded_json(raw) if raw else default
        except (ValueError, TypeError, RecursionError):
            result.gap("malformed_metadata", "Saved metadata could not be parsed.", ref)
            return default

    def _bytes(self, row: dict, result: EvidenceCollection) -> bytes | None:
        ref = row["artifact_id"]
        size = row["size_bytes"]
        if size > self.limits.artifact_bytes:
            result.gap("artifact_budget", "Artifact exceeds the per-file byte limit.", ref)
            return None
        if result.bytes_processed + size > self.limits.total_artifact_bytes:
            result.gap("artifact_budget", "Artifact exceeds the remaining total byte limit.", ref)
            return None
        try:
            store = ArtifactStore(self.data_root, result.snapshot.program.program_id, result.run_id)
            path = store._resolve(row["storage_path"])
            run_root = (store.root / result.snapshot.program.program_id / result.run_id).resolve()
            if run_root not in path.parents or store.root not in run_root.parents:
                raise ValueError("foreign artifact path")
            stat = path.stat()
            key = (str(path), row["content_hash"], stat.st_size, stat.st_mtime_ns, stat.st_ctime_ns, stat.st_ino)
            if key in self._cache:
                self._cache.move_to_end(key)
                result.cache_hits += 1
                content = self._cache[key]
            else:
                with path.open("rb") as stream:
                    content = stream.read(self.limits.artifact_bytes + 1)
                result.bytes_read += len(content)
                if len(content) != size or hashlib.sha256(content).hexdigest() != row["content_hash"]:
                    raise ValueError("artifact content mismatch")
                if self.limits.cache_bytes >= len(content):
                    while self._cache and self._cache_size + len(content) > self.limits.cache_bytes:
                        _, old = self._cache.popitem(last=False)
                        self._cache_size -= len(old)
                    self._cache[key] = content
                    self._cache_size += len(content)
            result.bytes_processed += len(content)
            return content
        except (OSError, ValueError, RuntimeError):
            result.gap("artifact_integrity", "Artifact bytes/path/hash failed validation or are unavailable.", ref)
            return None

    def _add(
        self,
        result,
        source_kind,
        record_id,
        raw_url,
        method,
        *,
        kind,
        status=None,
        timestamp=None,
        artifact_id=None,
        request_id=None,
        import_id=None,
        content_hash=None,
        location=None,
        parameters=(),
        response_keys=(),
        body_fields=(),
        metadata=None,
        **extra,
    ) -> IntelligenceObservation | None:
        if len(result.observations) >= self.limits.observations:
            result.gap("observation_budget", "Observation window is full; remaining sources are not analysed.")
            return None
        try:
            url = safe_url(raw_url)
            raw = normalize_url(raw_url).url
            try:
                result.snapshot.check_url(raw)
                classification: Literal["in_scope", "excluded", "unknown"] = "in_scope"
            except ScopeViolation:
                classification = "excluded"
        except (ValueError, TypeError):
            result.gap("invalid_url", "A saved source URL is malformed or unsupported.", record_id)
            return None
        method = method.upper() if isinstance(method, str) and re.fullmatch("[A-Za-z]{1,16}", method) else "UNKNOWN"
        meta = metadata or {}
        try:
            query = parse_qsl(urlsplit(raw).query, keep_blank_values=True, max_num_fields=200)
        except ValueError:
            result.gap("parameter_budget", "A saved query exceeds the parameter limit.", record_id)
            query = []
        names = tuple(sorted({n for v in (*parameters, *(p[0] for p in query)) if (n := clean_name(v))}))[:60]
        if timestamp is not None:
            try:
                parsed_time = datetime.fromisoformat(timestamp.replace("Z", "+00:00"))
                if parsed_time.tzinfo is None:
                    raise ValueError("timestamp has no timezone")
                timestamp = parsed_time.isoformat()
            except (ValueError, TypeError, AttributeError):
                timestamp = None
                result.gap("invalid_timestamp", "Saved timestamp is invalid; sequence timing is unknown.", record_id)
        source = EvidenceSource(
            run_id=result.run_id,
            program_id=result.snapshot.program.program_id,
            scope_hash=result.snapshot.scope_hash,
            kind=source_kind,
            record_id=record_id,
            artifact_id=artifact_id,
            request_id=request_id,
            import_id=import_id,
            content_hash=content_hash,
            timestamp=timestamp,
            location=location,
        )
        oid = stable_id("observation", source.model_dump(), url, method, kind)
        observed_status = status if type(status) is int and 100 <= status <= 599 else None
        observation = IntelligenceObservation(
            observation_id=oid,
            endpoint_id=endpoint_identity(method, url),
            source=source,
            url=url,
            method=method,
            kind=kind,
            scope_classification=classification,
            status_code=observed_status,
            outcome=("observed" if observed_status else "failed") if kind == "http" else "reference_only",
            parameters=names,
            response_keys=response_keys,
            body_fields=tuple(sorted({n for v in body_fields if (n := clean_name(v))}))[:60],
            content_type=safe_text(meta.get("content-type", "").split(";")[0], 120, self.pii_patterns) or None,
            technologies=tuple(
                safe_text(f"{k}: {meta[k]}", 100, self.pii_patterns) for k in ("server", "x-powered-by") if k in meta
            ),
            **extra,
        )
        if all(o.observation_id != oid for o in result.observations):
            result.observations.append(observation)
        values = {n: {hashlib.sha256(v.encode()).hexdigest()} for n, v in query if clean_name(n) and _ID.fullmatch(n)}
        if values:
            result.identifiers[oid] = values
        parts = urlsplit(raw).path.split("/")
        for i, part in enumerate(parts[1:], 1):
            if re.fullmatch(r"\d+|[0-9a-fA-F]{8}-[0-9a-fA-F-]{27}", part):
                name = parts[i - 1].rstrip("s") + "_id"
                if clean_name(name):
                    result.identifiers.setdefault(oid, {})[name] = {hashlib.sha256(part.encode()).hexdigest()}
        for key, relation in [("location", "redirect"), ("referer", "navigation")]:
            if meta.get(key):
                try:
                    target = safe_url(urljoin(raw, meta[key]))
                    result.declarations.append((oid, target, relation, "GET"))
                except ValueError:
                    result.gap("invalid_reference", "A redirect/navigation reference is invalid.", record_id)
        return observation

    def _artifact(self, result, row, provenance, text, payload, media):
        from prometheus.target_skills import profile_target

        aid = row["artifact_id"]
        source_url = provenance["normalized_url"]
        recorded = profile_target(source_url, media, text).features
        context = tuple(
            label
            for feature, label in (("sql_context", "sql_related_text"), ("nosql_observation", "nosql_related_text"))
            if feature in recorded
        )
        shared = dict(
            artifact_id=aid,
            request_id=provenance["request_id"],
            content_hash=row["content_hash"],
            timestamp=provenance["retrieved_at"],
        )
        if "json" in media:
            keys, ids, locations, truncated = json_structure(payload)
            item = self._add(
                result,
                "artifact",
                aid,
                source_url,
                provenance["request_method"],
                kind="json_structure",
                context_features=context,
                response_keys=keys,
                location=provenance["provenance_id"],
                **shared,
            )
            if item:
                item = item.model_copy(update={"identifier_locations": locations, "response_shape_observed": True})
                result.observations[-1] = item
                if truncated:
                    result.gap(
                        "structure_budget", "JSON structure extraction is incomplete due to its depth/item limits.", aid
                    )
                result.identifiers[item.observation_id] = ids
                if provenance["request_id"]:
                    for i, observation in enumerate(result.observations):
                        if (
                            observation.source.kind == "request"
                            and observation.source.request_id == provenance["request_id"]
                        ):
                            result.observations[i] = observation.model_copy(
                                update={"response_keys": keys, "response_shape_observed": True}
                            )
        else:
            if context:
                self._add(
                    result,
                    "artifact",
                    aid,
                    source_url,
                    provenance["request_method"],
                    kind="html" if "html" in media else "javascript" if "javascript" in media else "endpoint_reference",
                    context_features=context,
                    location=f"{provenance['provenance_id']}:saved-context",
                    **shared,
                )
            try:
                extracted = extract_html(source_url, text) if "html" in media else extract_javascript(source_url, text)
            except (ValueError, RecursionError):
                result.gap("artifact_parse", "Saved source extraction failed.", aid)
                return
            endpoints = list(extracted.endpoints)
            # Only simple named template substitutions are supported. Expressions
            # are left unresolved rather than evaluated or turned into requests.
            for ep in endpoints[:200]:
                item = self._add(
                    result,
                    "artifact",
                    aid,
                    ep.url,
                    ep.method or "UNKNOWN",
                    kind="html" if "html" in media else "javascript",
                    context_features=ep.context_features,
                    parameters=ep.parameter_names,
                    location=f"{provenance['provenance_id']}:line:{ep.source_line}",
                    **shared,
                )
                if item and ep.discovery_method in {"form", "link"}:
                    try:
                        result.declarations.append(
                            (
                                item.observation_id,
                                safe_url(source_url),
                                "form_action" if ep.discovery_method == "form" else "navigation",
                                "GET",
                            )
                        )
                    except ValueError:
                        pass
            if len(endpoints) > 200:
                result.gap("extraction_budget", "Source declarations exceeded the per-artifact window.", aid)
            if "javascript" in media:
                for match in list(_TEMPLATE.finditer(text))[:100]:
                    tail = text[match.end() : match.end() + 500].split(";", 1)[0]
                    body_names = []
                    for body in _FORM_FIELDS.finditer(tail):
                        body_names.extend(re.findall(r"(?:^|,)\s*([A-Za-z_$][A-Za-z0-9_$]*)\s*:", body[1]))
                    method_match = re.search(r"\bmethod\s*:\s*[\'\"](GET|POST|PUT|PATCH|DELETE|HEAD)[\'\"]", tail, re.I)
                    method = (
                        method_match[1].upper()
                        if method_match
                        else "UNKNOWN"
                        if tail.lstrip().startswith(",")
                        else "GET"
                    )
                    names = _INTERPOLATION.findall(match[1])
                    route = _INTERPOLATION.sub(lambda m: "{" + m[1] + "}", match[1])
                    if "${" in route:
                        result.gap("unsupported_javascript", "Complex route expression remains unresolved.", aid)
                        continue
                    self._add(
                        result,
                        "artifact",
                        aid,
                        urljoin(source_url, route),
                        method,
                        kind="javascript",
                        parameters=names,
                        body_fields=body_names,
                        location=f"{provenance['provenance_id']}:byte:{len(text[: match.start()].encode('utf-8'))}",
                        **shared,
                    )

    def _browser(self, result, row, payload, request_ids):
        try:
            document = BrowserEvidence.model_validate(payload)
            if document.run_id != result.run_id or document.scope_hash != result.snapshot.scope_hash:
                raise ValueError("foreign browser evidence")
            for step in document.steps:
                if (
                    step.request_id not in request_ids
                    or step.previous_request_id
                    and step.previous_request_id not in request_ids
                    or step.unauthenticated
                    and step.identity_label not in {None, "unauthenticated"}
                    or any(
                        value and (safe_text(value, 64, self.pii_patterns) != value or _SECRET.search(value))
                        for value in (step.identity_label, step.role_label)
                    )
                ):
                    raise ValueError("invalid browser request reference")
            for index, step in enumerate(document.steps):
                original = next(
                    (o for o in result.observations if o.kind == "http" and o.source.request_id == step.request_id),
                    None,
                )
                if original is None:
                    result.gap(
                        "missing_evidence",
                        "Browser annotation has no admitted request observation.",
                        row["artifact_id"],
                    )
                    continue
                source = EvidenceSource(
                    run_id=result.run_id,
                    program_id=result.snapshot.program.program_id,
                    scope_hash=result.snapshot.scope_hash,
                    kind="browser",
                    record_id=f"{row['artifact_id']}:{index}",
                    artifact_id=row["artifact_id"],
                    request_id=step.request_id,
                    content_hash=row["content_hash"],
                    location=f"steps[{index}]",
                    timestamp=original.source.timestamp,
                )
                annotated = original.model_copy(
                    update=dict(
                        source=source,
                        observation_id=stable_id("observation", source.model_dump()),
                        identity_label="unauthenticated" if step.unauthenticated else step.identity_label,
                        authentication="explicit_unauthenticated" if step.unauthenticated else original.authentication,
                        role_label=step.role_label,
                        identity_source="operator_supplied",
                        action=step.action,
                        related_request_id=step.previous_request_id,
                        sequence_group=row["artifact_id"],
                        ordinal=index,
                    )
                )
                if len(result.observations) < self.limits.observations:
                    result.observations.append(annotated)
                else:
                    result.gap(
                        "observation_budget", "Browser observations exceed the remaining window.", row["artifact_id"]
                    )
        except ValueError:
            result.gap(
                "browser_provenance", "Browser metadata/schema/references failed validation.", row["artifact_id"]
            )

    def _har(self, result, row, payload, import_id, lookup):
        entries = (
            payload.get("log", {}).get("entries", [])
            if isinstance(payload, dict) and isinstance(payload.get("log"), dict)
            else []
        )
        if not isinstance(entries, list):
            result.gap("artifact_parse", "Saved HAR has no supported entry array.", row["artifact_id"])
            return
        for ordinal, entry in enumerate(entries[: self.limits.rows_per_source]):
            ledger = lookup.get((import_id, ordinal))
            if not ledger or not isinstance(entry, dict):
                continue
            req = entry.get("request", {})
            resp = entry.get("response", {})
            if not isinstance(req, dict) or not isinstance(resp, dict):
                result.gap("artifact_parse", "HAR request/response metadata is malformed.", ledger["entry_id"])
                continue
            try:
                if (
                    safe_url(req.get("url", "")) != safe_url(ledger["url"])
                    or not isinstance(req.get("method"), str)
                    or req["method"].upper() != ledger["method"]
                ):
                    raise ValueError("HAR does not match entry")
            except ValueError:
                result.gap("artifact_integrity", "HAR entry does not match its imported ledger.", ledger["entry_id"])
                continue
            auth = req.get("headers", [])
            present = (
                any(
                    isinstance(h, dict) and str(h.get("name", "")).lower() in {"authorization", "cookie", "x-api-key"}
                    for h in auth[:100]
                )
                if isinstance(auth, list)
                else False
            )
            metadata = headers(resp.get("headers", []))
            post = req.get("postData", {})
            fields = (
                [p.get("name") for p in post.get("params", [])[:60] if isinstance(p, dict)]
                if isinstance(post, dict) and isinstance(post.get("params", []), list)
                else []
            )
            item = self._add(
                result,
                "caido",
                ledger["entry_id"],
                ledger["url"],
                ledger["method"],
                kind="http",
                status=ledger["response_status"],
                artifact_id=row["artifact_id"],
                import_id=import_id,
                content_hash=row["content_hash"],
                location=f"log.entries[{ordinal}]",
                timestamp=entry.get("startedDateTime") if isinstance(entry.get("startedDateTime"), str) else None,
                sequence_group=import_id,
                ordinal=ordinal,
                body_fields=fields,
                metadata=metadata,
                authentication="credentials_present" if present else "unknown",
            )
            if item:
                result.observations[:] = [
                    o
                    for o in result.observations
                    if o.source.kind != "caido"
                    or o.source.record_id != ledger["entry_id"]
                    or o.observation_id == item.observation_id
                ]
                content = resp.get("content", {})
                if (
                    isinstance(content, dict)
                    and "json" in str(content.get("mimeType", ""))
                    and content.get("encoding") is None
                ):
                    body = content.get("text", "")
                    if isinstance(body, str) and len(body) <= self.limits.artifact_bytes:
                        parsed = self._json(body, {}, result, ledger["entry_id"])
                        keys, ids, locations, truncated = json_structure(parsed)
                        if truncated:
                            result.gap(
                                "structure_budget",
                                "HAR JSON structure extraction exceeded its limits.",
                                ledger["entry_id"],
                            )
                        updated = item.model_copy(
                            update={
                                "response_keys": keys,
                                "response_shape_observed": True,
                                "identifier_locations": locations,
                            }
                        )
                        result.observations[result.observations.index(item)] = updated
                        result.identifiers[item.observation_id] = ids

    def _authz_annotations(self, result, rows):
        for row in rows:
            record = self._json(row["record_json"], {}, result, row["evidence_id"])
            if not isinstance(record, dict) or record.get("capture_method") != "authz_differential_matrix_v1":
                continue
            if (
                record.get("run_id") != result.run_id
                or record.get("scope_hash") != result.snapshot.scope_hash
                or record.get("request_id") != row["request_id"]
            ):
                result.gap(
                    "foreign_reference", "Auth context evidence has inconsistent provenance.", row["evidence_id"]
                )
                continue
            match = re.fullmatch(
                r"AuthZ diff (?:baseline|comparison) \(([A-Za-z][A-Za-z0-9_.-]{0,63}), HTTP [1-5][0-9]{2}\)",
                record.get("source_reference", ""),
            )
            if not match:
                continue
            for i, observation in enumerate(result.observations):
                if observation.source.kind == "request" and observation.source.request_id == row["request_id"]:
                    label = match[1]
                    result.observations[i] = observation.model_copy(
                        update=dict(
                            identity_label=label,
                            source=observation.source.model_copy(update={"evidence_id": row["evidence_id"]}),
                            identity_source="authz_ledger",
                            authentication="explicit_unauthenticated"
                            if label == "unauthenticated"
                            else "credentials_present",
                        )
                    )
