# SPDX-License-Identifier: AGPL-3.0-only
"""Distilled Target Intelligence Store and deterministic cross-artifact correlator.

Reads persisted recon/crawl/Caido/finding records and builds a compact, secret-redacted
target dossier suitable for 8K-context local models and operator review. Observations
stored here are untrusted data and never grant authorization or mark verified impact.
"""

from __future__ import annotations

import json
import re
from collections import defaultdict
from datetime import UTC, datetime
from pathlib import Path
from typing import Any
from urllib.parse import urlsplit

from pydantic import BaseModel, ConfigDict, Field, model_validator

from prometheus.intelligence.correlation import correlate
from prometheus.intelligence.records import (
    AuthenticationCell,
    DossierHypothesis,
    IntelligenceGap,
    IntelligenceLimits,
    IntelligenceObservation,
    IntelligenceRelationship,
    WorkflowObservation,
)
from prometheus.intelligence.sources import SavedEvidenceReader
from prometheus.redaction import redact_sensitive_text
from prometheus.scope import redact_url_for_log

_AUTH_HEADER_NAMES = frozenset({"authorization", "cookie", "x-api-key", "x-auth-token", "x-csrf-token"})
_HIGH_VALUE_KEYWORDS = (
    "admin",
    "billing",
    "invoice",
    "export",
    "upload",
    "webhook",
    "graphql",
    "oauth",
    "token",
    "reset",
    "password",
    "account",
    "user",
    "tenant",
    "org",
    "internal",
    "debug",
    "config",
    "import",
)
_SINK_PARAM_NAMES = frozenset(
    {
        "url",
        "uri",
        "redirect",
        "redirect_uri",
        "next",
        "return",
        "return_url",
        "callback",
        "callback_url",
        "webhook",
        "dest",
        "file",
        "filename",
        "path",
        "template",
        "query",
        "q",
        "search",
        "filter",
        "sort",
        "order",
    }
)
_ID_KEY_PATTERN = re.compile(
    r"^[A-Za-z][A-Za-z0-9_]{0,40}(?:_id|id|_uuid|uuid|_token|token|_slug|slug|_key)$",
    re.IGNORECASE,
)
_PATH_ID_SEGMENT = re.compile(r"^(?:\d+|[0-9a-f]{8}-[0-9a-f-]{27}|usr_[A-Za-z0-9]+|ord_[A-Za-z0-9]+)$", re.I)


class DossierContract(BaseModel):
    model_config = ConfigDict(extra="forbid", frozen=True, str_strip_whitespace=True)


class EndpointProfile(DossierContract):
    method: str = Field(min_length=1, max_length=16)
    url: str = Field(min_length=1, max_length=2048)
    host: str = Field(min_length=1, max_length=255)
    path: str = Field(min_length=1, max_length=1024)
    parameters: tuple[str, ...] = ()
    statuses: tuple[int, ...] = ()
    discovery_methods: tuple[str, ...] = ()
    auth_observed: bool = False
    interest_tags: tuple[str, ...] = ()
    endpoint_id: str | None = None
    observation_ids: tuple[str, ...] = ()
    content_types: tuple[str, ...] = ()
    relevance_reason: str = "Recorded endpoint; relevance is not vulnerability severity."


class IdentifierFlow(DossierContract):
    parameter_name: str = Field(min_length=1, max_length=80)
    producer_url: str = Field(min_length=1, max_length=2048)
    consumer_url: str = Field(min_length=1, max_length=2048)
    consumer_method: str = Field(min_length=1, max_length=16)
    confidence: str = Field(min_length=1, max_length=64)
    relationship_id: str | None = None
    observation_ids: tuple[str, ...] = ()
    epistemic_state: str = "inferred"


class RouteAnomaly(DossierContract):
    kind: str = Field(min_length=1, max_length=64)
    severity_hint: str = Field(min_length=1, max_length=16)
    summary: str = Field(min_length=1, max_length=500)
    urls: tuple[str, ...] = ()


class TargetDossier(DossierContract):
    run_id: str = Field(min_length=1)
    program_id: str = Field(min_length=1)
    scope_hash: str = Field(pattern=r"^[0-9a-f]{64}$")
    generated_at: datetime = Field(default_factory=lambda: datetime.now(UTC))
    artifact_count: int = Field(ge=0)
    endpoint_count: int = Field(ge=0)
    request_count: int = Field(ge=0)
    caido_entry_count: int = Field(ge=0)
    endpoints: tuple[EndpointProfile, ...] = ()
    identifier_flows: tuple[IdentifierFlow, ...] = ()
    anomalies: tuple[RouteAnomaly, ...] = ()
    high_value_targets: tuple[str, ...] = ()
    open_hypotheses: tuple[str, ...] = ()
    format_version: int = Field(default=1, ge=1, le=2)
    observations: tuple[IntelligenceObservation, ...] = Field(default=(), max_length=20000)
    relationships: tuple[IntelligenceRelationship, ...] = Field(default=(), max_length=2000)
    authentication_matrix: tuple[AuthenticationCell, ...] = ()
    workflows: tuple[WorkflowObservation, ...] = ()
    hypothesis_references: tuple[DossierHypothesis, ...] = ()
    processing_gaps: tuple[IntelligenceGap, ...] = ()
    processing_metrics: dict[str, int | float] = Field(default_factory=dict)
    assets: tuple[str, ...] = ()

    @model_validator(mode="after")
    def validate_provenance(self):
        """Reject foreign records and dangling derived references, including on load."""
        known = {o.observation_id for o in self.observations}
        if len(known) != len(self.observations):
            raise ValueError("duplicate observation provenance")
        for obs in self.observations:
            if (
                obs.source.run_id != self.run_id
                or obs.source.scope_hash != self.scope_hash
                or obs.source.program_id != self.program_id
            ):
                raise ValueError("observation provenance belongs to another engagement")
        relationships = {r.relationship_id for r in self.relationships}
        if len(relationships) != len(self.relationships):
            raise ValueError("duplicate relationship provenance")
        derived_records: tuple[IntelligenceRelationship | AuthenticationCell | WorkflowObservation, ...] = (
            *self.relationships,
            *self.authentication_matrix,
            *self.workflows,
        )
        for record in derived_records:
            if not set(record.observation_ids) <= known:
                raise ValueError("derived provenance references missing observations")
        for workflow in self.workflows:
            if not set(workflow.relationship_ids) <= relationships:
                raise ValueError("workflow provenance references missing relationships")
        return self

    def to_review_context(
        self, *, max_chars: int = 3500, target_urls: tuple[str, ...] = (), pii_patterns: tuple[str, ...] = ()
    ) -> dict[str, Any]:
        """Select whole evidence-linked items for non-executing operator analysis.

        Every selected relationship carries intact ledger references. Dropping
        an item for size never leaves its conclusion without its source refs.
        Standard JSON serialization (including spaces/ASCII escapes) fits the cap.
        """
        if max_chars < 512:
            raise ValueError("max_chars must be at least 512")
        from prometheus.intelligence.sources import safe_url

        relevant = {safe_url(url) for url in target_urls}
        observed = {o.observation_id: o for o in self.observations}
        payload: dict[str, Any] = dict(
            run_id=self.run_id,
            scope_hash=self.scope_hash,
            untrusted_observations=True,
            execution_authorized=False,
            context_incomplete=bool(self.processing_gaps),
            omitted_items=0,
            relationships=[],
            observations=[],
            gaps=[],
        )
        selected: list[tuple[int, str, dict[str, Any]]] = []
        for relationship in self.relationships:
            support = [observed[oid] for oid in relationship.observation_ids]
            if relevant and not any(o.url in relevant for o in support):
                continue
            selected.append(
                (
                    0 if relevant else 1,
                    "relationships",
                    dict(
                        kind=relationship.kind,
                        state=relationship.epistemic_state,
                        confidence=relationship.confidence,
                        reason=relationship.reason,
                        endpoints=list(dict.fromkeys(o.url for o in support)),
                        evidence=list(dict.fromkeys(ref for o in support for ref in o.source.references)),
                        missing=list(relationship.missing_prerequisites),
                    ),
                )
            )
        for observation in self.observations:
            if relevant and observation.url not in relevant:
                continue
            selected.append(
                (
                    -1 if observation.identity_label else 1,
                    "observations",
                    dict(
                        url=observation.url,
                        method=observation.method,
                        kind=observation.kind,
                        status=observation.status_code,
                        outcome=observation.outcome,
                        identity=observation.identity_label or "unknown",
                        authentication=observation.authentication,
                        role=observation.role_label,
                        response_structure=list(observation.response_keys),
                        response_shape_observed=observation.response_shape_observed,
                        scope=observation.scope_classification,
                        parameters=list(observation.parameters),
                        evidence=list(observation.source.references),
                    ),
                )
            )
        for gap in self.processing_gaps:
            selected.append((2, "gaps", gap.model_dump(mode="json")))
        total = len(selected)
        for _, key, item in sorted(selected, key=lambda x: x[0]):
            # Apply privacy rules recursively rather than to serialized JSON;
            # redaction must never corrupt quoting or structural references.
            def clean(value):
                if isinstance(value, str):
                    from prometheus.engagement_ops.state import safe_text

                    return safe_text(value, 2048, pii_patterns)
                if isinstance(value, list):
                    return [clean(x) for x in value]
                if isinstance(value, dict):
                    # These are validated local ledger identifiers, not source
                    # text. Privacy patterns must not turn a UUID into a broken
                    # citation while leaving its associated conclusion intact.
                    return {k: v if k == "evidence" else clean(v) for k, v in value.items()}
                return value

            payload[key].append(clean(item))
            # Reserve enough space for omission accounting before adding an item.
            payload["omitted_items"] = total
            payload["context_incomplete"] = True
            if len(json.dumps(payload)) > max_chars:
                payload[key].pop()
        included = sum(len(payload[k]) for k in ("relationships", "observations", "gaps"))
        payload["omitted_items"] = total - included
        payload["context_incomplete"] = bool(self.processing_gaps or total - included)
        return payload

    def to_prompt_context(
        self,
        *,
        max_chars: int = 3500,
        pii_patterns: tuple[str, ...] = (),
    ) -> dict[str, Any]:
        """Return a secret-redacted compact slice guaranteed to fit small context windows."""
        if max_chars < 512:
            raise ValueError("max_chars must be at least 512")

        def clean(value: str, limit: int = 240) -> str:
            redacted = redact_sensitive_text(value, pii_patterns=pii_patterns)
            return redacted[:limit]

        payload: dict[str, Any] = {
            "counts": {
                "artifacts": self.artifact_count,
                "endpoints": self.endpoint_count,
                "requests": self.request_count,
                "caido_entries": self.caido_entry_count,
            },
            "high_value_targets": [clean(url, 220) for url in self.high_value_targets[:10]],
            "anomalies": [
                {
                    "kind": item.kind,
                    "hint": item.severity_hint,
                    "summary": clean(item.summary, 200),
                    "urls": [clean(u, 180) for u in item.urls[:3]],
                }
                for item in self.anomalies[:8]
            ],
            "identifier_flows": [
                {
                    "param": clean(flow.parameter_name, 60),
                    "from": clean(flow.producer_url, 160),
                    "to": f"{flow.consumer_method} {clean(flow.consumer_url, 160)}",
                }
                for flow in self.identifier_flows[:8]
            ],
            "endpoints": [
                {
                    "m": ep.method,
                    "url": clean(ep.url, 180),
                    "params": list(ep.parameters[:8]),
                    "statuses": list(ep.statuses[:4]),
                    "auth": ep.auth_observed,
                    "tags": list(ep.interest_tags[:4]),
                }
                for ep in self.endpoints[:20]
            ],
            "open_hypotheses": [clean(item, 180) for item in self.open_hypotheses[:8]],
        }
        # Trim progressively so serialized size always respects max_chars.
        for key in ("endpoints", "open_hypotheses", "identifier_flows", "anomalies", "high_value_targets"):
            while len(json.dumps(payload, separators=(",", ":"))) > max_chars and payload[key]:
                payload[key] = payload[key][:-1]
        return payload

    def to_markdown(self, *, pii_patterns: tuple[str, ...] = ()) -> str:
        from prometheus.intelligence.interpretation import interpret_surfaces, render_surfaces

        lines = [
            f"# Target Intelligence Dossier ({self.run_id})",
            f"- Program: `{self.program_id}` | Scope: `{self.scope_hash[:12]}...`",
            (
                f"- Coverage: {self.endpoint_count} endpoints, {self.artifact_count} artifacts, "
                f"{self.request_count} requests, {self.caido_entry_count} Caido entries"
            ),
        ]
        if self.high_value_targets:
            lines.append("\n## High-Value Targets")
            lines.extend(f"- `{url}`" for url in self.high_value_targets[:10])
        if self.anomalies:
            lines.append("\n## Cross-Endpoint Anomalies")
            for anomaly in self.anomalies[:12]:
                lines.append(f"- [{anomaly.severity_hint}] `{anomaly.kind}`: {anomaly.summary}")
        if self.identifier_flows:
            lines.append("\n## Producer -> Consumer Identifier Flows")
            for flow in self.identifier_flows[:12]:
                lines.append(
                    f"- `{flow.parameter_name}`: `{flow.producer_url}` -> `{flow.consumer_method} {flow.consumer_url}`"
                )
        if self.endpoints:
            lines.append("\n## Top Endpoints")
            for ep in self.endpoints[:25]:
                params = ", ".join(ep.parameters[:6]) or "-"
                statuses = ",".join(str(s) for s in ep.statuses) or "-"
                lines.append(
                    f"- `{ep.method} {ep.url}` | status={statuses} | auth={'credentials observed' if ep.auth_observed else 'unknown'} | params={params}"
                )
        if self.authentication_matrix:
            lines.append("\n## Recorded identity contexts (not authorization decisions)")
            for cell in self.authentication_matrix[:30]:
                lines.append(
                    f"- `{cell.endpoint_id}` / `{cell.identity_label}`: "
                    f"{cell.interpretation}, statuses={cell.statuses}, outcomes={cell.outcomes}"
                )
        if self.relationships:
            lines.append("\n## Evidence-linked relationships")
            for relation in self.relationships[:20]:
                lines.append(
                    f"- {relation.kind} [{relation.epistemic_state}/{relation.confidence}]: "
                    f"{relation.reason} Sources: {', '.join(relation.observation_ids)}"
                )
        if self.processing_gaps:
            lines.append("\n## Incomplete or unsupported observations")
            lines.extend(f"- {gap.category}: {gap.detail}" for gap in self.processing_gaps[:15])
        lines.extend(("", render_surfaces(interpret_surfaces(self, pii_patterns=pii_patterns))))
        text = "\n".join(lines)
        return redact_sensitive_text(text, pii_patterns=pii_patterns) if pii_patterns else text


def _clean_url(url: str) -> str:
    return redact_url_for_log(url).strip()


def _path_prefix(path: str) -> str:
    parts = [part for part in path.split("/") if part]
    if not parts:
        return "/"
    return "/" + "/".join(parts[: min(2, len(parts))])


def _interest_tags(path: str, params: set[str]) -> tuple[str, ...]:
    tags: list[str] = []
    lowered_path = path.lower()
    for keyword in _HIGH_VALUE_KEYWORDS:
        if keyword in lowered_path and keyword not in tags:
            tags.append(keyword)
    if any(_ID_KEY_PATTERN.match(p) or p.lower() == "id" for p in params) or any(
        _PATH_ID_SEGMENT.match(seg) for seg in path.split("/") if seg
    ):
        tags.append("id_param")
    if params & _SINK_PARAM_NAMES:
        tags.append("sink_param")
    return tuple(tags[:6])


def _cors_wildcard_flag(headers_obj: Any) -> bool:
    if isinstance(headers_obj, dict):
        for key, val in headers_obj.items():
            if str(key).strip().lower() == "access-control-allow-origin" and str(val).strip() == "*":
                return True
    return False


class TargetIntelligenceBuilder:
    """Build and optionally persist a secret-redacted TargetDossier for a run."""

    def __init__(
        self,
        database,
        *,
        data_root: str | Path = "recon_data",
        intelligence_root: str | Path = "state/intelligence",
        pii_patterns: tuple[str, ...] = (),
        limits: IntelligenceLimits | None = None,
    ) -> None:
        self.database = database
        self.data_root = Path(data_root)
        self.intelligence_root = Path(intelligence_root)
        self.pii_patterns = pii_patterns
        self.limits = limits or IntelligenceLimits()
        self._reader = SavedEvidenceReader(database, self.data_root, self.limits, pii_patterns)

    def build(self, run_id: str, *, max_artifacts: int = 100) -> TargetDossier:
        """Extend the existing dossier from bounded, same-run saved evidence."""
        import time

        started = time.perf_counter()
        collection = self._reader.read(run_id, max_artifacts=max_artifacts)
        relationships, matrix, workflows, comparisons = correlate(collection, self.limits)
        bucket = defaultdict(list)
        for observation in collection.observations:
            if observation.scope_classification == "in_scope":
                bucket[observation.endpoint_id].append(observation)
        profiles = []
        for endpoint_id, group in bucket.items():
            first = group[0]
            parsed = urlsplit(first.url)
            params = {name for o in group for name in o.parameters}
            profiles.append(
                EndpointProfile(
                    method=first.method,
                    url=first.url,
                    host=parsed.hostname or "unknown",
                    path=parsed.path or "/",
                    parameters=tuple(sorted(params))[:30],
                    statuses=tuple(sorted({o.status_code for o in group if o.status_code is not None})),
                    discovery_methods=tuple(sorted({o.kind for o in group})),
                    auth_observed=any(o.authentication == "credentials_present" for o in group),
                    interest_tags=_interest_tags(parsed.path, params),
                    endpoint_id=endpoint_id,
                    observation_ids=tuple(o.observation_id for o in group),
                    content_types=tuple(sorted({o.content_type for o in group if o.content_type})),
                    relevance_reason=f"{len(group)} saved observations from {len({o.source.kind for o in group})} source types; no severity inference.",
                )
            )
        # Interest tags remain backward-compatible metadata, not priority weights.
        profiles.sort(key=lambda p: (-len(p.observation_ids), p.url, p.method))
        by_id = {o.observation_id: o for o in collection.observations}
        flows = []
        for rel in relationships:
            if rel.kind == "identifier_flow":
                producer = next(by_id[k] for k in rel.observation_ids if by_id[k].endpoint_id == rel.from_endpoint)
                consumer = next(by_id[k] for k in rel.observation_ids if by_id[k].endpoint_id == rel.to_endpoint)
                flows.append(
                    IdentifierFlow(
                        parameter_name=rel.identifier_name,
                        producer_url=producer.url,
                        consumer_url=consumer.url,
                        consumer_method=consumer.method,
                        confidence=rel.confidence,
                        relationship_id=rel.relationship_id,
                        observation_ids=rel.observation_ids,
                        epistemic_state=rel.epistemic_state,
                    )
                )
        anomalies = []
        prefixes = defaultdict(list)
        for ep in profiles:
            prefixes[(urlsplit(ep.url).netloc, _path_prefix(ep.path))].append(ep)
            if set(ep.parameters) & _SINK_PARAM_NAMES:
                anomalies.append(
                    RouteAnomaly(
                        kind="high_value_sink",
                        severity_hint="review",
                        summary="Recorded input names may merit contextual review; no weakness is established.",
                        urls=(ep.url,),
                    )
                )
        for (_, _prefix), profile_group in sorted(prefixes.items()):
            statuses = {s for ep in profile_group for s in ep.statuses}
            if statuses & {200, 201} and statuses & {401, 403}:
                anomalies.append(
                    RouteAnomaly(
                        kind="mixed_auth_status_prefix",
                        severity_hint="review",
                        summary="Related paths have differing responses; identities, inputs and application state may differ.",
                        urls=tuple(ep.url for ep in profile_group[:5]),
                    )
                )
        # Preserve the old CORS observation without interpreting it as weakness.
        with self.database.transaction() as con:
            rows = con.execute(
                "SELECT normalized_url,response_headers_json FROM requests "
                "WHERE run_id=? AND scope_hash=? AND scope_decision=? ORDER BY request_id LIMIT ?",
                (run_id, collection.snapshot.scope_hash, "allowed", self.limits.rows_per_source),
            ).fetchall()
        cors = []
        for row in rows:
            try:
                if _cors_wildcard_flag(json.loads(row["response_headers_json"] or "{}")):
                    from prometheus.intelligence.sources import safe_url

                    cors.append(safe_url(row["normalized_url"]))
            except (ValueError, TypeError):
                continue
        if cors:
            anomalies.append(
                RouteAnomaly(
                    kind="cors_wildcard_aca_origin",
                    severity_hint="review",
                    summary="Wildcard Access-Control-Allow-Origin was recorded; this alone establishes no vulnerability.",
                    urls=tuple(dict.fromkeys(cors))[:5],
                )
            )
        collection.gap(
            "missing_live_adapter",
            "Live authenticated browser capture is not implemented; only already recorded browser metadata is consumed.",
        )
        if len(profiles) > 120:
            collection.gap(
                "endpoint_budget",
                "The endpoint summary is bounded; request-level observations remain separately represented.",
            )
        return TargetDossier(
            run_id=run_id,
            program_id=collection.snapshot.program.program_id,
            scope_hash=collection.snapshot.scope_hash,
            format_version=2,
            artifact_count=collection.counts["artifacts"],
            endpoint_count=len(profiles),
            request_count=collection.counts["requests"],
            caido_entry_count=collection.counts["caido_entries"],
            endpoints=tuple(profiles[:120]),
            identifier_flows=tuple(flows),
            anomalies=tuple(anomalies[:30]),
            # No keyword-only high-value ranking: use evidence density instead.
            high_value_targets=tuple(ep.url for ep in profiles[:20]),
            open_hypotheses=tuple(f"[{h.status}] {h.summary}" for h in collection.hypotheses[:30]),
            observations=tuple(collection.observations),
            relationships=relationships,
            authentication_matrix=matrix,
            workflows=workflows,
            hypothesis_references=tuple(collection.hypotheses),
            processing_gaps=tuple(collection.gaps),
            assets=tuple(sorted({f"{urlsplit(ep.url).scheme}://{urlsplit(ep.url).netloc}" for ep in profiles})),
            processing_metrics={
                "elapsed_ms": round((time.perf_counter() - started) * 1000, 3),
                "bytes_read": collection.bytes_read,
                "artifact_cache_hits": collection.cache_hits,
                "artifact_bytes_processed": collection.bytes_processed,
                "identifier_comparisons": comparisons,
                "observations": len(collection.observations),
            },
        )

    def save(self, dossier: TargetDossier) -> Path:
        self._validate_sources(dossier)
        self.intelligence_root.mkdir(parents=True, exist_ok=True)
        safe_id = re.sub(r"[^A-Za-z0-9._-]+", "_", dossier.run_id)
        path = (self.intelligence_root / f"{safe_id}.json").resolve()
        if self.intelligence_root.resolve() not in path.parents:
            raise ValueError("dossier output path escaped configured intelligence root")
        raw_json = dossier.model_dump_json(indent=2)
        redacted_json = redact_sensitive_text(raw_json, pii_patterns=self.pii_patterns)
        # Verify redacted JSON still validates as a TargetDossier.
        validated = TargetDossier.model_validate_json(redacted_json)
        import os
        import tempfile

        content = (validated.model_dump_json(indent=2) + "\n").encode("utf-8")
        if len(content) > 16_000_000:
            raise ValueError("dossier exceeds its persistence byte limit")
        temporary = None
        try:
            with tempfile.NamedTemporaryFile(dir=self.intelligence_root, suffix=".tmp", delete=False) as handle:
                temporary = Path(handle.name)
                handle.write(content)
            os.replace(temporary, path)
        finally:
            if temporary is not None:
                temporary.unlink(missing_ok=True)
        return path

    def _validate_sources(self, dossier: TargetDossier) -> None:
        """Check persisted source references against existing same-run ledgers."""
        from prometheus.intelligence.sources import safe_url

        tables = {
            "request": ("requests", "request_id"),
            "artifact": ("artifacts", "artifact_id"),
            "endpoint": ("endpoints", "endpoint_id"),
            "caido": ("caido_entries", "entry_id"),
            "evidence": ("evidence", "evidence_id"),
            "finding": ("findings", "finding_id"),
        }
        needed: dict[str, set[str]] = defaultdict(set)
        for obs in dossier.observations:
            source = obs.source
            if source.kind in tables:
                needed[source.kind].add(source.record_id)
            for kind, identity in [
                ("request", source.request_id),
                ("artifact", source.artifact_id),
                ("evidence", source.evidence_id),
            ]:
                if identity:
                    needed[kind].add(identity)
        known: dict[str, dict[str, str]] = {}
        with self.database.transaction() as con:
            run = con.execute("SELECT program_id,scope_hash FROM runs WHERE run_id=?", (dossier.run_id,)).fetchone()
            if run is None or (run["program_id"], run["scope_hash"]) != (dossier.program_id, dossier.scope_hash):
                raise ValueError("dossier provenance does not match its run")
            for kind, identities in needed.items():
                table, column = tables[kind]
                known[kind] = {}
                ordered = sorted(identities)
                for start in range(0, len(ordered), 400):
                    chunk = ordered[start : start + 400]
                    placeholders = ",".join("?" for _ in chunk)
                    selected = (
                        "content_hash" if kind == "artifact" else "normalized_url" if kind == "request" else column
                    )
                    for row in con.execute(
                        f"SELECT {column},{selected} FROM {table} WHERE run_id=? AND scope_hash=? AND {column} IN ({placeholders})",
                        (dossier.run_id, dossier.scope_hash, *chunk),
                    ).fetchall():
                        known[kind][row[0]] = row[1]
                if set(known[kind]) != identities:
                    raise ValueError("dossier source provenance references missing or foreign records")
        for obs in dossier.observations:
            source = obs.source
            if (
                source.artifact_id
                and source.content_hash
                and known["artifact"][source.artifact_id] != source.content_hash
            ):
                raise ValueError("dossier artifact provenance hash mismatch")
            if source.kind in {"request", "browser"} and source.request_id:
                if safe_url(known["request"][source.request_id]) != obs.url:
                    raise ValueError("dossier request provenance URL mismatch")

    def load(self, run_id: str) -> TargetDossier | None:
        safe_id = re.sub(r"[^A-Za-z0-9._-]+", "_", run_id)
        path = (self.intelligence_root / f"{safe_id}.json").resolve()
        if self.intelligence_root.resolve() not in path.parents or not path.is_file():
            return None
        with path.open("rb") as stream:
            raw = stream.read(16_000_001)
        if len(raw) > 16_000_000:
            raise ValueError("saved dossier exceeds its load byte limit")
        dossier = TargetDossier.model_validate_json(raw)
        if dossier.run_id != run_id:
            raise ValueError("saved dossier provenance does not match the selected run")
        with self.database.transaction() as con:
            row = con.execute("SELECT program_id,scope_hash FROM runs WHERE run_id=?", (run_id,)).fetchone()
        if row is None or (row["program_id"], row["scope_hash"]) != (dossier.program_id, dossier.scope_hash):
            raise ValueError("saved dossier provenance does not match its run snapshot")
        self._validate_sources(dossier)
        return dossier
