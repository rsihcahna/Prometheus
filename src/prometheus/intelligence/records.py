# SPDX-License-Identifier: AGPL-3.0-only
"""Non-authoritative, provenance-linked records distilled from saved evidence.

These contracts describe recorded traffic and declarations. They contain no
credentials, executable arguments, permission grants or vulnerability verdicts.
"""

from __future__ import annotations

import hashlib
import json
from typing import Literal

from pydantic import BaseModel, ConfigDict, Field


class IntelligenceRecord(BaseModel):
    model_config = ConfigDict(extra="forbid", frozen=True, str_strip_whitespace=True)


def stable_id(kind: str, *parts: object) -> str:
    """Derive repeatable identities without depending on extraction timestamps."""
    raw = json.dumps(parts, sort_keys=True, ensure_ascii=True, separators=(",", ":"))
    return kind + "_" + hashlib.sha256(raw.encode()).hexdigest()[:32]


class IntelligenceLimits(IntelligenceRecord):
    rows_per_source: int = Field(default=2000, ge=1, le=20000)
    observations: int = Field(default=4000, ge=1, le=20000)
    relationships: int = Field(default=300, ge=1, le=2000)
    identifier_comparisons: int = Field(default=10000, ge=1, le=100000)
    artifact_bytes: int = Field(default=262144, ge=256, le=2000000)
    total_artifact_bytes: int = Field(default=8000000, ge=256, le=32000000)
    processing_seconds: float = Field(default=10, gt=0, le=120)
    cache_bytes: int = Field(default=4000000, ge=0, le=16000000)


class EvidenceSource(IntelligenceRecord):
    run_id: str = Field(min_length=1, max_length=200)
    program_id: str = Field(min_length=1, max_length=200)
    scope_hash: str = Field(pattern=r"^[0-9a-f]{64}$")
    kind: Literal["request", "artifact", "endpoint", "caido", "browser", "evidence", "finding"]
    record_id: str = Field(min_length=1, max_length=200)
    request_id: str | None = Field(default=None, max_length=200)
    artifact_id: str | None = Field(default=None, max_length=200)
    import_id: str | None = Field(default=None, max_length=200)
    evidence_id: str | None = Field(default=None, max_length=200)
    content_hash: str | None = Field(default=None, pattern=r"^[0-9a-f]{64}$")
    timestamp: str | None = Field(default=None, max_length=80)
    location: str | None = Field(default=None, max_length=160)

    @property
    def references(self) -> tuple[str, ...]:
        refs = [f"{self.kind}:{self.record_id}"]
        if self.request_id:
            refs.append(f"request:{self.request_id}")
        if self.artifact_id:
            refs.append(f"artifact:{self.artifact_id}")
        if self.import_id:
            refs.append(f"caido-import:{self.import_id}")
        if self.evidence_id:
            refs.append(f"evidence:{self.evidence_id}")
        return tuple(dict.fromkeys(refs))


class IntelligenceObservation(IntelligenceRecord):
    observation_id: str
    endpoint_id: str
    source: EvidenceSource
    url: str = Field(max_length=2048)
    method: str = Field(max_length=16)
    kind: Literal["http", "endpoint_reference", "json_structure", "javascript", "html", "browser"]
    scope_classification: Literal["in_scope", "excluded", "unknown"]
    status_code: int | None = Field(default=None, ge=100, le=599)
    outcome: Literal["observed", "failed", "inconclusive", "reference_only"] = "reference_only"
    authentication: Literal["unknown", "credentials_present", "explicit_unauthenticated"] = "unknown"
    identity_label: str | None = Field(default=None, pattern=r"^[A-Za-z][A-Za-z0-9_.-]{0,63}$")
    role_label: str | None = Field(default=None, pattern=r"^[A-Za-z][A-Za-z0-9_.-]{0,63}$")
    identity_source: Literal["not_recorded", "operator_supplied", "authz_ledger"] = "not_recorded"
    parameters: tuple[str, ...] = Field(default=(), max_length=60)
    body_fields: tuple[str, ...] = Field(default=(), max_length=60)
    response_keys: tuple[str, ...] = Field(default=(), max_length=80)
    response_shape_observed: bool = False
    identifier_locations: tuple[str, ...] = Field(default=(), max_length=80)
    content_type: str | None = Field(default=None, max_length=120)
    technologies: tuple[str, ...] = Field(default=(), max_length=6)
    sequence_group: str | None = Field(default=None, max_length=200)
    ordinal: int | None = Field(default=None, ge=0)
    action: Literal["navigation", "form_submission", "api_request", "observation"] = "observation"
    related_request_id: str | None = Field(default=None, max_length=200)
    context_features: tuple[
        Literal["credential_form", "upload_form", "sql_related_text", "nosql_related_text"], ...
    ] = Field(default=(), max_length=4)


class IntelligenceRelationship(IntelligenceRecord):
    relationship_id: str
    kind: Literal[
        "identifier_flow",
        "javascript_endpoint",
        "navigation",
        "form_action",
        "redirect",
        "recorded_sequence",
        "response_variation",
    ]
    from_endpoint: str
    to_endpoint: str
    observation_ids: tuple[str, ...] = Field(min_length=1, max_length=20)
    epistemic_state: Literal["observed", "inferred", "unresolved", "contradicted"]
    confidence: Literal["low", "medium", "high"]
    correlation_method: str = Field(max_length=120)
    reason: str = Field(max_length=500)
    identifier_name: str | None = Field(default=None, max_length=80)
    missing_prerequisites: tuple[str, ...] = Field(default=(), max_length=8)


class AuthenticationCell(IntelligenceRecord):
    endpoint_id: str
    identity_label: str = Field(max_length=100)
    role_label: str | None = None
    observation_ids: tuple[str, ...] = ()
    statuses: tuple[int, ...] = ()
    outcomes: tuple[str, ...] = ()
    response_structures: tuple[tuple[str, ...], ...] = ()
    interpretation: Literal["observed_responses", "not_observed"]


class WorkflowObservation(IntelligenceRecord):
    workflow_id: str
    observation_ids: tuple[str, ...] = Field(max_length=60)
    relationship_ids: tuple[str, ...] = Field(max_length=60)
    epistemic_state: Literal["observed", "inferred", "unresolved"] = "unresolved"
    missing_prerequisites: tuple[str, ...] = ("Business-state transitions were not observed.",)


class IntelligenceGap(IntelligenceRecord):
    category: str = Field(max_length=80)
    detail: str = Field(max_length=300)
    source_refs: tuple[str, ...] = Field(default=(), max_length=8)


class DossierHypothesis(IntelligenceRecord):
    finding_id: str
    status: str
    evidence_ids: tuple[str, ...] = ()
    skill_id: str | None = None
    skill_version: str | None = None
    summary: str = Field(default="", max_length=200)
    missing_prerequisites: tuple[str, ...] = ()
    # Original claims, contradictions and investigation history remain canonical
    # in findings/evidence; this is a reference, never a second findings ledger.
    interpretation: Literal["unverified_reference"] = "unverified_reference"


class BrowserStep(IntelligenceRecord):
    """Operator annotation bound to an already recorded request, never replay."""

    request_id: str = Field(min_length=1, max_length=200)
    identity_label: str | None = Field(default=None, pattern=r"^[A-Za-z][A-Za-z0-9_.-]{0,63}$")
    role_label: str | None = Field(default=None, pattern=r"^[A-Za-z][A-Za-z0-9_.-]{0,63}$")
    unauthenticated: bool = False
    action: Literal["navigation", "form_submission", "api_request", "observation"] = "observation"
    previous_request_id: str | None = Field(default=None, max_length=200)


class BrowserEvidence(IntelligenceRecord):
    format: Literal["prometheus.browser-observations.v1"]
    run_id: str
    scope_hash: str = Field(pattern=r"^[0-9a-f]{64}$")
    steps: tuple[BrowserStep, ...] = Field(max_length=200)
