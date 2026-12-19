# SPDX-License-Identifier: AGPL-3.0-only
"""Strict finding contracts and evidence-linked persistence."""

from __future__ import annotations

import json
import sqlite3
import uuid
from collections.abc import Mapping
from contextlib import nullcontext
from datetime import UTC, datetime
from typing import Literal
from urllib.parse import urlsplit

from pydantic import BaseModel, ConfigDict, Field, field_validator, model_validator

from prometheus.database import Database
from prometheus.evidence import EpistemicState, EvidenceLedger, EvidenceRecord
from prometheus.models import AnalysisRecord

FindingStatus = Literal[
    "candidate",
    "needs_review",
    "test_planned",
    "test_proposed",
    "policy_check",
    "policy_authorized",
    "test_executing",
    "awaiting_approval",
    "test_attempted",
    "not_reproduced",
    "verified",
    "rejected",
    "operator_input_required",
    "blocked",
]


class FindingLedgerError(ValueError):
    """Raised when a finding cannot be tied to valid analysis and evidence."""


_FINDING_TRANSITIONS: dict[str, frozenset[str]] = {
    "candidate": frozenset({"needs_review", "operator_input_required", "rejected", "blocked"}),
    "needs_review": frozenset({"test_planned", "test_proposed", "operator_input_required", "rejected", "blocked"}),
    "test_planned": frozenset({"policy_check", "awaiting_approval", "operator_input_required", "rejected", "blocked"}),
    "test_proposed": frozenset(
        {
            "policy_check",
            "awaiting_approval",
            "test_attempted",
            "needs_review",
            "operator_input_required",
            "rejected",
            "blocked",
        }
    ),
    "policy_check": frozenset({"policy_authorized", "operator_input_required", "blocked", "rejected"}),
    "policy_authorized": frozenset({"test_executing", "awaiting_approval", "operator_input_required", "blocked"}),
    "test_executing": frozenset({"test_attempted", "not_reproduced", "operator_input_required", "blocked"}),
    "awaiting_approval": frozenset(
        {"policy_check", "test_attempted", "needs_review", "operator_input_required", "rejected", "blocked"}
    ),
    "test_attempted": frozenset({"verified", "not_reproduced", "needs_review", "operator_input_required", "blocked"}),
    "not_reproduced": frozenset({"needs_review", "operator_input_required", "rejected", "blocked"}),
    "operator_input_required": frozenset({"needs_review", "test_planned", "policy_check", "rejected", "blocked"}),
    "verified": frozenset(),
    "rejected": frozenset(),
    "blocked": frozenset(),
}


def validate_finding_transition(current: FindingStatus, target: FindingStatus) -> None:
    """Enforce the PRD lifecycle independently of model-suggested transitions."""
    if target not in _FINDING_TRANSITIONS[current]:
        raise FindingLedgerError(f"finding transition {current!r} -> {target!r} is not allowed")


class FindingAsset(BaseModel):
    model_config = ConfigDict(extra="forbid", frozen=True, str_strip_whitespace=True)

    host: str = Field(min_length=1, max_length=253)
    scheme: Literal["http", "https"] | None = None
    port: int | None = Field(default=None, ge=1, le=65535)
    method: Literal["GET", "HEAD", "POST", "PUT", "PATCH", "DELETE", "OPTIONS"] | None = None
    path: str = Field(min_length=1, max_length=4000)
    parameters: tuple[str, ...] = Field(default=(), max_length=100)

    @field_validator("path")
    @classmethod
    def path_is_origin_relative(cls, value: str) -> str:
        parsed = urlsplit(value)
        if not value.startswith("/") or parsed.scheme or parsed.netloc or parsed.fragment:
            raise ValueError("finding asset path must be an origin-relative path")
        return value

    @field_validator("parameters")
    @classmethod
    def parameters_are_unique(cls, values: tuple[str, ...]) -> tuple[str, ...]:
        if any(not value for value in values) or len(values) != len(set(values)):
            raise ValueError("asset parameter names must be non-empty and unique")
        return values


class FindingConfidence(BaseModel):
    model_config = ConfigDict(extra="forbid", frozen=True, str_strip_whitespace=True)

    label: Literal["low", "medium", "high"]
    score: float = Field(ge=0, le=1)
    rationale: str = Field(min_length=1, max_length=2000)


class FindingClaim(BaseModel):
    model_config = ConfigDict(extra="forbid", frozen=True, str_strip_whitespace=True)

    claim_id: str = Field(min_length=1, max_length=40)
    text: str = Field(min_length=1, max_length=2000)
    evidence_ids: tuple[str, ...] = Field(min_length=1, max_length=20)
    source_chunk_ids: tuple[str, ...] = Field(default=(), max_length=20)
    epistemic_state: EpistemicState

    @field_validator("evidence_ids")
    @classmethod
    def claim_evidence_is_unique(cls, values: tuple[str, ...]) -> tuple[str, ...]:
        if len(values) != len(set(values)):
            raise ValueError("claim evidence IDs must be unique")
        return values

    @field_validator("source_chunk_ids")
    @classmethod
    def source_chunk_ids_are_unique(cls, values: tuple[str, ...]) -> tuple[str, ...]:
        if any(not value for value in values) or len(values) != len(set(values)):
            raise ValueError("claim source chunk IDs must be non-empty and unique")
        return values


class FindingTestEvent(BaseModel):
    model_config = ConfigDict(extra="forbid", frozen=True, str_strip_whitespace=True)

    status: Literal["test_attempted", "not_reproduced", "verified", "blocked"]
    occurred_at: datetime = Field(default_factory=lambda: datetime.now(UTC))
    evidence_ids: tuple[str, ...] = Field(min_length=1, max_length=100)
    operator_identity_label: str = Field(min_length=1, max_length=120)
    note: str = Field(min_length=1, max_length=2000)

    @field_validator("occurred_at")
    @classmethod
    def event_time_is_aware(cls, value: datetime) -> datetime:
        if value.tzinfo is None or value.utcoffset() is None:
            raise ValueError("test event timestamp must include a timezone")
        return value


class OperatorConfirmation(BaseModel):
    model_config = ConfigDict(extra="forbid", frozen=True, str_strip_whitespace=True)

    operator_identity_label: str = Field(min_length=1, max_length=120)
    confirmed_at: datetime = Field(default_factory=lambda: datetime.now(UTC))
    rationale: str = Field(min_length=1, max_length=2000)

    @field_validator("confirmed_at")
    @classmethod
    def confirmation_time_is_aware(cls, value: datetime) -> datetime:
        if value.tzinfo is None or value.utcoffset() is None:
            raise ValueError("confirmation timestamp must include a timezone")
        return value


class FindingRecord(BaseModel):
    model_config = ConfigDict(extra="forbid", frozen=True, str_strip_whitespace=True)

    finding_id: str = Field(default_factory=lambda: str(uuid.uuid4()), min_length=1)
    run_id: str = Field(min_length=1)
    program_id: str = Field(pattern=r"^[a-z0-9][a-z0-9._-]{0,63}$")
    scope_hash: str = Field(pattern=r"^[0-9a-f]{64}$")
    source_analysis_id: str | None = None
    title: str = Field(min_length=1, max_length=240)
    vulnerability_type: str = Field(min_length=1, max_length=80)
    asset: FindingAsset
    status: FindingStatus
    confidence: FindingConfidence
    claims: tuple[FindingClaim, ...] = Field(min_length=1, max_length=20)
    evidence_ids: tuple[str, ...] = Field(min_length=1, max_length=100)
    summary: str = Field(min_length=1, max_length=4000)
    impact_summary: str = Field(min_length=1, max_length=2000)
    demonstrated_impact: bool = False
    severity_suggestion: Literal["unrated", "informational", "low", "medium", "high", "critical"] = "unrated"
    severity_rationale: str = Field(default="Pending evidence and program taxonomy.", max_length=2000)
    remediation: tuple[str, ...] = Field(default=(), max_length=30)
    missing_evidence: tuple[str, ...] = Field(default=(), max_length=50)
    test_history: tuple[FindingTestEvent, ...] = Field(default=(), max_length=50)
    skill_id: str = Field(pattern=r"^[a-z][a-z0-9_-]{0,39}$")
    skill_version: str = Field(pattern=r"^\d+\.\d+\.\d+(?:[-+][A-Za-z0-9.-]+)?$")
    skill_hash: str = Field(pattern=r"^[0-9a-f]{64}$")
    model_role: Literal["primary", "fallback", "comparison"] | None = None
    model_name: str | None = None
    created_at: datetime = Field(default_factory=lambda: datetime.now(UTC))
    updated_at: datetime = Field(default_factory=lambda: datetime.now(UTC))
    operator_confirmation: OperatorConfirmation | None = None

    @field_validator("created_at", "updated_at")
    @classmethod
    def finding_times_are_aware(cls, value: datetime) -> datetime:
        if value.tzinfo is None or value.utcoffset() is None:
            raise ValueError("finding timestamps must include a timezone")
        return value

    @field_validator("evidence_ids")
    @classmethod
    def finding_evidence_is_unique(cls, values: tuple[str, ...]) -> tuple[str, ...]:
        if not values or len(values) != len(set(values)):
            raise ValueError("finding evidence IDs must be non-empty and unique")
        return values

    @field_validator("remediation", "missing_evidence")
    @classmethod
    def unique_text_items(cls, values: tuple[str, ...]) -> tuple[str, ...]:
        if any(not value.strip() for value in values) or len(values) != len(set(values)):
            raise ValueError("finding text lists must contain unique non-empty items")
        return values

    @model_validator(mode="after")
    def evidence_and_lifecycle_contract(self) -> FindingRecord:
        claim_ids = [claim.claim_id for claim in self.claims]
        if len(claim_ids) != len(set(claim_ids)):
            raise ValueError("finding claim IDs must be unique")
        all_evidence = set(self.evidence_ids)
        if any(not set(claim.evidence_ids).issubset(all_evidence) for claim in self.claims):
            raise ValueError("every finding claim must cite evidence in the finding evidence list")
        if any(not set(event.evidence_ids).issubset(all_evidence) for event in self.test_history):
            raise ValueError("test history may cite only evidence linked to the finding")
        if self.status != "verified" and self.confidence.label == "high":
            raise ValueError("high confidence is reserved for operator-confirmed verified findings")
        if self.status == "test_attempted" and not any(event.status == "test_attempted" for event in self.test_history):
            raise ValueError("test_attempted status requires a recorded attempted test event")
        if self.status == "not_reproduced" and not any(event.status == "not_reproduced" for event in self.test_history):
            raise ValueError("not_reproduced status requires a corresponding test event")
        if self.status == "verified":
            if not self.operator_confirmation:
                raise ValueError("verified status requires explicit operator confirmation")
            if not any(claim.epistemic_state == "verified" for claim in self.claims):
                raise ValueError("verified status requires at least one verified claim")
            if not any(event.status == "verified" for event in self.test_history):
                raise ValueError("verified status requires a recorded verification event")
            if not self.demonstrated_impact:
                raise ValueError("verified status requires demonstrated impact")
        elif self.demonstrated_impact and self.status not in {"test_attempted", "verified"}:
            raise ValueError("impact cannot be marked demonstrated before a test attempt")
        if self.created_at > self.updated_at:
            raise ValueError("finding updated_at cannot precede created_at")
        return self


def create_candidate_finding(
    analysis: AnalysisRecord,
    *,
    program_id: str,
    asset: FindingAsset,
    evidence_by_chunk: Mapping[str, str],
) -> FindingRecord:
    """Convert a candidate analysis only when every model claim maps to evidence IDs."""
    if analysis.status != "candidate" or not analysis.output.candidate_detected:
        raise FindingLedgerError("only a candidate analysis can produce a candidate finding")
    claims: list[FindingClaim] = []
    all_evidence_ids: list[str] = []
    for claim in analysis.output.claims:
        try:
            evidence_ids = tuple(dict.fromkeys(evidence_by_chunk[chunk_id] for chunk_id in claim.chunk_ids))
        except KeyError as exc:
            raise FindingLedgerError(
                f"analysis claim {claim.claim_id} has no evidence mapping for chunk {exc.args[0]}"
            ) from exc
        claims.append(
            FindingClaim(
                claim_id=claim.claim_id,
                text=claim.text,
                evidence_ids=evidence_ids,
                source_chunk_ids=claim.chunk_ids,
                epistemic_state=claim.epistemic_state,
            )
        )
        all_evidence_ids.extend(evidence_ids)
    if not analysis.run_id or not analysis.scope_hash:
        raise FindingLedgerError("candidate analysis must belong to a persisted run and scope")
    return FindingRecord(
        run_id=analysis.run_id,
        program_id=program_id,
        scope_hash=analysis.scope_hash,
        source_analysis_id=analysis.analysis_id,
        title=analysis.output.title,
        vulnerability_type=analysis.output.vulnerability_type,
        asset=asset,
        status="candidate",
        confidence=FindingConfidence(
            label=analysis.output.confidence_label,
            score=analysis.output.confidence_score,
            rationale=analysis.output.confidence_rationale,
        ),
        claims=tuple(claims),
        evidence_ids=tuple(dict.fromkeys(all_evidence_ids)),
        summary=analysis.output.summary,
        impact_summary="Impact is not established by source-only analysis.",
        demonstrated_impact=False,
        severity_rationale="Pending authorized evidence and program severity taxonomy.",
        missing_evidence=analysis.output.missing_evidence,
        skill_id=analysis.skill_id,
        skill_version=analysis.skill_version,
        skill_hash=analysis.skill_hash,
        model_role=analysis.model_role,
        model_name=analysis.model_name,
    )


class FindingLedger:
    """Persist findings only when all claims resolve to same-run evidence."""

    def __init__(self, database: Database) -> None:
        self.database = database

    def add(self, finding: FindingRecord) -> None:
        referenced_ids = set(finding.evidence_ids)
        with self.database.transaction() as connection:
            run = connection.execute(
                "SELECT program_id FROM runs WHERE run_id=? AND scope_hash=?",
                (finding.run_id, finding.scope_hash),
            ).fetchone()
            if run is None or run["program_id"] != finding.program_id:
                raise FindingLedgerError("finding program, run, or scope hash does not match persisted run")

            placeholders = ",".join("?" for _ in referenced_ids)
            evidence_rows = connection.execute(
                f"""SELECT evidence_id, artifact_id, artifact_hash, epistemic_state, kind, record_json
                    FROM evidence WHERE run_id=? AND scope_hash=? AND evidence_id IN ({placeholders})""",
                (finding.run_id, finding.scope_hash, *sorted(referenced_ids)),
            ).fetchall()
            evidence_by_id = {row["evidence_id"]: row for row in evidence_rows}
            if set(evidence_by_id) != referenced_ids:
                raise FindingLedgerError("one or more finding evidence IDs are not present in this run and scope")

            for claim in finding.claims:
                linked = [evidence_by_id[item] for item in claim.evidence_ids]
                states = {row["epistemic_state"] for row in linked}
                if claim.epistemic_state == "observed" and not states.intersection({"observed", "verified"}):
                    raise FindingLedgerError("observed claims require observed or verified evidence")
                if claim.epistemic_state == "verified" and "verified" not in states:
                    raise FindingLedgerError("verified claims require verified evidence in the ledger")
                if claim.epistemic_state == "attempted" and not states.intersection({"attempted", "verified"}):
                    raise FindingLedgerError("attempted claims require attempted evidence in the ledger")

            for event in finding.test_history:
                states = {evidence_by_id[item]["epistemic_state"] for item in event.evidence_ids}
                if event.status in {"test_attempted", "not_reproduced"} and not states.intersection(
                    {"attempted", "verified"}
                ):
                    raise FindingLedgerError("test history requires attempted evidence in the ledger")
                if event.status == "verified" and "verified" not in states:
                    raise FindingLedgerError("verification history requires verified evidence in the ledger")

            analysis = None
            if finding.source_analysis_id:
                analysis = connection.execute(
                    """SELECT status, source_artifact_id, source_chunk_ids_json,
                              skill_id, skill_version, skill_hash, model_role, model_name, result_json
                       FROM analysis_results WHERE analysis_id=? AND run_id=? AND scope_hash=?""",
                    (finding.source_analysis_id, finding.run_id, finding.scope_hash),
                ).fetchone()
                if analysis is None or analysis["status"] != "candidate":
                    raise FindingLedgerError("source analysis is missing or is not a candidate")
                if (analysis["skill_id"], analysis["skill_version"], analysis["skill_hash"]) != (
                    finding.skill_id,
                    finding.skill_version,
                    finding.skill_hash,
                ):
                    raise FindingLedgerError("finding skill metadata does not match source analysis")
                if (analysis["model_role"], analysis["model_name"]) != (finding.model_role, finding.model_name):
                    raise FindingLedgerError("finding model metadata does not match source analysis")
                if not analysis["result_json"]:
                    raise FindingLedgerError("source analysis has no validated structured result")
                analysis_output = json.loads(analysis["result_json"]).get("output", {})
                source_claims = {claim["claim_id"]: claim for claim in analysis_output.get("claims", [])}
                if finding.vulnerability_type != analysis_output.get("vulnerability_type"):
                    raise FindingLedgerError("finding vulnerability type does not match source analysis")
                if {claim.claim_id for claim in finding.claims} != set(source_claims):
                    raise FindingLedgerError("finding claims must preserve every source analysis claim")
                source_range_found = any(
                    row["kind"] == "source_range" and row["artifact_id"] == analysis["source_artifact_id"]
                    for row in evidence_by_id.values()
                )
                if not source_range_found:
                    raise FindingLedgerError("analysis claims require exact source-range evidence")
                analysis_chunk_ids = set(json.loads(analysis["source_chunk_ids_json"]))
                for claim in finding.claims:
                    source_claim = source_claims[claim.claim_id]
                    original_chunk_ids = tuple(source_claim["chunk_ids"])
                    if (
                        claim.text != source_claim["text"]
                        or claim.epistemic_state != source_claim["epistemic_state"]
                        or claim.source_chunk_ids != original_chunk_ids
                    ):
                        raise FindingLedgerError(f"finding claim {claim.claim_id} changes its source analysis claim")
                    if not claim.source_chunk_ids or not set(claim.source_chunk_ids).issubset(analysis_chunk_ids):
                        raise FindingLedgerError("finding claim cites a chunk outside its source analysis")
                    linked_chunks = {
                        json.loads(evidence_by_id[evidence_id]["record_json"])["source_reference"]
                        for evidence_id in claim.evidence_ids
                        if evidence_by_id[evidence_id]["kind"] == "source_range"
                        and evidence_by_id[evidence_id]["artifact_id"] == analysis["source_artifact_id"]
                    }
                    if not set(claim.source_chunk_ids).issubset(linked_chunks):
                        raise FindingLedgerError(
                            f"claim {claim.claim_id} evidence does not point to every exact source chunk"
                        )

            if finding.status == "verified" and not any(
                row["epistemic_state"] == "verified" for row in evidence_by_id.values()
            ):
                raise FindingLedgerError("verified finding requires verified evidence in the ledger")

            connection.execute(
                """INSERT INTO findings(
                     finding_id, run_id, scope_hash, source_analysis_id, skill_id, skill_version,
                     skill_hash, status, title, record_json, created_at, updated_at
                   ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)""",
                (
                    finding.finding_id,
                    finding.run_id,
                    finding.scope_hash,
                    finding.source_analysis_id,
                    finding.skill_id,
                    finding.skill_version,
                    finding.skill_hash,
                    finding.status,
                    finding.title,
                    finding.model_dump_json(),
                    finding.created_at.isoformat(),
                    finding.updated_at.isoformat(),
                ),
            )

    def transition(
        self,
        finding_id: str,
        target: FindingStatus,
        *,
        test_event: FindingTestEvent | None = None,
        operator_confirmation: OperatorConfirmation | None = None,
        _connection: sqlite3.Connection | None = None,
    ) -> FindingRecord:
        """Persist one deterministic lifecycle transition with its evidence links."""
        with nullcontext(_connection) if _connection is not None else self.database.transaction() as connection:
            row = connection.execute(
                "SELECT run_id, scope_hash, status, record_json FROM findings WHERE finding_id=?",
                (finding_id,),
            ).fetchone()
            if row is None:
                raise FindingLedgerError("finding does not exist")
            finding = FindingRecord.model_validate_json(row["record_json"])
            validate_finding_transition(finding.status, target)
            if target in {"test_attempted", "not_reproduced"} and test_event is None:
                raise FindingLedgerError(f"{target} transition requires a recorded test event")
            if test_event is not None:
                expected_event = {
                    "test_attempted": "test_attempted",
                    "not_reproduced": "not_reproduced",
                    "verified": "verified",
                    "blocked": "blocked",
                }.get(target)
                if expected_event and test_event.status != expected_event:
                    raise FindingLedgerError("test event status does not match finding transition")
                placeholders = ",".join("?" for _ in test_event.evidence_ids)
                rows = connection.execute(
                    f"SELECT evidence_id, epistemic_state FROM evidence "
                    f"WHERE run_id=? AND scope_hash=? AND evidence_id IN ({placeholders})",
                    (finding.run_id, finding.scope_hash, *test_event.evidence_ids),
                ).fetchall()
                evidence_states = {item["evidence_id"]: item["epistemic_state"] for item in rows}
                if set(evidence_states) != set(test_event.evidence_ids):
                    raise FindingLedgerError("test event evidence is not present in this run and scope")
                linked_states = set(evidence_states.values())
                if target in {"test_attempted", "not_reproduced"} and not linked_states.intersection(
                    {"attempted", "verified"}
                ):
                    raise FindingLedgerError("attempted test transitions require attempted evidence")
                if target == "verified" and "verified" not in linked_states:
                    raise FindingLedgerError("verified transition requires verified evidence")
            now = datetime.now(UTC)
            new_evidence = tuple(dict.fromkeys(finding.evidence_ids + (test_event.evidence_ids if test_event else ())))
            updated = FindingRecord.model_validate(
                {
                    **finding.model_dump(mode="python"),
                    "status": target,
                    "evidence_ids": new_evidence,
                    "test_history": finding.test_history + ((test_event,) if test_event else ()),
                    "operator_confirmation": operator_confirmation or finding.operator_confirmation,
                    "updated_at": now,
                }
            )
            connection.execute(
                "UPDATE findings SET status=?, record_json=?, updated_at=? WHERE finding_id=?",
                (target, updated.model_dump_json(), now.isoformat(), finding_id),
            )
            return updated

    def verify(
        self,
        finding_id: str,
        *,
        operator_identity_label: str,
        rationale: str,
        evidence_ids: tuple[str, ...],
        demonstrated_impact: bool = True,
        operator_note: EvidenceRecord | None = None,
        expected_finding: FindingRecord | None = None,
    ) -> FindingRecord:
        """Operator-only verification using existing attempted and verified evidence."""
        if not evidence_ids or len(set(evidence_ids)) != len(evidence_ids):
            raise FindingLedgerError("operator verification requires unique evidence IDs")
        if not operator_identity_label.strip() or not rationale.strip():
            raise FindingLedgerError("operator identity and verification rationale are required")
        with self.database.transaction() as connection:
            row = connection.execute(
                "SELECT status, scope_hash, record_json FROM findings WHERE finding_id=?",
                (finding_id,),
            ).fetchone()
            if row is None:
                raise FindingLedgerError("finding does not exist")
            finding = FindingRecord.model_validate_json(row["record_json"])
            if expected_finding is not None and finding != expected_finding:
                raise FindingLedgerError("finding changed during review; review it again")
            if finding.status != "test_attempted":
                raise FindingLedgerError("only a test_attempted finding can be operator-verified")
            if not demonstrated_impact:
                raise FindingLedgerError("human verification requires demonstrated impact")

            if operator_note is not None:
                if (
                    operator_note.kind != "operator_note"
                    or operator_note.epistemic_state != "verified"
                    or operator_note.operator_identity_label != operator_identity_label
                    or operator_note.run_id != finding.run_id
                    or operator_note.scope_hash != finding.scope_hash
                    or operator_note.evidence_id not in evidence_ids
                ):
                    raise FindingLedgerError("operator note must match this finding and reviewer")
                EvidenceLedger(self.database).add(operator_note, _connection=connection)

            evidence_rows = connection.execute(
                "SELECT evidence_id FROM evidence WHERE run_id=? AND scope_hash=?",
                (finding.run_id, finding.scope_hash),
            ).fetchall()
            available = {item["evidence_id"] for item in evidence_rows}
            if not set(evidence_ids).issubset(available):
                raise FindingLedgerError("verification evidence is not present in this run and scope")

            verified_claims = tuple(
                claim.model_copy(update={"epistemic_state": "verified"}) for claim in finding.claims
            )
            now = datetime.now(UTC)
            prepared = FindingRecord.model_validate(
                {
                    **finding.model_dump(mode="python"),
                    "demonstrated_impact": True,
                    "claims": verified_claims,
                    "evidence_ids": tuple(dict.fromkeys(finding.evidence_ids + evidence_ids)),
                    "updated_at": now,
                }
            )
            connection.execute(
                "UPDATE findings SET record_json=?, updated_at=? WHERE finding_id=?",
                (prepared.model_dump_json(), now.isoformat(), finding_id),
            )

            confirmation = OperatorConfirmation(
                operator_identity_label=operator_identity_label,
                rationale=rationale,
            )
            test_event = FindingTestEvent(
                status="verified",
                evidence_ids=evidence_ids,
                operator_identity_label=operator_identity_label,
                note=rationale,
            )
            return self.transition(
                finding_id,
                "verified",
                test_event=test_event,
                operator_confirmation=confirmation,
                _connection=connection,
            )
