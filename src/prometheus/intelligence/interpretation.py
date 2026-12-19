# SPDX-License-Identifier: AGPL-3.0-only
"""Defensive interpretation of saved evidence; no model, network or tool dispatch."""

from __future__ import annotations

import re
import sqlite3
from collections import defaultdict
from contextlib import closing, contextmanager
from dataclasses import dataclass
from pathlib import Path
from typing import TYPE_CHECKING, Literal
from urllib.parse import urlsplit

from prometheus.engagement_ops.state import safe_text
from prometheus.intelligence.sources import clean_name, safe_url

if TYPE_CHECKING:
    from prometheus.intelligence.records import IntelligenceObservation
    from prometheus.intelligence.target import TargetDossier

SurfaceRole = Literal["credential_form", "api_data", "upload_form"]


def _clean(value: str, maximum: int = 240, pii_patterns: tuple[str, ...] = ()) -> str:
    return re.sub(r"[\x00-\x1f\x7f-\x9f]", " ", safe_text(value, maximum, pii_patterns))


@dataclass(frozen=True)
class ReviewQuestion:
    topic: str
    question: str
    missing_evidence: str


@dataclass(frozen=True)
class SurfaceInterpretation:
    role: SurfaceRole
    url: str
    method: str
    facts: tuple[str, ...]
    questions: tuple[ReviewQuestion, ...]
    observation_ids: tuple[str, ...]
    source_refs: tuple[str, ...]
    display_source_refs: tuple[str, ...] = ()
    relationship_ids: tuple[str, ...] = ()
    database_context: str = "unknown"
    authentication_context: str = "unknown"

    @property
    def execution_authorized(self) -> Literal[False]:
        return False


class _SavedRows:
    """Supply the builder's read interface over an enforced read-only snapshot."""

    def __init__(self, connection: sqlite3.Connection) -> None:
        self.connection = connection

    @contextmanager
    def transaction(self):
        yield self.connection


def load_saved_interpretation(
    database_path: str | Path,
    run_id: str,
    *,
    data_root: str | Path,
    maximum: int = 6,
    pii_patterns: tuple[str, ...] = (),
) -> tuple[tuple[SurfaceInterpretation, ...], int]:
    """Build the review view without initializing, migrating or writing the database."""
    from prometheus.intelligence.target import TargetIntelligenceBuilder

    uri = Path(database_path).resolve().as_uri() + "?mode=ro"
    with closing(sqlite3.connect(uri, uri=True)) as connection:
        connection.row_factory = sqlite3.Row
        connection.execute("BEGIN")
        dossier = TargetIntelligenceBuilder(
            _SavedRows(connection),
            data_root=data_root,
            pii_patterns=pii_patterns,
        ).build(run_id)
        return interpret_surfaces(dossier, maximum=maximum, pii_patterns=pii_patterns), len(dossier.processing_gaps)


_LOGIN_QUESTIONS = (
    ReviewQuestion(
        "Authentication controls",
        "Are rate limiting, lockout and MFA controls appropriate?",
        "Approved test-account capture evidence or server-side control configuration. This view makes no credential attempts.",
    ),
    ReviewQuestion(
        "Database input handling",
        "Does the handler safely handle input for its actual SQL or NoSQL backend?",
        "Backend clues and implementation evidence or approved captured response comparisons; a credential form alone establishes neither injection nor database type.",
    ),
    ReviewQuestion(
        "Session integrity",
        "Are session creation and cross-site request controls implemented correctly?",
        "Session lifecycle, server-side token validation and already captured request/response evidence.",
    ),
)
_API_QUESTIONS = (
    ReviewQuestion(
        "Authentication requirement",
        "Is the recorded response appropriate for the caller's authentication context?",
        "Expected access policy, data classification and explicitly labeled capture context; absent stored headers do not prove anonymous access.",
    ),
    ReviewQuestion(
        "Object ownership",
        "Does the API enforce object ownership and permitted response fields?",
        "An approved identity/resource ownership mapping and comparable saved exchanges; response codes alone are insufficient.",
    ),
    ReviewQuestion(
        "Data minimization",
        "Does the recorded response structure match the documented data contract?",
        "Response schema and expected field visibility; a declared client URL does not prove data availability.",
    ),
)
_UPLOAD_QUESTIONS = (
    ReviewQuestion(
        "Upload handling",
        "Are file validation, storage isolation and access controls appropriate?",
        "Server-side configuration and approved file-handling evidence; a file control alone proves no weakness.",
    ),
)


def interpret_surfaces(
    dossier: TargetDossier,
    *,
    maximum: int = 12,
    pii_patterns: tuple[str, ...] = (),
) -> tuple[SurfaceInterpretation, ...]:
    """Derive review questions from same-run, in-scope saved observations.

    Field names, structural facts and immutable source references are retained;
    field values, executable requests, passwords and vulnerability verdicts are not.
    """
    if type(maximum) is not int or not 1 <= maximum <= 50:
        raise ValueError("Surface interpretation supports one to 50 items")

    def clean(value: str, maximum: int = 240) -> str:
        return _clean(value, maximum, pii_patterns)

    grouped: dict[str, list[IntelligenceObservation]] = defaultdict(list)
    artifact_context: dict[str, set[str]] = defaultdict(set)
    context_sources: dict[str, list[IntelligenceObservation]] = defaultdict(list)
    by_observation = {obs.observation_id: obs for obs in dossier.observations}
    by_relation = defaultdict(list)
    for relation in dossier.relationships:
        if not set(relation.observation_ids) <= by_observation.keys():
            raise ValueError("Missing interpretation relationship provenance")
        if any(by_observation[oid].scope_classification != "in_scope" for oid in relation.observation_ids):
            continue
        by_relation[relation.from_endpoint].append(relation)
        if relation.to_endpoint != relation.from_endpoint:
            by_relation[relation.to_endpoint].append(relation)
    for obs in dossier.observations:
        if obs.scope_classification != "in_scope":
            continue
        if (obs.source.run_id, obs.source.scope_hash, obs.source.program_id) != (
            dossier.run_id,
            dossier.scope_hash,
            dossier.program_id,
        ):
            raise ValueError("Foreign interpretation provenance")
        grouped[obs.endpoint_id].append(obs)
        if obs.source.artifact_id:
            artifact_context[obs.source.artifact_id].update(obs.context_features)
            if set(obs.context_features) & {"sql_related_text", "nosql_related_text"}:
                context_sources[obs.source.artifact_id].append(obs)
    candidates: list[tuple[SurfaceRole, str]] = []
    for _endpoint_id, rows in sorted(grouped.items()):
        direct = {feature for row in rows for feature in row.context_features}
        parts = {part.casefold() for part in urlsplit(rows[0].url).path.split("/")}
        api = any(row.kind == "json_structure" or row.action == "api_request" for row in rows) or bool(
            parts & {"api", "graphql", "gql"}
        )
        role: SurfaceRole
        if "credential_form" in direct:
            role = "credential_form"
        elif "upload_form" in direct:
            role = "upload_form"
        elif api:
            role = "api_data"
        else:
            continue
        candidates.append((role, _endpoint_id))
    candidates.sort(
        key=lambda item: (item[0] != "credential_form", item[0], grouped[item[1]][0].url, grouped[item[1]][0].method)
    )
    cards = []
    for role, _endpoint_id in candidates[:maximum]:
        full_group = grouped[_endpoint_id]
        rows = sorted(
            full_group, key=lambda row: (role not in row.context_features, row.kind != "http", row.observation_id)
        )[:8]
        direct = {feature for row in rows for feature in row.context_features}
        facts = [
            "Saved HTML declares a form with a password input; no submission is implied."
            if role == "credential_form"
            else "Saved HTML declares a file upload control; server-side handling is unknown."
            if role == "upload_form"
            else "Saved evidence describes an API-like route or JSON structure; access requirements remain unresolved."
        ]
        names = sorted({name for row in rows for name in (*row.parameters, *row.body_fields) if clean_name(name)})
        response = sorted({name for row in rows for name in row.response_keys if clean_name(name)})
        if names:
            facts.append("Recorded input names: " + ", ".join(clean(name, 80) for name in names[:8]))
        if response:
            facts.append("Saved JSON/response structure names: " + ", ".join(clean(name, 80) for name in response[:8]))
        if len(full_group) > len(rows):
            facts.append(f"This interpretation uses {len(rows)} of {len(full_group)} endpoint observations.")
        statuses = sorted(
            {
                row.status_code
                for row in rows
                if row.kind == "http" and row.outcome == "observed" and row.status_code is not None
            }
        )
        if statuses:
            facts.append("Captured HTTP statuses: " + ", ".join(map(str, statuses)))
        authentication = {row.authentication for row in rows}
        auth = "unknown"
        if "credentials_present" in authentication:
            auth = "credentials_recorded"
            facts.append(
                "Credential-bearing request metadata was recorded; successful authentication is not established."
            )
        if "explicit_unauthenticated" in authentication:
            auth = "mixed_contexts" if auth != "unknown" else "unauthenticated_capture"
            facts.append(
                "An explicitly labeled unauthenticated capture is available; expected access still requires review."
            )
        if auth == "unknown":
            facts.append("Authentication context is unknown.")
        identities = sorted(
            {
                row.identity_label
                for row in rows
                if row.identity_label and row.identity_source in {"operator_supplied", "authz_ledger"}
            }
        )
        if identities:
            facts.append(
                "Recorded context labels (annotations): " + ", ".join(clean(label, 64) for label in identities[:8])
            )
        context: set[str] = set(direct)
        supporting = list(rows)
        for row in rows:
            if row.source.artifact_id:
                context.update(artifact_context[row.source.artifact_id])
        aids = {row.source.artifact_id for row in rows if row.source.artifact_id}
        for aid in sorted(aids):
            supporting.extend(context_sources[aid][:2])
        sql = "sql_related_text" in context
        nosql = "nosql_related_text" in context
        database = (
            "mixed_text"
            if sql and nosql
            else "sql_related_text"
            if sql
            else "nosql_related_text"
            if nosql
            else "unknown"
        )
        if sql or nosql:
            facts.append(
                "Related saved source contains "
                + ("SQL and document-database" if sql and nosql else "SQL" if sql else "document-database")
                + " text; this does not identify the handler's backend."
            )
        relations = by_relation[_endpoint_id][:2]
        for relation in relations:
            left = next(
                (
                    by_observation[oid]
                    for oid in relation.observation_ids
                    if by_observation[oid].endpoint_id == relation.from_endpoint
                ),
                None,
            )
            right = next(
                (
                    by_observation[oid]
                    for oid in relation.observation_ids
                    if by_observation[oid].endpoint_id == relation.to_endpoint
                ),
                None,
            )
            if left is not None and right is not None:
                relation_label = (
                    "Saved form declaration"
                    if relation.kind == "form_action"
                    else f"{relation.kind} [{relation.epistemic_state}]"
                )
                facts.append(
                    f"{relation_label}: "
                    f"{clean(left.method, 16)} {clean(safe_url(left.url), 180)} -> "
                    f"{clean(right.method, 16)} {clean(safe_url(right.url), 180)}."
                )
        ids = tuple(dict.fromkeys(row.observation_id for row in supporting))[:12]
        refs = tuple(dict.fromkeys(ref for row in supporting for ref in row.source.references))[:8]
        questions: tuple[ReviewQuestion, ...] = (
            _LOGIN_QUESTIONS
            if role == "credential_form"
            else _API_QUESTIONS
            if role == "api_data"
            else _UPLOAD_QUESTIONS
        )
        if role == "credential_form" and "upload_form" in direct:
            facts.append("The same credential form also declares a file upload control.")
            questions += _UPLOAD_QUESTIONS
        if role == "credential_form" and urlsplit(rows[0].url).scheme == "http":
            facts.append("The credential form declares an HTTP URL; transport protection needs review.")
            questions += (
                ReviewQuestion(
                    "Credential transport",
                    "Is credential submission protected by HTTPS?",
                    "Existing TLS, redirect and HSTS configuration or saved captures; this view submits no credentials.",
                ),
            )
        if role == "api_data":
            identifier_context = (
                any(row.identifier_locations for row in rows)
                or any(
                    re.fullmatch(r"id|[A-Za-z][A-Za-z0-9_]*(?:_id|Id|_uuid|Uuid)", name) for name in (*names, *response)
                )
                or any(part.isdigit() for part in urlsplit(rows[0].url).path.split("/"))
            )
            if not identifier_context:
                questions = tuple(item for item in questions if item.topic != "Object ownership")
        cards.append(
            SurfaceInterpretation(
                role=role,
                url=clean(safe_url(rows[0].url), 2048),
                method=clean(rows[0].method, 16),
                facts=tuple(facts),
                questions=questions,
                observation_ids=ids,
                source_refs=refs,
                display_source_refs=tuple(clean(ref, 256) for ref in refs),
                relationship_ids=tuple(relation.relationship_id for relation in relations),
                database_context=database,
                authentication_context=auth,
            )
        )
    cards.sort(key=lambda card: (card.role != "credential_form", card.role, card.url, card.method))
    return tuple(cards[:maximum])


def render_surfaces(cards: tuple[SurfaceInterpretation, ...], *, maximum_chars: int = 16000) -> str:
    """Render whole evidence-linked items, never truncate a source reference."""
    if type(maximum_chars) is not int or not 1024 <= maximum_chars <= 100000:
        raise ValueError("Surface rendering requires 1024 to 100000 characters")
    lines = ["Surface understanding (saved evidence; not a vulnerability verdict)"]
    omitted = 0
    for card in cards:
        block = [
            f"\n{card.role}: {card.method} {card.url}",
            *[f"  Fact: {fact}" for fact in card.facts],
            f"  Database context: {card.database_context}",
        ]
        for item in card.questions:
            block.extend((f"  Review - {item.topic}: {item.question}", f"    Needed: {item.missing_evidence}"))
        block.append(
            "  Sources: " + ", ".join(card.display_source_refs or tuple(_clean(ref, 256) for ref in card.source_refs))
        )
        if card.relationship_ids:
            block.append("  Relationships: " + ", ".join(_clean(ref, 120) for ref in card.relationship_ids))
        if len("\n".join((*lines, *block))) > maximum_chars - 160:
            omitted += 1
            continue
        lines.extend(block)
    if not cards:
        lines.append("No supported surface interpretation from the available evidence; this is a coverage gap.")
    if omitted:
        lines.append(f"{omitted} whole items omitted by the display budget.")
    lines.append(
        "This view reads saved evidence only; it performs no target requests, credential attempts or verification."
    )
    return "\n".join(lines)
