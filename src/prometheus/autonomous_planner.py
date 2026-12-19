# SPDX-License-Identifier: AGPL-3.0-only
"""Evidence-grounded next-action selection for implemented validator contracts.

Knowledge retrieval is advisory. It can provide citations but cannot choose a tool,
construct a request, change policy, or turn a hypothesis into a verified finding.
"""

from __future__ import annotations

import hashlib
from collections.abc import Callable
from dataclasses import dataclass
from typing import Literal
from urllib.parse import urlencode, urlsplit

from prometheus.findings import FindingRecord
from prometheus.knowledge_base.models import KnowledgeCitation
from prometheus.policy import ActivityClass, PolicyEngine
from prometheus.redaction import redact_sensitive_text
from prometheus.scope import RunScopeSnapshot

PlanStatus = Literal["ready", "needs_operator", "blocked", "unsupported"]


@dataclass(frozen=True, slots=True)
class PlannedAction:
    finding_id: str
    status: PlanStatus
    tool_name: str | None
    action_class: ActivityClass | None
    method: str | None
    target_url: str | None
    purpose: str
    expected_impact: str
    risk: str
    evidence_plan: tuple[str, ...]
    policy_reason: str
    knowledge_chunk_ids: tuple[str, ...] = ()
    knowledge_summaries: tuple[str, ...] = ()
    knowledge_references: tuple[dict[str, object], ...] = ()
    form_fields: tuple[tuple[str, str], ...] = ()


class AssessmentPlanner:
    """Select a fixed, reviewed validator from a candidate's observed type."""

    def __init__(
        self,
        snapshot: RunScopeSnapshot,
        *,
        knowledge_retriever: Callable[[str], tuple[KnowledgeCitation, ...]] | None = None,
    ) -> None:
        self.snapshot = snapshot
        self.knowledge_retriever = knowledge_retriever

    def plan(self, finding: FindingRecord, *, expected_run_id: str | None = None) -> PlannedAction:
        if (
            (expected_run_id is not None and finding.run_id != expected_run_id)
            or finding.scope_hash != self.snapshot.scope_hash
            or finding.program_id != self.snapshot.program.program_id
        ):
            return self._no_action(finding, "blocked", "finding provenance differs from the frozen assessment")
        if finding.status not in {"candidate", "needs_review"}:
            return self._no_action(finding, "blocked", "finding is not an open candidate")
        finding_type = finding.vulnerability_type.casefold().replace("-", "_").replace("/", "_")
        form_fields: tuple[tuple[str, str], ...] = ()
        request_cost = 1
        if finding_type in {"configuration_deployment", "security_headers", "header_security"}:
            tool_name = "header_security_observation_v1"
            action_class: ActivityClass = "low_impact_validation"
            method = "HEAD"
            purpose = "Observe selected response security metadata on the in-scope origin."
            expected_impact = "Record presence or absence of selected headers for operator review."
            risk = "One in-scope HEAD request; no body or script payload is sent."
            target_url = self._target_url(finding, marker=False)
        elif finding_type == "xss":
            if finding.asset.method not in {None, "GET"}:
                return self._no_action(
                    finding,
                    "blocked",
                    f"observed method {finding.asset.method} is not supported by the inert-marker XSS contract",
                )
            tool_name = "inert_marker_xss_v1"
            action_class = "active_validation"
            method = "GET"
            purpose = "Check one source-grounded parameter with a non-executable marker."
            expected_impact = "Observe whether an inert marker appears in the selected response."
            risk = "One in-scope GET; it may still have application-specific side effects."
            if not finding.asset.parameters:
                return self._no_action(finding, "blocked", "no source-grounded query parameter is available")
            target_url = self._target_url(finding, marker=True)
        elif finding_type in {"sqli", "sqli_post", "sql_injection"}:
            if not finding.asset.parameters:
                return self._no_action(finding, "blocked", "no observed SQL input field is available")
            observed_method = finding.asset.method
            if observed_method not in {None, "GET", "HEAD", "POST"}:
                return self._no_action(
                    finding,
                    "blocked",
                    f"observed method {observed_method} is not supported by the SQL syntax probe contract",
                )
            tool_name = "sql_syntax_probe_v1"
            action_class = "active_validation"
            method = "POST" if finding_type == "sqli_post" or observed_method == "POST" else "GET"
            request_cost = 3
            purpose = "Compare synthetic baseline, control, and single-quote inputs for SQL error changes."
            expected_impact = "Record SQL error signals for review; absence does not exclude SQLi."
            risk = "Three requests; synthetic form submissions may affect counters or application state."
            target_url = self._target_url(finding, marker=False)
            fields = tuple(
                (name, "SAFE_SQLI_A'" if i == 0 else "SAFE_SQLI_A") for i, name in enumerate(finding.asset.parameters)
            )
            from prometheus.sqli import validate_sql_fields

            try:
                validate_sql_fields(fields)
            except ValueError:
                return self._no_action(finding, "blocked", "input fields exceed the fixed SQL probe contract")
            if method == "POST":
                form_fields = fields
            elif target_url:
                target_url += "?" + urlencode(fields)
        else:
            return self._no_action(finding, "unsupported", "no reviewed validator contract for this finding type")
        if target_url is None:
            return self._no_action(finding, "blocked", "asset is outside scope or cannot use this validator contract")
        decision = PolicyEngine(self.snapshot).evaluate(
            tool_name=tool_name,
            action_class=action_class,
            target_url=target_url,
            method=method,
            request_budget_cost=request_cost,
            parameters={"finding_id": finding.finding_id},
        )
        evidence_plan = (
            "Record the exact request and frozen policy decision.",
            "Capture a bounded, redacted response excerpt for operator review.",
        )
        if not decision.allowed:
            return PlannedAction(
                finding.finding_id,
                "blocked",
                tool_name,
                action_class,
                method,
                None,
                purpose,
                expected_impact,
                risk,
                evidence_plan,
                decision.reason,
            )
        try:
            citations = (
                self.knowledge_retriever(f"{finding.vulnerability_type} {finding.skill_id or ''} safe validation")
                if self.knowledge_retriever
                else ()
            )
            knowledge_ids = tuple(item.chunk_id for item in citations[:5])
            knowledge_summaries = tuple(
                f"{getattr(item, 'source_name', 'source')}"
                + (f", page {item.page_number}" if getattr(item, "page_number", None) else "")
                + (f", {item.heading}" if getattr(item, "heading", None) else "")
                for item in citations[:5]
            )
            knowledge_references = tuple(
                {
                    "chunk_id": item.chunk_id,
                    "source_id": getattr(item, "source_id", None),
                    "source_name": redact_sensitive_text(str(getattr(item, "source_name", "")))[:160],
                    "source_hash": getattr(item, "source_hash", None),
                    "heading": redact_sensitive_text(str(getattr(item, "heading", "")))[:160],
                    "page_number": getattr(item, "page_number", None),
                    "start_offset": getattr(item, "start_offset", None),
                    "end_offset": getattr(item, "end_offset", None),
                    "offset_basis": getattr(item, "offset_basis", None),
                    "attribution": redact_sensitive_text(str(getattr(item, "attribution", "")))[:160],
                    "license_note": redact_sensitive_text(str(getattr(item, "license_note", "")))[:160],
                    "translation_status": getattr(item, "translation_status", None),
                    "excerpt_hash": hashlib.sha256(str(getattr(item, "excerpt", "")).encode("utf-8")).hexdigest(),
                }
                for item in citations[:5]
            )
        except Exception as exc:
            return PlannedAction(
                finding.finding_id,
                "blocked",
                tool_name,
                action_class,
                method,
                None,
                purpose,
                expected_impact,
                risk,
                evidence_plan,
                f"configured knowledge retrieval failed: {type(exc).__name__}",
            )
        status: PlanStatus = (
            "needs_operator" if self.snapshot.program.execution_policy.individual_action_approval else "ready"
        )
        reason = (
            "frozen policy requires additional operator approval" if status == "needs_operator" else decision.reason
        )
        return PlannedAction(
            finding.finding_id,
            status,
            tool_name,
            action_class,
            method,
            target_url,
            purpose,
            expected_impact,
            risk,
            evidence_plan,
            reason,
            knowledge_ids,
            knowledge_summaries,
            knowledge_references,
            form_fields,
        )

    @staticmethod
    def _no_action(finding: FindingRecord, status: PlanStatus, reason: str) -> PlannedAction:
        return PlannedAction(
            finding.finding_id,
            status,
            None,
            None,
            None,
            None,
            "No action selected.",
            "No target effect.",
            "No target request.",
            (),
            reason,
        )

    def _target_url(self, finding: FindingRecord, *, marker: bool) -> str | None:
        host = finding.asset.host
        parsed_host = urlsplit(f"//{host}")
        try:
            port = parsed_host.port
        except ValueError:
            return None
        if (
            not parsed_host.hostname
            or parsed_host.netloc != host
            or parsed_host.username is not None
            or parsed_host.password is not None
            or port is not None
        ):
            return None
        path = urlsplit(finding.asset.path)
        if not finding.asset.path.startswith("/") or path.scheme or path.netloc or path.query or path.fragment:
            return None
        scope = self.snapshot.program.scope
        if finding.asset.scheme is not None:
            if finding.asset.scheme not in scope.permitted_schemes:
                return None
            scheme = finding.asset.scheme
        else:
            scheme = "https" if "https" in scope.permitted_schemes else "http"
        default_port = 443 if scheme == "https" else 80
        permitted_ports = scope.permitted_ports
        if finding.asset.port is not None:
            if finding.asset.port not in (permitted_ports or (default_port,)):
                return None
            selected_port = finding.asset.port
        elif len(permitted_ports) == 1:
            selected_port = permitted_ports[0]
        elif not permitted_ports or default_port in permitted_ports:
            selected_port = default_port
        else:
            return None
        authority = host if selected_port == default_port else f"{host}:{selected_port}"
        target = f"{scheme}://{authority}{path.path}"
        if marker:
            token = hashlib.sha256(finding.finding_id.encode("utf-8")).hexdigest()[:12]
            target += "?" + urlencode({finding.asset.parameters[0]: f"SAFE_MARKER_{token}"})
        try:
            return self.snapshot.check_url(target).url
        except ValueError:
            return None
