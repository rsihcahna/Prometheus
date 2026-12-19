# SPDX-License-Identifier: AGPL-3.0-only
"""Observe/propose/validate/execute/record/replan using the existing dispatch paths."""

from __future__ import annotations

import hashlib
import json
import time
from collections import Counter
from contextlib import ExitStack, contextmanager
from dataclasses import dataclass, replace

from pydantic import ValidationError

from prometheus.autonomous import AutonomousRunner
from prometheus.engagement_ops.journal import PlanningJournal
from prometheus.engagement_ops.planner import (
    SYSTEM_PROMPT,
    PlannerProposal,
    choices_for,
    planning_context,
    proposal_response_schema,
    validate_proposal,
)
from prometheus.engagement_ops.state import EngagementStore, safe_text
from prometheus.intelligence.target import TargetIntelligenceBuilder
from prometheus.sqli import seed_input_candidates


@dataclass(frozen=True)
class LoopLimits:
    maximum_iterations: int = 4
    maximum_tool_calls: int = 6
    maximum_per_capability: int = 3
    maximum_seconds: int = 300

    def __post_init__(self):
        for value, maximum in (
            (self.maximum_iterations, 20),
            (self.maximum_tool_calls, 100),
            (self.maximum_per_capability, 20),
            (self.maximum_seconds, 600),
        ):
            if type(value) is not int or not 1 <= value <= maximum:
                raise ValueError("planning limits must be positive bounded integers")


@dataclass(frozen=True)
class EngagementResult:
    iterations: int
    tool_calls: int
    stop_reason: str
    failed: bool


def _bounded_planning_context(view, choices, gaps, *, knowledge, pii_patterns, dossier_ctx, bounds):
    """Build the model context and drop choices until it fits the input budget.

    Target intelligence must survive the trim. It is the only summary of
    recorded responses and relationships that the planner can cite.
    """
    context = planning_context(
        view,
        choices,
        gaps,
        knowledge=knowledge,
        pii_patterns=pii_patterns,
        target_dossier=dossier_ctx,
    )
    context["remaining_limits"] = bounds
    while len(json.dumps(context).encode()) > 60_000 and len(choices) > 1:
        choices.pop()
        context = planning_context(
            view,
            choices,
            gaps + ["Additional choices deferred by context budget"],
            knowledge=knowledge,
            pii_patterns=pii_patterns,
            target_dossier=dossier_ctx,
        )
        context["remaining_limits"] = bounds
    return context


class EngagementLoop:
    def __init__(
        self,
        database,
        snapshot,
        ollama,
        app_config,
        *,
        data_root="recon_data",
        knowledge_retriever=None,
        gateway=None,
        cancelled=None,
        allowed_capabilities=None,
        on_event=None,
        native_service=None,
        max_discovery_artifacts: int = 25,
    ):
        if type(max_discovery_artifacts) is not int or not 1 <= max_discovery_artifacts <= 500:
            raise ValueError("max_discovery_artifacts must be an integer between 1 and 500")
        self.database, self.snapshot, self.ollama, self.app_config = database, snapshot, ollama, app_config
        self.data_root, self.retriever, self.gateway = data_root, knowledge_retriever, gateway
        self.cancelled = cancelled or (lambda: False)
        self.allowed_capabilities = allowed_capabilities
        self.on_event = on_event
        self.native_service = native_service
        self.max_discovery_artifacts = max_discovery_artifacts
        self.store = EngagementStore(database, snapshot, pii_patterns=app_config.redaction.pii_patterns)
        self.journal = PlanningJournal(database, snapshot, pii_patterns=app_config.redaction.pii_patterns)

    @contextmanager
    def _model_session(self, run_id):
        previous = getattr(self.ollama, "lifecycle_metrics", {}).get("cleanup_failures", 0)
        try:
            with self.ollama.model_session(
                keep_alive_seconds=self.app_config.model_loading.session_keep_alive_seconds
            ) as session:
                yield session
        finally:
            if getattr(self.ollama, "lifecycle_metrics", {}).get("cleanup_failures", 0) > previous:
                self.store.gap(
                    run_id,
                    "model_cleanup",
                    "Model unloading could not be confirmed; inspect local Ollama residency before further planning",
                )

    def _event(self, cycle_id, run_id, stage, status, **metadata):
        event = self.journal.event(cycle_id, run_id, stage, status, **metadata)
        if self.on_event:
            self.on_event(event)

    def _remaining_requests(self, run_id):
        with self.database.transaction() as connection:
            used = connection.execute("SELECT COUNT(*) FROM requests WHERE run_id=?", (run_id,)).fetchone()[0]
            mcp = connection.execute(
                "SELECT COALESCE(SUM(p.request_budget_cost),0) "
                "FROM mcp_tool_executions x JOIN policy_decisions p ON p.decision_id=x.decision_id "
                "WHERE x.run_id=?",
                (run_id,),
            ).fetchone()[0]
        maximum = min(
            self.snapshot.program.limits.maximum_requests,
            self.snapshot.program.execution_policy.limits.max_requests_per_run,
        )
        return max(0, maximum - used - mcp)

    async def run(self, run_id: str, *, limits=LoopLimits()) -> EngagementResult:
        self.database.require_active_assessment(run_id, self.snapshot)
        if self.cancelled():
            return EngagementResult(0, 0, "Operator cancelled planning", False)
        view = self.store.read(run_id)
        if any(c["status"] in {"planned", "executing"} for c in view.cycles):
            raise ValueError("Unresolved planning cycle; pause, inspect and acknowledge interruption before resuming")
        try:
            discovery_gaps = seed_input_candidates(
                self.database,
                self.snapshot,
                run_id,
                data_root=self.data_root,
                max_artifacts=self.max_discovery_artifacts,
            )
        except (OSError, ValueError) as exc:
            self.store.gap(
                run_id,
                "native_input_discovery",
                f"Saved evidence could not be read or validated ({type(exc).__name__}); no planning action ran",
            )
            raise
        for gap in discovery_gaps:
            self.store.gap(run_id, "native_input_discovery", gap)
        with self.database.transaction() as connection:
            artifact_count = connection.execute(
                "SELECT COUNT(*) FROM artifacts WHERE run_id=? AND scope_hash=?", (run_id, self.snapshot.scope_hash)
            ).fetchone()[0]
        if artifact_count > self.max_discovery_artifacts:
            self.store.gap(
                run_id,
                "native_input_discovery",
                f"Existing input discovery examines at most {self.max_discovery_artifacts} saved artifacts; additional observations remain untested",
            )
        view = self.store.refresh(run_id)
        dossier_ctx = None
        try:
            dossier = TargetIntelligenceBuilder(
                self.database,
                data_root=self.data_root,
                pii_patterns=self.app_config.redaction.pii_patterns,
            ).build(run_id, max_artifacts=self.max_discovery_artifacts)
            if dossier.endpoint_count or dossier.caido_entry_count or dossier.anomalies or dossier.identifier_flows:
                dossier_ctx = dossier.to_prompt_context(
                    max_chars=2400,
                    pii_patterns=self.app_config.redaction.pii_patterns,
                )
        except ValueError:
            dossier_ctx = None
        knowledge = ()
        deadline = time.monotonic() + limits.maximum_seconds
        calls, iterations = 0, 0
        cycle_id = None
        reason = "Planning iteration limit reached"
        failed = False
        with ExitStack() as stack:
            session_started = False
            if self.retriever:
                try:
                    if hasattr(self.ollama, "model_session"):
                        stack.enter_context(self._model_session(run_id))
                        session_started = True
                    # The CLI binds retrieval to this same managed client, so
                    # embedding residency is checked and unloaded before chat.
                    query = "Safe bounded assessment " + " ".join(f.vulnerability_type for f in view.findings[:6])
                    knowledge = self.retriever(safe_text(query, 2000, self.app_config.redaction.pii_patterns))
                except Exception as exc:
                    self.store.gap(
                        run_id,
                        "knowledge_retrieval",
                        f"Model session/retrieval failed ({type(exc).__name__}); no planning action ran",
                    )
                    raise
            for _ in range(limits.maximum_iterations):
                cycle_started = time.monotonic()
                if self.cancelled():
                    reason = "Operator cancelled planning"
                    break
                if time.monotonic() >= deadline:
                    reason = "Planning time budget reached"
                    break
                if calls >= limits.maximum_tool_calls:
                    reason = "Planning tool-call budget reached"
                    break
                self.database.require_active_assessment(run_id, self.snapshot)
                view = self.store.refresh(run_id)
                choices, gaps = choices_for(
                    view, self.snapshot, gateway=self.gateway, native_service=self.native_service
                )
                counts = Counter()
                for cycle in view.cycles:
                    if cycle["action_fingerprint"] and cycle["proposal_json"]:
                        counts[json.loads(cycle["proposal_json"]).get("capability")] += 1
                filtered = []
                remaining_requests = self._remaining_requests(run_id)
                for choice in choices:
                    if self.allowed_capabilities is not None and choice.capability not in self.allowed_capabilities:
                        gaps.append(f"{choice.capability}: outside the selected assessment areas")
                    elif (
                        max(1, choice.request_cost) + calls > limits.maximum_tool_calls
                        or choice.request_cost > remaining_requests
                        or counts[choice.capability] >= limits.maximum_per_capability
                    ):
                        gaps.append(f"{choice.capability}: planning execution budget exhausted")
                    else:
                        filtered.append(replace(choice, number=len(filtered) + 1))
                choices = filtered
                for gap in gaps:
                    self.store.gap(run_id, "capability_registry", gap)
                # Gap persistence is itself part of the state being proposed on.
                view = self.store.read(run_id)
                bounds = {
                    "request_budget_remaining": remaining_requests,
                    "tool_calls_remaining": limits.maximum_tool_calls - calls,
                    "planning_iterations_remaining": limits.maximum_iterations - iterations,
                    "per_capability_used": dict(counts),
                }
                context = _bounded_planning_context(
                    view,
                    choices,
                    gaps,
                    knowledge=knowledge,
                    pii_patterns=self.app_config.redaction.pii_patterns,
                    dossier_ctx=dossier_ctx,
                    bounds=bounds,
                )
                output_schema = proposal_response_schema(choices)
                cycle_id = self.journal.begin(
                    run_id, view.state_hash, self.app_config.models.chat.primary, context, output_schema=output_schema
                )
                iterations += 1
                proposal = None
                selected = None
                stage = "propose"
                try:
                    self._event(cycle_id, run_id, "observe", "completed")
                    self._event(
                        cycle_id,
                        run_id,
                        "analyse",
                        "completed",
                        duration_ms=int((time.monotonic() - cycle_started) * 1000),
                    )
                    self._event(cycle_id, run_id, "propose", "started")
                    if not session_started and hasattr(self.ollama, "model_session"):
                        stack.enter_context(self._model_session(run_id))
                        session_started = True
                    response = self.ollama.chat(
                        self.app_config.models.chat.primary,
                        [
                            {"role": "system", "content": SYSTEM_PROMPT},
                            {"role": "user", "content": json.dumps(context, sort_keys=True)},
                        ],
                        output_schema=output_schema,
                        options={
                            "temperature": self.app_config.analysis.temperature,
                            "num_ctx": self.app_config.analysis.context_size,
                            "num_predict": self.app_config.analysis.maximum_output_tokens,
                        },
                        keep_alive=0,
                        think=False,
                    )
                    if len(response.content.encode()) > 20_000:
                        raise ValueError("model proposal exceeds the output limit")
                    self.journal.record_response(cycle_id, run_id, response)
                    self._event(
                        cycle_id, run_id, "propose", "completed", duration_ms=getattr(response, "elapsed_ms", None)
                    )
                    stage = "validate"
                    proposal = PlannerProposal.model_validate_json(response.content)
                    selected = validate_proposal(proposal, choices)
                    self.database.require_active_assessment(run_id, self.snapshot)
                    if self.cancelled() or time.monotonic() >= deadline:
                        raise ValueError("planning was cancelled or its time budget expired before dispatch")
                    if self.store.refresh(run_id).state_hash != view.state_hash:
                        raise ValueError("Engagement changed during reasoning; stale proposal was not executed")
                    self._event(
                        cycle_id, run_id, "validate", "accepted", capability=selected.capability if selected else None
                    )
                    if selected is None:
                        reason = safe_text(proposal.rationale, 1000, self.app_config.redaction.pii_patterns)
                        self.journal.finish(
                            cycle_id,
                            run_id,
                            "completed" if proposal.decision == "stop" else "needs_review",
                            reason,
                            proposal=proposal,
                        )
                        self._event(
                            cycle_id,
                            run_id,
                            "record",
                            proposal.decision,
                            duration_ms=int((time.monotonic() - cycle_started) * 1000),
                        )
                        break
                    self.journal.claim(cycle_id, run_id, proposal, selected)
                    execution_cycle = cycle_id
                    stage = "execute"
                    execution_started = time.monotonic()
                    self._event(cycle_id, run_id, "execute", "started", capability=selected.capability)
                    if selected.plan:
                        finding = next(f for f in view.findings if f.finding_id == selected.hypothesis)
                        result = AutonomousRunner(self.database, self.snapshot, data_root=self.data_root).run(
                            run_id,
                            maximum_actions=selected.request_cost,
                            finding_ids=(selected.hypothesis,),
                            cancelled=lambda: self.cancelled() or time.monotonic() >= deadline,
                            expected_plan=selected.plan,
                            expected_finding_hash=hashlib.sha256(finding.model_dump_json().encode("utf-8")).hexdigest(),
                        )
                        calls += result.attempted
                        with self.database.transaction() as connection:
                            step = connection.execute(
                                "SELECT * FROM planner_steps WHERE run_id=? AND scope_hash=? AND finding_id=? ORDER BY rowid DESC LIMIT 1",
                                (run_id, self.snapshot.scope_hash, selected.hypothesis),
                            ).fetchone()
                        if step is None:
                            raise ValueError("selected capability produced no execution ledger entry")
                        status = (
                            "completed"
                            if result.attempted and not result.stop_reason and not result.blocked
                            else "needs_review"
                        )
                        reason = result.stop_reason or step["reason"]
                        self._event(
                            cycle_id,
                            run_id,
                            "execute",
                            status,
                            capability=selected.capability,
                            duration_ms=int((time.monotonic() - execution_started) * 1000),
                        )
                        self.journal.finish(
                            cycle_id,
                            run_id,
                            status,
                            reason,
                            step_id=step["step_id"],
                            evidence_ids=json.loads(step["evidence_ids_json"]),
                        )
                        self._event(
                            cycle_id,
                            run_id,
                            "record",
                            status,
                            capability=selected.capability,
                            evidence_ids=json.loads(step["evidence_ids_json"]),
                            duration_ms=int((time.monotonic() - cycle_started) * 1000),
                        )
                        cycle_id = None
                        if status != "completed":
                            failed = True
                            break
                    elif selected.native_tool:
                        if self.native_service is None:
                            raise ValueError("Selected native capability has no configured execution host")
                        calls += 1
                        native = self.native_service.execute(
                            selected.native_tool,
                            selected.arguments,
                            cycle_id=cycle_id,
                            cancelled=lambda: self.cancelled() or time.monotonic() >= deadline,
                        )
                        self.journal.finish(
                            cycle_id, run_id, native.status, native.reason, evidence_ids=native.evidence_ids
                        )
                        self._event(
                            cycle_id,
                            run_id,
                            "execute",
                            native.status,
                            capability=selected.capability,
                            duration_ms=int((time.monotonic() - execution_started) * 1000),
                        )
                        self._event(
                            cycle_id,
                            run_id,
                            "record",
                            native.status,
                            capability=selected.capability,
                            evidence_ids=native.evidence_ids,
                        )
                        cycle_id = None
                        if native.status != "completed":
                            reason, failed = native.reason, True
                            break
                    else:
                        # Arguments are fixed by the reviewed choice, never read
                        # from model text at the execution boundary.
                        result = await self.gateway.handle_ollama_tool_call(
                            {"function": {"name": selected.mcp_function, "arguments": {}}}
                        )
                        calls += 1
                        self._event(
                            cycle_id,
                            run_id,
                            "execute",
                            "blocked" if result.stop_reason else "completed",
                            capability=selected.capability,
                            duration_ms=int((time.monotonic() - execution_started) * 1000),
                        )
                        self.journal.finish(
                            cycle_id,
                            run_id,
                            "blocked" if result.stop_reason else "completed",
                            result.stop_reason or "Gateway result recorded",
                            mcp_execution_id=result.execution_id,
                            evidence_ids=(result.evidence_id,),
                        )
                        self._event(
                            cycle_id,
                            run_id,
                            "record",
                            "blocked" if result.stop_reason else "completed",
                            capability=selected.capability,
                            evidence_ids=(result.evidence_id,),
                            duration_ms=int((time.monotonic() - cycle_started) * 1000),
                        )
                        cycle_id = None
                        if result.stop_reason:
                            reason, failed = result.stop_reason, True
                            break
                    view = self.store.refresh(run_id)
                    self._event(execution_cycle, run_id, "replan", "ready", capability=selected.capability)
                    cycle_id = None
                except Exception as exc:
                    reason = (
                        "Invalid structured model proposal; schema validation failed (response hash retained)"
                        if isinstance(exc, ValidationError)
                        else safe_text(f"{type(exc).__name__}: {exc}", 1600, self.app_config.redaction.pii_patterns)
                    )
                    if cycle_id is not None:
                        from prometheus.mcp_tools.gateway import MCPGatewayError

                        execution_id = exc.execution_id if isinstance(exc, MCPGatewayError) else None
                        if execution_id:
                            calls += 1  # A timed-out/failed dispatched tool is still an attempted call.
                        self._event(
                            cycle_id,
                            run_id,
                            stage,
                            "failed",
                            capability=selected.capability if selected else None,
                            error_category=type(exc).__name__,
                            duration_ms=int((time.monotonic() - cycle_started) * 1000),
                        )
                        self.journal.finish(
                            cycle_id, run_id, "failed", reason, proposal=proposal, mcp_execution_id=execution_id
                        )
                    else:
                        self.store.gap(run_id, "post_execution_processing", reason)
                    failed = True
                    break
            else:
                reason = "Planning iteration limit reached"
        return EngagementResult(iterations, calls, reason, failed)
