# SPDX-License-Identifier: AGPL-3.0-only
"""SQLite persistence foundation for scoped jobs and evidence provenance."""

from __future__ import annotations

import hashlib
import json
import os
import re
import sqlite3
import threading
import time
import uuid
from collections.abc import Iterator
from contextlib import closing, contextmanager
from datetime import UTC, datetime
from pathlib import Path
from typing import TYPE_CHECKING

if TYPE_CHECKING:
    from prometheus.autonomous_planner import PlannedAction
    from prometheus.findings import FindingRecord
    from prometheus.policy import PolicyEngine

from prometheus.config import ExecutionPolicyConfig, ProgramConfig
from prometheus.database_recon import ReconStorageMixin
from prometheus.database_schema import (
    ensure_columns as _ensure_columns_helper,
)
from prometheus.database_schema import (
    initialize_database as _initialize_database,
)
from prometheus.policy import PolicyDecision
from prometheus.redaction import redact_sensitive_text
from prometheus.scope import RunScopeSnapshot, redact_url_for_log


def _preserve_existing_database(target: Path) -> None:
    """Copy a pre-rename database once; the former file remains as a backup."""
    if target.name != "prometheus.sqlite3" or target.exists():
        return
    former = target.with_name("recon_agent.sqlite3")
    if not former.is_file():
        return
    temporary = target.with_name(f".{target.name}.{uuid.uuid4().hex}.tmp")
    try:
        with closing(sqlite3.connect(former.resolve().as_uri() + "?mode=ro", uri=True)) as source:
            with closing(sqlite3.connect(temporary)) as destination:
                source.backup(destination)
                if destination.execute("PRAGMA integrity_check").fetchone()[0] != "ok":
                    raise ValueError("existing database copy failed integrity check")
        if not target.exists():
            os.replace(temporary, target)
    except (OSError, sqlite3.Error, ValueError) as exc:
        raise ValueError("could not preserve the existing assessment database") from exc
    finally:
        temporary.unlink(missing_ok=True)


def _utc_now() -> str:
    return datetime.now(UTC).isoformat()


def _redact_json_strings(value: object) -> object:
    if isinstance(value, dict):
        return {str(key): _redact_json_strings(child) for key, child in value.items()}
    if isinstance(value, (tuple, list)):
        return [_redact_json_strings(child) for child in value]
    if isinstance(value, str):
        return redact_sensitive_text(value)
    return value


class Database(ReconStorageMixin):
    """A serialized SQLite connection with foreign keys and explicit transactions."""

    def __init__(self, path: str | Path = "state/prometheus.sqlite3") -> None:
        self.path = str(path)
        if self.path != ":memory:":
            Path(self.path).parent.mkdir(parents=True, exist_ok=True)
            _preserve_existing_database(Path(self.path))
        self._lock = threading.RLock()
        self._connection = sqlite3.connect(self.path, isolation_level=None, check_same_thread=False)
        self._connection.row_factory = sqlite3.Row
        self._connection.execute("PRAGMA foreign_keys = ON")
        self._initialize()

    def _initialize(self) -> None:
        with self._lock:
            _initialize_database(self._connection)

    def _ensure_columns(self, table: str, columns: dict[str, str]) -> None:
        _ensure_columns_helper(self._connection, table, columns)

    @contextmanager
    def transaction(self) -> Iterator[sqlite3.Connection]:
        """Serialize writes; nested units use savepoints under the same RLock.

        Inner helpers retain their rollback boundary without committing an outer
        reconciliation. No other thread can join the connection's transaction.
        """
        with self._lock:
            nested = self._connection.in_transaction
            savepoint = "prometheus_" + uuid.uuid4().hex if nested else None
            self._connection.execute(f"SAVEPOINT {savepoint}" if nested else "BEGIN IMMEDIATE")
            try:
                yield self._connection
                if nested:
                    self._connection.execute(f"RELEASE SAVEPOINT {savepoint}")
                else:
                    self._connection.commit()
            except BaseException:
                if nested:
                    self._connection.execute(f"ROLLBACK TO SAVEPOINT {savepoint}")
                    self._connection.execute(f"RELEASE SAVEPOINT {savepoint}")
                else:
                    self._connection.rollback()
                raise

    def save_program(self, program: ProgramConfig, snapshot: RunScopeSnapshot) -> None:
        if program != snapshot.program:
            raise ValueError("program config does not match the supplied immutable scope snapshot")
        now = _utc_now()
        profile_json = json.dumps(program.model_dump(mode="json"), sort_keys=True, separators=(",", ":"))
        with self.transaction() as connection:
            connection.execute(
                """INSERT INTO programs(program_id, scope_hash, profile_json, created_at, updated_at)
                   VALUES (?, ?, ?, ?, ?)
                   ON CONFLICT(program_id) DO UPDATE SET
                     scope_hash=excluded.scope_hash,
                     profile_json=excluded.profile_json,
                     updated_at=excluded.updated_at""",
                (program.program_id, snapshot.scope_hash, profile_json, now, now),
            )

    def create_run(self, snapshot: RunScopeSnapshot, *, status: str = "created") -> str:
        if not status.strip():
            raise ValueError("run status cannot be empty")
        run_id = str(uuid.uuid4())
        now = _utc_now()
        profile_json = json.dumps(snapshot.program.model_dump(mode="json"), sort_keys=True, separators=(",", ":"))
        snapshot_json = json.dumps(
            {
                "program": snapshot.program.model_dump(mode="json"),
                "scope_hash": snapshot.scope_hash,
                "snapshot_created_at": snapshot.created_at.isoformat(),
            },
            sort_keys=True,
            separators=(",", ":"),
        )
        with self.transaction() as connection:
            connection.execute(
                """INSERT INTO programs(program_id, scope_hash, profile_json, created_at, updated_at)
                   VALUES (?, ?, ?, ?, ?)
                   ON CONFLICT(program_id) DO UPDATE SET
                     scope_hash=excluded.scope_hash,
                     profile_json=excluded.profile_json,
                     updated_at=excluded.updated_at""",
                (snapshot.program.program_id, snapshot.scope_hash, profile_json, now, now),
            )
            connection.execute(
                """INSERT INTO runs(run_id, program_id, scope_hash, snapshot_json, started_at, status)
                   VALUES (?, ?, ?, ?, ?, ?)""",
                (run_id, snapshot.program.program_id, snapshot.scope_hash, snapshot_json, now, status),
            )
        return run_id

    def reserve_planner_step(
        self,
        run_id: str,
        snapshot: RunScopeSnapshot,
        finding: FindingRecord,
        plan: PlannedAction,
    ) -> tuple[str, bool]:
        """Persist a bounded decision once; an existing step is never auto-replayed."""
        self.require_active_assessment(run_id, snapshot)
        if (
            finding.run_id != run_id
            or finding.scope_hash != snapshot.scope_hash
            or finding.program_id != snapshot.program.program_id
            or plan.finding_id != finding.finding_id
        ):
            raise ValueError("planner step does not match the active assessment")
        input_hash = hashlib.sha256(finding.model_dump_json().encode("utf-8")).hexdigest()
        identity = {
            "finding_id": finding.finding_id,
            "input_hash": input_hash,
            "policy_hash": snapshot.policy_hash,
            "tool_name": plan.tool_name,
            "form_fields": plan.form_fields,
            "method": plan.method,
            "plan_status": plan.status,
            "plan_reason": plan.policy_reason,
            "target_url_hash": hashlib.sha256((plan.target_url or "").encode("utf-8")).hexdigest(),
        }
        step_hash = hashlib.sha256(
            json.dumps(identity, sort_keys=True, separators=(",", ":")).encode("utf-8")
        ).hexdigest()
        plan_record = {
            "form_fields": plan.form_fields,
            "status": plan.status,
            "tool_name": plan.tool_name,
            "action_class": plan.action_class,
            "method": plan.method,
            "target_url": redact_url_for_log(plan.target_url) if plan.target_url else None,
            "purpose": plan.purpose,
            "expected_impact": plan.expected_impact,
            "risk": plan.risk,
            "policy_reason": plan.policy_reason,
            "knowledge_references": plan.knowledge_references[:5],
        }
        initial_status = "planned" if plan.status == "ready" else plan.status
        now = _utc_now()
        with self.transaction() as connection:
            prior = connection.execute(
                "SELECT step_id FROM planner_steps WHERE run_id=? AND step_hash=?",
                (run_id, step_hash),
            ).fetchone()
            if prior is not None:
                return prior["step_id"], False
            step_id = str(uuid.uuid4())
            connection.execute(
                """INSERT INTO planner_steps (
                    step_id, run_id, scope_hash, policy_hash, finding_id, input_hash,
                    step_hash, plan_json, knowledge_chunk_ids_json, status, reason,
                    created_at, updated_at
                ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)""",
                (
                    step_id,
                    run_id,
                    snapshot.scope_hash,
                    snapshot.policy_hash,
                    finding.finding_id,
                    input_hash,
                    step_hash,
                    json.dumps(_redact_json_strings(plan_record), sort_keys=True),
                    json.dumps(plan.knowledge_chunk_ids[:5]),
                    initial_status,
                    redact_sensitive_text(plan.policy_reason),
                    now,
                    now,
                ),
            )
        return step_id, True

    def begin_planner_step(self, step_id: str) -> None:
        with self.transaction() as connection:
            changed = connection.execute(
                "UPDATE planner_steps SET status='executing', updated_at=? WHERE step_id=? AND status='planned'",
                (_utc_now(), step_id),
            ).rowcount
            if changed != 1:
                raise ValueError("planner step is not available for execution")

    def finish_planner_step(
        self,
        step_id: str,
        *,
        status: str,
        reason: str,
        action_id: str | None = None,
        request_id: str | None = None,
        evidence_ids: tuple[str, ...] = (),
    ) -> None:
        if status not in {"completed", "blocked", "needs_review"}:
            raise ValueError("invalid planner step result")
        with self.transaction() as connection:
            changed = connection.execute(
                """UPDATE planner_steps SET status=?, reason=?, action_id=?,
                   request_id=?, evidence_ids_json=?, updated_at=?
                   WHERE step_id=? AND status='executing'""",
                (
                    status,
                    redact_sensitive_text(reason),
                    action_id,
                    request_id,
                    json.dumps(evidence_ids),
                    _utc_now(),
                    step_id,
                ),
            ).rowcount
            if changed != 1:
                raise ValueError("planner step is not executing")

    def record_policy_decision(
        self,
        run_id: str,
        scope_hash: str,
        decision: PolicyDecision,
        *,
        tool_version: str | None = None,
        tool_schema_hash: str | None = None,
    ) -> None:
        """Persist one policy decision only against the run's frozen profile."""
        if tool_schema_hash is not None and not re.fullmatch(r"[0-9a-f]{64}", tool_schema_hash):
            raise ValueError("tool_schema_hash must be a lowercase SHA-256 digest")
        with self.transaction() as connection:
            run = connection.execute(
                "SELECT scope_hash, snapshot_json FROM runs WHERE run_id=?",
                (run_id,),
            ).fetchone()
            if run is None or run["scope_hash"] != scope_hash:
                raise ValueError("policy decision does not match an existing run and scope")
            try:
                snapshot = json.loads(run["snapshot_json"])
                execution_policy = ExecutionPolicyConfig.model_validate(snapshot["program"]["execution_policy"])
            except (KeyError, TypeError, json.JSONDecodeError, ValueError) as exc:
                raise ValueError("run snapshot has no valid frozen execution policy") from exc
            if execution_policy.policy_hash != decision.policy_hash:
                raise ValueError("policy decision hash does not match the run-frozen policy")
            connection.execute(
                """INSERT INTO policy_decisions(
                     decision_id, execution_id, run_id, scope_hash, policy_hash, tool_name,
                     tool_version, tool_schema_hash, normalized_target, method, activity_class,
                     allowed, request_budget_cost, proposal_hash, rationale, created_at
                   ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)""",
                (
                    decision.decision_id,
                    decision.execution_id,
                    run_id,
                    scope_hash,
                    decision.policy_hash,
                    decision.tool_name,
                    tool_version,
                    tool_schema_hash,
                    decision.normalized_target,
                    decision.method,
                    decision.action_class,
                    int(decision.allowed),
                    decision.request_budget_cost,
                    decision.proposal_hash,
                    decision.reason,
                    decision.decided_at.isoformat(),
                ),
            )

    def record_mcp_tool_discovery(
        self,
        run_id: str,
        scope_hash: str,
        config_hash: str,
        *,
        server_name: str,
        server_version: str,
        source_url: str,
        tool_name: str,
        tool_schema_hash: str,
        input_schema_json: str,
        output_schema_json: str | None,
        annotations_json: str,
        description: str,
        activity_class: str,
        locally_enabled: bool,
        schema_pinned: bool,
    ) -> None:
        if any(not re.fullmatch(r"[0-9a-f]{64}", digest) for digest in (scope_hash, config_hash, tool_schema_hash)):
            raise ValueError("MCP discovery hashes must be lowercase SHA-256 digests")
        if activity_class not in {
            "unclassified",
            "passive_collection",
            "low_impact_validation",
            "active_validation",
        }:
            raise ValueError("MCP discovery activity class is invalid")
        try:
            schema_value = json.loads(input_schema_json)
            annotation_value = json.loads(annotations_json)
            if not isinstance(schema_value, dict) or not isinstance(annotation_value, dict):
                raise ValueError("MCP discovery schemas and annotations must be JSON objects")
        except json.JSONDecodeError as exc:
            raise ValueError("MCP discovery schema serialization is invalid") from exc
        schema_json = json.dumps(
            _redact_json_strings(schema_value),
            sort_keys=True,
            separators=(",", ":"),
            ensure_ascii=False,
            default=str,
        )
        if output_schema_json is None:
            output_schema_value = None
        else:
            try:
                output_schema_value = json.loads(output_schema_json)
            except json.JSONDecodeError as exc:
                raise ValueError("MCP output schema serialization is invalid") from exc
            if not isinstance(output_schema_value, dict):
                raise ValueError("MCP output schema must be a JSON object")
            output_schema_value = _redact_json_strings(output_schema_value)
        output_schema_json = (
            json.dumps(
                output_schema_value,
                sort_keys=True,
                separators=(",", ":"),
                ensure_ascii=False,
                default=str,
            )
            if output_schema_value is not None
            else None
        )
        annotation_json = json.dumps(
            _redact_json_strings(annotation_value),
            sort_keys=True,
            separators=(",", ":"),
            ensure_ascii=False,
            default=str,
        )
        now = _utc_now()
        with self.transaction() as connection:
            run = connection.execute(
                "SELECT status, mcp_config_hash FROM runs WHERE run_id=? AND scope_hash=?",
                (run_id, scope_hash),
            ).fetchone()
            if run is None or run["status"] != "active" or run["mcp_config_hash"] != config_hash:
                raise ValueError("MCP discovery must match the active run's frozen Gateway configuration")
            connection.execute(
                """INSERT INTO mcp_tool_discoveries(
                     discovery_id, run_id, scope_hash, config_hash, server_name, server_version,
                     source_url, tool_name, tool_schema_hash, input_schema_json, output_schema_json,
                     annotations_json,
                     description, activity_class, locally_enabled, schema_pinned, discovered_at
                   ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)""",
                (
                    str(uuid.uuid4()),
                    run_id,
                    scope_hash,
                    config_hash,
                    server_name,
                    server_version,
                    redact_sensitive_text(source_url),
                    tool_name,
                    tool_schema_hash,
                    schema_json,
                    output_schema_json,
                    annotation_json,
                    redact_sensitive_text(description),
                    activity_class,
                    int(locally_enabled),
                    int(schema_pinned),
                    now,
                ),
            )

    def begin_mcp_tool_execution(
        self,
        run_id: str,
        scope_hash: str,
        decision: PolicyDecision,
        *,
        server_name: str,
        server_version: str | None,
        tool_name: str,
        tool_schema_hash: str,
        input_preview_json: str,
    ) -> PolicyDecision:
        if not decision.allowed:
            raise ValueError("denied policy decisions cannot start MCP executions")
        try:
            input_preview = json.loads(input_preview_json)
        except (TypeError, json.JSONDecodeError) as exc:
            raise ValueError("MCP input preview must be valid JSON") from exc
        if not isinstance(input_preview, dict) or len(input_preview_json.encode("utf-8")) > 100_000:
            raise ValueError("MCP input preview must be an object within the 100 KB cap")
        now = _utc_now()
        with self.transaction() as connection:
            active = connection.execute(
                "SELECT status, stop_reason, snapshot_json FROM runs WHERE run_id=? AND scope_hash=?",
                (run_id, scope_hash),
            ).fetchone()
            if active is None or active["status"] != "active" or active["stop_reason"]:
                raise ValueError("MCP execution requires an active, unstopped assessment")
            try:
                frozen = json.loads(active["snapshot_json"])
                program = ProgramConfig.model_validate(frozen["program"])
                policy = program.execution_policy
            except (KeyError, TypeError, json.JSONDecodeError, ValueError) as exc:
                raise ValueError("run snapshot has no valid frozen MCP execution policy") from exc
            if policy.policy_hash != decision.policy_hash:
                raise ValueError("MCP decision does not match the run-frozen policy")

            maximum_budget = min(
                program.limits.maximum_requests,
                policy.limits.max_requests_per_run,
            )
            maximum_concurrency = min(
                program.limits.concurrency,
                policy.limits.max_concurrency,
            )
            existing_request_cost = int(
                connection.execute(
                    """SELECT COUNT(*) FROM requests WHERE run_id=? AND scope_hash=?
                   AND scope_decision='allowed'""",
                    (run_id, scope_hash),
                ).fetchone()[0]
            )
            existing_tool_cost = int(
                connection.execute(
                    """SELECT COALESCE(SUM(p.request_budget_cost), 0)
                   FROM mcp_tool_executions AS e
                   JOIN policy_decisions AS p ON p.decision_id=e.decision_id
                   WHERE e.run_id=? AND e.scope_hash=?""",
                    (run_id, scope_hash),
                ).fetchone()[0]
            )
            running_tools = int(
                connection.execute(
                    """SELECT COUNT(*) FROM mcp_tool_executions
                   WHERE run_id=? AND scope_hash=? AND status='running'""",
                    (run_id, scope_hash),
                ).fetchone()[0]
            )
            running_requests = int(
                connection.execute(
                    """SELECT COUNT(*) FROM requests WHERE run_id=? AND scope_hash=?
                   AND scope_decision='allowed' AND status_code IS NULL""",
                    (run_id, scope_hash),
                ).fetchone()[0]
            )
            denial_reason = None
            if existing_request_cost + existing_tool_cost + decision.request_budget_cost > maximum_budget:
                denial_reason = "run-wide request budget is exhausted"
            elif running_tools + running_requests >= maximum_concurrency:
                denial_reason = "run-wide concurrency limit is exhausted"
            if denial_reason is not None:
                from dataclasses import replace

                decision = replace(decision, allowed=False, reason=denial_reason)

            if tool_schema_hash is not None and not re.fullmatch(r"[0-9a-f]{64}", tool_schema_hash):
                raise ValueError("tool_schema_hash must be a lowercase SHA-256 digest")
            connection.execute(
                """INSERT INTO policy_decisions(
                     decision_id, execution_id, run_id, scope_hash, policy_hash, tool_name,
                     tool_version, tool_schema_hash, normalized_target, method, activity_class,
                     allowed, request_budget_cost, proposal_hash, rationale, created_at
                   ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)""",
                (
                    decision.decision_id,
                    decision.execution_id,
                    run_id,
                    scope_hash,
                    decision.policy_hash,
                    decision.tool_name,
                    server_version,
                    tool_schema_hash,
                    decision.normalized_target,
                    decision.method,
                    decision.action_class,
                    int(decision.allowed),
                    decision.request_budget_cost,
                    decision.proposal_hash,
                    decision.reason,
                    decision.decided_at.isoformat(),
                ),
            )
            if not decision.allowed:
                return decision
            connection.execute(
                """INSERT INTO mcp_tool_executions(
                     execution_id, decision_id, run_id, scope_hash, server_name, server_version,
                     tool_name, tool_schema_hash, input_hash, input_preview_json, status, started_at
                   ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, 'running', ?)""",
                (
                    decision.execution_id,
                    decision.decision_id,
                    run_id,
                    scope_hash,
                    server_name,
                    server_version,
                    tool_name,
                    tool_schema_hash,
                    decision.proposal_hash,
                    input_preview_json,
                    now,
                ),
            )
            return decision

    def reserve_request_rate_slot(self, run_id: str, scope_hash: str, hostname: str, interval_seconds: float) -> float:
        if not hostname or not 0 < interval_seconds <= 60:
            raise ValueError("rate-limit reservation requires a hostname and bounded interval")
        return self._reserve_request_rate_slot(run_id, scope_hash, hostname, interval_seconds)

    def bind_mcp_config(self, run_id: str, scope_hash: str, config_hash: str) -> None:
        if not re.fullmatch(r"[0-9a-f]{64}", config_hash):
            raise ValueError("MCP configuration hash must be a lowercase SHA-256 digest")
        with self.transaction() as connection:
            run = connection.execute(
                "SELECT status, mcp_config_hash FROM runs WHERE run_id=? AND scope_hash=?",
                (run_id, scope_hash),
            ).fetchone()
            if run is None or run["status"] != "active":
                raise ValueError("MCP configuration can only be bound to an active assessment")
            existing = run["mcp_config_hash"]
            if existing is not None and existing != config_hash:
                raise ValueError("MCP configuration differs from the version bound to this assessment")
            if existing is None:
                connection.execute(
                    "UPDATE runs SET mcp_config_hash=? WHERE run_id=? AND scope_hash=?",
                    (config_hash, run_id, scope_hash),
                )

    def finish_mcp_tool_execution(
        self,
        execution_id: str,
        *,
        status: str,
        output_hash: str | None = None,
        artifact_id: str | None = None,
        evidence_id: str | None = None,
        error_summary: str | None = None,
    ) -> None:
        if status not in {"completed", "failed", "timed_out"}:
            raise ValueError("invalid MCP execution terminal state")
        if output_hash is not None and not re.fullmatch(r"[0-9a-f]{64}", output_hash):
            raise ValueError("MCP output hash must be a lowercase SHA-256 digest")
        safe_error = " ".join(redact_sensitive_text(error_summary or "").split())[:500] or None
        with self.transaction() as connection:
            changed = connection.execute(
                """UPDATE mcp_tool_executions SET status=?, output_hash=?, artifact_id=?,
                     evidence_id=?, error_summary=?, finished_at=?
                   WHERE execution_id=? AND status='running'""",
                (status, output_hash, artifact_id, evidence_id, safe_error, _utc_now(), execution_id),
            ).rowcount
            if changed != 1:
                raise ValueError("MCP execution is missing or already finalized")

    def activate_assessment(
        self,
        run_id: str,
        snapshot: RunScopeSnapshot,
        *,
        operator_identity_label: str,
        confirmed_scope_hash: str,
        confirmed_policy_hash: str,
    ) -> None:
        """Activate only after the operator confirms the exact frozen scope and policy."""
        operator = self._safe_operator_label(operator_identity_label)
        if confirmed_scope_hash != snapshot.scope_hash or confirmed_policy_hash != snapshot.policy_hash:
            raise ValueError("assessment confirmation does not match the exact scope and policy hashes")
        now = _utc_now()
        with self.transaction() as connection:
            row = connection.execute(
                "SELECT status, scope_hash, snapshot_json FROM runs WHERE run_id=?",
                (run_id,),
            ).fetchone()
            if row is None or row["scope_hash"] != snapshot.scope_hash:
                raise ValueError("assessment run does not match the supplied scope snapshot")
            if row["status"] != "created":
                raise ValueError("only a newly created assessment can be activated")
            stored = json.loads(row["snapshot_json"])
            if stored.get("scope_hash") != snapshot.scope_hash:
                raise ValueError("stored run snapshot has a different scope hash")
            frozen_policy = ExecutionPolicyConfig.model_validate(stored["program"]["execution_policy"])
            if frozen_policy.policy_hash != snapshot.policy_hash:
                raise ValueError("stored run snapshot has a different policy hash")
            connection.execute("UPDATE runs SET status='active' WHERE run_id=?", (run_id,))
            connection.execute(
                """INSERT INTO assessment_events(
                     event_id, run_id, scope_hash, policy_hash, event_type,
                     operator_identity_label, rationale, created_at
                   ) VALUES (?, ?, ?, ?, 'activated', ?, ?, ?)""",
                (
                    str(uuid.uuid4()),
                    run_id,
                    snapshot.scope_hash,
                    snapshot.policy_hash,
                    operator,
                    "Operator confirmed the exact frozen scope and execution policy.",
                    now,
                ),
            )

    def require_active_assessment(self, run_id: str, snapshot: RunScopeSnapshot) -> None:
        """Require an active run whose complete frozen profile matches the supplied snapshot."""
        with self.transaction() as connection:
            row = connection.execute(
                "SELECT status, stop_reason, scope_hash, snapshot_json FROM runs WHERE run_id=?",
                (run_id,),
            ).fetchone()
            if row is None or row["scope_hash"] != snapshot.scope_hash:
                raise ValueError("assessment run does not match the supplied frozen snapshot")
            try:
                stored = json.loads(row["snapshot_json"])
            except (TypeError, json.JSONDecodeError) as exc:
                raise ValueError("assessment run has an invalid frozen snapshot") from exc
            if stored.get("scope_hash") != snapshot.scope_hash or stored.get("program") != snapshot.program.model_dump(
                mode="json"
            ):
                raise ValueError("assessment run does not match the supplied frozen snapshot")
            if row["status"] != "active" or row["stop_reason"]:
                raise ValueError("crawl requires an active assessment")

    def system_transition_if_active(
        self,
        run_id: str,
        snapshot: RunScopeSnapshot,
        *,
        transition: str,
        rationale: str,
    ) -> bool:
        """Pause or stop only if a worker still owns an active, matching assessment."""
        if transition not in {"pause", "stop"}:
            raise ValueError("system transition must be pause or stop")
        reason = self._safe_operator_label(rationale)
        now = _utc_now()
        new_status = "paused" if transition == "pause" else "stopped"
        event_type = "paused" if transition == "pause" else "stopped"
        with self.transaction() as connection:
            row = connection.execute(
                "SELECT status, scope_hash, snapshot_json FROM runs WHERE run_id=?",
                (run_id,),
            ).fetchone()
            if row is None or row["scope_hash"] != snapshot.scope_hash:
                raise ValueError("assessment run does not match the supplied frozen snapshot")
            stored = json.loads(row["snapshot_json"])
            if stored.get("program") != snapshot.program.model_dump(mode="json"):
                raise ValueError("assessment run does not match the supplied frozen snapshot")
            if row["status"] != "active":
                return False
            connection.execute(
                "UPDATE runs SET status=?, stop_reason=?, finished_at=? WHERE run_id=? AND status='active'",
                (new_status, reason if transition == "stop" else None, now if transition == "stop" else None, run_id),
            )
            connection.execute(
                """INSERT INTO assessment_events(
                     event_id, run_id, scope_hash, policy_hash, event_type,
                     operator_identity_label, rationale, created_at
                   ) VALUES (?, ?, ?, ?, ?, 'system', ?, ?)""",
                (str(uuid.uuid4()), run_id, snapshot.scope_hash, snapshot.policy_hash, event_type, reason, now),
            )
            return True

    def transition_assessment(
        self,
        run_id: str,
        snapshot: RunScopeSnapshot,
        *,
        transition: str,
        operator_identity_label: str,
        rationale: str,
    ) -> None:
        transitions = {
            "pause": ("active", "paused", "paused"),
            "resume": ("paused", "active", "resumed"),
            "stop": (("active", "paused"), "stopped", "stopped"),
        }
        if transition not in transitions:
            raise ValueError("assessment transition must be pause, resume, or stop")
        expected, new_status, event_type = transitions[transition]
        operator = self._safe_operator_label(operator_identity_label)
        reason = self._safe_operator_label(rationale)
        now = _utc_now()
        with self.transaction() as connection:
            row = connection.execute("SELECT status, scope_hash FROM runs WHERE run_id=?", (run_id,)).fetchone()
            if row is None or row["scope_hash"] != snapshot.scope_hash:
                raise ValueError("assessment run does not match the supplied scope snapshot")
            allowed_statuses = expected if isinstance(expected, tuple) else (expected,)
            if row["status"] not in allowed_statuses:
                raise ValueError(f"cannot {transition} an assessment in state {row['status']}")
            connection.execute(
                "UPDATE runs SET status=?, stop_reason=?, finished_at=? WHERE run_id=?",
                (new_status, reason if transition == "stop" else None, now if transition == "stop" else None, run_id),
            )
            connection.execute(
                """INSERT INTO assessment_events(
                     event_id, run_id, scope_hash, policy_hash, event_type,
                     operator_identity_label, rationale, created_at
                   ) VALUES (?, ?, ?, ?, ?, ?, ?, ?)""",
                (
                    str(uuid.uuid4()),
                    run_id,
                    snapshot.scope_hash,
                    snapshot.policy_hash,
                    event_type,
                    operator,
                    reason,
                    now,
                ),
            )

    @staticmethod
    def _safe_operator_label(value: str) -> str:
        normalized = " ".join(value.strip().split())
        if not normalized or len(normalized) > 200 or any(ord(ch) < 32 for ch in normalized):
            raise ValueError("operator label or rationale must be non-empty and bounded")
        return normalized

    def request_observer(
        self,
        run_id: str,
        scope_hash: str,
        *,
        approval_id: str | None = None,
        policy_decision_id: str | None = None,
        action_id: str | None = None,
        action_hash: str | None = None,
        maximum_requests: int | None = None,
        minimum_interval_seconds: float | None = None,
        policy_engine: PolicyEngine | None = None,
        tool_name: str | None = None,
        action_class: str | None = None,
        request_budget_cost: int = 1,
    ):
        """Return a fail-closed observer suitable for ``ScopeAwareClient``."""
        decisions_by_request: dict[str, str] = {}

        def observe(event) -> None:
            headers_json = json.dumps(dict(event.response_headers or {}), sort_keys=True)
            event_policy_decision_id = policy_decision_id
            actual_started_at = event.started_at
            if event.stage == "started" and policy_engine is not None:
                if not tool_name or not action_class:
                    raise ValueError("policy-aware request logging requires a tool and activity class")
                if not action_id:
                    with self.transaction() as connection:
                        run_state = connection.execute(
                            "SELECT status, stop_reason FROM runs WHERE run_id=? AND scope_hash=?",
                            (run_id, scope_hash),
                        ).fetchone()
                    if run_state is None or run_state["status"] != "active" or run_state["stop_reason"]:
                        raise ValueError("assessment is not active or has been stopped")
                    decision = policy_engine.evaluate(
                        tool_name=tool_name,
                        action_class=action_class,  # type: ignore[arg-type]
                        target_url=event.normalized_url,
                        method=event.method,
                        request_budget_cost=request_budget_cost,
                        parameters={"request_id": event.request_id},
                    )
                    self.record_policy_decision(run_id, scope_hash, decision)
                    decisions_by_request[event.request_id] = decision.decision_id
                    event_policy_decision_id = decision.decision_id
                    if not decision.allowed:
                        raise ValueError(decision.reason)
            if event.stage == "started" and minimum_interval_seconds is not None and minimum_interval_seconds > 0:
                wait_seconds = self._reserve_request_rate_slot(
                    run_id,
                    scope_hash,
                    event.host,
                    minimum_interval_seconds,
                )
                if wait_seconds > 0:
                    time.sleep(wait_seconds)
                actual_started_at = datetime.now(UTC).isoformat()
            with self.transaction() as connection:
                if event.stage == "started":
                    if policy_engine is not None:
                        run_state = connection.execute(
                            "SELECT status, stop_reason FROM runs WHERE run_id=? AND scope_hash=?",
                            (run_id, scope_hash),
                        ).fetchone()
                        if run_state is None or run_state["status"] != "active" or run_state["stop_reason"]:
                            raise ValueError("assessment paused or stopped before request dispatch")
                    if action_id or policy_decision_id or approval_id:
                        if not action_id or not action_hash or not policy_decision_id:
                            raise ValueError(
                                "active workflow requests require action, policy-decision, and preview IDs"
                            )
                        run = connection.execute(
                            "SELECT status, stop_reason, snapshot_json FROM runs WHERE run_id=? AND scope_hash=?",
                            (run_id, scope_hash),
                        ).fetchone()
                        if run is None or run["stop_reason"] or run["status"] != "active":
                            raise ValueError("assessment is not active or has been stopped")
                        active_policy = ExecutionPolicyConfig.model_validate(
                            json.loads(run["snapshot_json"])["program"]["execution_policy"]
                        )
                        action = connection.execute(
                            """SELECT status, action_hash, preview_json, policy_decision_id FROM workflow_actions
                               WHERE action_id=? AND run_id=? AND scope_hash=?""",
                            (action_id, run_id, scope_hash),
                        ).fetchone()
                        validator_id = (
                            json.loads(action["preview_json"]).get("validator_id")
                            if action is not None and action["preview_json"]
                            else None
                        )
                        requires_approval = (
                            active_policy.individual_action_approval or validator_id == "custom_operator_probe_v1"
                        )
                        if requires_approval and approval_id is None:
                            raise ValueError("the frozen policy requires an action-specific operator approval")
                        if not requires_approval and approval_id is not None:
                            raise ValueError("the frozen policy does not use routine per-action approvals")
                        expected_status = (
                            "approved" if (approval_id is not None or not requires_approval) else "awaiting_approval"
                        )
                        if (
                            action is None
                            or action["status"] != expected_status
                            or action["action_hash"] != action_hash
                            or action["policy_decision_id"] != policy_decision_id
                        ):
                            raise ValueError("action no longer matches its authorized preview")
                        decision = connection.execute(
                            """SELECT allowed, scope_hash, policy_hash FROM policy_decisions
                               WHERE decision_id=? AND execution_id IS NOT NULL AND run_id=?""",
                            (policy_decision_id, run_id),
                        ).fetchone()
                        if decision is None or decision["allowed"] != 1 or decision["scope_hash"] != scope_hash:
                            raise ValueError("the action has no allowed policy decision for this scope")
                        if approval_id:
                            approval = connection.execute(
                                """SELECT action_hash, scope_hash, expires_at, consumed_at
                                   FROM approvals WHERE approval_id=? AND action_id=? AND run_id=?""",
                                (approval_id, action_id, run_id),
                            ).fetchone()
                            if approval is None or approval["scope_hash"] != scope_hash:
                                raise ValueError("approval does not match the current action scope")
                            if approval["action_hash"] != action_hash or approval["consumed_at"] is not None:
                                raise ValueError("approval is mismatched or already consumed")
                            if datetime.fromisoformat(approval["expires_at"]) <= datetime.fromisoformat(
                                actual_started_at
                            ):
                                raise ValueError("approval has expired")
                        preview = json.loads(action["preview_json"])
                        expected_headers = tuple(
                            sorted((str(name).casefold(), str(value)) for name, value in preview.get("headers", ()))
                        )
                        request_headers = tuple(
                            sorted(
                                (str(name).casefold(), str(value))
                                for name, value in (event.request_headers or {}).items()
                            )
                        )
                        from urllib.parse import urlencode

                        expected_body = preview.get("body_template")
                        expected_body_text = preview.get("body_text")
                        if expected_body is not None:
                            expected_body_hash = hashlib.sha256(
                                urlencode(tuple(tuple(pair) for pair in expected_body)).encode("ascii")
                            ).hexdigest()
                        elif expected_body_text is not None:
                            expected_body_hash = hashlib.sha256(str(expected_body_text).encode("utf-8")).hexdigest()
                        else:
                            expected_body_hash = None
                        if (
                            event.method != preview.get("method")
                            or event.normalized_url != redact_url_for_log(preview.get("normalized_url", ""))
                            or request_headers != expected_headers
                            or event.request_body_hash != expected_body_hash
                        ):
                            raise ValueError("outbound method, URL, or headers do not match the authorized preview")
                        if decision["policy_hash"] != active_policy.policy_hash:
                            raise ValueError("policy decision does not match the run-frozen policy")
                    if maximum_requests is not None:
                        previous_count = connection.execute(
                            """SELECT COUNT(*) FROM requests WHERE run_id=? AND scope_hash=?
                               AND scope_decision='allowed'""",
                            (run_id, scope_hash),
                        ).fetchone()[0]
                        existing_tool_cost = connection.execute(
                            """SELECT COALESCE(SUM(p.request_budget_cost), 0)
                               FROM mcp_tool_executions AS e
                               JOIN policy_decisions AS p ON p.decision_id=e.decision_id
                               WHERE e.run_id=? AND e.scope_hash=?""",
                            (run_id, scope_hash),
                        ).fetchone()[0]
                        if previous_count + existing_tool_cost >= maximum_requests:
                            from prometheus.network import RequestBudgetExceeded

                            raise RequestBudgetExceeded("run request budget is exhausted")
                    connection.execute(
                        """INSERT INTO requests(
                             request_id, run_id, scope_hash, method, url, normalized_url, hostname,
                             scope_decision, started_at, approval_id, policy_decision_id
                           ) VALUES (?, ?, ?, ?, ?, ?, ?, 'allowed', ?, ?, ?)""",
                        (
                            event.request_id,
                            run_id,
                            scope_hash,
                            event.method,
                            event.url,
                            event.normalized_url,
                            event.host,
                            actual_started_at,
                            approval_id,
                            event_policy_decision_id,
                        ),
                    )
                    if approval_id:
                        changed = connection.execute(
                            """UPDATE approvals SET consumed_at=?
                               WHERE approval_id=? AND action_id=? AND consumed_at IS NULL""",
                            (actual_started_at, approval_id, action_id),
                        ).rowcount
                        if changed != 1:
                            raise ValueError("approval was consumed concurrently")
                        connection.execute(
                            "UPDATE workflow_actions SET status='executing', updated_at=? WHERE action_id=?",
                            (actual_started_at, action_id),
                        )
                    elif action_id:
                        connection.execute(
                            "UPDATE workflow_actions SET status='executing', updated_at=? WHERE action_id=?",
                            (actual_started_at, action_id),
                        )
                elif event.stage == "blocked":
                    event_policy_decision_id = decisions_by_request.get(event.request_id, event_policy_decision_id)
                    existing = connection.execute(
                        "SELECT 1 FROM requests WHERE request_id=? AND run_id=? AND scope_hash=?",
                        (event.request_id, run_id, scope_hash),
                    ).fetchone()
                    if existing:
                        connection.execute(
                            """UPDATE requests SET scope_decision='blocked', decision_reason=?
                               WHERE request_id=? AND run_id=? AND scope_hash=?""",
                            (event.reason, event.request_id, run_id, scope_hash),
                        )
                    else:
                        connection.execute(
                            """INSERT INTO requests(
                                 request_id, run_id, scope_hash, method, url, normalized_url, hostname,
                                 scope_decision, decision_reason, started_at, approval_id, policy_decision_id
                               ) VALUES (?, ?, ?, ?, ?, ?, ?, 'blocked', ?, ?, ?, ?)""",
                            (
                                event.request_id,
                                run_id,
                                scope_hash,
                                event.method,
                                event.url,
                                event.normalized_url,
                                event.host,
                                event.reason,
                                event.started_at,
                                approval_id,
                                event_policy_decision_id,
                            ),
                        )
                    decisions_by_request.pop(event.request_id, None)
                else:
                    connection.execute(
                        """UPDATE requests SET status_code=?, decision_reason=?, elapsed_ms=?,
                             response_bytes=?, response_hash=?, response_headers_json=?
                           WHERE request_id=? AND run_id=? AND scope_hash=?""",
                        (
                            event.status_code,
                            event.reason,
                            event.elapsed_ms,
                            event.response_bytes,
                            event.response_hash,
                            headers_json,
                            event.request_id,
                            run_id,
                            scope_hash,
                        ),
                    )
                    decisions_by_request.pop(event.request_id, None)

        return observe

    def close(self) -> None:
        with self._lock:
            self._connection.close()

    def backup_to(self, destination: str | Path) -> Path:
        """Create a consistent SQLite backup without copying a live database file."""
        target = Path(destination)
        target.parent.mkdir(parents=True, exist_ok=True)
        with self._lock:
            output = sqlite3.connect(str(target))
            try:
                self._connection.backup(output)
            finally:
                output.close()
        return target

    def __enter__(self) -> Database:
        return self

    def __exit__(self, exc_type, exc_value, traceback) -> None:
        self.close()
