# SPDX-License-Identifier: AGPL-3.0-only
from __future__ import annotations

import hashlib
import json

import pytest
from pydantic import ValidationError

from prometheus.config import ExecutionPolicyConfig, ProgramConfig, load_program_config
from prometheus.policy import PolicyEngine
from prometheus.scope import create_run_snapshot
from prometheus.validators import HeaderSecurityObservationValidator
from prometheus.workflow_models import ActionPreview

PROGRAM_PATH = "config/programs/example-program.yaml"


def test_execution_policy_is_frozen_into_the_run_identity() -> None:
    program = load_program_config(PROGRAM_PATH)
    snapshot = create_run_snapshot(program)
    expected = hashlib.sha256(
        json.dumps(program.model_dump(mode="json"), sort_keys=True, separators=(",", ":"), ensure_ascii=False).encode(
            "utf-8"
        )
    ).hexdigest()

    changed_policy = program.execution_policy.model_copy(update={"pause_on_policy_mismatch": False})
    changed_snapshot = create_run_snapshot(program.model_copy(update={"execution_policy": changed_policy}))

    assert snapshot.scope_hash == expected
    assert snapshot.policy_hash == program.execution_policy.policy_hash
    assert changed_snapshot.scope_hash != snapshot.scope_hash
    assert changed_snapshot.policy_hash != snapshot.policy_hash


def test_policy_rejects_limits_looser_than_program_limits() -> None:
    data = load_program_config(PROGRAM_PATH).model_dump(mode="python")
    data["execution_policy"] = ExecutionPolicyConfig.model_validate(
        {
            "tools": {},
            "limits": {"max_requests_per_run": 101},
        }
    )
    with pytest.raises(ValidationError, match="execution policy limits"):
        ProgramConfig.model_validate(data)


def test_policy_requires_mandatory_stop_conditions() -> None:
    with pytest.raises(ValidationError):
        ExecutionPolicyConfig.model_validate(
            {
                "tools": {},
                "stop_conditions": {"operator_stop": False},
            }
        )


def test_active_operation_requires_enabled_activity_tool_and_in_scope_target() -> None:
    program = load_program_config(PROGRAM_PATH)
    active_program = program.model_copy(
        update={
            "activity": program.activity.model_copy(
                update={
                    "permitted_classes": ("passive_collection", "active_validation"),
                }
            ),
            "execution_policy": program.execution_policy.model_copy(
                update={
                    "vulnerability_validation": program.execution_policy.vulnerability_validation.model_copy(
                        update={"xss_safe_poc": True}
                    ),
                }
            ),
        }
    )
    snapshot = create_run_snapshot(active_program)
    engine = PolicyEngine(snapshot)

    allowed = engine.evaluate(
        tool_name="inert_marker_xss_v1",
        action_class="active_validation",
        target_url="https://app.example.test/profile?q=SAFE_MARKER",
        method="GET",
        request_budget_cost=1,
    )
    escaped = engine.evaluate(
        tool_name="inert_marker_xss_v1",
        action_class="active_validation",
        target_url="https://outside.example.test/",
        method="GET",
        request_budget_cost=1,
    )

    assert allowed.allowed is True
    assert escaped.allowed is False
    assert "scope" in escaped.reason.lower()
    assert allowed.policy_hash == snapshot.policy_hash


def test_unknown_and_unlisted_mcp_tools_are_fail_closed() -> None:
    program = load_program_config(PROGRAM_PATH)
    snapshot = create_run_snapshot(program)
    engine = PolicyEngine(snapshot)

    unknown = engine.evaluate(
        tool_name="unreviewed_mcp/server_tool",
        action_class="passive_collection",
    )
    unlisted = engine.evaluate(
        tool_name="caido_mcp/caido_search_http_history",
        action_class="passive_collection",
    )

    assert unknown.allowed is False
    assert unlisted.allowed is False
    assert any(term in unlisted.reason.lower() for term in ("disabled", "enabled", "allowlist"))


@pytest.mark.parametrize(
    ("enabled", "family", "target", "method", "cost", "allowed"),
    [
        (False, True, "https://app.example.test/item", "GET", 1, False),
        (True, True, "https://app.example.test/item", "GET", 1, True),
        (True, False, "https://app.example.test/item", "GET", 1, False),
        (True, True, "https://outside.example.test/item", "GET", 1, False),
        (True, True, "https://app.example.test/item", "DELETE", 1, False),
        (True, True, "https://app.example.test/item", "GET", 101, False),
    ],
)
def test_callback_validator_requires_its_explicit_policy_and_existing_boundaries(
    enabled, family, target, method, cost, allowed
):
    program = load_program_config(PROGRAM_PATH)
    program = program.model_copy(
        update={
            "activity": program.activity.model_copy(
                update={"permitted_classes": ("passive_collection", "active_validation")}
            ),
            "execution_policy": program.execution_policy.model_copy(
                update={
                    "tools": program.execution_policy.tools.model_copy(update={"low_impact_validation": family}),
                    "vulnerability_validation": program.execution_policy.vulnerability_validation.model_copy(
                        update={"ssrf_controlled_callback": enabled}
                    ),
                }
            ),
        }
    )
    decision = PolicyEngine(create_run_snapshot(program)).evaluate(
        tool_name="ssrf_callback_v1",
        action_class="active_validation",
        target_url=target,
        method=method,
        request_budget_cost=cost,
    )
    assert decision.allowed is allowed
    if not enabled:
        assert "ssrf_controlled_callback" in decision.reason


def test_header_observation_requires_explicit_low_impact_switch() -> None:
    program = load_program_config(PROGRAM_PATH)
    snapshot = create_run_snapshot(program)
    engine = PolicyEngine(snapshot)

    denied = engine.evaluate(
        tool_name="header_security_observation_v1",
        action_class="low_impact_validation",
        target_url="https://app.example.test/",
        method="HEAD",
        request_budget_cost=1,
    )

    active = program.model_copy(
        update={
            "activity": program.activity.model_copy(
                update={
                    "permitted_classes": ("passive_collection", "low_impact_validation"),
                }
            ),
            "execution_policy": program.execution_policy.model_copy(
                update={
                    "tools": program.execution_policy.tools.model_copy(update={"header_security_observation": True}),
                }
            ),
        }
    )
    allowed = PolicyEngine(create_run_snapshot(active)).evaluate(
        tool_name="header_security_observation_v1",
        action_class="low_impact_validation",
        target_url="https://app.example.test/",
        method="HEAD",
        request_budget_cost=1,
    )

    assert denied.allowed is False
    assert allowed.allowed is True
    assert "header" in allowed.reason.lower() or allowed.allowed


def test_header_observation_preview_is_read_only_and_never_body_bearing() -> None:
    snapshot = create_run_snapshot(load_program_config(PROGRAM_PATH))
    preview = ActionPreview(
        run_id="synthetic-run",
        finding_id="synthetic-finding",
        scope_hash=snapshot.scope_hash,
        validator_id="header_security_observation_v1",
        action_class="low_impact_validation",
        method="HEAD",
        normalized_url="https://app.example.test/",
        purpose="Observe response security metadata.",
        expected_impact="Record whether selected headers are present.",
        risk="One bounded read-only request.",
        evidence_plan=("Capture response headers and status.",),
        stop_conditions=("scope mismatch", "operator cancellation"),
    )

    HeaderSecurityObservationValidator().validate_preview(preview)


def test_policy_checks_methods_and_per_run_budget() -> None:
    program = load_program_config(PROGRAM_PATH)
    active = program.model_copy(
        update={
            "activity": program.activity.model_copy(
                update={
                    "permitted_classes": ("passive_collection", "active_validation"),
                }
            ),
            "execution_policy": program.execution_policy.model_copy(
                update={
                    "vulnerability_validation": program.execution_policy.vulnerability_validation.model_copy(
                        update={"xss_safe_poc": True}
                    ),
                }
            ),
        }
    )
    snapshot = create_run_snapshot(active)
    engine = PolicyEngine(snapshot)

    wrong_method = engine.evaluate(
        tool_name="inert_marker_xss_v1",
        action_class="active_validation",
        target_url="https://app.example.test/profile",
        method="PUT",
        request_budget_cost=1,
    )
    over_budget = engine.evaluate(
        tool_name="inert_marker_xss_v1",
        action_class="active_validation",
        target_url="https://app.example.test/profile",
        method="GET",
        request_budget_cost=snapshot.program.execution_policy.limits.max_requests_per_run + 1,
    )

    assert wrong_method.allowed is False
    assert over_budget.allowed is False


def test_decision_fingerprint_covers_action_parameters() -> None:
    snapshot = create_run_snapshot(load_program_config(PROGRAM_PATH))
    engine = PolicyEngine(snapshot)
    first = engine.evaluate(
        tool_name="passive_recon",
        action_class="passive_collection",
        parameters={"depth": 1},
    )
    second = engine.evaluate(
        tool_name="passive_recon",
        action_class="passive_collection",
        parameters={"depth": 2},
    )

    assert first.allowed is True
    assert first.proposal_hash != second.proposal_hash
