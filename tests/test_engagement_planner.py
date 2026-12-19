# SPDX-License-Identifier: AGPL-3.0-only
import pytest
from pydantic import ValidationError

from prometheus.engagement_ops.planner import CapabilityChoice, PlannerProposal, validate_proposal


def _proposal(**overrides):
    return {
        "decision": "execute",
        "choice": 1,
        "capability": "inert_marker_xss_v1",
        "hypothesis": "fixture",
        "observation_refs": ["evidence:owned"],
        "arguments": {"method": "GET", "target_url": "https://app.example.test/?q=SAFE_MARKER_A"},
        "expected_information_gain": "Observe the synthetic marker",
        "uncertainty": "No impact established",
        "rationale": "Observed input",
        **overrides,
    }


def _choice():
    return CapabilityChoice(1, "inert_marker_xss_v1", "fixture", ("evidence:owned",), _proposal()["arguments"], 1)


@pytest.mark.parametrize(
    "overrides",
    [
        {"capability": "shell"},
        {"hypothesis": "another-run"},
        {"observation_refs": ["evidence:foreign"]},
        {"choice": 2},
        {"arguments": {"method": "GET", "target_url": "https://outside.example.test/"}},
        {"arguments": {"command": "anything"}},
    ],
)
def test_model_cannot_change_observed_target_evidence_or_execution_contract(overrides):
    with pytest.raises(ValueError):
        validate_proposal(PlannerProposal.model_validate(_proposal(**overrides)), [_choice()])


@pytest.mark.parametrize(
    "overrides",
    [{"decision": "stop"}, {"observation_refs": []}, {"choice": "1"}, {"unexpected": True}, {"rationale": ""}],
)
def test_invalid_or_mixed_model_response_is_nonexecutable(overrides):
    with pytest.raises(ValidationError):
        PlannerProposal.model_validate(_proposal(**overrides))


def test_valid_choice_and_explicit_stop():
    assert validate_proposal(PlannerProposal.model_validate(_proposal()), [_choice()]).number == 1
    stopped = PlannerProposal.model_validate(
        {
            "decision": "stop",
            "expected_information_gain": "None",
            "uncertainty": "Only bounded checks were considered",
            "rationale": "No further supported action",
        }
    )
    assert validate_proposal(stopped, [_choice()]) is None


def test_skill_guidance_does_not_enable_manual_or_unsupported_capabilities(tmp_path):
    import json

    from prometheus.engagement_ops.planner import choices_for, planning_context
    from prometheus.engagement_ops.state import EngagementStore
    from tests.test_workflow import _setup

    database, snapshot, run, finding_id = _setup(tmp_path, individual_action_approval=False)
    try:
        with database.transaction() as connection:
            payload = json.loads(
                connection.execute("SELECT record_json FROM findings WHERE finding_id=?", (finding_id,)).fetchone()[0]
            )
            payload["vulnerability_type"] = "IDOR_BOLA"
            connection.execute(
                "UPDATE findings SET record_json=? WHERE finding_id=?", (json.dumps(payload), finding_id)
            )
        view = EngagementStore(database, snapshot).refresh(run)
        choices, gaps = choices_for(view, snapshot)
        context = planning_context(view, choices, gaps)
        assert not choices and any("unsupported" in value for value in gaps)
        assert [s["id"] for s in context["skills"]] == ["idor"]
        assert "sql-injection" not in [s["id"] for s in context["skills"]]
    finally:
        database.close()


def test_planning_projection_omits_repeated_audit_metadata_preserves_facts_and_choices():
    import copy
    import json
    from types import SimpleNamespace

    from prometheus.engagement_ops.planner import planning_context

    observation = {
        "id": "observation-fixture",
        "endpoint_id": "endpoint-fixture",
        "evidence_ids": ["evidence:owned"],
        "status_code": 200,
        "execution_status": "failed",
        "scope_classification": "in_scope",
        "source": "native_execution:owned",
        "first_recorded_at": "2026-12-08T00:00:00+00:00",
        "policy_hash": "a" * 64,
        "scope_hash": "b" * 64,
        "content_hash": "c" * 64,
        "input_hash": "d" * 64,
        "execution_metadata": {"private_internal_receipt": "x" * 3000},
    }
    endpoint = {
        "id": "endpoint-fixture",
        "url": "http://127.0.0.1:9000/",
        "parameters": [],
        "authentication_context": "not_recorded:" + "source" * 60,
        "url_hash": "e" * 64,
        "first_recorded_at": "2026-12-08T00:00:00+00:00",
    }
    view = SimpleNamespace(
        status="active",
        state_hash="state",
        assets=[],
        endpoints=[copy.deepcopy(endpoint) for _ in range(12)],
        observations=[copy.deepcopy(observation) for _ in range(16)],
        findings=[],
        actions=[],
        cycles=[],
    )
    original = copy.deepcopy(view)
    choice = _choice()
    context = planning_context(view, [choice], [])
    assert len(json.dumps(context)) < 12000
    assert context["available_choices"] == [choice.public()]
    row = context["observations"][0]
    assert row["evidence_ids"] == ["evidence:owned"] and row["execution_status"] == "failed"
    assert row["status_code"] == 200 and row["scope_classification"] == "in_scope"
    assert "execution_metadata" not in row and "policy_hash" not in row
    assert context["endpoints"][0]["authentication_context"] == "not_recorded"
    assert view.__dict__ == original.__dict__
    terminal = planning_context(view, [], ["No supported operations remain"])
    assert len(terminal["endpoints"]) <= 4 and len(terminal["observations"]) <= 4
    assert terminal["inventory_counts"]["observations"] == 16
    assert terminal["observations"][-1]["execution_status"] == "failed"
    assert terminal["observations"][-1]["evidence_ids"] == ["evidence:owned"]


def test_context_budget_trim_keeps_target_intelligence():
    from types import SimpleNamespace

    from prometheus.engagement_ops.loop import _bounded_planning_context

    view = SimpleNamespace(
        status="active",
        state_hash="state",
        assets=[],
        endpoints=[
            {
                "id": "endpoint-fixture",
                "url": "https://app.example.test/",
                "parameters": [],
                "note": "x" * 70_000,
            }
        ],
        observations=[],
        findings=[],
        actions=[],
        cycles=[],
    )
    choices = [_choice(), _choice()]
    dossier = {"note": "recorded target intelligence"}
    context = _bounded_planning_context(
        view,
        choices,
        [],
        knowledge=(),
        pii_patterns=(),
        dossier_ctx=dossier,
        bounds={"request_budget_remaining": 10},
    )
    assert len(choices) == 1
    assert context["target_intelligence"] == dossier
    assert context["remaining_limits"] == {"request_budget_remaining": 10}
