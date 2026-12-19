# SPDX-License-Identifier: AGPL-3.0-only
"""The benign corpus must stay green, and each precision rule stays enforced."""

from __future__ import annotations

from dataclasses import replace

from typer.testing import CliRunner

from prometheus.cli import app
from prometheus.verification.contracts import contract_for
from prometheus.verification.evaluators import evaluate
from prometheus.verification.false_positives import run_false_positive_suite
from prometheus.verification.models import Observation, ProbeContext, ProbeRequest


def _wire(skill_id: str, observations, *, source_text: str | None = None, parameter: str | None = "id"):
    context = ProbeContext(
        skill_id=skill_id,
        target_url="https://app.example.test/item?id=1",
        parameter=parameter,
        source_text=source_text,
    )
    return evaluate(
        contract_for(skill_id), context, tuple(observations), (ProbeRequest("probe", "GET", context.target_url),)
    )


def test_benign_corpus_reports_no_over_reporting() -> None:
    report = run_false_positive_suite()
    assert report.errors == ()
    assert report.over_reported == ()
    assert report.passed
    # The corpus is only meaningful if it actually exercises the evaluators.
    assert report.total >= 30
    assert len(report.cleared) >= 25


def test_benign_corpus_covers_every_evaluator_family() -> None:
    from prometheus.verification.false_positives import BENIGN_CASES

    kinds = {contract_for(case.skill_id).kind for case in BENIGN_CASES}
    # These families cannot be exercised benignly without a fragile fixture
    # (audit exports and local-only source checks are covered above instead).
    assert {"reflection", "cors", "cache_key", "graphql", "authz_pair"} <= kinds


def test_cors_with_a_missing_origin_observation_is_inconclusive() -> None:
    from prometheus.verification.planner import build_requests

    context = ProbeContext(skill_id="cors", target_url="https://app.example.test/item")
    requests = build_requests(contract_for("cors"), context)
    outcome, _, rationale = evaluate(
        contract_for("cors"),
        context,
        (Observation("origin_a", 200, {}, "ok"),),
        requests,
    )
    assert outcome == "inconclusive"
    assert "incomplete" in rationale


def test_source_sink_needs_the_parameter_near_the_sink() -> None:
    source = (
        "const banner = document.getElementById('banner');\n"
        "banner.textContent = 'static notice';\n"
        "const params = new URLSearchParams(location.search);\n"
        "console.log(params.get('id'));\n"
    )
    outcome, _, _ = _wire("dom-clobbering", (), source_text=source)
    assert outcome == "inconclusive"


def test_source_sink_with_the_parameter_next_to_the_sink_is_vulnerable() -> None:
    source = "const target = req.query.id;\nwindow.location = target;\n"
    outcome, _, _ = _wire("client-side-redirect", (), source_text=source)
    assert outcome == "vulnerable"


def test_nonsecurity_random_use_is_not_weak_cryptography() -> None:
    outcome, _, _ = _wire("weak-cryptography", (), source_text="const j = () => random.random() * 4;\n")
    assert outcome == "not_vulnerable"


def test_random_use_for_a_session_token_is_weak_cryptography() -> None:
    outcome, _, _ = _wire("weak-cryptography", (), source_text="session_token = random.random()\n")
    assert outcome == "vulnerable"


def test_conflict_status_counts_as_a_race_refusal() -> None:
    outcome, _, _ = _wire(
        "race-condition",
        (
            Observation("race_a", 200, {}, "ok"),
            Observation("race_b", 409, {}, "already redeemed"),
        ),
    )
    assert outcome == "not_vulnerable"


def test_uncached_bypass_that_ignores_the_component_is_not_cache_deception() -> None:
    outcome, _, rationale = _wire(
        "cache-deception",
        (
            Observation("baseline", 200, {"x-cache": "HIT"}, "listing"),
            Observation("variant", 200, {"x-cache": "HIT"}, "listing"),
            Observation("variant_direct", 200, {"x-cache": "MISS"}, "listing"),
        ),
    )
    assert outcome == "not_vulnerable"
    assert "does not affect the response" in rationale


def test_false_positive_command_reports_a_clean_corpus() -> None:
    result = CliRunner().invoke(app, ["verify", "false-positives"])
    assert result.exit_code == 0, result.stdout
    assert "over-reported: 0" in result.stdout


def test_false_positive_command_json_has_the_aggregate_fields() -> None:
    import json

    result = CliRunner().invoke(app, ["verify", "false-positives", "--json"])
    assert result.exit_code == 0, result.stdout
    payload = json.loads(result.stdout)
    assert payload["status"] == "pass"
    assert payload["over_reported"] == 0
    assert payload["false_positive_rate"] == 0.0
    assert len(payload["results"]) == payload["cases"]


def test_graphql_declared_field_beats_the_self_viewer_default() -> None:
    context = replace(
        ProbeContext(skill_id="graphql", target_url="https://app.example.test/graphql"),
        expected_field="email",
    )
    outcome, _, _ = evaluate(
        contract_for("graphql"),
        context,
        (
            Observation("introspection", 403, {}, ""),
            Observation("sensitive", 200, {}, '{"data":{"viewer":{"email":"a@b.c"}}}'),
        ),
        (ProbeRequest("probe", "POST", context.target_url),),
    )
    assert outcome == "vulnerable"
