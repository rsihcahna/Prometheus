# SPDX-License-Identifier: AGPL-3.0-only
"""The positive corpus must stay green: every evaluator branch can fire."""

from __future__ import annotations

import json

from typer.testing import CliRunner

from prometheus.cli import app
from prometheus.verification.contracts import CONTRACTS, contract_for
from prometheus.verification.positives import POSITIVE_CASES, run_positive_suite


def test_positive_corpus_detects_every_flawed_case() -> None:
    report = run_positive_suite()
    assert report.errors == ()
    assert report.missed == ()
    assert report.abstained == ()
    assert report.passed
    assert report.recall == 1.0
    # The corpus is only meaningful if it actually exercises the evaluators.
    assert report.total >= 35


def test_positive_corpus_covers_every_evaluator_kind() -> None:
    kinds = {contract_for(case.skill_id).kind for case in POSITIVE_CASES}
    assert kinds == {contract.kind for contract in CONTRACTS.values()}


def test_positive_command_reports_full_recall() -> None:
    result = CliRunner().invoke(app, ["verify", "positives"])
    assert result.exit_code == 0, result.stdout
    assert "missed: 0" in result.stdout
    assert "recall: 1.000" in result.stdout


def test_positive_command_json_has_the_aggregate_fields() -> None:
    result = CliRunner().invoke(app, ["verify", "positives", "--json"])
    assert result.exit_code == 0, result.stdout
    payload = json.loads(result.stdout)
    assert payload["status"] == "pass"
    assert payload["detected"] == payload["cases"]
    assert payload["recall"] == 1.0
    assert len(payload["results"]) == payload["cases"]


def test_positive_and_benign_corpuses_together_stay_clean() -> None:
    from prometheus.verification.false_positives import run_false_positive_suite

    positives = run_positive_suite()
    benign = run_false_positive_suite()
    # Precision and recall at once: a suite that passes both cannot be
    # satisfied by an evaluator that always or never says vulnerable.
    assert positives.passed and benign.passed
