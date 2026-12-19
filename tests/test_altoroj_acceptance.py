# SPDX-License-Identifier: AGPL-3.0-only
"""Historical reference issues must never become current-run findings."""

import json
from pathlib import Path

from tools.qa.altoroj_saved_acceptance import compare, generate


def test_all_documented_types_are_accounted_for_without_inventing_detections():
    reference = json.loads(Path("tools/qa/altoroj_reference.json").read_text(encoding="utf-8"))
    rows = compare(reference, {"observations": []}, {"verified_findings": 0})
    assert len(rows) == len({r["documented_issue"] for r in rows}) == 34
    assert all(r["status"] == "cannot_detect_yet" and not r["verified"] for r in rows)
    assert all(not r["related_observation_ids"] for r in rows)


def test_form_indicator_is_linked_but_never_upgraded_to_csrf_confirmation():
    observation = dict(
        id="passive_fixture",
        rule_id="passive.post_without_csrf_field.v1",
        artifact_id="artifact_fixture",
        artifact_hash="1" * 64,
        location="fixture form",
        start_byte=0,
        end_byte=50,
    )
    row = compare({"issue_types": ["Cross-Site Request Forgery"]}, {"observations": [observation]}, {})[0]
    assert row["passive_indicator_count"] == 1
    assert row["related_observation_ids"] == [observation["id"]]
    assert row["artifact_references"][0]["artifact_hash"] == observation["artifact_hash"]
    assert row["status"] == "cannot_detect_yet" and not row["verified"]


def test_saved_fixture_acceptance_is_read_only_and_never_fetches(tmp_path, monkeypatch):
    import httpx
    import pytest

    from tests.test_surface_interpretation import _artifact
    from tests.test_workflow import _setup

    db, snapshot, run, _ = _setup(tmp_path)
    raw = tmp_path / "raw"
    _artifact(
        db,
        snapshot,
        run,
        raw,
        "https://app.example.test/login",
        '<form method="post"><input type="password"></form>',
        "text/html",
    )
    path = Path(db.path)
    db.close()
    before = path.read_bytes()
    monkeypatch.setattr(httpx.Client, "request", lambda *a, **k: pytest.fail("Acceptance attempted HTTP"))
    result = generate(path, run, raw, tmp_path / "out")
    assert path.read_bytes() == before
    assert result["status_counts"] == {"cannot_detect_yet": 34}
    assert len(result["passive"]["observations"]) == 1
    assert (tmp_path / "out" / "altoroj-acceptance.html").is_file()
