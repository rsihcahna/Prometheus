"""Replay exact owned-loopback saved records; no model or target request."""

import gzip
import hashlib
import json
import sqlite3
from pathlib import Path

import pytest

from prometheus.database import Database
from prometheus.engagement_ops.cli import select_run
from prometheus.investigation import investigation_view
from prometheus.investigation_flow.reconcile import reconcile_results
from prometheus.workflow_models import ActionPreview


@pytest.fixture
def legacy_database(tmp_path):
    """Original Phase 17.2 QA DB bytes, never production assessment data."""
    golden = json.loads(Path("tests/fixtures/action_preview_golden.json").read_text(encoding="utf-8"))
    raw = gzip.decompress(Path("tests/fixtures/phase17_2_owned_legacy.sqlite3.gz").read_bytes())
    assert hashlib.sha256(raw).hexdigest() == golden["legacy"]["source_database_sha256"]
    path = tmp_path / "legacy.sqlite3"
    path.write_bytes(raw)
    return path


@pytest.fixture
def legacy_skills(tmp_path):
    """Replay with the exact skill bytes pinned by the historical database."""
    directory = tmp_path / "historical-skills"
    directory.mkdir()
    manifest = json.loads(Path("tests/fixtures/phase17_2_skills/manifest.json").read_text(encoding="utf-8"))
    for skill_id, record in manifest["skills"].items():
        archive = Path(f"tests/fixtures/phase17_2_skills/{skill_id}.md.gz").read_bytes()
        assert hashlib.sha256(archive).hexdigest() == record["archive_sha256"]
        raw = gzip.decompress(archive)
        assert hashlib.sha256(raw).hexdigest() == record["sha256"]
        (directory / f"{skill_id}.md").write_bytes(raw)
    return directory


def test_historical_skills_match_saved_recommendations(legacy_database, legacy_skills):
    from prometheus.skills import SkillLoader

    skills = {skill.skill_id: skill for skill in SkillLoader(legacy_skills).load_all()}
    with sqlite3.connect(legacy_database) as connection:
        records = [json.loads(row[0]) for row in connection.execute("SELECT record_json FROM engagement_inventory")]
    recommendations = [record["recommendation"] for record in records if "recommendation" in record]
    assert {item["skill_id"] for item in recommendations} == set(skills)
    for recommendation in recommendations:
        skill = skills[recommendation["skill_id"]]
        assert (skill.sha256, skill.version) == (recommendation["skill_hash"], recommendation["skill_version"])
        assert skill.metadata.intelligence.review_status == "author_reviewed"


def test_actual_historical_result_replays_idempotently_after_restart(legacy_database, legacy_skills, monkeypatch):
    from prometheus.workflow import ApprovalWorkflow

    def forbidden(*args, **kwargs):
        raise AssertionError("Reconciliation must not execute")

    monkeypatch.setattr(ApprovalWorkflow, "execute", forbidden)
    for _ in range(2):
        with Database(legacy_database) as db:
            run, snapshot = select_run(db)
            with db.transaction() as c:
                requests = c.execute("SELECT COUNT(*) FROM requests").fetchone()[0]
                evidence = c.execute("SELECT record_json FROM evidence ORDER BY evidence_id").fetchall()
                action = c.execute("SELECT preview_json,action_hash FROM workflow_actions").fetchone()
                assert ActionPreview.from_record_json(action[0]).action_hash == action[1]
            result = reconcile_results(db, snapshot, run, skills_directory=legacy_skills)
            assert result["new_reconciliations"] == 0
            h = investigation_view(db, snapshot, run, skills_directory=legacy_skills, include_manual=True).hypotheses
            assert any(x.investigation_status == "completed_observation" and x.repeat_suppressed for x in h)
            with db.transaction() as c:
                assert c.execute("SELECT COUNT(*) FROM requests").fetchone()[0] == requests
                assert c.execute("SELECT record_json FROM evidence ORDER BY evidence_id").fetchall() == evidence


@pytest.mark.parametrize(
    "tamper",
    [
        "url",
        "method",
        "headers",
        "scope",
        "policy",
        "approval_hash",
        "approval_missing",
        "approval_reference",
        "approval_preview",
        "approval_event",
        "approval_actor",
    ],
)
def test_historical_reconciliation_rejects_mutated_provenance(legacy_database, legacy_skills, tamper):
    # Simulate a corrupt imported store outside the trusted writer. Production
    # foreign-key enforcement also rejects these mutations during ordinary use.
    if tamper in {"approval_missing", "approval_reference"}:
        with sqlite3.connect(legacy_database) as imported:
            if tamper == "approval_missing":
                imported.execute("DELETE FROM approvals")
            else:
                imported.execute("UPDATE requests SET approval_id='forged' WHERE approval_id IS NOT NULL")
    with Database(legacy_database) as db:
        run, snapshot = select_run(db)
        with db.transaction() as c:
            if tamper in {"url", "method", "headers", "scope"}:
                row = c.execute("SELECT action_id,preview_json FROM workflow_actions").fetchone()
                raw = json.loads(row[1])
                key = {"url": "normalized_url", "method": "method", "headers": "headers", "scope": "scope_hash"}[tamper]
                raw[key] = {
                    "url": "http://127.0.0.1:33318/changed",
                    "method": "HEAD",
                    "headers": [["accept", "text/plain"]],
                    "scope": "f" * 64,
                }[tamper]
                c.execute("UPDATE workflow_actions SET preview_json=? WHERE action_id=?", (json.dumps(raw), row[0]))
            elif tamper == "policy":
                c.execute("UPDATE policy_decisions SET policy_hash=?", ("f" * 64,))
            elif tamper == "approval_hash":
                c.execute("UPDATE approvals SET action_hash=?", ("f" * 64,))
            elif tamper in {"approval_missing", "approval_reference"}:
                pass
            elif tamper == "approval_event":
                c.execute("DELETE FROM workflow_events WHERE event_type='approved'")
            elif tamper == "approval_actor":
                c.execute("UPDATE workflow_events SET operator_identity_label='' WHERE event_type='approved'")
            else:
                row = c.execute("SELECT approval_id,preview_json FROM approvals").fetchone()
                raw = json.loads(row[1])
                raw["normalized_url"] = "http://127.0.0.1:33318/changed"
                c.execute("UPDATE approvals SET preview_json=? WHERE approval_id=?", (json.dumps(raw), row[0]))
        with pytest.raises(ValueError):
            reconcile_results(db, snapshot, run, skills_directory=legacy_skills)


@pytest.mark.parametrize("mutation", ["line_endings", "instructions", "version", "review", "missing"])
def test_historical_replay_rejects_changed_skill_bytes(legacy_database, legacy_skills, mutation):
    path = legacy_skills / "xss.md"
    raw = path.read_bytes()
    if mutation == "missing":
        path.unlink()
    else:
        changed = {
            "line_endings": raw.replace(b"\r\n", b"\n"),
            "instructions": raw + b"\r\nChanged fixture instructions.\r\n",
            "version": raw.replace(b"0.2.0", b"0.2.1", 1),
            "review": raw.replace(b"author_reviewed", b"unreviewed", 1),
        }[mutation]
        assert changed != raw
        path.write_bytes(changed)
    with Database(legacy_database) as db:
        run, snapshot = select_run(db)
        with pytest.raises(ValueError, match="stale or unreviewed skill provenance"):
            reconcile_results(db, snapshot, run, skills_directory=legacy_skills)


def test_failed_refresh_rolls_back_new_interpretation_from_actual_saved_result(
    legacy_database, legacy_skills, monkeypatch
):
    from prometheus.engagement_ops.state import EngagementStore

    with Database(legacy_database) as db:
        run, snapshot = select_run(db)
        with db.transaction() as c:
            # Reconstruct the pre-reconciliation checkpoint in this disposable
            # clone only. The original workflow, consent and evidence stay exact.
            rows = c.execute("SELECT item_id,record_json FROM engagement_inventory").fetchall()
            for row in rows:
                if json.loads(row[1]).get("review_record_type") == "investigation_reconciliation":
                    c.execute("DELETE FROM engagement_inventory WHERE item_id=?", (row[0],))
            before = c.execute("SELECT item_id,record_json FROM engagement_inventory ORDER BY item_id").fetchall()
            evidence = c.execute("SELECT record_json FROM evidence ORDER BY evidence_id").fetchall()

        def fail(*args, **kwargs):
            raise sqlite3.OperationalError("synthetic refresh write failure")

        monkeypatch.setattr(EngagementStore, "refresh", fail)
        with pytest.raises(sqlite3.OperationalError):
            reconcile_results(db, snapshot, run, skills_directory=legacy_skills)
        with db.transaction() as c:
            assert (
                c.execute("SELECT item_id,record_json FROM engagement_inventory ORDER BY item_id").fetchall() == before
            )
            assert c.execute("SELECT record_json FROM evidence ORDER BY evidence_id").fetchall() == evidence


def test_nested_transaction_failure_preserves_outer_and_outer_failure_rolls_back_all(tmp_path):
    with Database(tmp_path / "atomic.sqlite3") as db:
        with db.transaction() as c:
            c.execute("CREATE TABLE atomic_fixture(value INTEGER)")
        with db.transaction() as c:
            c.execute("INSERT INTO atomic_fixture VALUES(1)")
            with pytest.raises(ValueError):
                with db.transaction() as inner:
                    inner.execute("INSERT INTO atomic_fixture VALUES(2)")
                    raise ValueError("synthetic inner write failure")
        with pytest.raises(RuntimeError):
            with db.transaction() as c:
                c.execute("INSERT INTO atomic_fixture VALUES(3)")
                with db.transaction() as inner:
                    inner.execute("INSERT INTO atomic_fixture VALUES(4)")
                raise RuntimeError("synthetic outer write failure")
        with db.transaction() as c:
            assert [row[0] for row in c.execute("SELECT value FROM atomic_fixture")] == [1]
