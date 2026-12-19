# SPDX-License-Identifier: AGPL-3.0-only
"""Reproducible local catalog audit; structural checks are not editorial approval."""

from __future__ import annotations

import hashlib
from pathlib import Path

from prometheus.skills import SkillLoader
from prometheus.verification.contracts import CONTRACTS

SECTIONS = (
    "Definition and threat model",
    "Preconditions and attacker capabilities",
    "Candidate signals and source-to-sink checklist",
    "Evidence that is sufficient or insufficient",
    "Safe validation plan",
    "Verification procedure",
    "Outcomes",
    "False positives and exclusions",
    "Confidence rubric",
    "Remediation and report notes",
)


_UNDISCRIMINATING_LIMIT = 3


def _undiscriminating_groups(skills) -> list[list[str]]:
    """Observation sets claimed by too many reviewed skills to separate them.

    Pasting one advisory template into every file passes each per-file check
    while destroying applicability: every reviewed entry matches the same page
    and selection falls back to the alphabet. This flags that shape.
    """
    groups: dict[tuple[str, ...], list[str]] = {}
    for skill in skills:
        metadata = skill.metadata.intelligence
        if metadata is None or metadata.review_status != "author_reviewed":
            continue
        groups.setdefault(tuple(sorted(metadata.relevant_observations)), []).append(skill.skill_id)
    return sorted(sorted(ids) for ids in groups.values() if len(ids) > _UNDISCRIMINATING_LIMIT)


def _never_auto_selectable(skills) -> list[str]:
    """Skills no automatic indicator rule can select.

    A manual-only skill declares no selection rules (the schema forbids
    combining ``manual_only`` with any rule), so ``matches`` can never return
    True for it. This judges only the indicator-rule path: advisory
    target-skill selection for analysis guidance is a separate path that
    considers the whole catalog and grants no execution authority, so a
    manual-only skill listed here may still advise an analysis while never
    being auto-selected for dispatch. The audit names them rather than
    letting declared-rule coverage read as broader than it is.
    """
    return sorted(skill.skill_id for skill in skills if skill.selection.manual_only)


def audit_catalog(directory: Path | str = "skills") -> dict:
    """Inventory every loaded file without contacting references or executing tools."""
    skills = SkillLoader(directory).load_all()
    rows = []
    bodies: dict[str, list[str]] = {}
    for skill in skills:
        metadata = skill.metadata.intelligence
        headings = {line[3:] for line in skill.instructions.splitlines() if line.startswith("## ")}
        missing = [section for section in SECTIONS if section not in headings]
        normalized = " ".join(skill.instructions.split())
        body_hash = hashlib.sha256(normalized.encode()).hexdigest()
        bodies.setdefault(body_hash, []).append(skill.skill_id)
        contract = CONTRACTS.get(skill.skill_id)
        reviewed = metadata is not None and metadata.review_status == "author_reviewed"
        rows.append(
            {
                "skill_id": skill.skill_id,
                "filename": skill.skill_id + ".md",
                "vulnerability_category": skill.vulnerability_type,
                "owasp_classification": "Existing OWASP reference area: " + skill.vulnerability_name,
                "version": skill.version,
                "metadata_fields": sorted(skill.metadata.model_fields_set),
                "technical_content_quality": {
                    "method": "section presence and author annotation; not independent technical adjudication",
                    "missing_sections": missing,
                    "body_characters": len(skill.instructions),
                },
                "detection_indicators": list(metadata.relevant_observations)
                if metadata
                else [*skill.selection.require_all, *skill.selection.require_any],
                "relevant_technologies": list(skill.applicable_technologies),
                "endpoint_patterns": list(metadata.endpoint_patterns) if metadata else [],
                "preconditions": list(metadata.required_preconditions)
                if metadata
                else ["Unstructured guidance retained; structured review pending."],
                "required_permissions": list(metadata.required_permissions)
                if metadata
                else ["Existing frozen policy and manual review remain authoritative."],
                "registered_capability_references": [contract.validator_id] if contract else [],
                "capability_runtime_verification": "Not established by this catalog audit",
                "evidence_requirements": list(metadata.required_evidence)
                if metadata
                else ["See existing Markdown evidence sections; structured review pending."],
                "false_positive_considerations": list(metadata.false_positive_conditions)
                if metadata
                else ["See existing Markdown exclusions; structured review pending."],
                "selection_status": "manual_only" if skill.selection.manual_only else "legacy_indicator_rule_eligible",
                "missing_technical_guidance": missing
                if missing
                else ([] if reviewed else ["Structured applicability and independent technical review pending."]),
                "duplicate_content_group": [],
                "source_references": list(skill.references),
                "source_attribution": list(metadata.source_attribution)
                if metadata
                else ["Original source references retained; editorial attribution review pending."],
                "editorial_verification_status": "author_reviewed_analysis_only"
                if reviewed
                else "not_independently_reviewed",
                "classification": "reviewed_analysis_only"
                if reviewed
                else "generic_or_incomplete"
                if missing
                else "partially_reviewed",
                "content_hash": skill.sha256,
                "normalized_body_hash": body_hash,
                "legacy_execution_text": "Existing Markdown execution claims are not proof of operational availability.",
            }
        )
    for row in rows:
        group = bodies[str(row["normalized_body_hash"])]
        row["duplicate_content_group"] = group if len(group) > 1 else []
    undiscriminating = _undiscriminating_groups(skills)
    never_selectable = _never_auto_selectable(skills)
    return {
        "skill_count": len(rows),
        "manual_only": sum(s.selection.manual_only for s in skills),
        "never_auto_selectable_skills": never_selectable,
        "never_auto_selectable_count": len(never_selectable),
        "author_reviewed_analysis_skills": sum(r["classification"] == "reviewed_analysis_only" for r in rows),
        "independently_reviewed_skills": 0,
        "undiscriminating_metadata_groups": undiscriminating,
        "undiscriminating_reviewed_skills": sum(len(group) for group in undiscriminating),
        "duplicate_full_body_groups": [g for g in bodies.values() if len(g) > 1],
        "limitations": [
            "Exact body comparison does not detect all semantic overlap.",
            "One observation set shared by many reviewed skills is reported, not adjudicated.",
            "never_auto_selectable_skills are manual-only: no automatic indicator rule can select them. Advisory target-skill selection is a separate path, grants no execution authority, and is not represented by this key.",
            "Section presence does not establish technical correctness.",
            "Capability registration does not establish installation, permission or successful execution.",
            "Existing OWASP references are retained; no new version-specific Top 10 classification is asserted.",
        ],
        "skills": rows,
    }


def render_audit(report: dict) -> str:
    """Human inventory with the full per-file evidence retained in companion JSON."""
    lines = [
        "# Phase 17 skillfile audit",
        "",
        f"Files audited: {report['skill_count']}; manual-only: {report['manual_only']}; author-reviewed analysis subset: {report['author_reviewed_analysis_skills']}; independent editorial approvals: 0.",
        "",
        "All files were inspected for metadata, content hashes, required sections and capability references. This is not a claim of independent technical verification of all 48 bodies.",
        "",
        "| Skill | Version | Selection | Classification | Structured features |",
        "| --- | --- | --- | --- | --- |",
    ]
    for row in report["skills"]:
        features = ", ".join(row["detection_indicators"]) or "none"
        lines.append(
            f"| {row['skill_id']} | {row['version']} | {row['selection_status']} | {row['classification']} | {features} |"
        )
    lines += [
        "",
        "Complete per-file metadata, preconditions, evidence, permissions, capabilities, false positives, attribution, gaps and hashes are retained in `evaluation/phase17-skill-audit-2026-12-09.json`.",
        "",
        "## Interpretation",
        "",
        "Manual-only status is independent of content quality. Existing verification-procedure text and registered contracts are inventoried, not treated as proof that every validator is operational. The 10 annotations are author reviews for analysis-only use; 38 files still need structured editorial review. No manual-only restriction was removed.",
        "",
        "No identical complete normalized bodies were found."
        if not report["duplicate_full_body_groups"]
        else str(report["duplicate_full_body_groups"]),
        "No group of reviewed skills shares one structured observation set."
        if not report["undiscriminating_metadata_groups"]
        else "Reviewed skills sharing one observation set, so selection cannot discriminate between them: "
        + str(report["undiscriminating_metadata_groups"]),
        "Every skill is reachable by an automatic indicator rule."
        if not report["never_auto_selectable_skills"]
        else "Manual-only skills that no automatic indicator rule can select: "
        + str(report["never_auto_selectable_skills"]),
        "Common section headings and contract boilerplate intentionally overlap; semantic duplication still needs editorial adjudication.",
        "",
    ]
    return "\n".join(lines)
