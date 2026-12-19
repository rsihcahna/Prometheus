# SPDX-License-Identifier: AGPL-3.0-only
"""Read-only comparison of a saved run with HCL's historical sample checklist.

No fetching, models, exploit probes or expected-result fabrication. The reference
is a historical checklist, not a ground-truth oracle for another deployment.
"""

from __future__ import annotations

import argparse
import hashlib
import html
import json
from collections import Counter
from pathlib import Path

from prometheus.config import load_app_config
from prometheus.model_coverage import build_model_coverage
from prometheus.passive_observations import analyze_saved_run
from prometheus.report_render import _md
from prometheus.result_workspace import _atomic
from prometheus.run_overview import load_run_overview


def compare(reference: dict, passive: dict, overview: dict) -> list[dict]:
    """Attach related saved indicators without declaring the documented issue true."""
    rows = []
    for title in reference["issue_types"]:
        related = []
        reason = (
            "No implemented passive rule establishes this issue from these captures; additional evidence is required."
        )
        if title == "Encryption Not Enforced":
            related = [o for o in passive["observations"] if o["rule_id"] == "passive.http_credentials.v1"]
            reason = "HTTP credential-form declarations are indicators; no credential submission or server enforcement test was recorded."
        elif title == "Cross-Site Request Forgery":
            related = [o for o in passive["observations"] if o["rule_id"] == "passive.post_without_csrf_field.v1"]
            reason = "Missing recognizable form-token fields are indicators; server, Origin and cookie defenses remain unknown."
        elif title == "Direct Access to Administration Pages":
            related = [
                o
                for o in passive["observations"]
                if o["rule_id"] == "passive.sensitive_path.v1" and "/admin/" in o["url"]
            ]
            reason = "Administrative path references are indicators; a link does not establish direct access, response contents or an authorization bypass."
        elif title == "Missing or insecure HTTP Strict-Transport-Security Header":
            reason = "The saved run used HTTP. This HTTPS header condition cannot be evaluated by requesting an HTTPS route outside the frozen scheme scope."
        elif title in {
            "Cookie with Insecure or Improper or Missing SameSite attribute",
            "Missing Content-Security-Policy header",
            "Missing HttpOnly Attribute in Session Cookie",
            "Missing or insecure X-Content-Type-Options header",
            "Missing or insecure Cross-Frame Scripting Defence",
            "Missing Secure Attribute in Encrypted Session (SSL) Cookie",
            "Unnecessary Http Response Headers found in the Application",
            "Cacheable SSL Page Found",
        }:
            reason = "Legacy crawl headers are an incomplete allowlist. Absence of a header/cookie key cannot establish server omission; complete captures are needed."
        elif title == "Reflected Cross Site Scripting":
            reason = "No saved input/response echo observation establishes reflection in this run, and reflection alone would not prove script execution."
        elif title in {"SQL Injection", "Database Error Pattern Found"}:
            reason = "A login form does not establish SQL injection. No deterministic SQL-error rule or controlled response comparison supports this issue."
        if overview.get("verified_findings", 0):
            reason += " Existing verified records require separate issue-by-issue human mapping; this script never guesses that mapping."
        rows.append(
            {
                "documented_issue": title,
                "status": "cannot_detect_yet",
                "verified": False,
                "passive_indicator_count": len(related),
                "related_observation_ids": [o["id"] for o in related],
                "artifact_references": [
                    {k: o[k] for k in ("artifact_id", "artifact_hash", "location", "start_byte", "end_byte")}
                    for o in related
                ],
                "reason": reason,
            }
        )
    return rows


def generate(database: Path, run_id: str, data_root: Path, output: Path) -> dict:
    from dataclasses import asdict

    reference_path = Path(__file__).with_name("altoroj_reference.json")
    reference = json.loads(reference_path.read_text(encoding="utf-8"))
    before = hashlib.sha256(database.read_bytes()).hexdigest()
    overview = asdict(load_run_overview(database, run_id))
    passive = analyze_saved_run(database, run_id, data_root=data_root).to_dict()
    coverage = build_model_coverage(database, run_id, data_root=data_root, app_config=load_app_config())
    rows = compare(reference, passive, overview)
    after = hashlib.sha256(database.read_bytes()).hexdigest()
    if before != after:
        raise ValueError("Database changed during acceptance; rerun against a stable saved database")
    result = {
        "run_id": run_id,
        "operator": "Codex offline saved-data replay; original crawl operator remains in the frozen run record",
        "reference": reference,
        "reference_catalog_sha256": hashlib.sha256(reference_path.read_bytes()).hexdigest(),
        "database_sha256_before": before,
        "database_sha256_after": after,
        "overview": overview,
        "passive": passive,
        "model_coverage": coverage,
        "status_counts": dict(Counter(r["status"] for r in rows)),
        "rows": rows,
        "limitation": "Statuses concern detection of documented vulnerabilities, not merely related indicators. The historical HTTPS reference and this saved deployment are not equivalent ground truth. No issue is called missed without current-run proof. No target requests or model calls were made.",
    }
    output.mkdir(parents=True, exist_ok=True)
    _atomic(output / "altoroj-acceptance.json", json.dumps(result, indent=2, ensure_ascii=True))
    lines = [
        "# AltoroJ saved-run acceptance",
        "",
        f"Run: `{run_id}`",
        "",
        f"Reference: [HCL sample report, {reference['report_date']}, PDF page 5]({reference['url']}#page=5).",
        "",
        result["limitation"],
        "",
        f"Actual replay: {passive['artifacts_checked']} artifacts checked, {len(passive['observations'])} unverified observations, {len(passive['gaps'])} evidence gaps. The path count counts references, not unique vulnerabilities.",
        f"Saved model coverage: {coverage['pages_with_model_analysis']}/{coverage['pages_total']} pages; {coverage['chunks_analyzed']}/{coverage['chunks_total_known']} known chunks. Verified findings: {overview['verified_findings']}.",
        f"Database SHA-256 unchanged: `{before}`.",
        "",
        "| Documented issue | Status | Related passive indicators | Reason |",
        "| --- | --- | ---: | --- |",
    ]
    lines.extend(
        f"| {_md(r['documented_issue'])} | Cannot detect yet | {r['passive_indicator_count']} | {_md(r['reason'])} |"
        for r in rows
    )
    lines.extend(
        [
            "",
            "Exact observation IDs, artifact hashes and source locations are in altoroj-acceptance.json and passive-observations.json.",
            "",
        ]
    )
    _atomic(output / "altoroj-acceptance.md", "\n".join(lines))
    table = "".join(
        "<tr>"
        + "".join(
            "<td>" + html.escape(str(value)) + "</td>"
            for value in (r["documented_issue"], "Cannot detect yet", r["passive_indicator_count"], r["reason"])
        )
        + "</tr>"
        for r in rows
    )
    _atomic(
        output / "altoroj-acceptance.html",
        '<!doctype html><html lang="en"><meta charset="utf-8"><meta name="viewport" content="width=device-width"><title>AltoroJ saved-run acceptance</title><style>body{background:#141414;color:#eee;font:16px system-ui;margin:2rem}a{color:#ffae61}table{border-collapse:collapse}th,td{text-align:left;vertical-align:top;padding:.7rem;border:1px solid #555}main{overflow:auto}</style><h1>AltoroJ saved-run acceptance</h1><p><a href="index.html">Run workspace</a> · <a href="altoroj-acceptance.json">Exact evidence JSON</a> · <a href="altoroj-acceptance.md">Markdown</a></p><p>'
        + html.escape(result["limitation"])
        + "</p><p>Run: "
        + html.escape(run_id)
        + "</p><p>"
        + str(len(passive["observations"]))
        + " unverified observations; "
        + str(overview["verified_findings"])
        + ' verified findings.</p><p>Historical reference: <a href="'
        + html.escape(reference["url"], quote=True)
        + '#page=5">HCL sample report, April 2023, PDF page 5</a>.</p><main><table><tr><th>Documented issue</th><th>Status</th><th>Related indicators</th><th>Reason</th></tr>'
        + table
        + "</table></main></html>",
    )
    return result


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--database", type=Path, default=Path("state/prometheus.sqlite3"))
    parser.add_argument("--run", required=True)
    parser.add_argument("--data-root", type=Path, default=Path("recon_data"))
    parser.add_argument("--output-dir", type=Path, required=True)
    args = parser.parse_args()
    report = generate(args.database, args.run, args.data_root, args.output_dir)
    print(
        json.dumps(
            {
                "status_counts": report["status_counts"],
                "observations": len(report["passive"]["observations"]),
                "database_unchanged": report["database_sha256_before"] == report["database_sha256_after"],
            }
        )
    )
