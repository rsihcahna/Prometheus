# SPDX-License-Identifier: AGPL-3.0-only
"""Deterministic input discovery and conservative SQL error comparison.

These helpers do not dispatch requests. Probe values are fixed synthetic data;
database errors are signals for review and never establish verified impact.
"""

import re
from dataclasses import dataclass
from html.parser import HTMLParser
from urllib.parse import parse_qsl, urljoin, urlsplit, urlunsplit

SQL_VALUES = frozenset({"SAFE_SQLI_A", "SAFE_SQLI_A_control", "SAFE_SQLI_A'"})


def validate_sql_fields(fields: tuple[tuple[str, str], ...]) -> None:
    if not 1 <= len(fields) <= 20 or len({k for k, _ in fields}) != len(fields):
        raise ValueError("SQL probe requires 1-20 unique observed field names")
    if any(not re.fullmatch(r"[A-Za-z][A-Za-z0-9_.-]{0,79}", k) or v not in SQL_VALUES for k, v in fields):
        raise ValueError("SQL probe accepts fixed synthetic values only")
    if sum(v != "SAFE_SQLI_A" for _, v in fields) > 1:
        raise ValueError("SQL probe changes exactly one field at a time")


_ERRORS = (
    ("sqlite", r"sqlite(?:3)?[. :].{0,80}(?:error|exception)|unrecognized token:|near [^\n]{0,80}: syntax error"),
    ("mysql", r"you have an error in your sql syntax|mysql_sql_syntax_error|unterminated quoted string"),
    ("postgresql", r"postgres(?:ql)?.{0,60}(?:error|exception)|syntax error at or near"),
    ("mssql", r"unclosed quotation mark after the character string|incorrect syntax near"),
    ("oracle", r"ORA-00(?:900|907|917|933|936)|ORA-01756"),
    ("db2", r"SQLCODE\s*[=:]\s*-104|SQLSTATE\s*[=:]\s*42601"),
)


def sql_error_signal(baseline: str, control: str, probe: str) -> tuple[str, ...]:
    """Only errors new to the quote response count; status/length alone do not."""
    return tuple(
        name
        for name, pattern in _ERRORS
        if re.search(pattern, probe, re.I | re.S)
        and not re.search(pattern, baseline, re.I | re.S)
        and not re.search(pattern, control, re.I | re.S)
    )


@dataclass(frozen=True)
class SQLInputSurface:
    url: str
    method: str
    names: tuple[str, ...]


def discover_sql_inputs(base_url: str, html: str) -> tuple[tuple[SQLInputSurface, ...], tuple[str, ...]]:
    from prometheus.extraction import extract_html

    surfaces: list[SQLInputSurface] = []
    gaps: list[str] = []

    class Forms(HTMLParser):
        current = None

        def handle_starttag(self, tag, attrs):
            a = dict(attrs)
            if tag == "form":
                method = (a.get("method") or "GET").upper()
                url = urljoin(base_url, a.get("action") or base_url)
                blocker = None
                if (
                    method not in {"GET", "POST"}
                    or a.get("enctype", "application/x-www-form-urlencoded") != "application/x-www-form-urlencoded"
                ):
                    blocker = "unsupported form method or encoding"
                if urlsplit(url).query or urlsplit(url).fragment:
                    blocker = "form action has query or fragment requiring reviewed context"
                self.current = [url, method, [], blocker]
            elif self.current is not None and tag in {"input", "select", "textarea"}:
                name = a.get("name")
                if not name or "disabled" in a:
                    return
                kind = (a.get("type") or "text").lower()
                if kind in {"submit", "button", "reset"}:
                    return
                if (
                    kind in {"hidden", "file", "checkbox", "radio"}
                    or tag == "select"
                    or re.search(r"csrf|token|session|cookie", name, re.I)
                ):
                    self.current[3] = "form requires tokens, hidden values, files, or selected state"
                if name not in self.current[2]:
                    self.current[2].append(name)

        def handle_startendtag(self, tag, attrs):
            self.handle_starttag(tag, attrs)

        def handle_endtag(self, tag):
            if tag != "form" or self.current is None:
                return
            url, method, names, blocker = self.current
            self.current = None
            if blocker:
                gaps.append(blocker)
            elif names:
                surfaces.append(SQLInputSurface(url, method, tuple(names)))

    parser = Forms(convert_charrefs=True)
    parser.feed(html)
    for endpoint in extract_html(base_url, html).endpoints:
        if endpoint.discovery_method == "form" or endpoint.method != "GET":
            continue
        parts = urlsplit(endpoint.url)
        names = tuple(dict.fromkeys(k for k, _ in parse_qsl(parts.query)))
        if names:
            surfaces.append(SQLInputSurface(urlunsplit(parts._replace(query="", fragment="")), "GET", names))
    unique = tuple(dict.fromkeys(surfaces))
    accepted = []
    for surface in unique:
        try:
            validate_sql_fields(tuple((name, "SAFE_SQLI_A") for name in surface.names))
        except ValueError:
            gaps.append("input surface exceeds the bounded field contract")
        else:
            accepted.append(surface)
    return tuple(accepted), tuple(dict.fromkeys(gaps))


def seed_input_candidates(
    database,
    snapshot,
    run_id: str,
    data_root="recon_data",
    *,
    max_artifacts: int = 25,
    max_candidates: int = 40,
) -> tuple[str, ...]:
    """Seed source observations, not vulnerability conclusions, without a chat model."""
    import hashlib
    from pathlib import Path

    from prometheus.evidence import EvidenceLedger, EvidenceRecord
    from prometheus.findings import FindingAsset, FindingClaim, FindingConfidence, FindingLedger, FindingRecord
    from prometheus.storage import ArtifactStore

    if max_artifacts < 1 or max_candidates < 1:
        raise ValueError("input discovery bounds must be positive integers")
    database.require_active_assessment(run_id, snapshot)
    policy = snapshot.program.execution_policy
    if not (
        policy.vulnerability_validation.sqli_non_destructive
        or policy.vulnerability_validation.xss_safe_poc
        or policy.tools.header_security_observation
    ):
        return ()
    store = ArtifactStore(data_root, snapshot.program.program_id, run_id)
    with database.transaction() as c:
        rows = c.execute(
            "SELECT DISTINCT a.artifact_id,a.storage_path,a.content_hash,p.normalized_url,a.media_type FROM artifacts a JOIN artifact_provenance p ON p.artifact_id=a.artifact_id AND p.run_id=a.run_id AND p.scope_hash=a.scope_hash WHERE a.run_id=? AND a.scope_hash=? ORDER BY a.retrieved_at,a.artifact_id",
            (run_id, snapshot.scope_hash),
        ).fetchall()
    gaps = []
    seeded = 0
    for row in rows[:max_artifacts]:
        if row["media_type"] and "html" not in row["media_type"]:
            continue
        body = store.read(row["storage_path"])
        if len(body) > 1_000_000 or hashlib.sha256(body).hexdigest() != row["content_hash"]:
            raise ValueError("deterministic input discovery requires bounded, hash-checked saved HTML")
        try:
            html = body.decode("utf-8", errors="strict")
        except UnicodeError:
            gaps.append("non-UTF-8 HTML requires reviewed decoding")
            continue
        snapshot.check_url(row["normalized_url"])
        surfaces, missing = discover_sql_inputs(row["normalized_url"], html)
        gaps.extend(missing)
        jobs = []
        if policy.tools.header_security_observation:
            jobs.append(("security_headers", row["normalized_url"], ()))
        for surface in surfaces:
            try:
                snapshot.check_url(surface.url)
            except ValueError:
                gaps.append("observed form or query endpoint is outside the frozen path/host scope")
                continue
            for name in surface.names:
                ordered = (name,) + tuple(n for n in surface.names if n != name)
                if policy.vulnerability_validation.sqli_non_destructive:
                    jobs.append(("SQLI_POST" if surface.method == "POST" else "SQLI", surface.url, ordered))
                if policy.vulnerability_validation.xss_safe_poc and surface.method == "GET":
                    jobs.append(("XSS", surface.url, (name,)))
        for kind, url, names in jobs:
            key = f"{run_id}|{row['artifact_id']}|{kind}|{url}|{names}"
            finding_id = "input-" + hashlib.sha256(key.encode()).hexdigest()[:32]
            with database.transaction() as c:
                exists = c.execute("SELECT 1 FROM findings WHERE finding_id=?", (finding_id,)).fetchone()
            if exists:
                continue
            if seeded >= max_candidates:
                gaps.append("deterministic input-candidate limit reached")
                return tuple(dict.fromkeys(gaps))
            evidence = EvidenceRecord(
                run_id=run_id,
                scope_hash=snapshot.scope_hash,
                kind="source_file",
                epistemic_state="observed",
                source_artifact_id=row["artifact_id"],
                artifact_hash=row["content_hash"],
                source_url=row["normalized_url"],
                source_reference="Immutable HTML containing an input surface or response source",
                capture_method="deterministic_html_input_discovery_v1",
                content_hash=row["content_hash"],
            )
            EvidenceLedger(database).add(evidence)
            parts = urlsplit(url)
            finding = FindingRecord(
                finding_id=finding_id,
                run_id=run_id,
                scope_hash=snapshot.scope_hash,
                program_id=snapshot.program.program_id,
                title=f"Input surface awaiting {kind} assessment",
                vulnerability_type=kind,
                asset=FindingAsset(
                    host=parts.hostname,
                    scheme=parts.scheme,
                    port=parts.port,
                    path=parts.path or "/",
                    parameters=names,
                ),
                status="candidate",
                confidence=FindingConfidence(
                    label="low", score=0.1, rationale="Observed input only; no vulnerability demonstrated."
                ),
                claims=(
                    FindingClaim(
                        claim_id="input-observation",
                        text="Saved HTML identifies this endpoint/input surface; vulnerability presence is unknown.",
                        evidence_ids=(evidence.evidence_id,),
                        epistemic_state="observed",
                    ),
                ),
                evidence_ids=(evidence.evidence_id,),
                summary="Deterministic input candidate requiring a bounded test.",
                impact_summary="No impact demonstrated.",
                # Native discovery has no model playbook; bind the required provenance to this implementation.
                skill_id="native_input_discovery",
                skill_version="1.0.0",
                skill_hash=hashlib.sha256(Path(__file__).read_bytes()).hexdigest(),
            )
            FindingLedger(database).add(finding)
            seeded += 1
    return tuple(dict.fromkeys(gaps))
