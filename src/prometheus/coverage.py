# SPDX-License-Identifier: AGPL-3.0-only
"""Coverage closure for one retained run: discovered versus actually assessed.

A run report that lists only findings silently implies everything else was
checked and clean. This module answers the narrower, honest question our
ledger can support: of the endpoints the run discovered, which ones reached
analysis (or produced a finding), which ones could not even be fetched, and
which were discovered but never assessed at all.

Closure is hard: any ``blocked`` or ``never_tested`` endpoint means the run
does not close clean, and the gaps are reported as caveats rather than omitted.
Coverage here measures endpoint -> analysis closure. It is not per-class
verification coverage: an analyzed endpoint was not necessarily probed with a
verification contract, and no finding can be inferred from a gap or its absence.

Read-only over the local database. No network access, no target contact.
"""

from __future__ import annotations

import json
import sqlite3
from dataclasses import dataclass
from pathlib import Path
from urllib.parse import urlsplit

COVERED = "covered"
BLOCKED = "blocked"
NEVER_TESTED = "never_tested"

_BLOCKING_CRAWL_STATUSES = ("skipped", "failed")


def _host_path(url: str) -> tuple[str, str] | None:
    """(hostname, path) identity used to join endpoints to analysis/finding rows."""
    try:
        parsed = urlsplit(url)
        host = (parsed.hostname or "").casefold()
        path = parsed.path or "/"
    except ValueError:
        return None
    if not host:
        return None
    return host, path


@dataclass(frozen=True, slots=True)
class CoverageGap:
    url: str
    host: str
    parameters: tuple[str, ...]
    state: str
    note: str

    def as_dict(self) -> dict[str, object]:
        return {
            "url": self.url,
            "host": self.host,
            "parameters": list(self.parameters),
            "state": self.state,
            "note": self.note,
        }


@dataclass(frozen=True, slots=True)
class CoverageReport:
    run_id: str
    scope_hash: str
    endpoints_discovered: int
    endpoints_covered: int
    endpoints_blocked: int
    endpoints_never_tested: int
    hosts: tuple[str, ...]
    skills_exercised: tuple[str, ...]
    gaps: tuple[CoverageGap, ...]

    @property
    def complete(self) -> bool:
        """Clean closure requires zero gaps. Blocked is a gap, never a pass."""
        return not self.gaps

    def caveats(self) -> tuple[str, ...]:
        notes: list[str] = []
        if self.complete and self.endpoints_discovered:
            notes.append("Every discovered endpoint reached analysis or produced a finding.")
        elif self.complete:
            notes.append("No endpoints were discovered; absence of gaps is not evidence of absence of surface.")
        else:
            notes.append(
                "This run did not reach full coverage. Unassessed endpoints below must not be read as passing."
            )
        notes.append(
            "Coverage measures discovered-endpoint to analysis closure, not per-class verification: "
            "a covered endpoint was analyzed, not necessarily probed with a verification contract."
        )
        if self.endpoints_blocked:
            notes.append(
                "Blocked endpoints could not be fetched (see crawl reasons); re-running scope may change this."
            )
        return tuple(notes)

    def as_dict(self) -> dict[str, object]:
        return {
            "run_id": self.run_id,
            "scope_hash": self.scope_hash,
            "complete": self.complete,
            "endpoints_discovered": self.endpoints_discovered,
            "endpoints_covered": self.endpoints_covered,
            "endpoints_blocked": self.endpoints_blocked,
            "endpoints_never_tested": self.endpoints_never_tested,
            "hosts": list(self.hosts),
            "skills_exercised": list(self.skills_exercised),
            "gaps": [gap.as_dict() for gap in self.gaps],
            "caveats": list(self.caveats()),
        }


def _finding_keys(connection: sqlite3.Connection, run_id: str) -> set[tuple[str, str]]:
    """(host, path) pairs from finding assets. Malformed records contribute nothing."""
    keys: set[tuple[str, str]] = set()
    for row in connection.execute("SELECT record_json FROM findings WHERE run_id=?", (run_id,)):
        try:
            record = json.loads(row[0])
            asset = record["asset"]
            host = str(asset["host"]).casefold()
            path = str(asset["path"]).split("?", 1)[0] or "/"
        except (KeyError, TypeError, ValueError, AttributeError):
            continue
        if host:
            keys.add((host, path))
    return keys


def load_coverage(database_path: str | Path, run_id: str) -> CoverageReport:
    """Compute endpoint coverage closure for one retained run. Read-only."""
    path = Path(database_path)
    if not path.is_file():
        raise ValueError(f"database not found: {path}")
    uri = f"file:{path.resolve().as_posix()}?mode=ro"
    connection = sqlite3.connect(uri, uri=True)
    connection.row_factory = sqlite3.Row
    try:
        run = connection.execute("SELECT scope_hash FROM runs WHERE run_id=?", (run_id,)).fetchone()
        if run is None:
            raise ValueError(f"run not found: {run_id}")

        endpoints: list[tuple[str, tuple[str, ...]]] = []
        seen_keys: set[tuple[str, str]] = set()
        for row in connection.execute(
            "SELECT url, parameter_names_json FROM endpoints WHERE run_id=? ORDER BY url", (run_id,)
        ):
            url = str(row["url"])
            key = _host_path(url)
            if key is None or key in seen_keys:
                continue
            seen_keys.add(key)
            try:
                parameters = tuple(str(name) for name in json.loads(row["parameter_names_json"]))
            except (TypeError, ValueError):
                parameters = ()
            endpoints.append((url, parameters))

        analyzed_keys: set[tuple[str, str]] = set()
        for row in connection.execute(
            "SELECT DISTINCT p.normalized_url AS url FROM analysis_results AS a "
            "JOIN artifacts AS art ON art.artifact_id = a.source_artifact_id AND art.run_id = a.run_id "
            "JOIN artifact_provenance AS p ON p.artifact_id = art.artifact_id AND p.run_id = art.run_id "
            "WHERE a.run_id = ?",
            (run_id,),
        ):
            key = _host_path(str(row["url"]))
            if key is not None:
                analyzed_keys.add(key)

        covered_keys = analyzed_keys | _finding_keys(connection, run_id)

        blocked_notes: dict[tuple[str, str], str] = {}
        for row in connection.execute(
            "SELECT url, normalized_url, status, reason FROM crawl_events "
            "WHERE run_id=? AND status IN ('skipped', 'failed') ORDER BY created_at, rowid",
            (run_id,),
        ):
            for candidate in (row["normalized_url"], row["url"]):
                if not candidate:
                    continue
                key = _host_path(str(candidate))
                if key is not None and key not in blocked_notes:
                    reason = str(row["reason"] or row["status"])[:200]
                    blocked_notes[key] = reason
                break

        skills = tuple(
            sorted(
                {
                    str(row[0])
                    for row in connection.execute(
                        "SELECT DISTINCT skill_id FROM analysis_results WHERE run_id=? AND skill_id IS NOT NULL",
                        (run_id,),
                    )
                }
            )
        )
    except sqlite3.DatabaseError as exc:
        raise ValueError(f"could not read {path}: {exc}") from exc
    finally:
        connection.close()

    gaps: list[CoverageGap] = []
    covered = 0
    hosts: set[str] = set()
    for url, parameters in endpoints:
        key = _host_path(url)
        assert key is not None  # filtered above
        hosts.add(key[0])
        if key in covered_keys:
            covered += 1
        elif key in blocked_notes:
            gaps.append(CoverageGap(url, key[0], parameters, BLOCKED, blocked_notes[key]))
        else:
            gaps.append(CoverageGap(url, key[0], parameters, NEVER_TESTED, ""))
    blocked_count = sum(1 for gap in gaps if gap.state == BLOCKED)

    return CoverageReport(
        run_id=run_id,
        scope_hash=str(run["scope_hash"]),
        endpoints_discovered=len(endpoints),
        endpoints_covered=covered,
        endpoints_blocked=blocked_count,
        endpoints_never_tested=len(gaps) - blocked_count,
        hosts=tuple(sorted(hosts)),
        skills_exercised=skills,
        gaps=tuple(gaps),
    )
