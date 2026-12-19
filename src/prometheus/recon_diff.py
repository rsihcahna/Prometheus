# SPDX-License-Identifier: AGPL-3.0-only
"""Deterministic comparison between two reconnaissance runs of one scope.

A regression pass needs "what changed since last time", not another full crawl.
This module reads two retained runs from the local database and reports new and
removed endpoints, new parameters, new hostnames and bodies whose stored hash
changed. It never contacts a target, never follows a redirect and never resolves
a name; both runs must share a scope hash so an engagement cannot be compared
against a different one by mistake.

The output is a census, not a finding. A new endpoint is a lead for the operator,
and ``--json`` keeps the record stable for later review.
"""

from __future__ import annotations

import json
import sqlite3
from dataclasses import dataclass
from pathlib import Path
from urllib.parse import urlsplit


@dataclass(frozen=True, slots=True)
class EndpointRecord:
    url: str
    method: str | None
    parameters: tuple[str, ...]
    discovery_method: str
    confidence: str

    @property
    def key(self) -> tuple[str, str]:
        return self.url, (self.method or "").upper()

    def as_dict(self) -> dict[str, object]:
        return {
            "url": self.url,
            "method": self.method,
            "parameters": list(self.parameters),
            "discovery_method": self.discovery_method,
            "confidence": self.confidence,
        }


@dataclass(frozen=True, slots=True)
class BodyRecord:
    normalized_url: str
    content_hash: str
    media_type: str | None
    size_bytes: int

    def as_dict(self) -> dict[str, object]:
        return {
            "url": self.normalized_url,
            "content_hash": self.content_hash,
            "media_type": self.media_type,
            "size_bytes": self.size_bytes,
        }


@dataclass(frozen=True, slots=True)
class RunSnapshot:
    run_id: str
    scope_hash: str
    status: str
    endpoints: tuple[EndpointRecord, ...]
    bodies: tuple[BodyRecord, ...]

    @property
    def hosts(self) -> frozenset[str]:
        return frozenset(urlsplit(item.url).hostname or "" for item in self.endpoints) - {""}


@dataclass(frozen=True, slots=True)
class BodyChange:
    url: str
    baseline_hash: str
    current_hash: str
    media_type: str | None

    def as_dict(self) -> dict[str, object]:
        return {
            "url": self.url,
            "baseline_hash": self.baseline_hash,
            "current_hash": self.current_hash,
            "media_type": self.media_type,
        }


@dataclass(frozen=True, slots=True)
class ReconDiff:
    baseline_run: str
    current_run: str
    scope_hash: str
    new_endpoints: tuple[EndpointRecord, ...]
    removed_endpoints: tuple[EndpointRecord, ...]
    new_parameters: tuple[tuple[str, str], ...]
    removed_parameters: tuple[tuple[str, str], ...]
    changed_bodies: tuple[BodyChange, ...]
    new_bodies: tuple[BodyRecord, ...]
    gone_bodies: tuple[BodyRecord, ...]
    new_hosts: tuple[str, ...]
    gone_hosts: tuple[str, ...]

    @property
    def changed(self) -> bool:
        return bool(
            self.new_endpoints
            or self.removed_endpoints
            or self.new_parameters
            or self.removed_parameters
            or self.changed_bodies
            or self.new_bodies
            or self.gone_bodies
            or self.new_hosts
            or self.gone_hosts
        )

    def caveats(self) -> tuple[str, ...]:
        notes: list[str] = [
            "A difference is a lead, not a finding: no request was replayed and no class was re-tested.",
        ]
        if not self.changed:
            notes.append("No structural difference was observed between the two retained runs.")
        if self.new_hosts:
            notes.append("New hostnames appeared. Confirm they are in the frozen scope before any request is made.")
        if self.new_parameters:
            notes.append("New parameters need a fresh verification attempt; an earlier verdict does not cover them.")
        return tuple(notes)

    def as_dict(self) -> dict[str, object]:
        return {
            "baseline_run": self.baseline_run,
            "current_run": self.current_run,
            "scope_hash": self.scope_hash,
            "changed": self.changed,
            "counts": {
                "new_endpoints": len(self.new_endpoints),
                "removed_endpoints": len(self.removed_endpoints),
                "new_parameters": len(self.new_parameters),
                "removed_parameters": len(self.removed_parameters),
                "changed_bodies": len(self.changed_bodies),
                "new_bodies": len(self.new_bodies),
                "gone_bodies": len(self.gone_bodies),
                "new_hosts": len(self.new_hosts),
            },
            "new_endpoints": [item.as_dict() for item in self.new_endpoints],
            "removed_endpoints": [item.as_dict() for item in self.removed_endpoints],
            "new_parameters": [{"url": url, "parameter": name} for url, name in self.new_parameters],
            "removed_parameters": [{"url": url, "parameter": name} for url, name in self.removed_parameters],
            "changed_bodies": [item.as_dict() for item in self.changed_bodies],
            "new_bodies": [item.as_dict() for item in self.new_bodies],
            "gone_bodies": [item.as_dict() for item in self.gone_bodies],
            "new_hosts": list(self.new_hosts),
            "gone_hosts": list(self.gone_hosts),
            "caveats": list(self.caveats()),
        }


def load_run_snapshot(database_path: str | Path, run_id: str) -> RunSnapshot:
    """Read one retained run without creating, migrating or writing anything."""
    path = Path(database_path)
    if not path.is_file():
        raise ValueError(f"database not found: {path}")
    uri = f"file:{path.resolve().as_posix()}?mode=ro"
    connection = sqlite3.connect(uri, uri=True)
    connection.row_factory = sqlite3.Row
    try:
        row = connection.execute("SELECT run_id, status, scope_hash FROM runs WHERE run_id=?", (run_id,)).fetchone()
        if row is None:
            raise ValueError(f"run not found: {run_id}")
        endpoints = tuple(
            EndpointRecord(
                url=str(item["url"]),
                method=item["method"],
                parameters=tuple(json.loads(item["parameter_names_json"])),
                discovery_method=str(item["discovery_method"]),
                confidence=str(item["confidence"]),
            )
            for item in connection.execute(
                "SELECT url, method, parameter_names_json, discovery_method, confidence "
                "FROM endpoints WHERE run_id=? ORDER BY url, method",
                (run_id,),
            )
        )
        bodies = tuple(
            BodyRecord(
                normalized_url=str(item["normalized_url"]),
                content_hash=str(item["content_hash"]),
                media_type=item["media_type"],
                size_bytes=int(item["size_bytes"]),
            )
            for item in connection.execute(
                "SELECT p.normalized_url AS normalized_url, a.content_hash AS content_hash, "
                "a.media_type AS media_type, a.size_bytes AS size_bytes "
                "FROM artifact_provenance AS p "
                "JOIN artifacts AS a ON a.artifact_id = p.artifact_id AND a.run_id = p.run_id "
                "WHERE p.run_id=? ORDER BY p.normalized_url, p.retrieved_at, p.provenance_id",
                (run_id,),
            )
        )
    except sqlite3.DatabaseError as exc:
        raise ValueError(f"could not read {path}: {exc}") from exc
    finally:
        connection.close()
    return RunSnapshot(
        run_id=str(row["run_id"]),
        scope_hash=str(row["scope_hash"]),
        status=str(row["status"]),
        endpoints=endpoints,
        bodies=bodies,
    )


def diff_snapshots(baseline: RunSnapshot, current: RunSnapshot) -> ReconDiff:
    """Compare two runs of the same frozen scope. Different scopes are refused."""
    if baseline.scope_hash != current.scope_hash:
        raise ValueError("refusing to diff runs from different scopes; use two runs of the same frozen assessment")
    baseline_endpoints: dict[tuple[str, str], EndpointRecord] = {}
    for item in baseline.endpoints:
        baseline_endpoints.setdefault(item.key, item)
    current_endpoints: dict[tuple[str, str], EndpointRecord] = {}
    for item in current.endpoints:
        current_endpoints.setdefault(item.key, item)
    new_endpoints = tuple(
        current_endpoints[key] for key in sorted(current_endpoints.keys() - baseline_endpoints.keys())
    )
    removed_endpoints = tuple(
        baseline_endpoints[key] for key in sorted(baseline_endpoints.keys() - current_endpoints.keys())
    )

    def parameters(snapshot: RunSnapshot) -> set[tuple[str, str]]:
        return {(item.url, name) for item in snapshot.endpoints for name in item.parameters}

    baseline_parameters = parameters(baseline)
    current_parameters = parameters(current)
    new_parameters = tuple(sorted(current_parameters - baseline_parameters))
    removed_parameters = tuple(sorted(baseline_parameters - current_parameters))

    baseline_bodies = {item.normalized_url: item for item in baseline.bodies}
    current_bodies = {item.normalized_url: item for item in current.bodies}
    changed_bodies = tuple(
        BodyChange(
            url=url,
            baseline_hash=baseline_bodies[url].content_hash,
            current_hash=current_bodies[url].content_hash,
            media_type=current_bodies[url].media_type,
        )
        for url in sorted(baseline_bodies.keys() & current_bodies.keys())
        if baseline_bodies[url].content_hash != current_bodies[url].content_hash
    )
    new_bodies = tuple(current_bodies[url] for url in sorted(current_bodies.keys() - baseline_bodies.keys()))
    gone_bodies = tuple(baseline_bodies[url] for url in sorted(baseline_bodies.keys() - current_bodies.keys()))

    return ReconDiff(
        baseline_run=baseline.run_id,
        current_run=current.run_id,
        scope_hash=baseline.scope_hash,
        new_endpoints=new_endpoints,
        removed_endpoints=removed_endpoints,
        new_parameters=new_parameters,
        removed_parameters=removed_parameters,
        changed_bodies=changed_bodies,
        new_bodies=new_bodies,
        gone_bodies=gone_bodies,
        new_hosts=tuple(sorted(current.hosts - baseline.hosts)),
        gone_hosts=tuple(sorted(baseline.hosts - current.hosts)),
    )


def diff_runs(database_path: str | Path, baseline_run: str, current_run: str) -> ReconDiff:
    return diff_snapshots(
        load_run_snapshot(database_path, baseline_run),
        load_run_snapshot(database_path, current_run),
    )
