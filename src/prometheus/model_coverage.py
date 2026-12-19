# SPDX-License-Identifier: AGPL-3.0-only
"""Offline accounting of saved model coverage; never calls an inference service."""

from __future__ import annotations

import hashlib
import json
import re
import sqlite3
from contextlib import closing
from pathlib import Path

from prometheus.analysis import PROMPT_VERSION
from prometheus.chunker import ChunkConfig, chunk_source
from prometheus.models import AnalysisRecord
from prometheus.storage import ArtifactStore


def coverage_path(database_path: Path, run_id: str) -> Path:
    return database_path.parent / "model_coverage" / (hashlib.sha256(run_id.encode()).hexdigest()[:20] + ".json")


def build_model_coverage(
    database_path: Path, run_id: str, *, data_root: Path, app_config, notes: dict | None = None
) -> dict:
    cfg = app_config.analysis
    chunk_cfg = ChunkConfig(
        max_tokens=cfg.chunk_max_tokens,
        overlap_tokens=cfg.chunk_overlap_tokens,
        max_bytes=cfg.chunk_max_bytes,
        max_source_bytes=cfg.maximum_source_bytes,
        max_chunks=cfg.maximum_chunks_per_source,
    )
    cached = {}
    path = coverage_path(database_path, run_id)
    try:
        if path.stat().st_size <= 2_000_000:
            cached = json.loads(path.read_text(encoding="utf-8"))
            if not isinstance(cached, dict):
                cached = {}
    except (OSError, ValueError):
        pass
    pages = []
    with closing(sqlite3.connect(database_path.resolve().as_uri() + "?mode=ro", uri=True)) as connection:
        connection.row_factory = sqlite3.Row
        connection.execute("BEGIN")
        run = connection.execute("SELECT program_id,scope_hash FROM runs WHERE run_id=?", (run_id,)).fetchone()
        if run is None:
            raise ValueError("Unknown saved run")
        if cached.get("scope_hash") != run["scope_hash"] or cached.get("prompt_version") != PROMPT_VERSION:
            cached = {}
        recorded_notes = notes if notes is not None else cached.get("notes", {})
        if not isinstance(recorded_notes, dict):
            recorded_notes = {}
        for artifact in connection.execute(
            "SELECT * FROM artifacts WHERE run_id=? AND scope_hash=? ORDER BY retrieved_at,artifact_id",
            (run_id, run["scope_hash"]),
        ):
            page = {
                "artifact_id": artifact["artifact_id"],
                "artifact_hash": artifact["content_hash"],
                "chunks_total": None,
                "chunks_analyzed": 0,
                "chunks_not_analyzed": None,
                "reasons": [],
            }
            try:
                if artifact["size_bytes"] > cfg.maximum_source_bytes:
                    raise ValueError("source byte limit")
                if not str(artifact["media_type"] or "").startswith(
                    ("text/", "application/json", "application/javascript")
                ):
                    raise ValueError("unsupported model media type")
                store = ArtifactStore(data_root, run["program_id"], run_id)
                source = store._resolve(artifact["storage_path"])
                if source.stat().st_size != artifact["size_bytes"]:
                    raise ValueError("raw artifact size mismatch")
                raw = store.read(artifact["storage_path"])
                if hashlib.sha256(raw).hexdigest() != artifact["content_hash"]:
                    raise ValueError("raw artifact hash mismatch")
                headers = connection.execute(
                    "SELECT q.response_headers_json FROM artifact_provenance p LEFT JOIN requests q ON q.request_id=p.request_id AND q.run_id=p.run_id AND q.scope_hash=p.scope_hash WHERE p.artifact_id=? AND p.run_id=? ORDER BY p.retrieved_at LIMIT 1",
                    (artifact["artifact_id"], run_id),
                ).fetchone()
                values = json.loads(headers[0] or "{}") if headers and headers[0] else {}
                charset = re.search(r"charset\s*=\s*['\"]?([A-Za-z0-9._-]+)", str(values.get("content-type", "")), re.I)
                encoding = charset[1] if charset else "utf-8"
                chunks = chunk_source(
                    artifact["artifact_id"], raw.decode(encoding), chunk_cfg, source_encoding=encoding
                )
                if chunks.skipped_reason:
                    raise ValueError(chunks.skipped_reason)
                current_ids = {chunk.chunk_id for chunk in chunks.chunks}
                analyzed = set()
                for row in connection.execute(
                    "SELECT result_json FROM analysis_results WHERE run_id=? AND scope_hash=? AND source_artifact_id=? AND prompt_version=? AND status IN ('candidate','no_candidate')",
                    (run_id, run["scope_hash"], artifact["artifact_id"], PROMPT_VERSION),
                ):
                    try:
                        record = AnalysisRecord.model_validate_json(row[0])
                        if (record.run_id, record.scope_hash, record.source_artifact_id, record.prompt_version) != (
                            run_id,
                            run["scope_hash"],
                            artifact["artifact_id"],
                            PROMPT_VERSION,
                        ):
                            continue
                        analyzed.update(set(record.source_chunk_ids) & current_ids)
                    except ValueError:
                        continue
                page.update(
                    chunks_total=len(current_ids),
                    chunks_analyzed=len(analyzed),
                    chunks_not_analyzed=len(current_ids - analyzed),
                )
                if page["chunks_not_analyzed"]:
                    attempts = connection.execute(
                        "SELECT COUNT(*) FROM llm_calls WHERE run_id=? AND scope_hash=? AND source_artifact_id=?",
                        (run_id, run["scope_hash"], artifact["artifact_id"]),
                    ).fetchone()[0]
                    page["reasons"].append(
                        "No current-prompt-version chunk result recorded; no model attempt was saved."
                        if not attempts
                        else "These chunks have no valid saved current-prompt-version result. Historical selection, failed calls or changed chunk/prompt context may account for the gap; do not infer a negative test."
                    )
                note = recorded_notes.get(artifact["artifact_id"], {})
                if not isinstance(note, dict):
                    note = {}
                if note.get("artifact_hash") == artifact["content_hash"]:
                    page["reasons"].extend(note.get("reasons", []))
            except (OSError, ValueError, UnicodeError, LookupError, TypeError):
                page["reasons"].append(
                    "Source unavailable, corrupt, undecodable, unsupported or outside the configured source/chunk bounds; chunk count is unknown."
                )
            pages.append(page)
        return {
            "run_id": run_id,
            "scope_hash": run["scope_hash"],
            "prompt_version": PROMPT_VERSION,
            "pages_total": len(pages),
            "pages_with_model_analysis": sum(page["chunks_analyzed"] > 0 for page in pages),
            "pages_not_analyzed": sum(not page["chunks_analyzed"] for page in pages),
            "chunks_total_known": sum(page["chunks_total"] or 0 for page in pages),
            "chunks_analyzed": sum(page["chunks_analyzed"] for page in pages),
            "chunks_not_analyzed_known": sum(page["chunks_not_analyzed"] or 0 for page in pages),
            "pages_with_unknown_chunk_count": sum(page["chunks_total"] is None for page in pages),
            "notes": recorded_notes,
            "pages": pages,
            "meaning": "A chunk count means at least one saved analysis for that chunk and current prompt version, not completion of every skill or a vulnerability test. Cache reuse also requires the exact scope, skill, prompt, model/options and citations.",
        }
