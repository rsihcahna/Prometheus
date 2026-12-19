#!/usr/bin/env python3
"""Create a history-free source ZIP without changing the checkout."""

from __future__ import annotations

import argparse
import hashlib
import subprocess
import sys
import zipfile
from collections import Counter
from dataclasses import dataclass
from datetime import datetime
from pathlib import Path, PurePosixPath

EXCLUDED_DIRECTORIES = {
    ".cache",
    ".codegraph",
    ".freebuff",
    ".git",
    ".idea",
    ".mypy_cache",
    ".pytest_cache",
    ".ruff_cache",
    ".tox",
    ".venv",
    ".vscode",
    "__pycache__",
    "build",
    "dist",
    "node_modules",
}
EXCLUDED_ROOT_DIRECTORIES = {
    "evidence",
    "knowledge",
    "learning_material",
    "recon_data",
    "reports",
    "state",
    "tmp",
    "user_docs",
    "venv",
}
EXCLUDED_SUFFIXES = {
    ".coverage",
    ".db",
    ".dll",
    ".dylib",
    ".exe",
    ".gguf",
    ".pdf",
    ".pt",
    ".pyd",
    ".pyc",
    ".pyo",
    ".so",
    ".sqlite",
    ".sqlite3",
    ".whl",
    ".docx",
}
EXCLUDED_FILENAMES = {
    "bugbounty_prd_codex_pack.zip",
    "desktop.ini",
    "hexstrike.log",
    "prd.docx",
    "prd_visual_check.pdf.pdf",
    "prd_visual_check_round2.pdf",
    "readme.txt",
    ".coverage",
}
EXCLUDED_PATHS = {
    "docs/depth_completion_status.md": "local operator work log",
}


@dataclass(frozen=True)
class ArchiveResult:
    output: Path
    included_files: int
    included_bytes: int
    archive_bytes: int
    sha256: str
    excluded_counts: dict[str, int]
    missing_files: int
    symlinks: int


def exclusion_reason(relative_path: str) -> str | None:
    """Return why a local/generated path should not be copied to the archive."""
    path = PurePosixPath(relative_path.replace("\\", "/"))
    parts = path.parts
    name = path.name.lower()

    if path.as_posix().lower() in EXCLUDED_PATHS:
        return EXCLUDED_PATHS[path.as_posix().lower()]
    if name == ".env" or (name.startswith(".env.") and name != ".env.example"):
        return "environment file"
    if name in EXCLUDED_FILENAMES:
        return "local or duplicate file"
    if name.endswith(".log") or name.startswith("~$"):
        return "local log or editor file"
    if any(part.lower() in EXCLUDED_DIRECTORIES for part in parts):
        return "local data, environment, or cache directory"
    if parts and parts[0].lower() in EXCLUDED_ROOT_DIRECTORIES:
        return "local data, environment, or cache directory"
    if len(parts) >= 2 and parts[0].lower() == "tools" and parts[1].lower() in {"native", "vendor"}:
        return "operator-installed tool"
    if len(parts) >= 2 and parts[0].lower() == "evaluation" and parts[1].lower() in {"knowledge", "results"}:
        return "generated evaluation data"
    if len(parts) >= 3 and tuple(part.lower() for part in parts[:3]) == ("evaluation", "benchmark_v2", "results"):
        return "generated evaluation data"
    if path.suffix.lower() in EXCLUDED_SUFFIXES:
        return "binary, database, or generated file"
    return None


def _git_paths(root: Path) -> list[str]:
    result = subprocess.run(
        ["git", "ls-files", "--cached", "--others", "--exclude-standard", "-z"],
        cwd=root,
        check=True,
        capture_output=True,
    )
    return [
        path.decode(sys.getfilesystemencoding(), errors="surrogateescape")
        for path in result.stdout.split(b"\0")
        if path
    ]


def _resolve_output(root: Path, output: Path) -> Path:
    resolved = output.expanduser()
    if not resolved.is_absolute():
        resolved = root / resolved
    resolved = resolved.resolve()
    if resolved == root or resolved.is_relative_to(root):
        raise ValueError("Choose an output path outside the repository so the archive cannot include itself.")
    if resolved.exists():
        raise FileExistsError(f"Refusing to overwrite existing output: {resolved}")
    return resolved


def create_archive(root: Path, output: Path) -> ArchiveResult:
    """Write eligible Git files to a new ZIP outside the repository."""
    root = root.resolve()
    resolved_output = _resolve_output(root, output)
    included: list[tuple[str, Path]] = []
    excluded_counts: Counter[str] = Counter()
    missing_files = 0
    symlinks = 0

    for relative_path in sorted(_git_paths(root)):
        reason = exclusion_reason(relative_path)
        if reason:
            excluded_counts[reason] += 1
            continue

        source = root.joinpath(*PurePosixPath(relative_path.replace("\\", "/")).parts)
        if source.is_symlink():
            symlinks += 1
            continue
        if not source.is_file():
            missing_files += 1
            continue
        included.append((PurePosixPath(relative_path.replace("\\", "/")).as_posix(), source))

    resolved_output.parent.mkdir(parents=True, exist_ok=True)
    output_created = False
    completed = False
    try:
        with resolved_output.open("xb") as raw_output:
            output_created = True
            with zipfile.ZipFile(raw_output, mode="w", compression=zipfile.ZIP_DEFLATED, compresslevel=6) as archive:
                for archive_name, source in included:
                    archive.write(source, arcname=archive_name)
        completed = True
    finally:
        if output_created and not completed:
            resolved_output.unlink(missing_ok=True)

    with resolved_output.open("rb") as source:
        digest = hashlib.file_digest(source, "sha256").hexdigest()
    return ArchiveResult(
        output=resolved_output,
        included_files=len(included),
        included_bytes=sum(source.stat().st_size for _, source in included),
        archive_bytes=resolved_output.stat().st_size,
        sha256=digest,
        excluded_counts=dict(excluded_counts),
        missing_files=missing_files,
        symlinks=symlinks,
    )


def main() -> int:
    parser = argparse.ArgumentParser(description="Create a clean, history-free Prometheus source ZIP.")
    parser.add_argument(
        "--output",
        type=Path,
        help="ZIP path (relative paths are relative to the repository); defaults to a timestamped ZIP beside it.",
    )
    parser.add_argument("--dry-run", action="store_true", help="List archive counts without writing a ZIP.")
    args = parser.parse_args()

    root = Path(__file__).resolve().parents[2]
    try:
        if args.dry_run:
            paths = _git_paths(root)
            counts: Counter[str] = Counter()
            eligible = 0
            for path in paths:
                reason = exclusion_reason(path)
                if reason:
                    counts[reason] += 1
                else:
                    eligible += 1
            print(f"Repository: {root}")
            print(f"Files to include: {eligible}")
            print(f"Files excluded: {sum(counts.values())} ({dict(counts)})")
            return 0

        output = args.output or root.parent / f"Prometheus-source-{datetime.now():%Y%m%d-%H%M%S}.zip"
        result = create_archive(root, output)
    except FileNotFoundError as exc:
        parser.error(f"Required path or Git executable is unavailable: {exc}")
    except subprocess.CalledProcessError as exc:
        detail = exc.stderr.decode(errors="replace").strip() if exc.stderr else str(exc)
        parser.error(f"Could not list repository files with Git: {detail}")
    except (OSError, ValueError) as exc:
        parser.error(str(exc))

    print(f"Created: {result.output}")
    print(f"Included: {result.included_files} files ({result.included_bytes:,} uncompressed bytes)")
    print(f"Archive size: {result.archive_bytes:,} bytes")
    print(f"SHA-256: {result.sha256}")
    print(f"Excluded: {result.excluded_counts}")
    print(f"Missing tracked paths: {result.missing_files}; skipped symlinks: {result.symlinks}")
    print("The checkout was not modified; this command does not commit or push to GitHub.")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
