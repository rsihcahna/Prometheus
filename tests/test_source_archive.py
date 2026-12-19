from __future__ import annotations

import subprocess
import zipfile
from pathlib import Path

import pytest

from tools.qa.create_source_archive import create_archive, exclusion_reason


def _write(root: Path, relative_path: str, content: str) -> Path:
    path = root / relative_path
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(content, encoding="utf-8")
    return path


def _git_add(root: Path, *paths: str) -> None:
    subprocess.run(["git", "add", "--", *paths], cwd=root, check=True, capture_output=True)


def test_exclusion_rules_preserve_example_env_and_synthetic_zip():
    assert exclusion_reason(".env") == "environment file"
    assert exclusion_reason(".env.local") == "environment file"
    assert exclusion_reason(".env.example") is None
    assert exclusion_reason("state/assessment.sqlite3") == "local data, environment, or cache directory"
    assert exclusion_reason("tools/vendor/scanner/server.py") == "operator-installed tool"
    assert exclusion_reason("docs/evaluation/synthetic-fixture.zip") is None
    assert exclusion_reason("docs/PRD.pdf") == "binary, database, or generated file"
    assert exclusion_reason("tests/fixtures/state/expected.json") is None
    assert exclusion_reason("docs/DEPTH_COMPLETION_STATUS.md") == "local operator work log"


def test_archive_includes_worktree_changes_but_excludes_local_data_and_gitignored_files(tmp_path: Path):
    root = tmp_path / "repo"
    root.mkdir()
    subprocess.run(["git", "init", "-q"], cwd=root, check=True, capture_output=True)
    _write(root, ".gitignore", "state/\n*.ignored\n")
    _write(root, ".env", "not for archive")
    _write(root, ".env.example", "DUMMY=example")
    _write(root, "README.md", "updated working-tree content")
    _write(root, "tests/test_sample.py", "assert True\n")
    _write(root, "docs/evaluation/synthetic-fixture.zip", "synthetic fixture")
    _write(root, "state/assessment.json", "local assessment")
    _write(root, "cache.ignored", "ignored by Git")
    _write(root, "tools/vendor/server.py", "operator-installed tool")
    _git_add(root, ".gitignore", ".env", ".env.example", "README.md", "tests/test_sample.py")

    output = tmp_path / "Prometheus-source.zip"
    result = create_archive(root, output)

    with zipfile.ZipFile(output) as archive:
        names = set(archive.namelist())
        assert archive.read("README.md") == b"updated working-tree content"
    assert result.included_files == len(names)
    assert ".env.example" in names
    assert "docs/evaluation/synthetic-fixture.zip" in names
    assert ".env" not in names
    assert "state/assessment.json" not in names
    assert "cache.ignored" not in names
    assert "tools/vendor/server.py" not in names
    assert not any(name.startswith(".git/") for name in names)


def test_archive_refuses_output_inside_repository_or_overwriting(tmp_path: Path):
    root = tmp_path / "repo"
    root.mkdir()
    subprocess.run(["git", "init", "-q"], cwd=root, check=True, capture_output=True)
    _write(root, "README.md", "source")

    with pytest.raises(ValueError, match="outside the repository"):
        create_archive(root, root / "source.zip")

    existing = tmp_path / "existing.zip"
    existing.write_bytes(b"keep")
    with pytest.raises(FileExistsError, match="Refusing to overwrite"):
        create_archive(root, existing)
    assert existing.read_bytes() == b"keep"
