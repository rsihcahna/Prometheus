# SPDX-License-Identifier: AGPL-3.0-only
"""Persistent source launchers and explicitly separate Tab completion."""

import os
import shlex
import subprocess
import sys
from contextlib import nullcontext
from pathlib import Path
from types import SimpleNamespace

import pytest
from typer.testing import CliRunner

from prometheus import cli
from prometheus.command_install import install_command


@pytest.fixture
def source(tmp_path):
    root = tmp_path / "source with spaces & apostrophe's"
    (root / "src/prometheus").mkdir(parents=True)
    (root / "src/prometheus/__init__.py").write_text("")
    (root / "src/prometheus/cli.py").write_text("")
    (root / "run_prometheus.py").write_text(
        "import json,os,sys\nprint(json.dumps({'args':sys.argv[1:],'cwd':os.getcwd()}))\n"
    )
    return root


def test_posix_install_is_executable_and_persists_path_idempotently(source, tmp_path, monkeypatch):
    chmod_calls = []
    original_chmod = Path.chmod

    def chmod(path, mode):
        chmod_calls.append((path, mode))
        original_chmod(path, mode)

    monkeypatch.setattr(Path, "chmod", chmod)
    home = tmp_path / "home"
    home.mkdir()
    (home / ".zshrc").write_text("# preserve my settings\n")
    original_profile = (home / ".zshrc").read_bytes()
    receipt = install_command(source, home=home, windows=False)
    assert receipt.command == home / ".local/bin/prometheus"
    content = receipt.command.read_text()
    assert content.startswith("#!/bin/sh\n")
    assert shlex.quote(str(source)) in content
    assert '"$@"' in content
    assert (receipt.command, 0o755) in chmod_calls
    if os.name == "posix":
        assert receipt.command.stat().st_mode & 0o111
    before = {path: path.read_bytes() for path in receipt.startup_files}
    assert before[home / ".zshrc"].startswith(original_profile)
    assert all(b"prometheus command PATH" in value for value in before.values())
    install_command(source, home=home, windows=False)
    assert {path: path.read_bytes() for path in receipt.startup_files} == before


def test_existing_command_is_not_overwritten(source, tmp_path):
    home = tmp_path / "home"
    command = home / ".local/bin/prometheus"
    command.parent.mkdir(parents=True)
    command.write_text("another application\n")
    with pytest.raises(ValueError, match="existing"):
        install_command(source, home=home, windows=False)
    assert command.read_text() == "another application\n"
    assert not (home / ".zshrc").exists()


def test_incomplete_source_is_rejected_before_home_changes(tmp_path):
    home = tmp_path / "home"
    with pytest.raises(ValueError, match="incomplete"):
        install_command(tmp_path, home=home, windows=False)
    assert not home.exists()


def test_windows_launcher_updates_user_path_without_a_python_package(source, tmp_path, monkeypatch):
    from prometheus import command_install

    updated = []
    monkeypatch.setattr(command_install, "persist_windows_path", lambda directory: updated.append(directory))
    receipt = install_command(source, home=tmp_path / "home", windows=True)
    text = receipt.command.read_text()
    assert receipt.command.name == "prometheus.cmd"
    assert "DisableDelayedExpansion" in text
    assert "%*" in text and "run_prometheus.py" in text
    assert updated == [receipt.command.parent]
    assert receipt.startup_files == ()


def test_windows_persistent_path_preserves_existing_entries_and_value_type(monkeypatch, tmp_path):
    import ctypes

    from prometheus import command_install

    written = []
    opened = []
    broadcast = []
    directory = tmp_path / "bin"
    existing = "old-entry;" + "very-long-existing-path;" * 80 + str(directory)
    registry = SimpleNamespace(
        HKEY_CURRENT_USER="current-user",
        KEY_QUERY_VALUE=1,
        KEY_SET_VALUE=2,
        REG_EXPAND_SZ=2,
        CreateKeyEx=lambda *args: opened.append(args) or nullcontext("key"),
        QueryValueEx=lambda *args: (existing, 1),
        SetValueEx=lambda *args: written.append(args),
    )
    monkeypatch.setitem(sys.modules, "winreg", registry)
    monkeypatch.setattr(
        ctypes,
        "windll",
        SimpleNamespace(user32=SimpleNamespace(SendMessageTimeoutW=lambda *args: broadcast.append(args))),
        raising=False,
    )
    command_install.persist_windows_path(directory)
    assert opened == [("current-user", "Environment", 0, 3)]
    assert written[0][3] == 1
    entries = written[0][4].split(";")
    assert entries[0] == str(directory) and entries.count(str(directory)) == 1
    assert "old-entry" in entries and entries.count("very-long-existing-path") == 80
    assert len(broadcast) == 1


def test_installed_launcher_preserves_arguments_from_another_directory(source, tmp_path, monkeypatch):
    import json

    from prometheus import command_install

    monkeypatch.setattr(command_install, "persist_windows_path", lambda directory: None)
    home = tmp_path / "home with spaces and apostrophe's"
    receipt = install_command(source, home=home, windows=os.name == "nt")
    args = ["help", "a value with spaces", "--literal=value"]
    result = subprocess.run([str(receipt.command), *args], cwd=tmp_path, capture_output=True, text=True)
    assert result.returncode == 0, result.stderr
    actual = json.loads(result.stdout)
    assert actual["args"] == args
    assert Path(actual["cwd"]) == source
    if os.name == "posix":
        env = os.environ.copy()
        env.update(HOME=str(home), PATH="/usr/bin:/bin")
        fresh_shell = subprocess.run(
            ["/bin/sh", "-c", '. "$HOME/.profile"; exec prometheus help'],
            cwd=tmp_path,
            env=env,
            capture_output=True,
            text=True,
        )
        assert fresh_shell.returncode == 0, fresh_shell.stderr
        assert json.loads(fresh_shell.stdout)["args"] == ["help"]


def test_install_flag_is_eager_and_does_not_open_assessments(monkeypatch, tmp_path):
    from prometheus import command_install

    calls = []
    monkeypatch.setattr(
        command_install,
        "install_command",
        lambda root: calls.append(root) or command_install.Installation(tmp_path / "prometheus", ()),
    )
    monkeypatch.setattr(cli, "_preserve_existing_database", lambda path: pytest.fail("Assessment data accessed"))
    result = CliRunner().invoke(cli.app, ["--install-command"])
    assert result.exit_code == 0, result.output
    assert len(calls) == 1
    assert "new terminal" in result.output
    assert "Tab completion" in result.output


def test_completion_show_emits_script_for_the_installed_command():
    result = CliRunner().invoke(cli.app, ["completion", "show", "bash"])
    assert result.exit_code == 0, result.output
    assert "_PROMETHEUS_COMPLETE" in result.output
    assert "run_prometheus.py" not in result.output


@pytest.mark.parametrize("shell", ["bash", "zsh", "fish", "powershell", "pwsh"])
def test_fresh_source_process_returns_actual_shell_completions(shell):
    env = os.environ.copy()
    env.update(
        _PROMETHEUS_COMPLETE=f"complete_{shell}",
        COMP_WORDS="prometheus kn",
        COMP_CWORD="1",
        _TYPER_COMPLETE_ARGS="prometheus kn",
        _TYPER_COMPLETE_WORD_TO_COMPLETE="kn",
        _TYPER_COMPLETE_FISH_ACTION="get-args",
    )
    result = subprocess.run(
        [sys.executable, "-B", str(Path(__file__).resolve().parents[1] / "run_prometheus.py")],
        env=env,
        capture_output=True,
        text=True,
    )
    assert result.returncode == 0, result.stderr
    assert "knowledge" in result.stdout
    assert "Usage:" not in result.stdout and "Traceback" not in result.stderr


def test_completion_install_requires_a_launcher(monkeypatch):
    from prometheus import command_install

    monkeypatch.setattr(command_install.shutil, "which", lambda name: None)
    result = CliRunner().invoke(cli.app, ["completion", "install", "zsh"])
    assert result.exit_code == 2
    assert "--install-command" in result.output


def test_completion_install_uses_stable_program_name(monkeypatch, tmp_path):
    from prometheus import command_install

    calls = []
    monkeypatch.setattr(command_install.shutil, "which", lambda name: str(tmp_path / name))
    monkeypatch.setattr(
        command_install,
        "install_tab_completion",
        lambda **kwargs: calls.append(kwargs) or ("zsh", tmp_path / ".zshrc"),
    )
    result = CliRunner().invoke(cli.app, ["completion", "install", "zsh"])
    assert result.exit_code == 0, result.output
    assert calls == [{"shell": "zsh", "prog_name": "prometheus", "complete_var": "_PROMETHEUS_COMPLETE"}]
    assert "Tab completion" in result.output
