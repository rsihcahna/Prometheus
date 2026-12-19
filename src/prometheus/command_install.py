# SPDX-License-Identifier: AGPL-3.0-only
"""Install a persistent user command; keep optional Tab completion separate."""

from __future__ import annotations

import os
import shlex
import shutil
import sys
from dataclasses import dataclass
from enum import StrEnum
from pathlib import Path

import typer
from typer.completion import completion_init, get_completion_script
from typer.completion import install as install_tab_completion


@dataclass(frozen=True)
class Installation:
    command: Path
    startup_files: tuple[Path, ...]


def persist_windows_path(directory: Path) -> None:
    """Set the current user's persistent PATH, without admin rights or setx truncation."""
    import ctypes
    import winreg

    with winreg.CreateKeyEx(
        winreg.HKEY_CURRENT_USER, "Environment", 0, winreg.KEY_QUERY_VALUE | winreg.KEY_SET_VALUE
    ) as key:
        try:
            value, kind = winreg.QueryValueEx(key, "Path")
        except FileNotFoundError:
            value, kind = "", winreg.REG_EXPAND_SZ
        if not isinstance(value, str):
            raise ValueError("The current user's PATH is not a string")
        entries = value.split(";")
        selected = str(directory)
        remaining = [item for item in entries if os.path.normcase(item.rstrip("\\")) != os.path.normcase(selected)]
        winreg.SetValueEx(key, "Path", 0, kind, ";".join([selected, *filter(None, remaining)]))
    # Notify Explorer/new terminal applications. The running parent shell keeps
    # its existing environment; this child process cannot change it.
    result = ctypes.c_size_t()
    ctypes.windll.user32.SendMessageTimeoutW(
        0xFFFF, 0x001A, 0, ctypes.c_wchar_p("Environment"), 0x0002, 2000, ctypes.byref(result)
    )


def install_command(
    root: Path,
    *,
    home: Path | None = None,
    windows: bool | None = None,
) -> Installation:
    """Write a user-owned launcher and persist PATH; never install Python packages."""
    root = root.resolve()
    if not all(
        (root / name).is_file() for name in ("run_prometheus.py", "src/prometheus/__init__.py", "src/prometheus/cli.py")
    ):
        raise ValueError("Source checkout is incomplete; restore its runtime files before installing the command")
    windows = os.name == "nt" if windows is None else windows
    user_home = (home or Path.home()).resolve()
    if windows:
        local = (
            Path(os.environ.get("LOCALAPPDATA", str(user_home / "AppData/Local")))
            if home is None
            else user_home / "AppData/Local"
        )
        directory = local / "Prometheus/bin"
        command = directory / "prometheus.cmd"

        # Windows batch files expand percent signs, including inside quotes.
        def quoted(path: Path) -> str:
            value = str(path)
            if any(char in value for char in '\r\n"'):
                raise ValueError("Launcher paths cannot contain newlines or double quotes")
            return '"' + value.replace("%", "%%") + '"'

        content = (
            "@echo off\n@setlocal DisableDelayedExpansion\n"
            f"cd /d {quoted(root)}\nif errorlevel 1 exit /b 1\n"
            f"{quoted(Path(sys.executable))} {quoted(root / 'run_prometheus.py')} %*\n"
            "exit /b %errorlevel%\n"
        )
        profiles: dict[Path, bytes] = {}
    else:
        directory = user_home / ".local/bin"
        command = directory / "prometheus"
        content = (
            "#!/bin/sh\n# Prometheus personal source launcher\n"
            f"cd -- {shlex.quote(str(root))} || exit 1\n"
            f'exec {shlex.quote(sys.executable)} {shlex.quote(str(root / "run_prometheus.py"))} "$@"\n'
        )
        selected = shlex.quote(str(directory))
        marker = b"# >>> prometheus command PATH >>>"
        block = (
            "\n# >>> prometheus command PATH >>>\n"
            f'case ":$PATH:" in *:{selected}:*) ;; *) export PATH={selected}:"$PATH" ;; esac\n'
            "# <<< prometheus command PATH <<<\n"
        ).encode()
        profiles = {}
        for name in (".profile", ".bashrc", ".zshrc"):
            path = user_home / name
            if path.is_symlink() or (path.exists() and not path.is_file()):
                raise ValueError(f"Review the existing shell startup path manually: {path}")
            previous = path.read_bytes() if path.exists() else b""
            profiles[path] = b"" if marker in previous else block
    encoded = content.encode("utf-8")
    if command.is_symlink() or (command.exists() and (not command.is_file() or command.read_bytes() != encoded)):
        raise ValueError(f"Refusing to overwrite an existing command: {command}")
    directory.mkdir(parents=True, exist_ok=True)
    if not command.exists():
        with command.open("xb") as handle:
            handle.write(encoded)
    if not windows:
        command.chmod(0o755)
        for path, addition in profiles.items():
            if addition:
                with path.open("ab") as handle:
                    handle.write(addition)
    else:
        persist_windows_path(directory)
    return Installation(command, tuple(profiles))


def install_command_option(ctx: typer.Context, value: bool) -> None:
    if not value or ctx.resilient_parsing:
        return
    try:
        receipt = install_command(Path(__file__).resolve().parents[2])
    except (OSError, ValueError) as exc:
        typer.echo(f"Command installation failed: {exc}", err=True)
        raise typer.Exit(2) from exc
    typer.echo(f"Installed persistent command: {receipt.command}")
    typer.echo("Open a new terminal (restart the terminal application on Windows), then run: prometheus --help")
    typer.echo("The launcher uses this checkout and Python interpreter; keep both in place.")
    typer.echo("Tab completion is separate and optional: prometheus completion --help")
    raise typer.Exit()


class Shell(StrEnum):
    bash = "bash"
    zsh = "zsh"
    fish = "fish"
    powershell = "powershell"
    pwsh = "pwsh"


def register_completion_commands(app: typer.Typer) -> None:
    # Disabling Typer's automatic root flags also skips backend registration.
    # Register the backends explicitly so shell requests work in fresh processes.
    completion_init()
    group = typer.Typer(help="Optional Tab autocomplete for an installed prometheus command.", add_completion=False)
    app.add_typer(group, name="completion")

    @group.command("install")
    def install_completion(shell: Shell = typer.Argument(..., help="Shell in which to enable Tab autocomplete.")):
        """Install Tab autocomplete into the chosen shell's user configuration."""
        if shutil.which("prometheus") is None:
            typer.echo("Install the command first: python3 run_prometheus.py --install-command")
            raise typer.Exit(2)
        try:
            selected, path = install_tab_completion(
                shell=shell.value, prog_name="prometheus", complete_var="_PROMETHEUS_COMPLETE"
            )
        except OSError as exc:
            typer.echo(f"Tab completion could not be installed: {exc}", err=True)
            raise typer.Exit(2) from exc
        typer.echo(f"Tab completion installed for {selected}: {path}. Open a new terminal to activate it.")

    @group.command("show")
    def show_completion(shell: Shell = typer.Argument(..., help="Shell whose Tab autocomplete script to print.")):
        """Print a Tab autocomplete script for manual setup; does not install the command."""
        typer.echo(
            get_completion_script(prog_name="prometheus", complete_var="_PROMETHEUS_COMPLETE", shell=shell.value)
        )
