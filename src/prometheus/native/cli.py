# SPDX-License-Identifier: AGPL-3.0-only
"""Local optional-tool diagnostics and explicit offline imports; no target launcher."""

from __future__ import annotations

import json
from dataclasses import asdict
from pathlib import Path

import typer

from prometheus.config import load_app_config
from prometheus.database import Database
from prometheus.engagement_ops.cli import select_run
from prometheus.native.installation import installation_hint
from prometheus.native.inventory import import_native_output
from prometheus.native.tools import CONTRACTS, inspect_tool


def register_native_commands(app: typer.Typer, console) -> None:
    """Register a focused group without extending the main CLI monolith."""
    native = typer.Typer(help="Inspect optional native recon tools and import unverified local output.")
    app.add_typer(native, name="native")

    @native.command("status")
    def status(config: Path | None = typer.Option(None, "--config"), json_output: bool = typer.Option(False, "--json")):
        """Resolve optional tools without launching executables or contacting targets."""
        try:
            cfg = load_app_config(config) if config else load_app_config()
            rows = [inspect_tool(name, getattr(cfg.native_tools, name)).public() for name in CONTRACTS]
            if json_output:
                console.print(json.dumps(rows, indent=2), markup=False, soft_wrap=True, highlight=False)
            else:
                for row in rows:
                    console.print(
                        f"{row['tool']}: {'installed' if row['installed'] else 'not installed'} | "
                        f"version: {row['version'] or 'not probed'} | executable: {row['executable'] or 'not found'}",
                        markup=False,
                    )
                    console.print(f"  {row['reason']}", markup=False)
                    if not row["installed"]:
                        hint = installation_hint(row["tool"])
                        console.print(f"  {hint.message}\n  {hint.source}", markup=False)
                console.print(
                    "System executables are discovered first; optional tools are never installed automatically. "
                    "Native egress controls remain capability-specific.",
                    markup=False,
                )
                console.print("The core application remains operational.", markup=False)
        except (OSError, ValueError) as exc:
            console.print(f"Native configuration could not be inspected ({type(exc).__name__}).", markup=False)
            raise typer.Exit(1) from exc

    @native.command("install")
    def install(tool: str = typer.Argument(...), prompt: bool = typer.Option(True, "--prompt/--no-prompt")):
        """Ask the operator to install a missing system tool; never run a package manager."""
        if tool not in CONTRACTS:
            raise typer.BadParameter("Choose subfinder, dnsx, httpx, katana, gau or wafw00f")
        hint = installation_hint(tool)
        console.print(hint.message, markup=False)
        console.print(hint.source, markup=False)
        if prompt and typer.confirm("Have you installed it and want to check again?", default=False):
            cfg = load_app_config()
            result = inspect_tool(tool, getattr(cfg.native_tools, tool))
            console.print(f"{tool}: {'installed' if result.installed else 'still unavailable'}", markup=False)
            if not result.installed:
                raise typer.Exit(1)

    @native.command("inspect")
    def inspect(
        tool: str = typer.Argument(...),
        config: Path | None = typer.Option(None, "--config"),
        probe: bool = typer.Option(False, "--probe"),
    ):
        """Inspect provenance; --probe launches version/help only after a SHA-256 pin matches."""
        if tool not in CONTRACTS:
            raise typer.BadParameter("Choose subfinder, dnsx, httpx, katana, gau or wafw00f")
        try:
            cfg = load_app_config(config) if config else load_app_config()
            result = inspect_tool(tool, getattr(cfg.native_tools, tool), probe=probe)
            console.print(json.dumps(result.public(), indent=2), markup=False, soft_wrap=True, highlight=False)
            if not result.installed or (probe and not result.invocation_supported):
                raise typer.Exit(1)
        except (OSError, ValueError) as exc:
            console.print(f"Native executable inspection failed ({type(exc).__name__}).", markup=False)
            raise typer.Exit(1) from exc

    @native.command("host-status")
    def host_status(config: Path | None = typer.Option(None, "--config")):
        """Check approved image/binary identities in network-none; never contact a target."""
        try:
            from prometheus.native.host import NativeContainerHost

            cfg = load_app_config(config) if config else load_app_config()
            result = NativeContainerHost(cfg.native_tools.host).run("httpx", cfg.native_tools.httpx)
            console.print(
                json.dumps(asdict(result), default=lambda x: x.decode("ascii"), indent=2),
                markup=False,
                soft_wrap=True,
                highlight=False,
            )
            if result.status != "inspected" or not result.cleanup_confirmed:
                raise typer.Exit(1)
        except (OSError, ValueError) as exc:
            console.print(
                "Native host unavailable: check the approved local Docker engine, image and binary pins. "
                "No image was pulled and no target request ran.",
                markup=False,
            )
            raise typer.Exit(1) from exc

    @native.command("import-output")
    def import_output(
        tool: str = typer.Option(..., "--tool"),
        input_file: Path = typer.Option(..., "--input", exists=True, dir_okay=False),
        target: str = typer.Option(..., "--target"),
        database: Path = typer.Option(..., "--database", exists=True, dir_okay=False),
        data_root: Path = typer.Option(Path("recon_data"), "--data-root"),
        run_id: str | None = typer.Option(None, "--run-id"),
    ):
        """Import operator-supplied output into an active assessment; this does not run a tool."""
        if tool not in CONTRACTS:
            raise typer.BadParameter("Unsupported native tool")
        try:
            with input_file.open("rb") as handle:
                content = handle.read(2_000_001)
            cfg = load_app_config()
            with Database(database) as db:
                selected, snapshot = select_run(db, run_id)
                result = import_native_output(
                    db,
                    snapshot,
                    selected,
                    tool,
                    content,
                    target=target,
                    data_root=data_root,
                    pii_patterns=cfg.redaction.pii_patterns,
                )
            console.print(json.dumps(asdict(result), indent=2), markup=False, soft_wrap=True, highlight=False)
            console.print(
                "Offline unverified import only; no native execution or finding verification occurred.", markup=False
            )
            if result.errors:
                raise typer.Exit(1)
        except (OSError, ValueError) as exc:
            console.print(
                f"Native output could not be imported ({type(exc).__name__}); check target, "
                "active assessment, file format and capture limits.",
                markup=False,
            )
            raise typer.Exit(1) from exc
