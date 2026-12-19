# SPDX-License-Identifier: AGPL-3.0-only
"""CLI for saved target engagements: confirm once, reuse until something changes."""

from __future__ import annotations

from pathlib import Path

import typer

from prometheus.engagement import (
    EngagementError,
    active_name,
    build_lab_program,
    confirm_engagement,
    confirmation_status,
    create_engagement,
    edit_engagement,
    list_engagements,
    load_engagement,
    migrate_legacy_profiles,
    set_active,
)
from prometheus.program_setup import build_passive_program


def _paths(value: str | None) -> tuple[str, ...]:
    return tuple(part.strip() for part in (value or "").split(",") if part.strip())


def _display(console, engagement) -> None:
    program = engagement.program
    status = confirmation_status(engagement)
    console.print(f"Engagement: {engagement.name}", markup=False)
    console.print(f"Program: {program.program_id} ({program.program_name})", markup=False)
    console.print(f"Target host(s): {', '.join(program.scope.in_scope_hosts)}", markup=False)
    console.print(
        f"Scheme/ports: {', '.join(program.scope.permitted_schemes)} / "
        f"{', '.join(str(port) for port in program.scope.permitted_ports)}",
        markup=False,
    )
    console.print(
        f"Allowed paths: {', '.join(program.scope.path_allowlist) or 'all paths on the origin'}", markup=False
    )
    console.print(
        f"Exclusions: {', '.join((*program.scope.excluded_paths, *program.scope.path_exclusions)) or 'none'}",
        markup=False,
    )
    console.print(
        f"Budgets: {program.limits.maximum_requests} requests, depth {program.limits.maximum_crawl_depth}, "
        f"{program.limits.requests_per_second}/s",
        markup=False,
    )
    console.print(f"Profile SHA-256: {engagement.profile_sha256}", markup=False)
    console.print(f"Scope hash: {engagement.snapshot.scope_hash}", markup=False)
    console.print(f"Policy hash: {engagement.snapshot.policy_hash}", markup=False)
    console.print(
        f"Confirmation: {'valid' if status.confirmed else 'needs confirmation'}"
        + (
            f" (operator {status.operator}, expires {status.expires_at or 'never'})"
            if status.confirmed
            else f" - {status.reason}"
        ),
        markup=False,
    )


def register_engagement_profile_commands(app: typer.Typer, console) -> None:
    group = typer.Typer(help="Create, inspect and reuse confirmed target engagements.")
    app.add_typer(group, name="engagement")

    @group.command("create")
    def create(
        name: str = typer.Option(..., "--name", help="Short local engagement name."),
        target: str = typer.Option(..., "--target", help="Target origin, or the lab origin with --lab."),
        lab: bool = typer.Option(False, "--lab", help="Owned loopback/private lab preset; refuses public addresses."),
        rules_url: str | None = typer.Option(None, "--rules-url", help="Written HTTPS rules page."),
        authorization_note: str | None = typer.Option(None, "--authorization-note"),
        rules_summary: str | None = typer.Option(None, "--rules-summary"),
        operator: str | None = typer.Option(None, "--operator"),
        excluded_paths: str | None = typer.Option(None, "--excluded-paths"),
        valid_days: int = typer.Option(30, "--valid-days", help="Confirmation lifetime; 0 means no expiry."),
        max_requests: int | None = typer.Option(None, "--max-requests"),
        depth: int | None = typer.Option(None, "--depth"),
        rate: float | None = typer.Option(None, "--rate", help="Requests per second."),
        yes: bool = typer.Option(False, "--yes", help="Accept the one displayed confirmation without prompting."),
    ) -> None:
        """Build a profile, show its hashes, and confirm it once."""
        reviewer = (operator or ("local-operator" if lab else "")).strip()
        try:
            if lab:
                if rules_url or authorization_note:
                    raise EngagementError("--lab needs no external permission source")
                program = build_lab_program(
                    target,
                    operator=reviewer,
                    maximum_requests=max_requests or 2_000,
                    maximum_crawl_depth=depth if depth is not None else 5,
                    requests_per_second=rate if rate is not None else 2.0,
                )
            else:
                if not rules_summary or not reviewer:
                    raise EngagementError("--rules-summary and --operator are required for a public program")
                program = build_passive_program(
                    target=target,
                    rules_url=rules_url,
                    authorization_note=authorization_note,
                    rules_summary=rules_summary,
                    operator=reviewer,
                    all_paths=True,
                    excluded_paths=_paths(excluded_paths),
                )
                if max_requests or depth is not None or rate is not None:
                    program = program.model_copy(
                        update={
                            "limits": program.limits.model_copy(
                                update={
                                    "maximum_requests": max_requests or program.limits.maximum_requests,
                                    "maximum_crawl_depth": (
                                        depth if depth is not None else program.limits.maximum_crawl_depth
                                    ),
                                    "requests_per_second": (
                                        rate if rate is not None else program.limits.requests_per_second
                                    ),
                                }
                            )
                        }
                    )
            engagement = create_engagement(program, name, operator=reviewer, root=None)
            _display(console, engagement)
            if not yes and not typer.confirm(
                f"Confirm this exact scope and policy for engagement {engagement.name}?", default=False
            ):
                console.print("Not confirmed. The profile is saved but cannot run until you confirm it.", markup=False)
                raise typer.Exit(code=2)
            confirm_engagement(name, operator=reviewer, valid_days=valid_days)
        except (EngagementError, ValueError) as exc:
            console.print(f"Cannot create engagement: {exc}", markup=False)
            raise typer.Exit(code=2) from exc
        console.print(
            f"Engagement {name} confirmed. Reuse it with --engagement {name} or `engagement use {name}`.", markup=False
        )

    @group.command("list")
    def list_command() -> None:
        """List saved engagements and whether each confirmation is valid."""
        summaries = list_engagements()
        if not summaries:
            console.print("No saved engagements.", markup=False)
            return
        active = active_name()
        for item in summaries:
            marker = "*" if item.name == active else " "
            state = "confirmed" if item.confirmed else "needs confirmation"
            console.print(
                f"{marker} {item.name}: {item.program_id} [{', '.join(item.hosts)}] {state}"
                + (f" (expires {item.expires_at})" if item.confirmed and item.expires_at else ""),
                markup=False,
            )

    @group.command("show")
    def show(name: str = typer.Argument(...)) -> None:
        """Show one engagement's scope, policy hashes and confirmation state."""
        try:
            _display(console, load_engagement(name))
        except (EngagementError, ValueError) as exc:
            console.print(f"Cannot show engagement: {exc}", markup=False)
            raise typer.Exit(code=2) from exc

    @group.command("use")
    def use(name: str = typer.Argument(...)) -> None:
        """Set the engagement used by target-touching commands when --engagement is omitted."""
        try:
            set_active(name)
        except (EngagementError, ValueError) as exc:
            console.print(f"Cannot select engagement: {exc}", markup=False)
            raise typer.Exit(code=2) from exc
        console.print(f"Active engagement: {name}", markup=False)

    @group.command("edit")
    def edit(
        name: str = typer.Argument(...),
        operator: str = typer.Option("local-operator", "--operator"),
        valid_days: int = typer.Option(30, "--valid-days"),
        max_requests: int | None = typer.Option(None, "--max-requests"),
        depth: int | None = typer.Option(None, "--depth"),
        rate: float | None = typer.Option(None, "--rate"),
        excluded_paths: str | None = typer.Option(None, "--excluded-paths"),
        yes: bool = typer.Option(False, "--yes", help="Accept the fresh confirmation without prompting."),
    ) -> None:
        """Change scope or policy, archive the old version and re-confirm."""
        if max_requests is None and depth is None and rate is None and excluded_paths is None:
            console.print(
                "Nothing to edit: pass --max-requests, --depth, --rate or --excluded-paths.",
                markup=False,
            )
            raise typer.Exit(code=2)
        if not yes and not typer.confirm(
            f"Changing engagement {name} creates new hashes and requires a fresh confirmation. Continue?", default=False
        ):
            raise typer.Exit(code=2)
        try:
            engagement = edit_engagement(
                name,
                operator=operator,
                valid_days=valid_days,
                maximum_requests=max_requests,
                maximum_crawl_depth=depth,
                requests_per_second=rate,
                excluded_paths=_paths(excluded_paths) if excluded_paths is not None else None,
            )
            _display(console, engagement)
            if not yes and not typer.confirm("Confirm the new scope and policy hashes?", default=False):
                console.print("The edited engagement stays unconfirmed until you confirm it.", markup=False)
                raise typer.Exit(code=2)
            confirm_engagement(name, operator=operator, valid_days=valid_days)
        except (EngagementError, ValueError) as exc:
            console.print(f"Cannot edit engagement: {exc}", markup=False)
            raise typer.Exit(code=2) from exc
        console.print(f"Engagement {name} updated and confirmed.", markup=False)

    @group.command("migrate")
    def migrate(legacy_root: Path | None = typer.Option(None, "--legacy-root", exists=True, file_okay=False)) -> None:
        """Copy old URL-first profiles into the engagement home without changing their bytes."""
        try:
            records = migrate_legacy_profiles(legacy_root=legacy_root)
        except (EngagementError, ValueError) as exc:
            console.print(f"Cannot migrate profiles: {exc}", markup=False)
            raise typer.Exit(code=2) from exc
        if not records:
            console.print("No legacy URL profiles found to migrate.", markup=False)
            return
        for record in records:
            console.print(
                f"Migrated {record['source']} -> engagement {record['engagement']} "
                f"(sha256 {record['sha256'][:12]}, current profile written: {record['current_profile_written']})",
                markup=False,
            )
        console.print(
            "Migrated profiles keep their exact bytes but have no confirmation record; confirm them before use.",
            markup=False,
        )
