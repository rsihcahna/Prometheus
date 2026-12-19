# SPDX-License-Identifier: AGPL-3.0-only
from pathlib import Path

import pytest
import yaml

from prometheus.program_setup import (
    auto_profile_path,
    build_url_scoped_program,
    load_saved_url_profile,
    save_url_profile,
)
from prometheus.scope import create_run_snapshot

RULES = "https://example.test/security/rules"
WRITTEN_SOURCE = "Vendor documentation says demo.example.test is open for public testing."


def build(target: str):
    return build_url_scoped_program(
        target=target,
        rules_url=RULES,
        rules_summary="Passive GET crawling is permitted for this target.",
        operator="researcher",
    )


def test_pasted_url_becomes_exact_host_scheme_and_path_scope() -> None:
    root = create_run_snapshot(build("https://app.example.test/"))
    assert root.check_url("https://app.example.test/anything")
    with pytest.raises(ValueError):
        root.check_url("http://app.example.test/")
    with pytest.raises(ValueError):
        root.check_url("https://other.example.test/")

    subtree = create_run_snapshot(build("https://app.example.test/shop/"))
    assert subtree.check_url("https://app.example.test/shop/item")
    with pytest.raises(ValueError):
        subtree.check_url("https://app.example.test/admin")
    with pytest.raises(ValueError):
        subtree.check_url("https://app.example.test/shopping")

    page = create_run_snapshot(build("https://app.example.test/item.php"))
    assert page.check_url("https://app.example.test/item.php")
    with pytest.raises(ValueError):
        page.check_url("https://app.example.test/item.php/child")


@pytest.mark.parametrize(
    "target",
    [
        "https://app.example.test/?token=secret",
        "https://app.example.test/#section",
        "https://app.example.test/sh*p/",
        "https://app.example.test/shop/[0-9]/",
    ],
)
def test_url_scope_rejects_ambiguous_url(target: str) -> None:
    with pytest.raises(ValueError):
        build(target)


def test_written_permission_note_skips_rules_link_but_keeps_exact_scope(tmp_path: Path) -> None:
    target = "http://demo.example.test/shop/"
    program = build_url_scoped_program(
        target=target,
        rules_url=None,
        authorization_note=WRITTEN_SOURCE,
        rules_summary="Passive GET collection is permitted on the demo host.",
        operator="researcher",
    )
    assert program.program_url == "http://demo.example.test/"
    assert WRITTEN_SOURCE in program.authorization_reference
    assert program.activity.permitted_classes == ("passive_collection",)
    snapshot = create_run_snapshot(program)
    assert snapshot.check_url(target)
    with pytest.raises(ValueError):
        snapshot.check_url("http://other.example.test/shop/")
    with pytest.raises(ValueError):
        snapshot.check_url("https://demo.example.test/shop/")
    path = auto_profile_path(target, tmp_path)
    save_url_profile(program, path)
    assert load_saved_url_profile(target, tmp_path) == program


@pytest.mark.parametrize(
    "rules_url,note",
    [
        (None, None),
        (None, ""),
        (None, "I have permission"),
        (None, "Vendor documentation says an unspecified public demo is open for testing."),
        (None, "Vendor documentation says demo.example.test.evil is open for public testing."),
        (RULES, WRITTEN_SOURCE),
    ],
)
def test_written_permission_requires_one_substantive_source(rules_url, note) -> None:
    with pytest.raises(ValueError):
        build_url_scoped_program(
            target="https://demo.example.test/",
            rules_url=rules_url,
            authorization_note=note,
            rules_summary="Passive GET collection permitted.",
            operator="researcher",
        )


def test_blank_rules_link_prompts_for_written_source_and_makes_no_request(
    monkeypatch,
    tmp_path: Path,
) -> None:
    from types import SimpleNamespace

    from typer.testing import CliRunner

    from prometheus import cli

    monkeypatch.chdir(tmp_path)
    monkeypatch.setattr(
        cli,
        "load_app_config",
        lambda: SimpleNamespace(
            crawling=SimpleNamespace(
                include_css=False,
                include_source_maps=False,
                beautify_javascript=False,
                cache_ttl_seconds=0,
                maximum_queued_urls=10,
            )
        ),
    )
    result = CliRunner().invoke(
        cli.app,
        ["recon", "run", "--legacy-setup", "--target", "http://demo.example.test/", "--plan-only"],
        input=f"\n{WRITTEN_SOURCE}\nPassive GET collection is permitted.\nresearcher\n\n\n",
    )
    assert result.exit_code == 0, result.output
    assert "Plan is valid. No network request was made." in result.output
    assert WRITTEN_SOURCE in result.output
    assert (tmp_path / "state" / "programs" / "auto").exists()


def test_http_target_entered_as_rules_source_can_be_corrected_in_place(
    monkeypatch,
    tmp_path: Path,
) -> None:
    from types import SimpleNamespace

    from typer.testing import CliRunner

    from prometheus import cli

    monkeypatch.chdir(tmp_path)
    monkeypatch.setattr(
        cli,
        "load_app_config",
        lambda: SimpleNamespace(
            crawling=SimpleNamespace(
                include_css=False,
                include_source_maps=False,
                beautify_javascript=False,
                cache_ttl_seconds=0,
                maximum_queued_urls=10,
            )
        ),
    )
    result = CliRunner().invoke(
        cli.app,
        ["recon", "run", "--legacy-setup", "--target", "http://demo.example.test/login.jsp", "--plan-only"],
        input=(
            "http://demo.example.test/login.jsp\n"
            f"{WRITTEN_SOURCE}\n"
            "Passive GET collection is permitted.\n"
            "researcher\n\n\n"
        ),
    )
    assert result.exit_code == 0, result.output
    assert "HTTPS page containing written testing rules" in result.output
    assert "Plan is valid. No network request was made." in result.output
    assert (tmp_path / "state" / "programs" / "auto").exists()


def test_citation_in_first_source_prompt_is_accepted_without_second_prompt(
    monkeypatch,
    tmp_path: Path,
) -> None:
    from types import SimpleNamespace

    from typer.testing import CliRunner

    from prometheus import cli

    monkeypatch.chdir(tmp_path)
    monkeypatch.setattr(
        cli,
        "load_app_config",
        lambda: SimpleNamespace(
            crawling=SimpleNamespace(
                include_css=False,
                include_source_maps=False,
                beautify_javascript=False,
                cache_ttl_seconds=0,
                maximum_queued_urls=10,
            )
        ),
    )
    result = CliRunner().invoke(
        cli.app,
        ["recon", "run", "--legacy-setup", "--target", "http://demo.example.test/login.aspx", "--plan-only"],
        input=f"{WRITTEN_SOURCE}\nPassive GET only on the login page.\nresearcher\n\n\n",
    )
    assert result.exit_code == 0, result.output
    assert "Plan is valid. No network request was made." in result.output
    assert "Written permission source (publisher" not in result.output
    assert WRITTEN_SOURCE in result.output


def test_written_source_flag_can_plan_without_prompt_or_network(monkeypatch, tmp_path: Path) -> None:
    from types import SimpleNamespace

    from typer.testing import CliRunner

    from prometheus import cli

    monkeypatch.chdir(tmp_path)
    monkeypatch.setattr(
        cli,
        "load_app_config",
        lambda: SimpleNamespace(
            crawling=SimpleNamespace(
                include_css=False,
                include_source_maps=False,
                beautify_javascript=False,
                cache_ttl_seconds=0,
                maximum_queued_urls=10,
            )
        ),
    )
    command = [
        "recon",
        "run",
        "--legacy-setup",
        "--target",
        "https://demo.example.test/",
        "--authorization-note",
        WRITTEN_SOURCE,
        "--rules-summary",
        "Passive GET collection is permitted.",
        "--operator",
        "researcher",
        "--excluded-paths",
        "",
        "--plan-only",
    ]
    result = CliRunner().invoke(cli.app, command)
    assert result.exit_code == 0, result.output
    assert "Plan is valid. No network request was made." in result.output
    assert "HTTPS link" not in result.output

    saved = auto_profile_path("https://demo.example.test/")
    data = yaml.safe_load(saved.read_text(encoding="utf-8"))
    data["authorization_reference"] = "Written permission source: Changed source statement here."
    saved.write_text(yaml.safe_dump(data), encoding="utf-8")
    with pytest.raises(ValueError, match="changed"):
        load_saved_url_profile("https://demo.example.test/")


def test_wrong_host_source_note_can_be_corrected_without_restarting(monkeypatch, tmp_path: Path) -> None:
    from types import SimpleNamespace

    from typer.testing import CliRunner

    from prometheus import cli

    monkeypatch.chdir(tmp_path)
    monkeypatch.setattr(
        cli,
        "load_app_config",
        lambda: SimpleNamespace(
            crawling=SimpleNamespace(
                include_css=False,
                include_source_maps=False,
                beautify_javascript=False,
                cache_ttl_seconds=0,
                maximum_queued_urls=10,
            )
        ),
    )
    result = CliRunner().invoke(
        cli.app,
        [
            "recon",
            "run",
            "--legacy-setup",
            "--target",
            "http://testaspnet.example.test/login.aspx",
            "--authorization-note",
            "Vendor documentation states testphp.example.test is open for public testing.",
            "--plan-only",
        ],
        input=(
            "Vendor documentation says testaspnet.example.test is open for public testing.\n"
            "Passive GET collection is permitted.\n"
            "researcher\n\n\n"
        ),
    )
    assert result.exit_code == 0, result.output
    assert "testaspnet.example.test" in result.output
    assert "Plan is valid. No network request was made." in result.output
    assert (tmp_path / "state" / "programs" / "auto").exists()


def test_blank_required_value_only_repeats_the_current_prompt_without_a_check_picker(
    monkeypatch,
    tmp_path: Path,
) -> None:
    from types import SimpleNamespace

    from typer.testing import CliRunner

    from prometheus import cli

    monkeypatch.chdir(tmp_path)
    monkeypatch.setattr(
        cli,
        "load_app_config",
        lambda: SimpleNamespace(
            crawling=SimpleNamespace(
                include_css=False,
                include_source_maps=False,
                beautify_javascript=False,
                cache_ttl_seconds=0,
                maximum_queued_urls=10,
            )
        ),
    )
    result = CliRunner().invoke(
        cli.app,
        ["recon", "run", "--legacy-setup", "--target", "https://demo.example.test/", "--plan-only"],
        input=(f"{WRITTEN_SOURCE}\n\nPassive GET collection is permitted.\nresearcher\n\n"),
    )

    assert result.exit_code == 0, result.output
    output = " ".join(result.output.split())
    assert result.output.count("Summarize the written scope") == 2
    assert "Assessment activity permitted" not in result.output
    assert "Skillfile selection: automatic" in output
    assert "passive GET collection only" in output
    assert "Plan is valid. No network request was made." in output


def test_invalid_exclusion_path_repeats_only_the_exclusion_prompt(
    monkeypatch,
    tmp_path: Path,
) -> None:
    from types import SimpleNamespace

    from typer.testing import CliRunner

    from prometheus import cli

    monkeypatch.chdir(tmp_path)
    monkeypatch.setattr(
        cli,
        "load_app_config",
        lambda: SimpleNamespace(
            crawling=SimpleNamespace(
                include_css=False,
                include_source_maps=False,
                beautify_javascript=False,
                cache_ttl_seconds=0,
                maximum_queued_urls=10,
            )
        ),
    )
    result = CliRunner().invoke(
        cli.app,
        ["recon", "run", "--legacy-setup", "--target", "https://demo.example.test/", "--plan-only"],
        input=(f"{WRITTEN_SOURCE}\nPassive GET collection is permitted.\nresearcher\nadmin\n/admin*\n\n"),
    )

    assert result.exit_code == 0, result.output
    output = " ".join(result.output.split())
    assert "Invalid excluded path" in output
    assert "Excluded paths: /admin*" in output
    assert "Plan is valid. No network request was made." in output


def test_saved_url_profile_refuses_mutated_policy(tmp_path: Path) -> None:
    target = "https://app.example.test/shop/"
    path = auto_profile_path(target, tmp_path)
    save_url_profile(build(target), path)
    loaded = load_saved_url_profile(target, tmp_path)
    assert loaded.scope.path_allowlist == ("/shop/*",)

    data = yaml.safe_load(path.read_text(encoding="utf-8"))
    data["execution_policy"]["tools"]["caido_mcp"] = True
    path.write_text(yaml.safe_dump(data), encoding="utf-8")
    with pytest.raises(ValueError, match="changed"):
        load_saved_url_profile(target, tmp_path)


def test_saved_url_profile_refuses_changed_exclusions(tmp_path: Path) -> None:
    target = "https://app.example.test/shop/"
    path = auto_profile_path(target, tmp_path)
    save_url_profile(build(target), path)
    data = yaml.safe_load(path.read_text(encoding="utf-8"))
    data["scope"]["excluded_paths"] = ["/shop/checkout*"]
    path.write_text(yaml.safe_dump(data), encoding="utf-8")
    with pytest.raises(ValueError, match="changed"):
        load_saved_url_profile(target, tmp_path)


def test_url_only_command_needs_explicit_confirmation_before_crawl(monkeypatch, tmp_path: Path) -> None:
    from types import SimpleNamespace

    from typer.testing import CliRunner

    from prometheus import cli

    monkeypatch.chdir(tmp_path)
    monkeypatch.setattr(
        cli,
        "load_app_config",
        lambda: SimpleNamespace(
            crawling=SimpleNamespace(
                include_css=False,
                include_source_maps=False,
                beautify_javascript=False,
                cache_ttl_seconds=0,
                maximum_queued_urls=10,
            )
        ),
    )
    called = []

    class FakeDatabase:
        def close(self) -> None:
            pass

    class FakeCrawler:
        def __init__(self, snapshot, database, **kwargs) -> None:
            self.snapshot = snapshot

        def crawl(self, target, **kwargs):
            called.append((target, self.snapshot, kwargs))
            return SimpleNamespace(
                run_id="synthetic-run",
                status="completed",
                requested_urls=0,
                fetched_urls=0,
                artifacts_saved=0,
                endpoints_saved=0,
                cache_hits=0,
                skipped_urls=0,
                stop_reason=None,
            )

    monkeypatch.setattr(cli, "Database", FakeDatabase)
    monkeypatch.setattr(cli, "ReconCrawler", FakeCrawler)
    command = ["recon", "run", "--legacy-setup", "--target", "https://app.example.test/shop/"]

    denied = CliRunner().invoke(
        cli.app, command, input=(f"{RULES}\nPassive GET crawling is permitted.\nresearcher\n\n\nN\n")
    )
    assert denied.exit_code == 2
    assert called == []

    approved = CliRunner().invoke(cli.app, command, input="y\n")
    assert approved.exit_code == 0, approved.output
    assert len(called) == 1
    assert called[0][0] == "https://app.example.test/shop/"
    assert called[0][2]["confirmed_scope_hash"] == called[0][1].scope_hash
    assert called[0][2]["confirmed_policy_hash"] == called[0][1].policy_hash
    assert called[0][1].program.execution_policy.tools.caido_mcp is False


@pytest.mark.parametrize("skip_analysis", [False, True])
def test_url_only_crawl_analyzes_saved_pages_unless_opted_out(
    monkeypatch,
    tmp_path: Path,
    skip_analysis: bool,
) -> None:
    from types import SimpleNamespace

    from typer.testing import CliRunner

    from prometheus import cli

    monkeypatch.chdir(tmp_path)
    monkeypatch.setattr(
        cli,
        "load_app_config",
        lambda: SimpleNamespace(
            crawling=SimpleNamespace(
                include_css=False,
                include_source_maps=False,
                beautify_javascript=False,
                cache_ttl_seconds=0,
                maximum_queued_urls=10,
            )
        ),
    )

    class FakeDatabase:
        def __init__(self, *_args, **_kwargs) -> None:
            pass

        def close(self) -> None:
            pass

    class FakeCrawler:
        def __init__(self, *args, **kwargs) -> None:
            pass

        def crawl(self, *args, **kwargs):
            return SimpleNamespace(
                run_id="synthetic-run",
                status="completed",
                requested_urls=1,
                fetched_urls=1,
                artifacts_saved=1,
                endpoints_saved=0,
                cache_hits=0,
                skipped_urls=0,
                stop_reason=None,
            )

    analyzed = []
    monkeypatch.setattr(cli, "Database", FakeDatabase)
    monkeypatch.setattr(cli, "ReconCrawler", FakeCrawler)
    monkeypatch.setattr(
        cli,
        "load_run_overview",
        lambda *args: SimpleNamespace(
            run_id="synthetic-run",
            artifact_ids=("synthetic-artifact",),
        ),
    )
    monkeypatch.setattr(cli, "_analyze_saved_pages", lambda *args, **kwargs: analyzed.append(kwargs))
    monkeypatch.setattr(cli, "_show_run_overview", lambda *args: None)
    command = [
        "recon",
        "run",
        "--legacy-setup",
        "--target",
        "https://app.example.test/",
        "--authorization-note",
        "Vendor documentation says app.example.test is open for passive testing.",
        "--rules-summary",
        "One bounded GET is permitted.",
        "--operator",
        "researcher",
        "--excluded-paths",
        "",
    ]
    if skip_analysis:
        command.append("--no-analysis")
    result = CliRunner().invoke(cli.app, command, input="y\n")
    assert result.exit_code == 0, result.output
    assert len(analyzed) == (0 if skip_analysis else 1)


@pytest.mark.parametrize(("analysis_complete", "expected_runs"), [(True, 1), (False, 1)])
def test_url_only_runs_deterministic_checks_even_when_model_analysis_fails(
    monkeypatch,
    tmp_path: Path,
    analysis_complete: bool,
    expected_runs: int,
) -> None:
    from types import SimpleNamespace

    from typer.testing import CliRunner

    from prometheus import cli

    monkeypatch.chdir(tmp_path)
    monkeypatch.setattr(
        cli,
        "load_app_config",
        lambda: SimpleNamespace(
            crawling=SimpleNamespace(
                include_css=False,
                include_source_maps=False,
                beautify_javascript=False,
                cache_ttl_seconds=0,
                maximum_queued_urls=10,
            )
        ),
    )

    finished_assessments = []
    keep_active_values = []

    class FakeDatabase:
        def __init__(self, *_args, **_kwargs) -> None:
            pass

        def close(self) -> None:
            pass

        def finish_active_assessment(self, run_id, *, status, reason=None):
            finished_assessments.append((run_id, status, reason))
            return True

    class FakeCrawler:
        def __init__(self, snapshot, *_args, **_kwargs) -> None:
            self.snapshot = snapshot

        def crawl(self, *_args, **_kwargs):
            keep_active_values.append(_kwargs["keep_assessment_active"])
            return SimpleNamespace(
                run_id="synthetic-run",
                status="completed",
                requested_urls=1,
                fetched_urls=1,
                artifacts_saved=1,
                endpoints_saved=0,
                cache_hits=0,
                skipped_urls=0,
                stop_reason=None,
            )

    runner_calls = []

    class FakeAutonomousRunner:
        def __init__(self, _database, snapshot, *, knowledge_retriever=None) -> None:
            self.snapshot = snapshot

        def run(self, run_id, *, maximum_actions):
            runner_calls.append((run_id, maximum_actions, self.snapshot))
            return SimpleNamespace(
                considered=1,
                proposed=1,
                attempted=1,
                blocked=0,
                skipped=(),
                stop_reason=None,
            )

    monkeypatch.setattr(cli, "Database", FakeDatabase)
    monkeypatch.setattr(cli, "ReconCrawler", FakeCrawler)
    monkeypatch.setattr(cli, "AutonomousRunner", FakeAutonomousRunner)
    monkeypatch.setattr(cli, "_planner_knowledge_retriever", lambda _database: (None, None))
    monkeypatch.setattr(
        cli,
        "load_run_overview",
        lambda *args: SimpleNamespace(
            run_id="synthetic-run",
            artifact_ids=("synthetic-artifact",),
        ),
    )
    monkeypatch.setattr(cli, "_analyze_saved_pages", lambda *args, **kwargs: analysis_complete)
    monkeypatch.setattr(cli, "_show_run_overview", lambda *args: None)

    target = "https://app.example.test/"
    reviewed = build_url_scoped_program(
        target=target,
        authorization_note="Vendor documentation says app.example.test is open for passive testing.",
        rules_summary="Written rules permit the selected checks on this exact host.",
        operator="researcher",
        authorized_checks=("security_headers", "inert_marker_xss"),
    )
    save_url_profile(reviewed, auto_profile_path(target))

    result = CliRunner().invoke(
        cli.app,
        [
            "recon",
            "run",
            "--legacy-setup",
            "--target",
            target,
            "--operator",
            "researcher",
            "--max-actions",
            "4",
        ],
        input="y\n",
    )

    assert result.exit_code == 0, result.output
    assert len(runner_calls) == expected_runs
    assert keep_active_values == [True]
    assert finished_assessments == [("synthetic-run", "completed", None)]
    if runner_calls:
        run_id, maximum_actions, snapshot = runner_calls[0]
        assert run_id == "synthetic-run"
        assert maximum_actions == 4
        assert snapshot.program.execution_policy.tools.header_security_observation is True
        assert snapshot.program.execution_policy.vulnerability_validation.xss_safe_poc is True
    else:
        assert "analysis did not complete" in result.output.lower()
