# SPDX-License-Identifier: AGPL-3.0-only
"""User-facing help must cover registered commands without running them."""

import shlex

import typer
from typer.testing import CliRunner

from prometheus.cli import app
from prometheus.cli_help import _is_group, _is_option, _walk_commands, example_for


def test_help_alias_matches_the_styled_main_help():
    runner = CliRunner()
    builtin = runner.invoke(app, ["--help"])
    alias = runner.invoke(app, ["help"])
    assert builtin.exit_code == alias.exit_code == 0
    assert builtin.output == alias.output
    assert "--install-command" in builtin.output
    assert "--install-completion" not in builtin.output
    assert "--show-completion" not in builtin.output


def test_help_never_initializes_or_backs_up_operator_state(monkeypatch, tmp_path):
    from prometheus import cli

    home = tmp_path / "uncreated-home"
    monkeypatch.setenv("PROMETHEUS_HOME", str(home))

    def forbidden(*args, **kwargs):
        raise AssertionError("Help must not access operator state")

    monkeypatch.setattr(cli, "_preserve_existing_database", forbidden)
    monkeypatch.setattr(cli, "load_dotenv", forbidden)
    for arguments in (["help"], ["help", "all"], ["help", "knowledge", "ingest"], ["knowledge", "ingest", "--help"]):
        result = CliRunner().invoke(app, arguments)
        assert result.exit_code == 0, result.output
    assert not home.exists()


def test_help_all_has_styled_panels_and_every_registered_command():
    result = CliRunner().invoke(app, ["help", "all"])
    assert result.exit_code == 0
    assert "Command reference" in result.output
    assert "Examples" in result.output
    assert "completion install" in result.output
    assert "benchmark-v2 compare" in result.output
    assert "Required inputs" not in result.output


def test_group_and_command_help_share_the_builtin_renderer():
    runner = CliRunner()
    for path in (["assessment"], ["knowledge", "ingest"]):
        builtin = runner.invoke(app, [*path, "--help"])
        alias = runner.invoke(app, ["help", *path])
        assert builtin.exit_code == alias.exit_code == 0
        assert builtin.output == alias.output


def test_guided_help_explains_pdf_ingest_and_training_boundary() -> None:
    runner = CliRunner()
    overview = runner.invoke(app, ["help"])
    ingest = runner.invoke(app, ["help", "knowledge", "ingest"])
    training = runner.invoke(app, ["help", "training"])
    builtin = runner.invoke(app, ["knowledge", "ingest", "--help"])
    ingest_text = " ".join(ingest.output.replace("|", " ").replace("│", " ").split())
    training_text = " ".join(training.output.replace("|", " ").replace("│", " ").split())

    assert all(result.exit_code == 0 for result in (overview, ingest, training, builtin))
    assert "prometheus help knowledge ingest" in " ".join(overview.output.split())
    assert "--file" in ingest.output and "required" in ingest.output
    assert "including its file extension" in ingest_text
    assert "--attribution" in ingest.output and "--license-note" in ingest.output
    assert "Convert DOCX first" in ingest_text
    assert "Saved HTML example" in ingest.output
    assert "--source-url https://docs.example.test/lesson" in " ".join(ingest.output.split())
    assert "--source-url" in builtin.output
    assert "prometheus knowledge index" in ingest_text
    assert "'prometheus train'" in training_text
    assert "do not change model weights" in training_text
    assert "Example: prometheus knowledge ingest" in builtin.output


def test_every_registered_command_has_an_option_complete_example() -> None:
    root = typer.main.get_command(app)
    commands = [(path, command) for path, command in _walk_commands(root) if not _is_group(command)]
    assert len(commands) >= 60

    for path, command in commands:
        example = example_for(path, command)
        parts = shlex.split(example)
        assert parts[: 1 + len(path)] == ["prometheus", *path]
        assert command.epilog and "Example:" in command.epilog
        flags = {flag for param in command.params if _is_option(param) for flag in param.opts}
        for part in parts[1 + len(path) :]:
            if part.startswith("--"):
                assert part in flags, (path, part)
        for param in command.params:
            if _is_option(param) and param.name != "help":
                assert param.help, (path, param.name)
                if param.required:
                    assert any(flag in parts for flag in param.opts), (path, param.name)


def test_unknown_help_topic_suggests_a_valid_group() -> None:
    result = CliRunner().invoke(app, ["help", "knowlege"])
    assert result.exit_code == 2
    assert "Did you mean: knowledge?" in result.output
