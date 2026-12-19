# SPDX-License-Identifier: AGPL-3.0-only
from __future__ import annotations

import sys
import threading
from pathlib import Path

import pytest

from prometheus.mcp_tools.gateway import MCPGatewayError
from prometheus.mcp_tools.launch import resolve_mcp_launch
from prometheus.mcp_tools.models import load_mcp_config
from prometheus.platform_runtime import application_root, discover_executable, platform_info
from prometheus.process_management import run_process


def test_runtime_info_and_storage_override(monkeypatch, tmp_path):
    monkeypatch.setenv("PROMETHEUS_HOME", str(tmp_path))
    assert application_root() == tmp_path.resolve()
    assert platform_info().family in {"windows", "linux", "macos"}
    assert platform_info().python_version
    assert discover_executable("absent-cyberai-test-executable") is None


def test_process_arguments_are_not_interpreted_by_shell(tmp_path):
    literal = "$(echo unsafe); & whoami"
    result = run_process(
        sys.executable, ["-c", "import sys; print(sys.argv[1])", literal], timeout_seconds=10, cwd=tmp_path
    )
    assert result.exit_code == 0
    assert result.stdout.strip() == literal
    assert not result.timed_out


def test_process_timeout_and_cancellation(tmp_path):
    sleeper = ["-c", "import time; time.sleep(5)"]
    timed = run_process(sys.executable, sleeper, timeout_seconds=0.2, cwd=tmp_path)
    assert timed.timed_out
    cancel = threading.Event()
    cancel.set()
    stopped = run_process(sys.executable, sleeper, cancel=cancel, cwd=tmp_path)
    assert stopped.cancelled


def test_disabled_optional_server_reports_missing_binary(monkeypatch, tmp_path):
    monkeypatch.setenv("PROMETHEUS_HOME", str(tmp_path))
    monkeypatch.delenv("PROMETHEUS_CAIDO_MCP_COMMAND", raising=False)
    monkeypatch.setattr("prometheus.mcp_tools.launch.discover_executable", lambda *args, **kwargs: None)
    caido = load_mcp_config("config/mcp.yaml").servers[0]
    with pytest.raises(MCPGatewayError, match="executable unavailable"):
        resolve_mcp_launch(caido)


def test_command_override_uses_installed_binary(monkeypatch, tmp_path):
    monkeypatch.setenv("PROMETHEUS_HOME", str(tmp_path))
    monkeypatch.setenv("PROMETHEUS_CAIDO_MCP_COMMAND", sys.executable)
    caido = load_mcp_config("config/mcp.yaml").servers[0]
    command, arguments = resolve_mcp_launch(caido)
    assert Path(command).resolve() == Path(sys.executable).resolve()
    assert arguments == ["serve"]


@pytest.mark.parametrize("override", ["", " ", "\t"])
def test_empty_command_override_never_falls_back(monkeypatch, override):
    monkeypatch.setenv("PROMETHEUS_CAIDO_MCP_COMMAND", override)
    seen = []
    monkeypatch.setattr(
        "prometheus.mcp_tools.launch.discover_executable",
        lambda command, **kwargs: seen.append(command) or sys.executable,
    )
    caido = load_mcp_config("config/mcp.yaml").servers[0]
    with pytest.raises(MCPGatewayError, match="override.*empty"):
        resolve_mcp_launch(caido)
    assert not seen


def test_system_path_launcher_precedes_existing_vendored_binary(monkeypatch, tmp_path):
    monkeypatch.setenv("PROMETHEUS_HOME", str(tmp_path))
    monkeypatch.delenv("PROMETHEUS_CAIDO_MCP_COMMAND", raising=False)
    monkeypatch.setattr("prometheus.mcp_tools.launch.os_family", lambda: "linux")
    system_launcher = str(tmp_path / "opt" / "bin" / "caido-mcp-server")
    seen = []

    def discover(command, *, root=None):
        seen.append(command)
        return system_launcher if command == "caido-mcp-server" else None

    monkeypatch.setattr("prometheus.mcp_tools.launch.discover_executable", discover)
    caido = load_mcp_config("config/mcp.yaml").servers[0]
    command, arguments = resolve_mcp_launch(caido)
    assert command == system_launcher
    assert seen[0] == "caido-mcp-server"
    assert arguments == ["serve"]


def test_missing_host_launcher_does_not_fall_back_to_bundled_binary(monkeypatch, tmp_path):
    monkeypatch.setenv("PROMETHEUS_HOME", str(tmp_path))
    monkeypatch.delenv("PROMETHEUS_CAIDO_MCP_COMMAND", raising=False)
    monkeypatch.setattr("prometheus.mcp_tools.launch.os_family", lambda: "linux")
    seen = []

    def discover(command, *, root=None):
        seen.append(command)
        return None

    monkeypatch.setattr("prometheus.mcp_tools.launch.discover_executable", discover)
    caido = load_mcp_config("config/mcp.yaml").servers[0]
    with pytest.raises(MCPGatewayError, match="executable unavailable"):
        resolve_mcp_launch(caido)
    assert seen == ["caido-mcp-server"]


def test_hexstrike_launcher_comes_from_operator_path_override(monkeypatch, tmp_path):
    monkeypatch.setenv("PROMETHEUS_HOME", str(tmp_path))
    monkeypatch.setenv("PROMETHEUS_HEXSTRIKE_MCP_COMMAND", "hexstrike-mcp-fixture")
    seen = []

    def discover(command, *, root=None):
        seen.append(command)
        return str(tmp_path / "bin" / command)

    monkeypatch.setattr("prometheus.mcp_tools.launch.discover_executable", discover)
    hexstrike = next(item for item in load_mcp_config("config/mcp.yaml").servers if item.name == "hexstrike_mcp")
    command, arguments = resolve_mcp_launch(hexstrike)
    assert command.endswith("hexstrike-mcp-fixture")
    assert seen == ["hexstrike-mcp-fixture"]
    assert arguments == []


@pytest.mark.parametrize("legacy_launch", ["tools/vendor/caido-mcp-server", ".venv/bin/caido-mcp-server"])
@pytest.mark.parametrize("use_override", [False, True])
def test_vendor_path_is_never_used_when_configured_command_is_missing(
    monkeypatch, tmp_path, legacy_launch, use_override
):
    """R2.2: a legacy ``platform_commands`` entry must not be consulted at all.

    ``model_copy(update=...)`` simulates an already-constructed legacy object
    still carrying the attribute; resolution must ignore it entirely rather
    than fall back to a repository-managed binary.
    """
    monkeypatch.setattr("prometheus.mcp_tools.launch.os_family", lambda: "linux")
    monkeypatch.setenv("PROMETHEUS_HOME", str(tmp_path))
    monkeypatch.delenv("PROMETHEUS_CAIDO_MCP_COMMAND", raising=False)
    expected = "missing-operator-selected-caido" if use_override else "definitely-missing-caido-binary"
    if use_override:
        monkeypatch.setenv("PROMETHEUS_CAIDO_MCP_COMMAND", expected)
    legacy_binary = tmp_path / legacy_launch
    legacy_binary.parent.mkdir(parents=True)
    legacy_binary.write_text("inert discovery fixture; never execute", encoding="utf-8")
    seen = []

    def discover(command, *, root=None):
        seen.append(command)
        # Any substituted command/path would resolve, making fallback a test
        # failure. The only allowed attempt is the selected missing command.
        return str(legacy_binary) if command != expected else None

    monkeypatch.setattr("prometheus.mcp_tools.launch.discover_executable", discover)
    caido = (
        load_mcp_config("config/mcp.yaml")
        .servers[0]
        .model_copy(
            update={
                "command": "definitely-missing-caido-binary",
                "platform_commands": {"linux": legacy_launch},
            }
        )
    )
    with pytest.raises(MCPGatewayError, match="executable unavailable") as error:
        resolve_mcp_launch(caido)
    assert seen == [expected]
    message = str(error.value)
    assert expected in message
    assert "Install" in message and "PATH" in message and "command override" in message
    assert caido.installation_requirements and caido.installation_requirements in message
    assert legacy_launch not in message and str(legacy_binary) not in message
    assert legacy_binary.read_text(encoding="utf-8") == "inert discovery fixture; never execute"


def test_platform_commands_is_rejected_by_the_config_schema():
    from pydantic import ValidationError

    from prometheus.mcp_tools.models import MCPServerConfig

    with pytest.raises(ValidationError):
        MCPServerConfig.model_validate(
            {"name": "legacy_server", "platform_commands": {"windows": "tools/vendor/server.exe"}}
        )


def test_generic_operator_command_is_used_without_any_vendor_fallback(monkeypatch, tmp_path):
    monkeypatch.setattr("prometheus.mcp_tools.launch.os_family", lambda: "windows")
    monkeypatch.setenv("PROMETHEUS_HOME", str(tmp_path))
    monkeypatch.delenv("PROMETHEUS_CAIDO_MCP_COMMAND", raising=False)
    caido = load_mcp_config("config/mcp.yaml").servers[0].model_copy(update={"command": sys.executable})
    command, arguments = resolve_mcp_launch(caido)
    assert Path(command).resolve() == Path(sys.executable).resolve()
    assert arguments == ["serve"]


def test_explicit_bad_command_override_does_not_fall_back(monkeypatch, tmp_path):
    monkeypatch.setenv("PROMETHEUS_HOME", str(tmp_path))
    monkeypatch.setenv("PROMETHEUS_CAIDO_MCP_COMMAND", "definitely-missing-caido-binary")
    caido = (
        load_mcp_config("config/mcp.yaml")
        .servers[0]
        .model_copy(
            update={
                "command": sys.executable,
            }
        )
    )
    with pytest.raises(MCPGatewayError, match="executable unavailable"):
        resolve_mcp_launch(caido)


@pytest.mark.parametrize("override_name", [None, "PROMETHEUS_TEST_MCP_COMMAND"])
def test_unconfigured_launcher_reports_installation_and_configuration_guidance(monkeypatch, override_name):
    monkeypatch.setattr("prometheus.mcp_tools.launch.os_family", lambda: "linux")
    if override_name:
        monkeypatch.delenv(override_name, raising=False)
    seen = []
    monkeypatch.setattr(
        "prometheus.mcp_tools.launch.discover_executable", lambda command, **kwargs: seen.append(command)
    )
    requirement = "Install the reviewed synthetic MCP adapter from its configured source."
    server = (
        load_mcp_config("config/mcp.yaml")
        .servers[0]
        .model_copy(update={"command": None, "command_env": override_name, "installation_requirements": requirement})
    )
    with pytest.raises(MCPGatewayError, match="no executable configured") as error:
        resolve_mcp_launch(server)
    message = str(error.value)
    assert requirement in message
    assert (override_name or "command") in message
    assert "operator-installed" in message
    assert not seen


def test_tools_script_argument_is_resolved_and_other_arguments_are_preserved(monkeypatch, tmp_path):
    monkeypatch.setenv("PROMETHEUS_HOME", str(tmp_path))
    monkeypatch.setenv("PROMETHEUS_CAIDO_MCP_COMMAND", sys.executable)

    caido = (
        load_mcp_config("config/mcp.yaml")
        .servers[0]
        .model_copy(
            update={
                "arguments": [
                    "tools/example.py",
                    "--port",
                    "8080",
                    "https://example.com",
                ]
            }
        )
    )

    command, arguments = resolve_mcp_launch(caido)

    expected_script = str((tmp_path / "tools" / "example.py").resolve())

    assert Path(command).resolve() == Path(sys.executable).resolve()
    assert arguments == [
        expected_script,
        "--port",
        "8080",
        "https://example.com",
    ]
