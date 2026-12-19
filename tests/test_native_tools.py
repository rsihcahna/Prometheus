# SPDX-License-Identifier: AGPL-3.0-only
"""Native integration contracts; fixtures never invoke a reconnaissance target."""

import hashlib
import json
import sys
import threading
from pathlib import Path

import pytest

from prometheus.native.parsers import parse_output
from prometheus.native.tools import CONTRACTS, NativeToolSettings, build_arguments, inspect_tool
from prometheus.process_management import run_process


def test_output_overflow_is_bounded_and_not_success(tmp_path):
    result = run_process(
        sys.executable, ["-c", 'import sys; sys.stdout.write("x"*1000000)'], cwd=tmp_path, maximum_output_bytes=1024
    )
    assert result.output_limit_exceeded
    assert len(result.stdout.encode()) + len(result.stderr.encode()) <= 1024


def test_cancelled_before_launch_never_starts_process(tmp_path):
    event = threading.Event()
    event.set()
    result = run_process(sys.executable, ["-c", "raise SystemExit(99)"], cancel=event, cwd=tmp_path)
    assert result.cancelled and result.exit_code is None


@pytest.mark.parametrize("tool", list(CONTRACTS))
def test_missing_optional_tools_are_not_available(tool, monkeypatch, tmp_path):
    monkeypatch.setattr("prometheus.native.tools.discover_executable", lambda *a, **kw: None)
    state = inspect_tool(tool, NativeToolSettings(), root=tmp_path)
    assert not state.installed and not state.execution_available
    assert state.registered and state.adapter_available and not state.functionally_verified


def test_unpinned_binary_is_not_executed_or_trusted(tmp_path, monkeypatch):
    p = tmp_path / "httpx"
    p.write_bytes(b"untrusted")
    monkeypatch.setattr("prometheus.native.tools.run_process", lambda *a, **k: pytest.fail("unapproved probe"))
    state = inspect_tool("httpx", NativeToolSettings(executable=str(p)), root=tmp_path, probe=True)
    assert state.installed and not state.identity_verified and state.version is None


def test_explicit_bad_path_does_not_fall_back(tmp_path, monkeypatch):
    monkeypatch.setattr("prometheus.native.tools.discover_executable", lambda *a, **kw: sys.executable)
    state = inspect_tool("dnsx", NativeToolSettings(executable=str(tmp_path / "missing")), root=tmp_path)
    assert not state.installed


def test_explicit_relative_bad_path_does_not_fall_back(tmp_path, monkeypatch):
    monkeypatch.setattr("prometheus.native.tools.discover_executable", lambda *a, **kw: sys.executable)
    state = inspect_tool("dnsx", NativeToolSettings(executable="missing/dnsx"), root=tmp_path)
    assert not state.installed


def test_bare_configured_executable_resolves_the_host_installed_tool(tmp_path, monkeypatch):
    seen = []

    def discover(command, **kwargs):
        seen.append(command)
        return sys.executable if command == "nmap" else None

    monkeypatch.setattr("prometheus.native.tools.discover_executable", discover)
    state = inspect_tool("dnsx", NativeToolSettings(executable="nmap"), root=tmp_path)
    assert state.installed
    assert state.executable == str(Path(sys.executable).resolve())
    assert seen == ["nmap"]
    assert not state.identity_verified


def test_changed_binary_fails_pin_and_no_probe(tmp_path, monkeypatch):
    p = tmp_path / "dnsx"
    p.write_bytes(b"changed")
    monkeypatch.setattr("prometheus.native.tools.run_process", lambda *a, **k: pytest.fail("changed probe"))
    state = inspect_tool("dnsx", NativeToolSettings(executable=str(p), sha256="0" * 64), root=tmp_path, probe=True)
    assert not state.identity_verified and not state.configuration_valid


@pytest.mark.parametrize("tool", list(CONTRACTS))
def test_no_unrestricted_arguments(tool):
    with pytest.raises(ValueError):
        build_arguments(tool, {"target": "https://example.test/", "extra_args": ["--help"]})


@pytest.mark.parametrize(
    "tool,raw,expected",
    [
        ("subfinder", '{"host":"API.Example.test.","source":"synthetic"}\n', "api.example.test"),
        ("dnsx", '{"host":"example.test","a":["192.0.2.4"],"status_code":"NOERROR"}\n', "example.test"),
        (
            "httpx",
            '{"input":"https://example.test/","url":"https://example.test/","status_code":200,"title":"Synthetic"}\n',
            "example.test",
        ),
        (
            "katana",
            '{"request":{"endpoint":"https://example.test/page?q=1","method":"GET","source":"https://example.test/"}}\n',
            "example.test",
        ),
        (
            "gau",
            "https://example.test/old/page?q=1\n",
            "example.test",
        ),
        (
            "wafw00f",
            '[{"url":"https://example.test/","detected":false,"firewall":"None","manufacturer":"None"}]',
            "example.test",
        ),
    ],
)
def test_parsers_preserve_source_and_uncertainty(tool, raw, expected):
    result = parse_output(tool, raw.encode())
    assert not result.errors and len(result.observations) == 1
    record = result.observations[0]
    assert record["host"] == expected and record["tool"] == tool
    assert record["line"] == 1 and record["epistemic_state"] == "unverified"
    if tool == "wafw00f":
        assert record["waf_detected"] is False and record["waf_candidate"] is None
    if tool == "gau":
        assert record["historical_observation"] is True and record["parameters"] == ["q"]


def test_gau_arguments_are_a_bounded_preview_only():
    args = build_arguments("gau", {"target": "Example.Test."})
    assert args == ("example.test", "--providers", "wayback,commoncrawl,otx,urlscan")
    with pytest.raises(ValueError):
        build_arguments("gau", {"target": "https://example.test/page?q=1"})
    with pytest.raises(ValueError):
        build_arguments("gau", {"target": "-o/tmp/evil"})


def test_gau_parser_rejects_non_url_lines_without_echoing_them():
    raw = b"https://example.test/a?x=1\nnot a url secret-here\nhttps://example.test/a?x=1\n"
    result = parse_output("gau", raw)
    assert len(result.observations) == 1
    assert result.duplicates == 1
    assert len(result.errors) == 1
    assert "secret-here" not in str(result.errors)


@pytest.mark.parametrize("tool", list(CONTRACTS))
def test_malformed_or_unknown_output_has_explicit_gap(tool):
    for raw in [b"not json", b"null", b'{"secret":"do not echo"}', b'{"host": []}']:
        result = parse_output(tool, raw)
        assert result.errors
        assert "do not echo" not in str(result.errors)


def test_invalid_line_does_not_hide_valid_line_or_duplicates():
    raw = b'{"host":"a.example.test"}\ninvalid\n{"host":"a.example.test"}\n'
    result = parse_output("subfinder", raw)
    assert len(result.observations) == 1 and len(result.errors) == 1
    assert result.duplicates == 1


def test_bounded_parsing_and_dns_failure_are_not_secure_result():
    assert parse_output("dnsx", b'{"host":"example.test","a":["not ip"]}').errors
    result = parse_output("dnsx", b'{"host":"example.test","status_code":"NXDOMAIN"}')
    assert result.observations[0]["resolution_status"] == "NXDOMAIN"
    with pytest.raises(ValueError):
        parse_output("dnsx", b"x" * 200, maximum_bytes=100)
    result = parse_output("dnsx", b'{"host":"example.test","a":["192.0.2.1"]}\n' * 3, maximum_records=1)
    assert result.errors and len(result.observations) == 1


def test_private_url_credentials_and_bad_targets_are_not_normalised():
    for url in ["https://user:password@example.test/", "file:///tmp/source", "--help", "https://example.test/\n"]:
        result = parse_output("httpx", json.dumps({"url": url}).encode())
        assert result.errors and not result.observations


def test_native_settings_reject_arbitrary_options():
    with pytest.raises(ValueError):
        NativeToolSettings(extra_args=["-unsafe"])


def test_process_streams_stderr_and_nonzero_exit(tmp_path):
    result = run_process(
        sys.executable, ["-c", 'import sys; print("out"); print("err",file=sys.stderr);sys.exit(7)'], cwd=tmp_path
    )
    assert result.exit_code == 7 and "out" in result.stdout and "err" in result.stderr


def test_pinned_probe_support_and_wrong_package_are_distinguished(tmp_path, monkeypatch):
    from prometheus.process_management import ProcessResult

    p = tmp_path / "httpx"
    p.write_bytes(b"pinned synthetic executable")
    pin = hashlib.sha256(p.read_bytes()).hexdigest()
    monkeypatch.setattr("prometheus.native.tools.discover_executable", lambda *a, **k: str(p))
    calls = []

    def respond(executable, arguments, **kw):
        calls.append((executable, arguments))
        return ProcessResult(
            0, "Current Version: v1.7.1" if "-version" in arguments else " ".join(CONTRACTS["httpx"].required_flags), ""
        )

    monkeypatch.setattr("prometheus.native.tools.run_process", respond)
    state = inspect_tool("httpx", NativeToolSettings(executable=str(p), sha256=pin), root=tmp_path, probe=True)
    assert state.version == "1.7.1" and state.invocation_supported and state.identity_verified
    assert not state.execution_available and not state.functionally_verified
    assert all(str(p) == exe for exe, args in calls)
    monkeypatch.setattr(
        "prometheus.native.tools.run_process", lambda *a, **k: ProcessResult(0, "Python HTTPX 0.28.1", "")
    )
    wrong = inspect_tool("httpx", NativeToolSettings(executable=str(p), sha256=pin), root=tmp_path, probe=True)
    assert not wrong.invocation_supported


def test_probe_timeout_and_unknown_platform(tmp_path, monkeypatch):
    from prometheus.process_management import ProcessResult

    p = tmp_path / "dnsx"
    p.write_bytes(b"pinned")
    monkeypatch.setattr("prometheus.native.tools.discover_executable", lambda *a, **k: str(p))
    monkeypatch.setattr("prometheus.native.tools.os_family", lambda: "unverified-unix")
    monkeypatch.setattr(
        "prometheus.native.tools.run_process", lambda *a, **k: ProcessResult(None, "", "", timed_out=True)
    )
    state = inspect_tool(
        "dnsx",
        NativeToolSettings(executable=str(p), sha256=hashlib.sha256(p.read_bytes()).hexdigest()),
        root=tmp_path,
        probe=True,
    )
    assert state.temporarily_unavailable and not state.platform_supported and not state.execution_available


@pytest.mark.parametrize(
    "target", ["--help", "https://user:secret@example.test/", "https://example.test/\n", "file:///etc/passwd"]
)
def test_invocation_preview_rejects_unsafe_url_values(target):
    with pytest.raises(ValueError):
        build_arguments("httpx", {"target": target})


def test_only_reviewed_http_crawl_flags_in_preview():
    for tool in ("httpx", "katana"):
        args = build_arguments(tool, {"target": "https://example.test/"})
        assert "-duc" in args
        assert not {"-headless", "-form-fill", "-follow-redirects", "-ports", "-unsafe", "-config"}.intersection(args)


def test_parser_retains_inconclusive_waf_and_observed_method():
    result = parse_output("wafw00f", b'[{"url":"https://example.test/","detected":true,"firewall":"Unknown"}]')
    assert result.observations[0]["waf_candidate"] is None
    result = parse_output("katana", b'{"request":{"endpoint":"https://example.test/form","method":"POST"}}')
    assert result.observations[0]["method"] == "POST"  # discovery does not submit the form


def test_invalid_utf8_is_explicit_gap():
    assert parse_output("dnsx", b"\xff").errors


def test_tool_discovery_does_not_search_repository_managed_directory(tmp_path, monkeypatch):
    launcher = tmp_path / "tools/native/wafw00f/bin/wafw00f"
    launcher.parent.mkdir(parents=True)
    launcher.write_bytes(b"pinned launcher")
    calls = []

    def discover(value, **kwargs):
        calls.append(value)
        return value if Path(value).is_file() else None

    monkeypatch.setattr("prometheus.native.tools.discover_executable", discover)
    result = inspect_tool("wafw00f", NativeToolSettings(), root=tmp_path)
    assert not result.installed
    assert calls == ["wafw00f"]
    assert not result.execution_available


def test_probe_isolates_profiles_secrets_proxy_and_working_directory(tmp_path, monkeypatch):
    from prometheus.process_management import ProcessResult

    executable = tmp_path / "httpx"
    executable.write_bytes(b"approved test executable")
    monkeypatch.setenv("PROVIDER_API_KEY", "private-test-value")
    monkeypatch.setenv("HTTP_PROXY", "http://private-test-proxy.invalid")
    monkeypatch.setenv("HOME", str(tmp_path / "operator-profile"))
    calls = []

    def run(command, arguments, **kwargs):
        calls.append(kwargs)
        return ProcessResult(
            0, "v1.9.0" if "-version" in arguments else " ".join(CONTRACTS["httpx"].required_flags), ""
        )

    monkeypatch.setattr("prometheus.native.tools.run_process", run)
    result = inspect_tool(
        "httpx",
        NativeToolSettings(executable=str(executable), sha256=hashlib.sha256(executable.read_bytes()).hexdigest()),
        root=tmp_path,
        probe=True,
    )
    assert result.invocation_supported
    assert len(calls) == 2
    directories = {str(call["cwd"]) for call in calls}
    assert len(directories) == 1 and str(tmp_path) not in directories
    for call in calls:
        env = call["environment"]
        assert "PROVIDER_API_KEY" not in env and "HTTP_PROXY" not in env
        assert env["HOME"] == str(call["cwd"])
        assert env["XDG_CONFIG_HOME"] == str(call["cwd"])
    assert not Path(next(iter(directories))).exists()
