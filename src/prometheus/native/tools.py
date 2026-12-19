# SPDX-License-Identifier: AGPL-3.0-only
"""Optional native reconnaissance contracts consumed by the existing planner.

Metadata, detection and offline argv previews confer no execution authority.
System executables are preferred; reviewed runtime mappings use exact frozen
permissions and the existing transport. Containers are optional.
"""

from __future__ import annotations

import hashlib
import os
import re
from dataclasses import asdict, dataclass
from pathlib import Path
from tempfile import TemporaryDirectory

from prometheus.native.config import NativeToolSettings
from prometheus.platform_runtime import application_root, discover_executable, os_family
from prometheus.policy import PolicyEngine
from prometheus.process_management import run_process
from prometheus.scope import normalize_url


@dataclass(frozen=True)
class NativeContract:
    """Parser and proposed invocation metadata, not a parallel policy engine."""

    tool: str
    capability: str
    target_type: str
    activity_class: str
    required_flags: tuple[str, ...]
    limitations: str
    platforms: tuple[str, ...] = ("windows", "linux", "macos")
    parser_version: str = "native-observations/1"
    output_format: str = "jsonl"


CONTRACTS = {
    spec.tool: spec
    for spec in (
        NativeContract(
            "subfinder",
            "subfinder_discovery_v1",
            "root_domain",
            "passive_collection",
            ("-d", "-json", "-duc", "-sources"),
            "Third-party providers require separate privacy/authorization and bounded provider configuration.",
        ),
        NativeContract(
            "dnsx",
            "dnsx_records_v1",
            "hostname",
            "low_impact_validation",
            ("-l", "-json", "-a", "-aaaa", "-cname", "-resolver", "-duc"),
            "Resolver traffic, answer changes and request accounting need enforceable containment.",
        ),
        NativeContract(
            "httpx",
            "httpx_metadata_v1",
            "http_url",
            "low_impact_validation",
            ("-u", "-json", "-no-fallback-scheme", "-duc"),
            "ProjectDiscovery CLI only. Independent DNS/HTTP transport does not inherit Python scope guards.",
        ),
        NativeContract(
            "katana",
            "katana_endpoints_v1",
            "http_url",
            "low_impact_validation",
            ("-u", "-jsonl", "-disable-redirects", "-duc"),
            "Depth/rate flags do not prove request count, path or egress containment; no headless/forms.",
        ),
        NativeContract(
            "gau",
            "gau_history_v1",
            "root_domain",
            "passive_collection",
            ("--providers",),
            "Queries third-party web archives with the supplied domain. Installed invocation/output "
            "contract unverified; historical URLs are observations, not live endpoints.",
            output_format="lines",
        ),
        NativeContract(
            "wafw00f",
            "wafw00f_observation_v1",
            "http_url",
            "active_validation",
            ("--format", "--output", "--noredirect"),
            "Detection sends probes. No WAF bypass; installed output/invocation contract unverified.",
            output_format="json",
        ),
    )
}


@dataclass(frozen=True)
class NativeToolStatus:
    tool: str
    capability: str
    installed: bool
    executable: str | None
    binary_sha256: str | None
    identity_verified: bool
    version: str | None
    version_identified: bool
    configuration_valid: bool
    platform_supported: bool
    invocation_supported: bool
    adapter_available: bool = True
    registered: bool = True
    functionally_verified: bool = False
    execution_available: bool = False
    temporarily_unavailable: bool = False
    reason: str = ""
    optional_dependencies: str = "not_verified_without_reviewed_installed_tool"

    def public(self) -> dict:
        return asdict(self)


def binary_digest(path: Path) -> str:
    """Hash the resolved executable, bounded to prevent unreviewed giant inputs."""
    if path.stat().st_size > 250_000_000:
        raise ValueError("Executable exceeds identity inspection limit")
    h = hashlib.sha256()
    with path.open("rb") as handle:
        for chunk in iter(lambda: handle.read(65536), b""):
            h.update(chunk)
    return h.hexdigest()


def _probe_version_help(tool: str, executable: str):
    """Isolate optional-tool configuration and credentials during metadata probes.

    This does not enforce outbound scope: target execution still requires the
    isolated host. Only fixed version/help argv reach an approved pinned binary.
    """
    with TemporaryDirectory(prefix="prometheus-native-inspect-") as directory:
        env = {
            key: value
            for key, value in os.environ.items()
            if key.upper() in {"SYSTEMROOT", "WINDIR", "PATH", "TEMP", "TMP", "LANG"}
        }
        env.update(
            {
                key: directory
                for key in ("HOME", "USERPROFILE", "APPDATA", "LOCALAPPDATA", "XDG_CONFIG_HOME", "XDG_CACHE_HOME")
            }
        )
        version_args = ["--version"] if tool in {"wafw00f", "gau"} else ["-version", "-duc"]
        result = run_process(
            executable, version_args, timeout_seconds=5, cwd=directory, maximum_output_bytes=65536, environment=env
        )
        help_result = None
        if result.exit_code == 0 and not (
            result.timed_out or result.cancelled or result.output_limit_exceeded or result.output_incomplete
        ):
            help_result = run_process(
                executable,
                ["--help"] if tool in {"wafw00f", "gau"} else ["-h", "-duc"],
                timeout_seconds=5,
                cwd=directory,
                maximum_output_bytes=65536,
                environment=env,
            )
        return result, help_result


def inspect_tool(
    tool: str, settings: NativeToolSettings, *, root: Path | None = None, probe: bool = False
) -> NativeToolStatus:
    """Resolve without executing by default; only an operator-pinned binary may be probed.

    A bare ``executable`` name is resolved from the host ``PATH`` so an installed
    system tool is used directly. An explicit path is authoritative and never
    falls back to ``PATH``. No repository-managed binary fallback is used.
    Version/help output is untrusted and bounded. A hash is provenance, not
    proof a binary is benign.
    """
    spec = CONTRACTS[tool]
    root = (root or application_root()).resolve()
    resolved = None
    reason = "Executable was not found; core application remains operational"
    if settings.executable:
        configured = Path(settings.executable).expanduser()
        if configured.is_absolute() or configured.parent != Path("."):
            candidate = (configured if configured.is_absolute() else root / configured).resolve()
            if candidate.is_file():
                resolved = discover_executable(str(candidate), root=root)
        else:
            # A bare name (for example ``nmap``) means the host-installed tool.
            resolved = discover_executable(settings.executable, root=root)
    else:
        # Prefer host tools. Kali renames the ProjectDiscovery binary to avoid
        # its unrelated Python HTTPX launcher. Identity checks still apply.
        commands = ("httpx-toolkit", "httpx") if tool == "httpx" and os_family() == "linux" else (tool,)
        for command in commands:
            resolved = discover_executable(command, root=root)
            if resolved is not None:
                break
    installed = resolved is not None
    actual = None
    identity = invocation = transient = False
    version = None
    if resolved:
        resolved = str(Path(resolved).resolve())
        try:
            actual = binary_digest(Path(resolved))
            identity = settings.sha256 is not None and actual == settings.sha256
            reason = (
                "Executable identity matched; target execution contract remains unavailable"
                if identity
                else "Executable is untrusted or changed; approve provenance and pin SHA-256 before probing"
            )
            if identity and probe:
                result, help_result = _probe_version_help(tool, resolved)
                if result.exit_code == 0 and not (
                    result.timed_out or result.cancelled or result.output_limit_exceeded or result.output_incomplete
                ):
                    match = re.search(
                        r"\b(?:v)?(\d+\.\d+(?:\.\d+)?(?:[-+][A-Za-z0-9.]+)?)\b", result.stdout + result.stderr
                    )
                    version = match.group(1) if match else None
                    help_text = help_result.stdout + help_result.stderr
                    invocation = (
                        version is not None
                        and help_result.exit_code == 0
                        and not (
                            help_result.timed_out
                            or help_result.cancelled
                            or help_result.output_limit_exceeded
                            or help_result.output_incomplete
                        )
                        and all(flag in help_text for flag in spec.required_flags)
                    )
                    reason = (
                        "Version/help identified; live invocation and scope controls remain unverified"
                        if invocation
                        else "Installed executable does not demonstrate the required version/help contract"
                    )
                else:
                    transient = True
                    reason = "Version probe failed, timed out or exceeded its capture limit"
                if binary_digest(Path(resolved)) != actual:
                    identity = invocation = False
                    version = None
                    reason = "Executable changed during inspection; identity refused"
        except (OSError, ValueError):
            reason = "Executable could not be inspected or launched"
            transient = True
    return NativeToolStatus(
        tool,
        spec.capability,
        installed,
        resolved,
        actual,
        identity,
        version,
        version is not None,
        bool(identity and not transient),
        os_family() in spec.platforms,
        invocation,
        temporarily_unavailable=transient,
        reason=reason,
    )


def canonical_target(tool: str, target: str) -> str:
    """Accept one literal domain or HTTP(S) URL, never a flag/file/command fragment."""
    if not isinstance(target, str) or len(target) > 4096 or any(ord(c) <= 32 for c in target):
        raise ValueError("Target must be bounded and contain no whitespace or controls")
    if CONTRACTS[tool].target_type == "http_url":
        return normalize_url(target).url
    value = target.removesuffix(".").lower()
    if (
        len(value) > 253
        or "." not in value
        or any(not re.fullmatch(r"[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?", x) for x in value.split("."))
    ):
        raise ValueError("Target must be a literal hostname/root domain")
    return value


def build_arguments(tool: str, arguments: dict, *, input_file: Path | None = None) -> tuple[str, ...]:
    """Offline reviewed previews only; no executable, free flags or file writes.

    DNS input files belong to an adapter-created private temporary directory;
    callers must not obtain that path from a model. These previews remain
    unverified against installed versions and cannot be dispatched by this API.
    """
    if set(arguments) != {"target"}:
        raise ValueError("Only the canonical target argument is supported")
    target = canonical_target(tool, arguments["target"])
    if tool == "subfinder":
        raise ValueError("Provider-specific authorized invocation contract is pending")
    if tool == "wafw00f":
        raise ValueError("Installed WAFW00F probe/output contract is pending")
    if tool == "dnsx":
        if input_file is None or not input_file.is_absolute():
            raise ValueError("DNSx requires an adapter-owned temporary input file")
        return ("-l", str(input_file), "-json", "-a", "-aaaa", "-cname", "-t", "1", "-rl", "1", "-retry", "1", "-duc")
    if tool == "gau":
        return (target, "--providers", "wayback,commoncrawl,otx,urlscan")
    if tool == "httpx":
        return (
            "-u",
            target,
            "-json",
            "-status-code",
            "-content-type",
            "-title",
            "-server",
            "-no-fallback-scheme",
            "-threads",
            "1",
            "-rate-limit",
            "1",
            "-retries",
            "0",
            "-duc",
        )
    return (
        "-u",
        target,
        "-jsonl",
        "-depth",
        "1",
        "-concurrency",
        "1",
        "-parallelism",
        "1",
        "-rate-limit",
        "1",
        "-disable-redirects",
        "-omit-raw",
        "-omit-body",
        "-duc",
    )


def execution_blockers(
    tool: str, settings: NativeToolSettings, snapshot, target: str, status: NativeToolStatus
) -> tuple[object, list[str]]:
    """Consult the existing Policy Engine and expose independent readiness gaps."""
    spec = CONTRACTS[tool]
    target = canonical_target(tool, target)
    checked = target if spec.target_type == "http_url" else "https://" + target + "/"
    decision = PolicyEngine(snapshot).evaluate(
        tool_name=spec.capability,
        action_class=spec.activity_class,
        target_url=checked,
        method="GET",
        request_budget_cost=1,
        parameters={"binary_sha256": status.binary_sha256, "parser": spec.parser_version},
    )
    gaps = []
    if not decision.allowed:
        gaps.append(decision.reason)
    if not settings.enabled:
        gaps.append("Native integration is disabled in application configuration")
    if not (
        status.installed and status.identity_verified and status.invocation_supported and status.platform_supported
    ):
        gaps.append(status.reason)
    if snapshot.program.execution_policy.individual_action_approval:
        gaps.append("Frozen policy requires additional approval")
    gaps.append(
        "Direct host egress is not enforceable; execution requires an approved network-disabled image and scoped broker"
    )
    return decision, gaps
