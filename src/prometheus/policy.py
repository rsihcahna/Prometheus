# SPDX-License-Identifier: AGPL-3.0-only
"""Deterministic authorization decisions for scoped tool proposals."""

from __future__ import annotations

import hashlib
import json
import re
import uuid
from dataclasses import dataclass
from datetime import UTC, datetime
from typing import Literal

from prometheus.scope import RunScopeSnapshot, ScopeViolation

ActivityClass = Literal["passive_collection", "low_impact_validation", "active_validation"]
_FORBIDDEN_TOOL_SEGMENTS = frozenset(
    {
        "shell",
        "terminal",
        "exec",
        "execute",
        "execute_command",
        "run_command",
        "filesystem",
        "read_file",
        "write_file",
        "delete_file",
        "list_directory",
        "directory_list",
        "file_read",
        "file_write",
        "read_path",
        "write_path",
    }
)
_VULNERABILITY_SWITCHES = {
    "sql_syntax_probe_v1": "sqli_non_destructive",
    "inert_marker_xss_v1": "xss_safe_poc",
    "xss_safe_poc": "xss_safe_poc",
}
_TOOL_SWITCHES = {
    "header_security_observation_v1": "header_security_observation",
    "custom_operator_probe_v1": "custom_payload_validation",
}
# These flags are required in addition to the native verification-family switch.
_ADDITIONAL_VULNERABILITY_SWITCHES = {"ssrf_callback_v1": "ssrf_controlled_callback"}


@dataclass(frozen=True, slots=True)
class PolicyDecision:
    decision_id: str
    execution_id: str
    allowed: bool
    reason: str
    policy_hash: str
    proposal_hash: str
    tool_name: str
    action_class: ActivityClass
    normalized_target: str | None
    method: str | None
    request_budget_cost: int
    decided_at: datetime


class PolicyEngine:
    """Check a proposed operation against the immutable policy in one run snapshot."""

    def __init__(self, snapshot: RunScopeSnapshot) -> None:
        self.snapshot = snapshot
        self.policy = snapshot.program.execution_policy

    def evaluate(
        self,
        *,
        tool_name: str,
        action_class: ActivityClass,
        target_url: str | None = None,
        method: str | None = None,
        request_budget_cost: int = 0,
        parameters: object = None,
    ) -> PolicyDecision:
        normalized_target: str | None = None
        reason = self._validate_proposal(
            tool_name=tool_name,
            action_class=action_class,
            target_url=target_url,
            method=method,
            request_budget_cost=request_budget_cost,
        )
        if reason is None and target_url is not None:
            try:
                normalized_target = self.snapshot.check_url(target_url).url
            except ScopeViolation as exc:
                reason = f"target is outside the frozen scope: {exc}"

        proposal = {
            "tool_name": tool_name,
            "action_class": action_class,
            "target": normalized_target or target_url,
            "method": method.upper() if method else None,
            "request_budget_cost": request_budget_cost,
            "parameters": parameters,
        }
        proposal_hash = hashlib.sha256(
            json.dumps(
                proposal,
                sort_keys=True,
                separators=(",", ":"),
                ensure_ascii=False,
                default=self._json_default,
            ).encode("utf-8")
        ).hexdigest()
        return PolicyDecision(
            decision_id=str(uuid.uuid4()),
            execution_id=str(uuid.uuid4()),
            allowed=reason is None,
            reason=reason or "allowed by the frozen assessment policy",
            policy_hash=self.policy.policy_hash,
            proposal_hash=proposal_hash,
            tool_name=tool_name,
            action_class=action_class,
            normalized_target=normalized_target,
            method=method.upper() if method else None,
            request_budget_cost=request_budget_cost,
            decided_at=datetime.now(UTC),
        )

    def _validate_proposal(
        self,
        *,
        tool_name: str,
        action_class: ActivityClass,
        target_url: str | None,
        method: str | None,
        request_budget_cost: int,
    ) -> str | None:
        if not re.fullmatch(r"[A-Za-z][A-Za-z0-9_.-]{0,127}(?:/[A-Za-z][A-Za-z0-9_.-]{0,127})?", tool_name):
            return "tool identifier is malformed"
        segments = {part.casefold() for part in re.split(r"[/._-]+", tool_name)}
        if segments & _FORBIDDEN_TOOL_SEGMENTS:
            return "arbitrary shell and terminal tools are not available to the agent"
        if action_class not in self.snapshot.program.activity.permitted_classes:
            return f"activity class {action_class} is not permitted by the program profile"
        if action_class == "active_validation" and self.policy.mode != "autonomous_authorized_assessment":
            return "active validation is not enabled by the frozen execution policy"
        if request_budget_cost < 0:
            return "request budget cost cannot be negative"
        if request_budget_cost > self.policy.limits.max_requests_per_run:
            return "request cost exceeds the frozen per-run policy limit"
        from prometheus.probe_contracts import VALIDATOR_METHODS, methods_for

        native_verification = tool_name in VALIDATOR_METHODS
        if native_verification:
            allowed_methods = set(methods_for(tool_name))
        elif tool_name == "sql_syntax_probe_v1":
            allowed_methods = {"GET", "POST"}
        else:
            allowed_methods = {"GET", "HEAD"}
        if method is not None and method.upper() not in allowed_methods:
            return "the current bounded HTTP validation contract does not permit that method"
        if action_class == "active_validation" and target_url is None:
            return "active validation requires an explicitly scoped target"

        if "/" in tool_name:
            server, _tool = tool_name.split("/", 1)
            legacy_enabled = (
                server in {"caido_mcp", "hexstrike_mcp"} and getattr(self.policy.tools, server, False) is True
            )
            if server not in self.policy.enabled_mcp_servers and not legacy_enabled:
                return f"MCP server {server} is disabled by the frozen policy"
            if tool_name not in self.policy.mcp_tool_allowlist:
                return f"MCP tool {tool_name} is not in the exact policy allowlist"
        else:
            switch_name = _TOOL_SWITCHES.get(tool_name, tool_name)
            from prometheus.native.config import NATIVE_ACTIVITIES, NATIVE_CAPABILITIES

            native_recon = tool_name in NATIVE_CAPABILITIES
            if native_recon and tool_name not in self.policy.native_tool_allowlist:
                return f"native tool {tool_name} is not in the exact frozen allowlist"
            if native_recon and (
                action_class != NATIVE_ACTIVITIES[tool_name] or target_url is None or request_budget_cost < 1
            ):
                return "native operation requires its exact activity, scoped target and positive request budget"
            if native_verification and tool_name not in _TOOL_SWITCHES and tool_name not in _VULNERABILITY_SWITCHES:
                # One frozen policy switch enables the bounded native
                # verification family; the per-skill opt-in lives in the
                # operator application configuration.
                if getattr(self.policy.tools, "low_impact_validation", False) is not True:
                    return "native verification is disabled by the frozen policy"
                switch_name = "low_impact_validation"
            if (
                not native_recon
                and tool_name not in _VULNERABILITY_SWITCHES
                and getattr(self.policy.tools, switch_name, False) is not True
            ):
                return f"tool {tool_name} is disabled by the frozen policy"

        vulnerability_switch = _VULNERABILITY_SWITCHES.get(tool_name) or _ADDITIONAL_VULNERABILITY_SWITCHES.get(
            tool_name
        )
        if vulnerability_switch and not getattr(self.policy.vulnerability_validation, vulnerability_switch):
            return f"vulnerability validation {vulnerability_switch} is disabled by the frozen policy"
        return None

    @staticmethod
    def _json_default(value: object) -> object:
        if hasattr(value, "model_dump"):
            return value.model_dump(mode="json")
        if hasattr(value, "isoformat"):
            return value.isoformat()
        return str(value)
