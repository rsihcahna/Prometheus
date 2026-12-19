# SPDX-License-Identifier: AGPL-3.0-only
"""Deterministic verification engine: authorize, dispatch, observe, evaluate."""

from __future__ import annotations

import os
import re
import secrets
from concurrent.futures import ThreadPoolExecutor
from dataclasses import replace
from urllib.parse import parse_qsl, urlsplit

from prometheus.config import VerificationConfig
from prometheus.network import RequestEvent, ScopeAwareClient
from prometheus.policy import PolicyEngine
from prometheus.probe_contracts import (
    CALLBACK_VALIDATORS,
    DESTRUCTIVE_VALIDATORS,
    METACHARACTER_VALIDATORS,
    STATE_CHANGE_VALIDATORS,
    check_probe_request,
)
from prometheus.scope import RunScopeSnapshot
from prometheus.verification import callback as callback_service
from prometheus.verification.contracts import SkillContract, contract_for
from prometheus.verification.evaluators import evaluate
from prometheus.verification.models import (
    CallbackProfile,
    Identity,
    Observation,
    ProbeContext,
    ProbeRequest,
    ProbeVerdict,
    VerificationDecision,
)
from prometheus.verification.planner import build_requests


class VerificationError(RuntimeError):
    """Raised when a verification plan cannot be executed safely."""


def _callback_marker_matches(callback: CallbackProfile, requests: tuple[ProbeRequest, ...]) -> bool:
    """Require the observed marker to match one already-approved request field."""
    try:
        endpoint = callback_service.probe_url(callback)
    except callback_service.CallbackConfigurationError:
        return False
    marker = re.compile(re.escape(endpoint) + r"(?=$|[\s\"'<>?&#])")
    for request in requests:
        fields = [request.url]
        fields.extend(value for _, value in parse_qsl(urlsplit(request.url).query, keep_blank_values=True))
        if request.body is not None:
            text = request.body.decode("utf-8", errors="replace")
            fields.append(text)
            if request.content_type == "application/x-www-form-urlencoded":
                fields.extend(value for _, value in parse_qsl(text, keep_blank_values=True))
        if any(marker.search(value) for value in fields):
            return True
    return False


class _Observer:
    def __init__(self) -> None:
        self.events: list[RequestEvent] = []

    def __call__(self, event: RequestEvent) -> None:
        self.events.append(event)


def resolve_identities(config: VerificationConfig) -> tuple[Identity, ...]:
    identities: list[Identity] = []
    for spec in config.identities:
        headers: list[tuple[str, str]] = []
        if spec.cookie_env and (value := os.environ.get(spec.cookie_env)):
            headers.append(("Cookie", value))
        if spec.authorization_env and (value := os.environ.get(spec.authorization_env)):
            headers.append(("Authorization", value))
        if headers:
            identities.append(Identity(spec.label, tuple(headers)))
    return tuple(identities)


def resolve_callback(config: VerificationConfig) -> CallbackProfile | None:
    if not config.callback_url:
        return None
    base = os.environ.get(config.callback_token_env) or "prometheus"
    # A per-run suffix keeps stale records from an earlier run with the same
    # configured token out of this run's hit set.
    token = f"{base}-{secrets.token_hex(6)}"
    return CallbackProfile(config.callback_url, token, config.callback_poll_url)


class VerificationEngine:
    """Run one skill's bounded plan and return a presence/absence verdict."""

    def __init__(self, config: VerificationConfig, snapshot: RunScopeSnapshot) -> None:
        self.config = config
        self.snapshot = snapshot

    def run(self, context: ProbeContext) -> ProbeVerdict:
        contract = contract_for(context.skill_id)
        if context.skill_id not in self.config.enabled_skills:
            return self._blocked(
                contract,
                context,
                f"skill {context.skill_id!r} is not enabled in verification.enabled_skills",
            )
        context = self._prepare(context, contract)
        missing = self._missing_inputs(contract, context)
        if missing:
            return self._blocked(contract, context, "required authorized input is missing", missing)
        try:
            requests = build_requests(contract, context)
        except callback_service.CallbackOriginError:
            return self._blocked(contract, context, "callback origin is not approved; absence is unprovable")
        except callback_service.CallbackConfigurationError as exc:
            return self._blocked(contract, context, f"invalid callback configuration: {exc}")
        if not requests and contract.kind not in {"source_trace", "source_sink"}:
            return self._blocked(contract, context, "the planner produced no request")
        if len(requests) > self.config.max_requests_per_skill:
            return self._blocked(contract, context, "the plan exceeds verification.max_requests_per_skill")
        decisions = self._authorize_all(contract, context, requests)
        if isinstance(decisions, str):
            return self._blocked(contract, context, decisions)
        if contract.kind == "callback" and context.callback is not None:
            try:
                approved_poll_url = callback_service._approved_poll_url(context.callback)
            except callback_service.CallbackOriginError:
                return self._blocked(contract, context, "callback poll origin is not approved; absence is unprovable")
            except callback_service.CallbackConfigurationError as exc:
                return self._blocked(contract, context, f"invalid callback configuration: {exc}")
            if approved_poll_url is None:
                return self._blocked(contract, context, "callback poll URL is required before absence can be observed")
        callback_planned = contract.kind == "callback" or (
            contract.validator_id == "inert_marker_xss_v1" and context.extra.get("active_xss") == "1"
        )
        if (
            callback_planned
            and context.callback is not None
            and not _callback_marker_matches(context.callback, requests)
        ):
            return self._blocked(
                contract,
                context,
                "planned callback marker does not match the poll correlation token; evidence is uncorrelated",
                ("complete callback marker in the authorized request",),
            )

        observer = _Observer()
        observations: list[Observation] = []
        client = ScopeAwareClient(
            self.snapshot,
            request_observer=observer,
            max_redirects=0,
            return_redirects=True,
            requests_per_second=min(
                self.snapshot.program.limits.requests_per_second,
                self.snapshot.program.execution_policy.limits.requests_per_host_per_second,
            ),
            concurrency_override=2 if contract.kind == "race" else None,
        )
        try:
            if contract.kind == "race" and len(requests) > 1:
                # A race verdict needs both requests in flight at the same time;
                # a serial loop would test replay, not concurrency. The client
                # keeps its own locks, rate limit and request budget.
                with ThreadPoolExecutor(max_workers=len(requests)) as pool:
                    futures = [
                        pool.submit(self._dispatch, client, contract, request, decision, context.identities)
                        for request, decision in zip(requests, decisions, strict=True)
                    ]
                    observations = [future.result() for future in futures]
            else:
                for request, decision in zip(requests, decisions, strict=True):
                    observations.append(self._dispatch(client, contract, request, decision, context.identities))
        finally:
            client.close()

        stopped = client.stopped_reason
        if stopped is not None:
            return self._blocked(
                contract,
                context,
                f"verification stopped before a verdict: {stopped}",
            )
        fatal = {
            "RequestBudgetExceeded",
            "RateLimitSignal",
            "ClientStopped",
            "ServiceUnstable",
            "AuditLoggingUnavailable",
            "ScopeViolation",
        }
        for observation in observations:
            if observation.error and observation.error.split(":", 1)[0] in fatal:
                return self._blocked(
                    contract,
                    context,
                    f"a safety boundary stopped the probe: {observation.error}",
                )

        if contract.validator_id in CALLBACK_VALIDATORS and context.callback is not None:
            callback_used = _callback_marker_matches(context.callback, requests)
            verified = False
            if contract.kind == "callback":
                if not context.callback.poll_url:
                    return self._blocked(
                        contract,
                        context,
                        "absence of a callback cannot be proven without verification.callback_poll_url",
                        ("callback poll URL",),
                    )
                if not callback_service.self_check(context.callback):
                    return self._blocked(
                        contract,
                        context,
                        "the callback service did not record a self-check request; absence is unprovable",
                        ("reachable callback poll URL",),
                        observations=tuple(observations),
                    )
                verified = True
            elif callback_used and context.callback.poll_url:
                verified = callback_service.self_check(context.callback)
            if callback_used and verified:
                try:
                    hits = callback_service.poll_checked(context.callback)
                except (callback_service.CallbackUnavailable, callback_service.CallbackConfigurationError):
                    if contract.kind == "callback":
                        return self._blocked(
                            contract,
                            context,
                            "callback poll became unavailable after the self-check; absence is unprovable",
                            observations=tuple(observations),
                        )
                else:
                    observations = [
                        replace(item, callback_hits=hits) if item.label == "probe" else item for item in observations
                    ]

        outcome, confidence, rationale = evaluate(contract, context, tuple(observations), requests)
        return ProbeVerdict(
            skill_id=context.skill_id,
            validator_id=contract.validator_id,
            outcome=outcome,
            confidence=confidence,
            rationale=rationale,
            observations=tuple(observations),
        )

    # ------------------------------------------------------------------ #

    def _prepare(self, context: ProbeContext, contract: SkillContract) -> ProbeContext:
        if context.skill_id == "xss":
            if self.config.allow_active_xss_poc:
                context = replace(context, extra={**context.extra, "active_xss": "1"})
            else:
                context = replace(context, callback=None)
        if contract.validator_id == "jwt_verification_v1" and not context.extra.get("jwt"):
            for identity in context.identities:
                for name, value in identity.headers:
                    if name.casefold() == "authorization" and value.casefold().startswith("bearer "):
                        context = replace(context, extra={**context.extra, "jwt": value[7:].strip()})
        return context

    def _missing_inputs(self, contract: SkillContract, context: ProbeContext) -> tuple[str, ...]:
        missing: list[str] = []
        for requirement in contract.required:
            if requirement == "target_url":
                if not context.target_url:
                    missing.append("target URL")
            elif requirement == "parameter":
                if not context.parameter:
                    missing.append("vulnerable parameter name")
            elif requirement.startswith("identities:"):
                needed = int(requirement.split(":", 1)[1])
                if len(context.identities) < needed:
                    unset = sorted(
                        {
                            env
                            for spec in self.config.identities
                            for env in (spec.cookie_env, spec.authorization_env)
                            if env and not os.environ.get(env)
                        }
                    )
                    detail = f"{needed} authorized test identities"
                    if unset:
                        detail += " (unset env: " + ", ".join(unset) + ")"
                    missing.append(detail)
            elif requirement.startswith("identity_urls:"):
                needed = int(requirement.split(":", 1)[1])
                if len(context.identity_urls) < needed:
                    missing.append(f"{needed} identity-bound object URLs")
            elif requirement == "callback":
                if context.callback is None:
                    missing.append("operator out-of-band callback URL")
            elif requirement == "source":
                if not (context.source_text or "").strip():
                    missing.append("source file")
            elif requirement == "fixture_marker":
                if not context.fixture_marker:
                    missing.append("fixture marker")
            elif requirement == "state_steps":
                steps = tuple(step.strip() for step in context.extra.get("state_steps", "").split(",") if step.strip())
                if len(steps) < 2:
                    missing.append("at least two ordered state step URLs")
            elif requirement == "state_change":
                if not self.config.allow_state_change:
                    missing.append("allow_state_change switch")
            elif requirement == "expected_field":
                if not context.expected_field:
                    missing.append("expected_field name")
            elif requirement == "reset_url":
                if not context.reset_url:
                    missing.append("reset endpoint URL")
            elif requirement == "logout_url":
                if not context.logout_url:
                    missing.append("logout endpoint URL")
            elif requirement == "audit_events":
                if not context.extra.get("audit_events"):
                    missing.append("operator audit export")
            elif requirement == "documented_routes":
                if not context.documented_routes:
                    missing.append("documented route list")
            elif requirement == "observed_routes":
                if not context.observed_routes:
                    missing.append("observed route list")
            elif requirement == "invalid_credential":
                # The probe synthesizes its own invalid credential.
                continue
            elif requirement == "mfa_partial":
                if not any(item.label in {"mfa-partial", "mfa_partial"} for item in context.identities):
                    missing.append("partial-MFA identity labelled mfa-partial")
            elif requirement == "jwt":
                if not context.extra.get("jwt"):
                    missing.append("Bearer JWT from an authorized test identity")
        return tuple(missing)

    def _authorize_all(
        self,
        contract: SkillContract,
        context: ProbeContext,
        requests: tuple[ProbeRequest, ...],
    ) -> tuple[VerificationDecision, ...] | str:
        if contract.validator_id in STATE_CHANGE_VALIDATORS and not self.config.allow_state_change:
            return "this probe changes application state; set verification.allow_state_change to true"
        if contract.validator_id in METACHARACTER_VALIDATORS and not self.config.allow_metacharacter_probes:
            return "this probe sends benign metacharacters; set verification.allow_metacharacter_probes to true"
        if contract.validator_id in DESTRUCTIVE_VALIDATORS:
            if not self.config.allow_destructive_checks:
                return "this probe is potentially disruptive; set verification.allow_destructive_checks to true"
            host = (urlsplit(context.target_url).hostname or "").casefold()
            if self.config.owned_lab_only_for_dangerous and host not in {
                item.casefold() for item in self.snapshot.program.scope.private_lab_hosts
            }:
                return "this probe is restricted to an owned private-lab host"
        decisions: list[VerificationDecision] = []
        policy = PolicyEngine(self.snapshot)
        for request in requests:
            try:
                check_probe_request(
                    validator_id=contract.validator_id,
                    method=request.method,
                    headers=request.headers,
                    body=request.body,
                    content_type=request.content_type,
                )
                self.snapshot.check_url(request.url)
            except ValueError as exc:
                return str(exc)
            decision = policy.evaluate(
                tool_name=contract.validator_id,
                action_class=contract.action_class,
                target_url=request.url,
                method=request.method,
                request_budget_cost=1,
            )
            if not decision.allowed:
                return f"policy denied the probe: {decision.reason}"
            decisions.append(
                VerificationDecision(
                    decision_id=decision.decision_id,
                    allowed=True,
                    reason=decision.reason,
                    policy_hash=decision.policy_hash,
                    validator_id=contract.validator_id,
                    method=request.method,
                    target_url=request.url,
                )
            )
        return tuple(decisions)

    def _dispatch(
        self,
        client: ScopeAwareClient,
        contract: SkillContract,
        request: ProbeRequest,
        decision: VerificationDecision,
        identities: tuple[Identity, ...],
    ) -> Observation:
        headers = list(request.headers)
        if request.identity:
            # Use the identities the caller resolved for this context. A plan
            # can name an identity whose credentials are not re-read from the
            # environment at dispatch time.
            identity = next((item for item in identities if item.label == request.identity), None)
            if identity is None:
                return Observation(request.label, None, {}, "", error="identity unavailable")
            headers.extend(identity.headers)
        try:
            response = client.probe_request(
                validator_id=decision.validator_id,
                action_class=contract.action_class,
                method=request.method,
                url=request.url,
                headers=tuple(headers),
                body=request.body,
                content_type=request.content_type,
                authorization=decision,
            )
            body = response.content.decode("utf-8", errors="replace")
            try:
                elapsed = int(response.elapsed.total_seconds() * 1000) if response.elapsed else 0
            except RuntimeError:
                elapsed = 0
            response.close()
            return Observation(
                label=request.label,
                status=response.status_code,
                headers={key.casefold(): value for key, value in response.headers.items()},
                body=body[:20_000],
                elapsed_ms=elapsed,
            )
        except Exception as exc:  # noqa: BLE001 - every failure is an observation, not a crash
            return Observation(request.label, None, {}, "", error=f"{type(exc).__name__}: {exc}")

    @staticmethod
    def _blocked(
        contract: SkillContract,
        context: ProbeContext,
        reason: str,
        missing: tuple[str, ...] = (),
        *,
        observations: tuple[Observation, ...] = (),
    ) -> ProbeVerdict:
        return ProbeVerdict(
            skill_id=context.skill_id,
            validator_id=contract.validator_id,
            outcome="blocked",
            confidence="low",
            rationale=reason + (": " + ", ".join(missing) if missing else ""),
            missing_inputs=missing,
            observations=observations,
        )
