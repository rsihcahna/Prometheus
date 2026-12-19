# SPDX-License-Identifier: AGPL-3.0-only
"""Positive-control corpus that measures recall at the observation level.

The benign corpus (`false_positives`) proves the evaluators stay silent on
well-behaved applications. Silence alone is also what a dead evaluator
produces, so this module is its mirror: synthetic applications that exhibit
each flaw, run through the same production planners and evaluators, must be
reported ``vulnerable``. A case that returns ``not_vulnerable`` is a missed
detection; ``inconclusive`` is an abstention and counts against recall, so a
suite cannot pass by refusing to answer.

This is a self-graded, observation-level oracle: the expectations are
authored alongside the evaluators, so agreement is necessary but not
sufficient evidence of live-target recall. End-to-end recall against a real
lab still requires operator-supplied captures. What this corpus does prove,
permanently and without network access, is that every evaluator branch can
fire on the evidence shape it claims to detect — a branch that can never
fire is dead code wearing a contract's name.

No network access: every observation is constructed locally.
"""

from __future__ import annotations

import re
from collections.abc import Callable
from dataclasses import dataclass

from prometheus.verification.contracts import CONTRACTS
from prometheus.verification.evaluators import evaluate
from prometheus.verification.false_positives import (
    _identities,
    _observation,
    _page,
    _search,
    _value,
)
from prometheus.verification.models import (
    CallbackProfile,
    Confidence,
    Observation,
    ProbeContext,
    ProbeRequest,
    VerdictOutcome,
)
from prometheus.verification.planner import build_requests

_OBSERVER = Callable[[ProbeContext, tuple[ProbeRequest, ...]], tuple[Observation, ...]]
_PROTECTED = "<h1>Protected account</h1>"


@dataclass(frozen=True, slots=True)
class PositiveCase:
    """One flawed synthetic application that must be reported vulnerable."""

    case_id: str
    skill_id: str
    scenario: str
    context: ProbeContext
    observe: _OBSERVER
    prepare: Callable[[ProbeContext], ProbeContext] | None = None


@dataclass(frozen=True, slots=True)
class PositiveResult:
    case_id: str
    skill_id: str
    scenario: str
    outcome: VerdictOutcome
    confidence: Confidence
    rationale: str

    @property
    def detected(self) -> bool:
        return self.outcome == "vulnerable"

    def as_dict(self) -> dict[str, object]:
        return {
            "case_id": self.case_id,
            "skill_id": self.skill_id,
            "scenario": self.scenario,
            "outcome": self.outcome,
            "confidence": self.confidence,
            "rationale": self.rationale,
            "detected": self.detected,
        }


@dataclass(frozen=True, slots=True)
class PositiveReport:
    """Aggregate detection across the positive corpus."""

    results: tuple[PositiveResult, ...]
    errors: tuple[str, ...] = ()

    @property
    def total(self) -> int:
        return len(self.results)

    @property
    def detected(self) -> tuple[PositiveResult, ...]:
        return tuple(item for item in self.results if item.detected)

    @property
    def missed(self) -> tuple[PositiveResult, ...]:
        return tuple(item for item in self.results if item.outcome == "not_vulnerable")

    @property
    def abstained(self) -> tuple[PositiveResult, ...]:
        return tuple(item for item in self.results if item.outcome == "inconclusive")

    @property
    def recall(self) -> float:
        return len(self.detected) / self.total if self.total else 0.0

    @property
    def passed(self) -> bool:
        return not self.missed and not self.abstained and not self.errors and self.total > 0

    def as_dict(self) -> dict[str, object]:
        return {
            "status": "pass" if self.passed else "fail",
            "cases": self.total,
            "detected": len(self.detected),
            "missed": len(self.missed),
            "abstained": len(self.abstained),
            "errors": list(self.errors),
            "recall": round(self.recall, 6),
            "results": [item.as_dict() for item in self.results],
        }


def _by_label(
    requests: tuple[ProbeRequest, ...],
    spec: dict[str, tuple[int, str]],
    *,
    headers: dict[str, dict[str, str]] | None = None,
    elapsed_ms: dict[str, int] | None = None,
) -> tuple[Observation, ...]:
    """Observations aligned to planner labels; unlisted labels get a plain 200."""
    headers = headers or {}
    elapsed_ms = elapsed_ms or {}
    observations: list[Observation] = []
    for request in requests:
        status, body = spec.get(request.label, (200, "ok"))
        observations.append(
            _observation(
                request.label,
                status,
                body,
                headers=headers.get(request.label),
                elapsed_ms=elapsed_ms.get(request.label, 0),
            )
        )
    return tuple(observations)


def _raw_reflection(context, requests):
    markup = _value(requests[1], context.parameter)
    return (
        _observation("probe", 200, "<p>no results</p>", headers={"Content-Type": "text/html"}),
        _observation("markup", 200, f"<p>{markup}</p>", headers={"Content-Type": "text/html"}),
    )


def _template_evaluated(context, requests):
    # The evaluator looks for the whole probe value with the expression
    # replaced by its result, token suffix included.
    rendered = _value(requests[-1], context.parameter).replace("{{7*7}}", "49")
    return _by_label(requests, {"baseline": (200, "hello SAFE_A"), "probe": (200, f"hello {rendered}")})


def _sqli_boolean(context, requests):
    return _by_label(
        requests,
        {
            "baseline": (200, "3 items matching"),
            "control": (200, "3 items matching"),
            "probe": (200, "3 items matching"),
            "true": (200, "3 items matching"),
            "false": (200, "no items matching"),
        },
    )


def _ldap_error(context, requests):
    return _by_label(
        requests,
        {
            "baseline": (200, "search page"),
            "control": (200, "search page"),
            "probe": (500, "LDAPError: invalid filter syntax"),
        },
    )


def _command_marker(context, requests):
    value = _value(requests[-1], context.parameter).upper()
    token = re.search(r"SAFE_CMD_[A-Z0-9]+", value)
    body = f"uid=1000({token.group(0)}) gid=1000" if token else "search page"
    return _by_label(requests, {"baseline": (200, "search page"), "probe": (200, body)})


def _idor_exposed(context, requests):
    return (
        _observation("owner_a", 200, '{"id":1,"owner":"a"}'),
        _observation("owner_b", 200, '{"id":2,"owner":"b"}'),
        _observation("cross_a_to_b", 200, '{"id":2,"owner":"b"}'),
        _observation("cross_b_to_a", 200, '{"id":1,"owner":"a"}'),
    )


def _invalid_accepted(context, requests):
    return _by_label(requests, {"valid": (200, _PROTECTED), "invalid": (200, _PROTECTED)})


def _reset_accepted(context, requests):
    return _by_label(requests, {"probe": (200, "<h1>Set a new password</h1>")})


def _session_survives(context, requests):
    return _by_label(requests, {"valid": (200, _PROTECTED), "after_logout": (200, _PROTECTED)})


def _jwt_unsigned_accepted(context, requests):
    return _by_label(requests, {"valid": (200, _PROTECTED), "unsigned": (200, _PROTECTED)})


def _csrf_accepted(context, requests):
    return _by_label(requests, {"no_token": (200, "settings updated")})


def _mass_assignment_persisted(context, requests):
    return _by_label(requests, {"update": (200, '{"role":"prometheus-probe"}')})


def _sequence_skipped(context, requests):
    return _by_label(requests, {"skip_final": (200, "payment complete")})


def _open_redirect(context, requests):
    destination = _value(requests[0], context.parameter)
    return (_observation("probe", 302, "", headers={"Location": destination}),)


def _cors_reflected(context, requests):
    observations = []
    for request in requests:
        origin = next((value for name, value in request.headers if name.casefold() == "origin"), "")
        observations.append(
            _observation(
                request.label,
                200,
                "ok",
                headers={
                    "Access-Control-Allow-Origin": origin,
                    "Access-Control-Allow-Credentials": "true",
                },
            )
        )
    return tuple(observations)


def _framing_missing(context, requests):
    return _by_label(requests, {"frame": (200, "<html>account</html>"), "probe": (200, "<html>account</html>")})


def _cache_key_deception(context, requests):
    return _by_label(
        requests,
        {
            "baseline": (200, "listing: item-1"),
            "variant": (200, "listing: item-1"),
            "variant_direct": (200, "listing: item-1 variant-probe"),
        },
        headers={"variant": {"X-Cache": "HIT"}, "variant_direct": {"X-Cache": "MISS"}},
    )


def _cache_poison_served(context, requests):
    marker = context.fixture_marker or "SAFE_FIXTURE_MARKER"
    return _by_label(
        requests,
        {"poison": (200, "cached page"), "clean": (200, f"cached page {marker}")},
        headers={"clean": {"X-Cache": "HIT"}},
    )


def _host_header_reflected(context, requests):
    body = '<a href="https://prometheus-abc123.example.com/reset">reset your password</a>'
    return tuple(_observation(request.label, 200, body) for request in requests)


def _header_split(context, requests):
    return _by_label(
        requests,
        {"baseline": (200, "ok"), "probe": (200, "ok")},
        headers={"probe": {"x-probe-injected": "1"}},
    )


def _traversal_marker(context, requests):
    marker = context.fixture_marker or "SAFE_FIXTURE_MARKER"
    return _by_label(
        requests,
        {"baseline": (200, "file index"), "probe": (200, f"fixture contents: {marker}")},
    )


def _upload_accepted(context, requests):
    marker = context.fixture_marker or "SAFE_FIXTURE_MARKER"
    return _by_label(requests, {"upload": (200, f"stored upload: {marker}")})


def _callback_received(context, requests):
    return (_observation("probe", 200, "ok", callback_hits=("https://cb.example.test/hit",)),)


def _race_both_succeed(context, requests):
    return (
        _observation("race_a", 200, '{"redeemed":true}'),
        _observation("race_b", 200, '{"redeemed":true}'),
    )


def _smuggling_processed(context, requests):
    return _by_label(
        requests,
        {"probe": (200, "ok")},
        headers={"probe": {"x-probe-smuggled": "1"}},
    )


def _amplification(context, requests):
    return _by_label(
        requests,
        {"baseline": (200, "x" * 2_000), "probe": (200, "x" * 200_000)},
        elapsed_ms={"baseline": 20, "probe": 25},
    )


def _api_inventory_exposed(context, requests):
    return _by_label(
        requests,
        {"soft_404": (404, "page not found"), "route_0": (200, '{"users":[]}')},
    )


def _graphql_credential(context, requests):
    return (
        _observation("introspection", 403, '{"errors":[{"message":"introspection disabled"}]}'),
        _observation("sensitive", 200, '{"data":{"viewer":{"passwordHash":"$2b$12$synthetic"}}}'),
    )


def _websocket_accepted(context, requests):
    return (_observation("handshake", 101, ""),)


def _probe_ok(context, requests):
    return _by_label(requests, {"probe": (200, "ok")})


def _type_confusion_500(context, requests):
    return _by_label(requests, {"probe": (500, "Internal Server Error")})


def _error_disclosure(context, requests):
    body = 'Traceback (most recent call last):\n  File "app.py", line 42, in handler\nValueError: bad input'
    return _by_label(requests, {"probe": (500, body)})


def _headers_missing(context, requests):
    return _by_label(requests, {"probe": (200, "<html>account</html>")})


def _exposure_secret(context, requests):
    return _by_label(requests, {"probe": (200, '{"aws_key_id":"AKIA1234567890ABCDEF"}')})


def _dns_unclaimed(context, requests):
    return _by_label(requests, {"probe": (404, "There isn't a GitHub Pages site here.")})


def _no_observations(context, requests):
    return ()


def _with_unrelated_audit(context: ProbeContext) -> ProbeContext:
    return ProbeContext(
        skill_id=context.skill_id,
        target_url=context.target_url,
        parameter=context.parameter,
        extra={"audit_events": "event=login user signed in"},
    )


POSITIVE_CASES: tuple[PositiveCase, ...] = (
    PositiveCase(
        "xss-raw-reflection", "xss", "harmless markup is reflected unencoded in HTML", _search("xss"), _raw_reflection
    ),
    PositiveCase("ssti-evaluated", "ssti", "{{7*7}} is evaluated to 49", _search("ssti"), _template_evaluated),
    PositiveCase(
        "sqli-boolean-difference",
        "sql-injection",
        "true/false probes diverge from baseline",
        _search("sql-injection"),
        _sqli_boolean,
    ),
    PositiveCase(
        "ldap-parser-error",
        "ldap-injection",
        "probe alone returns an LDAP parser error",
        _search("ldap-injection"),
        _ldap_error,
    ),
    PositiveCase(
        "command-marker",
        "command-injection",
        "command output marker appears without reflection",
        _search("command-injection"),
        _command_marker,
    ),
    PositiveCase(
        "idor-cross-read",
        "idor",
        "one identity receives the other's object",
        _page(
            "idor",
            "https://app.example.test/documents/1",
            identities=_identities(),
            identity_urls=("https://app.example.test/documents/1", "https://app.example.test/documents/2"),
        ),
        _idor_exposed,
    ),
    PositiveCase(
        "auth-invalid-accepted",
        "authentication",
        "an invalid credential returns the valid content",
        _page("authentication", identities=_identities()[:1]),
        _invalid_accepted,
    ),
    PositiveCase(
        "password-reset-accepted",
        "password-reset",
        "a bogus reset token reaches the new-password form",
        _page("password-reset", reset_url="https://app.example.test/reset"),
        _reset_accepted,
    ),
    PositiveCase(
        "session-survives-logout",
        "session-management",
        "protected content still returned after logout",
        _page("session-management", logout_url="https://app.example.test/logout"),
        _session_survives,
    ),
    PositiveCase(
        "jwt-unsigned-accepted",
        "jwt",
        "an unsigned token returns the valid content",
        _page("jwt", extra={"jwt": "eyJhbGciOiJIUzI1NiJ9.eyJzdWIiOiJvd25lci1hIn0.c2ln"}),
        _jwt_unsigned_accepted,
    ),
    PositiveCase(
        "csrf-tokenless-accepted", "csrf", "state change succeeds without a token", _page("csrf"), _csrf_accepted
    ),
    PositiveCase(
        "mass-assignment-persisted",
        "mass-assignment",
        "non-editable field is persisted and reflected",
        _page("mass-assignment"),
        _mass_assignment_persisted,
    ),
    PositiveCase(
        "sequence-step-skipped",
        "business-logic",
        "final step completes without prerequisites",
        _page("business-logic"),
        _sequence_skipped,
    ),
    PositiveCase(
        "open-redirect-external",
        "open-redirect",
        "Location points at the supplied external host",
        _search("open-redirect", method="GET"),
        _open_redirect,
    ),
    PositiveCase(
        "cors-reflected-credentials",
        "cors",
        "arbitrary origin reflected with credentials",
        _page("cors"),
        _cors_reflected,
    ),
    PositiveCase(
        "clickjacking-framable",
        "clickjacking",
        "no frame protection headers on an HTML page",
        _page("clickjacking"),
        _framing_missing,
    ),
    PositiveCase(
        "cache-key-omits-variant",
        "cache-deception",
        "cached baseline served for a component that changes the response",
        _page("cache-deception"),
        _cache_key_deception,
    ),
    PositiveCase(
        "cache-poison-served-clean",
        "cache-poisoning",
        "unkeyed marker served to a clean follow-up",
        _page("cache-poisoning", fixture_marker="SAFE_FIXTURE_MARKER"),
        _cache_poison_served,
    ),
    PositiveCase(
        "host-header-reflected",
        "host-header",
        "attacker host appears in an absolute URL",
        _page("host-header"),
        _host_header_reflected,
    ),
    PositiveCase(
        "header-split-injected",
        "header-injection",
        "injected response header line observed",
        _search("header-injection"),
        _header_split,
    ),
    PositiveCase(
        "traversal-fixture-read",
        "path-traversal",
        "traversal resolves to fixture content",
        _search("path-traversal", parameter="file", fixture_marker="SAFE_FIXTURE_MARKER"),
        _traversal_marker,
    ),
    PositiveCase(
        "upload-fixture-accepted",
        "file-upload",
        "disallowed upload stored and returned",
        _page("file-upload", fixture_marker="SAFE_FIXTURE_MARKER"),
        _upload_accepted,
    ),
    PositiveCase(
        "ssrf-callback-received",
        "ssrf",
        "target fetches the operator callback",
        _page(
            "ssrf", parameter="url", callback=CallbackProfile(base_url="https://cb.example.test", token="tok-positive")
        ),
        _callback_received,
    ),
    PositiveCase(
        "race-both-redeemed",
        "race-condition",
        "both concurrent requests redeem the one-time value",
        _page("race-condition"),
        _race_both_succeed,
    ),
    PositiveCase(
        "smuggling-processed",
        "request-smuggling",
        "smuggled header processed by the back end",
        _page("request-smuggling"),
        _smuggling_processed,
    ),
    PositiveCase(
        "amplification-blowup",
        "resource-consumption",
        "small input yields a 100x response",
        _search("resource-consumption"),
        _amplification,
    ),
    PositiveCase(
        "api-inventory-exposed",
        "api-inventory",
        "undocumented route differs from soft-404 baseline",
        _page("api-inventory", observed_routes=("https://app.example.test/api/v1/items",)),
        _api_inventory_exposed,
    ),
    PositiveCase(
        "graphql-credential-field", "graphql", "credential-class field returned", _page("graphql"), _graphql_credential
    ),
    PositiveCase(
        "websocket-origin-accepted",
        "websocket",
        "handshake upgrades for an untrusted origin",
        _page("websocket"),
        _websocket_accepted,
    ),
    PositiveCase(
        "redirect-source-taint",
        "client-side-redirect",
        "request value assigned to window.location",
        _search(
            "client-side-redirect",
            parameter="id",
            source_text="const target = req.query.id;\nwindow.location = target;\n",
        ),
        _probe_ok,
    ),
    PositiveCase(
        "dom-clobbering-sink-taint",
        "dom-clobbering",
        "request parameter reaches the DOM sink",
        _search(
            "dom-clobbering",
            parameter="id",
            source_text="const el = document.getElementById(id);\nel.textContent = 'profile';\n",
        ),
        _probe_ok,
    ),
    PositiveCase(
        "deserialization-type-error",
        "deserialization",
        "wrong-type value crashes the handler with 500",
        _page("deserialization"),
        _type_confusion_500,
    ),
    PositiveCase(
        "error-stack-disclosed",
        "error-handling",
        "500 response carries a stack trace",
        _page("error-handling"),
        _error_disclosure,
    ),
    PositiveCase(
        "security-headers-missing",
        "security-misconfiguration",
        "HTTPS page sends no security headers",
        _page("security-misconfiguration"),
        _headers_missing,
    ),
    PositiveCase(
        "exposure-aws-key",
        "sensitive-exposure",
        "response carries an AWS-style access key id",
        _page("sensitive-exposure"),
        _exposure_secret,
    ),
    PositiveCase(
        "crypto-md5-password",
        "weak-cryptography",
        "md5 applied to a password in source",
        _page("weak-cryptography", source_text="digest = md5(password)\n"),
        _probe_ok,
    ),
    PositiveCase(
        "takeover-unclaimed-fingerprint",
        "subdomain-takeover",
        "hostname serves an unclaimed Pages fingerprint",
        _page("subdomain-takeover", "https://shop.example.test"),
        _dns_unclaimed,
    ),
    PositiveCase(
        "audit-event-absent",
        "logging-monitoring",
        "verification event missing from the audit export",
        _page("logging-monitoring"),
        _no_observations,
        prepare=_with_unrelated_audit,
    ),
)


def run_positive_suite(cases: tuple[PositiveCase, ...] = POSITIVE_CASES) -> PositiveReport:
    """Evaluate every flawed case through the production planner and evaluator."""
    results: list[PositiveResult] = []
    errors: list[str] = []
    for case in cases:
        contract = CONTRACTS.get(case.skill_id)
        if contract is None:
            errors.append(f"{case.case_id}: unknown skill {case.skill_id!r}")
            continue
        context = case.prepare(case.context) if case.prepare else case.context
        try:
            requests = build_requests(contract, context)
            observations = case.observe(context, requests)
            outcome, confidence, rationale = evaluate(contract, context, observations, requests)
        except Exception as exc:  # noqa: BLE001 - a crash is a defect worth reporting, not a skip
            errors.append(f"{case.case_id}: {type(exc).__name__}: {exc}")
            continue
        results.append(
            PositiveResult(
                case_id=case.case_id,
                skill_id=case.skill_id,
                scenario=case.scenario,
                outcome=outcome,
                confidence=confidence,
                rationale=rationale,
            )
        )
    return PositiveReport(tuple(results), tuple(errors))
