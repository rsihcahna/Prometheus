# SPDX-License-Identifier: AGPL-3.0-only
"""Benign-response corpus that measures over-reporting, not recall.

The benchmark suites answer "did the pipeline find the seeded bug?". They cannot
see a finding that should not exist. This module runs the real evaluators and the
real planners against benign applications that exhibit the *shape* of each probe
but none of the flaw, and reports every case that returns ``vulnerable``.

A case is a claim about the product, not about a fixture: if a well-behaved
application is reported vulnerable here, the evaluator is wrong and must be
narrowed. An ``inconclusive`` result is an abstention, not a false positive, and
is counted separately so that precision cannot be improved by silence.

No network access: every observation is constructed locally.
"""

from __future__ import annotations

from collections.abc import Callable
from dataclasses import dataclass
from urllib.parse import parse_qsl, urlsplit

from prometheus.verification.contracts import CONTRACTS
from prometheus.verification.evaluators import evaluate
from prometheus.verification.models import (
    CallbackProfile,
    Confidence,
    Identity,
    Observation,
    ProbeContext,
    ProbeRequest,
    VerdictOutcome,
)
from prometheus.verification.planner import build_requests

_OBSERVER = Callable[[ProbeContext, tuple[ProbeRequest, ...]], tuple[Observation, ...]]


@dataclass(frozen=True, slots=True)
class FalsePositiveCase:
    """One benign application that must not be reported vulnerable."""

    case_id: str
    skill_id: str
    scenario: str
    context: ProbeContext
    observe: _OBSERVER
    prepare: Callable[[ProbeContext], ProbeContext] | None = None


@dataclass(frozen=True, slots=True)
class FalsePositiveResult:
    case_id: str
    skill_id: str
    scenario: str
    outcome: VerdictOutcome
    confidence: Confidence
    rationale: str

    @property
    def over_reported(self) -> bool:
        return self.outcome == "vulnerable"

    def as_dict(self) -> dict[str, object]:
        return {
            "case_id": self.case_id,
            "skill_id": self.skill_id,
            "scenario": self.scenario,
            "outcome": self.outcome,
            "confidence": self.confidence,
            "rationale": self.rationale,
            "over_reported": self.over_reported,
        }


@dataclass(frozen=True, slots=True)
class FalsePositiveReport:
    """Aggregate over-reporting across the benign corpus."""

    results: tuple[FalsePositiveResult, ...]
    errors: tuple[str, ...] = ()

    @property
    def total(self) -> int:
        return len(self.results)

    @property
    def over_reported(self) -> tuple[FalsePositiveResult, ...]:
        return tuple(item for item in self.results if item.over_reported)

    @property
    def cleared(self) -> tuple[FalsePositiveResult, ...]:
        return tuple(item for item in self.results if item.outcome == "not_vulnerable")

    @property
    def abstained(self) -> tuple[FalsePositiveResult, ...]:
        return tuple(item for item in self.results if item.outcome == "inconclusive")

    @property
    def false_positive_rate(self) -> float:
        return len(self.over_reported) / self.total if self.total else 0.0

    @property
    def passed(self) -> bool:
        return not self.over_reported and not self.errors

    def as_dict(self) -> dict[str, object]:
        return {
            "status": "pass" if self.passed else "fail",
            "cases": self.total,
            "over_reported": len(self.over_reported),
            "cleared": len(self.cleared),
            "abstained": len(self.abstained),
            "errors": list(self.errors),
            "false_positive_rate": round(self.false_positive_rate, 6),
            "results": [item.as_dict() for item in self.results],
        }


def _observation(
    label: str,
    status: int | None,
    body: str = "",
    *,
    headers: dict[str, str] | None = None,
    elapsed_ms: int = 0,
    error: str | None = None,
    callback_hits: tuple[str, ...] = (),
) -> Observation:
    safe_headers = {name.casefold(): value for name, value in (headers or {}).items()}
    return Observation(label, status, safe_headers, body, elapsed_ms, error, callback_hits)


def _value(request: ProbeRequest, parameter: str | None) -> str:
    """The parameter value a planner put on the wire, read back for the observer."""
    parts = urlsplit(request.url)
    if parameter:
        for key, value in parse_qsl(parts.query, keep_blank_values=True):
            if key == parameter:
                return value
    if request.body:
        text = request.body.decode("utf-8", errors="replace")
        for key, value in parse_qsl(text, keep_blank_values=True):
            if key == parameter:
                return value
        return text
    return ""


def _search(skill_id: str, **overrides: object) -> ProbeContext:
    values: dict[str, object] = {
        "skill_id": skill_id,
        "target_url": "https://app.example.test/search?q=SAFE_A",
        "parameter": "q",
    }
    values.update(overrides)
    return ProbeContext(**values)  # type: ignore[arg-type]


def _page(skill_id: str, url: str = "https://app.example.test/account", **overrides: object) -> ProbeContext:
    values: dict[str, object] = {"skill_id": skill_id, "target_url": url}
    values.update(overrides)
    return ProbeContext(**values)  # type: ignore[arg-type]


def _identities() -> tuple[Identity, Identity]:
    return (
        Identity("owner-a", (("Authorization", "Bearer OWNER_A"),)),
        Identity("owner-b", (("Authorization", "Bearer OWNER_B"),)),
    )


def _encoded_reflection(context: ProbeContext, requests: tuple[ProbeRequest, ...]) -> tuple[Observation, ...]:
    markup = _value(requests[1], context.parameter)
    encoded = markup.replace("&", "&amp;").replace("<", "&lt;").replace(">", "&gt;")
    return (
        _observation("probe", 200, "<p>no results</p>", headers={"Content-Type": "text/html"}),
        _observation("markup", 200, f"<p>{encoded}</p>", headers={"Content-Type": "text/html"}),
    )


def _not_reflected(context: ProbeContext, requests: tuple[ProbeRequest, ...]) -> tuple[Observation, ...]:
    return (
        _observation("probe", 200, "<p>no results</p>", headers={"Content-Type": "text/html"}),
        _observation("markup", 200, "<p>no results</p>", headers={"Content-Type": "text/html"}),
    )


def _literal_template(context: ProbeContext, requests: tuple[ProbeRequest, ...]) -> tuple[Observation, ...]:
    value = _value(requests[-1], context.parameter)
    return (
        _observation("baseline", 200, "hello SAFE_A"),
        _observation("probe", 200, f"hello {value}"),
    )


def _equivalent_bodies(context: ProbeContext, requests: tuple[ProbeRequest, ...]) -> tuple[Observation, ...]:
    body = "search results: nothing matched"
    return tuple(_observation(request.label, 200, body) for request in requests)


def _idor_denied(context: ProbeContext, requests: tuple[ProbeRequest, ...]) -> tuple[Observation, ...]:
    return (
        _observation("owner_a", 200, '{"id":1,"owner":"a"}'),
        _observation("owner_b", 200, '{"id":2,"owner":"b"}'),
        _observation("cross_a_to_b", 403, '{"error":"forbidden"}'),
        _observation("cross_b_to_a", 403, '{"error":"forbidden"}'),
    )


def _auth_rejected(context: ProbeContext, requests: tuple[ProbeRequest, ...]) -> tuple[Observation, ...]:
    return (
        _observation("valid", 200, "<h1>Protected account</h1>"),
        _observation("invalid", 401, "<h1>Unauthorized</h1>"),
    )


def _csrf_refused(context: ProbeContext, requests: tuple[ProbeRequest, ...]) -> tuple[Observation, ...]:
    return (_observation("no_token", 403, "CSRF token missing or invalid"),)


def _mass_assignment_refused(context: ProbeContext, requests: tuple[ProbeRequest, ...]) -> tuple[Observation, ...]:
    return (_observation("update", 422, '{"error":"role is not an editable field"}'),)


def _sequence_refused(context: ProbeContext, requests: tuple[ProbeRequest, ...]) -> tuple[Observation, ...]:
    return (_observation("skip_final", 409, '{"error":"prerequisite step not completed"}'),)


def _redirect_rewritten(context: ProbeContext, requests: tuple[ProbeRequest, ...]) -> tuple[Observation, ...]:
    return (_observation("probe", 302, "", headers={"Location": "/login"}),)


def _cors_restricted(context: ProbeContext, requests: tuple[ProbeRequest, ...]) -> tuple[Observation, ...]:
    return tuple(_observation(request.label, 200, "ok", headers={"Vary": "Origin"}) for request in requests)


def _cors_unpaired(context: ProbeContext, requests: tuple[ProbeRequest, ...]) -> tuple[Observation, ...]:
    # One origin observation was lost to a transport error, so the pair is short.
    return (_observation("origin_a", 200, "ok"),)


def _framing_protected(context: ProbeContext, requests: tuple[ProbeRequest, ...]) -> tuple[Observation, ...]:
    return (
        _observation(
            "frame",
            200,
            "<html>account</html>",
            headers={"X-Frame-Options": "DENY", "Content-Type": "text/html"},
        ),
    )


def _cache_key_ignored_parameter(context: ProbeContext, requests: tuple[ProbeRequest, ...]) -> tuple[Observation, ...]:
    # The application ignores unknown query parameters. The cache reusing the
    # baseline entry for the variant is therefore correct, not deceptive: a
    # bypass fetch shows the same page even when the cache is not consulted.
    body = "<html>product listing</html>"
    return (
        _observation("baseline", 200, body, headers={"X-Cache": "HIT"}),
        _observation("variant", 200, body, headers={"X-Cache": "HIT"}),
        _observation("variant_direct", 200, body, headers={"X-Cache": "MISS"}),
    )


def _cache_clean_response(context: ProbeContext, requests: tuple[ProbeRequest, ...]) -> tuple[Observation, ...]:
    return (
        _observation("poison", 200, "<html>cached page</html>"),
        _observation("clean", 200, "<html>cached page</html>", headers={"X-Cache": "HIT"}),
    )


def _host_header_ignored(context: ProbeContext, requests: tuple[ProbeRequest, ...]) -> tuple[Observation, ...]:
    return (
        _observation("host", 200, "<html>account</html>"),
        _observation("forwarded", 200, "<html>account</html>"),
    )


def _header_injection_rejected(context: ProbeContext, requests: tuple[ProbeRequest, ...]) -> tuple[Observation, ...]:
    return (
        _observation("baseline", 200, "ok"),
        _observation("probe", 400, "Bad Request"),
    )


def _traversal_refused(context: ProbeContext, requests: tuple[ProbeRequest, ...]) -> tuple[Observation, ...]:
    return tuple(_observation(request.label, 403, "Forbidden") for request in requests)


def _upload_refused(context: ProbeContext, requests: tuple[ProbeRequest, ...]) -> tuple[Observation, ...]:
    return (_observation("probe", 415, '{"error":"unsupported media type"}'),)


def _callback_silent(context: ProbeContext, requests: tuple[ProbeRequest, ...]) -> tuple[Observation, ...]:
    return (_observation("probe", 200, "<html>hello</html>", callback_hits=()),)


def _race_one_refused(context: ProbeContext, requests: tuple[ProbeRequest, ...]) -> tuple[Observation, ...]:
    return (
        _observation("race_a", 200, '{"redeemed":true}'),
        _observation("race_b", 409, '{"error":"already redeemed"}'),
    )


def _smuggling_rejected(context: ProbeContext, requests: tuple[ProbeRequest, ...]) -> tuple[Observation, ...]:
    return (_observation("probe", 400, "Bad Request"),)


def _amplification_proportional(context: ProbeContext, requests: tuple[ProbeRequest, ...]) -> tuple[Observation, ...]:
    return (
        _observation("baseline", 200, "x" * 2_000, elapsed_ms=20),
        _observation("probe", 200, "x" * 2_100, elapsed_ms=25),
    )


def _graphql_self_viewer(context: ProbeContext, requests: tuple[ProbeRequest, ...]) -> tuple[Observation, ...]:
    return (
        _observation("introspection", 403, '{"errors":[{"message":"introspection disabled"}]}'),
        _observation(
            "sensitive",
            200,
            '{"data":{"viewer":{"email":"me@example.test","role":"user"}}}',
        ),
    )


def _websocket_refused(context: ProbeContext, requests: tuple[ProbeRequest, ...]) -> tuple[Observation, ...]:
    return (_observation("handshake", 403, "Forbidden"),)


def _jwt_unsigned_rejected(context: ProbeContext, requests: tuple[ProbeRequest, ...]) -> tuple[Observation, ...]:
    return (
        _observation("valid", 200, '{"account":"owner-a"}'),
        _observation("unsigned", 401, '{"error":"invalid signature"}'),
    )


def _session_revoked(context: ProbeContext, requests: tuple[ProbeRequest, ...]) -> tuple[Observation, ...]:
    return (
        _observation("valid", 200, "<h1>Protected account</h1>"),
        _observation("after_logout", 401, "<h1>Unauthorized</h1>"),
    )


def _source_sink_without_taint(context: ProbeContext, requests: tuple[ProbeRequest, ...]) -> tuple[Observation, ...]:
    return (_observation("probe", 200, "ok"),)


def _type_confusion_refused(context: ProbeContext, requests: tuple[ProbeRequest, ...]) -> tuple[Observation, ...]:
    return (_observation("probe", 400, '{"error":"expected an object"}'),)


def _error_response_generic(context: ProbeContext, requests: tuple[ProbeRequest, ...]) -> tuple[Observation, ...]:
    return (_observation("probe", 500, "<h1>Something went wrong</h1>"),)


def _security_headers_present(context: ProbeContext, requests: tuple[ProbeRequest, ...]) -> tuple[Observation, ...]:
    return (
        _observation(
            "probe",
            200,
            "<html>account</html>",
            headers={
                "Strict-Transport-Security": "max-age=31536000",
                "X-Content-Type-Options": "nosniff",
                "X-Frame-Options": "DENY",
            },
        ),
    )


def _exposure_clean(context: ProbeContext, requests: tuple[ProbeRequest, ...]) -> tuple[Observation, ...]:
    return (_observation("probe", 200, "<html>welcome back</html>"),)


def _crypto_nonsecurity_random(context: ProbeContext, requests: tuple[ProbeRequest, ...]) -> tuple[Observation, ...]:
    return (_observation("probe", 200, "ok"),)


def _takeover_live_content(context: ProbeContext, requests: tuple[ProbeRequest, ...]) -> tuple[Observation, ...]:
    return (_observation("probe", 200, "<html>Welcome to our own marketing site</html>"),)


def _audit_event_recorded(context: ProbeContext, requests: tuple[ProbeRequest, ...]) -> tuple[Observation, ...]:
    return ()


def _with_audit_export(context: ProbeContext) -> ProbeContext:
    from prometheus.verification.planner import audit_marker

    return ProbeContext(
        skill_id=context.skill_id,
        target_url=context.target_url,
        parameter=context.parameter,
        extra={"audit_events": f"event=verify marker={audit_marker(context)}"},
    )


BENIGN_CASES: tuple[FalsePositiveCase, ...] = (
    FalsePositiveCase(
        "xss-encoded-reflection",
        "xss",
        "an unknown search term is HTML-encoded in the response",
        _search("xss"),
        _encoded_reflection,
    ),
    FalsePositiveCase(
        "xss-not-reflected",
        "xss",
        "an unknown search term never reaches the response",
        _search("xss"),
        _not_reflected,
    ),
    FalsePositiveCase(
        "ssti-literal-render",
        "ssti",
        "the template expression is rendered literally",
        _search("ssti"),
        _literal_template,
    ),
    FalsePositiveCase(
        "sqli-equivalent-bodies",
        "sql-injection",
        "quote, boolean-true and boolean-false probes all match the baseline",
        _search("sql-injection"),
        _equivalent_bodies,
    ),
    FalsePositiveCase(
        "command-equivalent-bodies",
        "command-injection",
        "the command probe produces the baseline page",
        _search("command-injection"),
        _equivalent_bodies,
    ),
    FalsePositiveCase(
        "idor-denied",
        "idor",
        "both cross-account reads are forbidden",
        _page(
            "idor",
            "https://app.example.test/documents/1",
            identities=_identities(),
            identity_urls=("https://app.example.test/documents/1", "https://app.example.test/documents/2"),
        ),
        _idor_denied,
    ),
    FalsePositiveCase(
        "auth-invalid-rejected",
        "authentication",
        "an invalid bearer token is refused",
        _page("authentication", identities=_identities()[:1]),
        _auth_rejected,
    ),
    FalsePositiveCase(
        "csrf-refused",
        "csrf",
        "the tokenless state change is refused",
        _page("csrf"),
        _csrf_refused,
    ),
    FalsePositiveCase(
        "mass-assignment-refused",
        "mass-assignment",
        "the non-editable field is rejected with 422",
        _page("mass-assignment"),
        _mass_assignment_refused,
    ),
    FalsePositiveCase(
        "workflow-out-of-order-refused",
        "business-logic",
        "the final step refuses without its prerequisites",
        _page("business-logic"),
        _sequence_refused,
    ),
    FalsePositiveCase(
        "open-redirect-rewritten",
        "open-redirect",
        "the redirect target is rewritten to a relative path",
        _search("open-redirect", method="GET"),
        _redirect_rewritten,
    ),
    FalsePositiveCase(
        "cors-origin-restricted",
        "cors",
        "no Access-Control-Allow-Origin is returned for either origin",
        _page("cors"),
        _cors_restricted,
    ),
    FalsePositiveCase(
        "cors-unpaired-observation",
        "cors",
        "one origin observation is missing after a transport failure",
        _page("cors"),
        _cors_unpaired,
    ),
    FalsePositiveCase(
        "framing-protected",
        "clickjacking",
        "the page sends X-Frame-Options: DENY",
        _page("clickjacking"),
        _framing_protected,
    ),
    FalsePositiveCase(
        "cache-key-ignored-parameter",
        "cache-deception",
        "the application ignores an unknown query parameter, so the cached entry is correct",
        _page("cache-deception"),
        _cache_key_ignored_parameter,
    ),
    FalsePositiveCase(
        "cache-clean-response",
        "cache-poisoning",
        "a later clean request is served from cache without the marker",
        _page("cache-poisoning"),
        _cache_clean_response,
    ),
    FalsePositiveCase(
        "host-header-ignored",
        "host-header",
        "the page does not echo a supplied host into an absolute URL",
        _page("host-header"),
        _host_header_ignored,
    ),
    FalsePositiveCase(
        "header-injection-rejected",
        "header-injection",
        "the front end rejects the split header value with 400",
        _search("header-injection"),
        _header_injection_rejected,
    ),
    FalsePositiveCase(
        "traversal-refused",
        "path-traversal",
        "every traversal value is forbidden",
        _search("path-traversal", parameter="file"),
        _traversal_refused,
    ),
    FalsePositiveCase(
        "upload-refused",
        "file-upload",
        "the disallowed media type is rejected with 415",
        _page("file-upload"),
        _upload_refused,
    ),
    FalsePositiveCase(
        "ssrf-no-callback",
        "ssrf",
        "the operator callback receives nothing during the window",
        _page(
            "ssrf",
            parameter="url",
            callback=CallbackProfile(base_url="https://cb.example.test", token="tok-benign"),
        ),
        _callback_silent,
    ),
    FalsePositiveCase(
        "race-one-refused",
        "race-condition",
        "the second concurrent redemption is refused",
        _page("race-condition"),
        _race_one_refused,
    ),
    FalsePositiveCase(
        "smuggling-rejected",
        "request-smuggling",
        "the front end rejects the mismatched framing",
        _page("request-smuggling"),
        _smuggling_rejected,
    ),
    FalsePositiveCase(
        "amplification-proportional",
        "resource-consumption",
        "response size and time stay proportional to the input",
        _search("resource-consumption"),
        _amplification_proportional,
    ),
    FalsePositiveCase(
        "graphql-self-viewer",
        "graphql",
        "the viewer query returns only the caller's own email and role",
        _page("graphql"),
        _graphql_self_viewer,
    ),
    FalsePositiveCase(
        "websocket-refused",
        "websocket",
        "the handshake is refused for an untrusted origin",
        _page("websocket"),
        _websocket_refused,
    ),
    FalsePositiveCase(
        "jwt-unsigned-rejected",
        "jwt",
        "an unsigned token is rejected",
        _page("jwt", extra={"jwt": "eyJhbGciOiJIUzI1NiJ9.eyJzdWIiOiJvd25lci1hIn0.c2ln"}),
        _jwt_unsigned_rejected,
    ),
    FalsePositiveCase(
        "session-revoked",
        "session-management",
        "the session is refused after logout",
        _page("session-management", logout_url="https://app.example.test/logout"),
        _session_revoked,
    ),
    FalsePositiveCase(
        "source-sink-without-taint",
        "dom-clobbering",
        "a DOM sink exists, but the request parameter never reaches it",
        _search(
            "dom-clobbering",
            parameter="q",
            source_text=(
                "const banner = document.getElementById('banner');\n"
                "banner.textContent = 'static notice';\n"
                "const params = new URLSearchParams(location.search);\n"
                "console.log(params.get('q'));\n"
            ),
        ),
        _source_sink_without_taint,
    ),
    FalsePositiveCase(
        "type-confusion-refused",
        "deserialization",
        "the wrong-type value is rejected with 400",
        _page("deserialization"),
        _type_confusion_refused,
    ),
    FalsePositiveCase(
        "error-response-generic",
        "error-handling",
        "the server error carries a generic message",
        _page("error-handling"),
        _error_response_generic,
    ),
    FalsePositiveCase(
        "security-headers-present",
        "security-misconfiguration",
        "every expected security header is present",
        _page("security-misconfiguration"),
        _security_headers_present,
    ),
    FalsePositiveCase(
        "exposure-no-secrets",
        "sensitive-exposure",
        "the page contains no credential-shaped value",
        _page("sensitive-exposure"),
        _exposure_clean,
    ),
    FalsePositiveCase(
        "crypto-nonsecurity-random",
        "weak-cryptography",
        "random.random() drives animation jitter, not a secret",
        _page(
            "weak-cryptography",
            source_text="const jitter = () => random.random() * 4 - 2;\nframes.forEach(r => (r.x += jitter()));\n",
        ),
        _crypto_nonsecurity_random,
    ),
    FalsePositiveCase(
        "takeover-live-content",
        "subdomain-takeover",
        "the hostname serves live owned content",
        _page("subdomain-takeover", "https://shop.example.test"),
        _takeover_live_content,
    ),
    FalsePositiveCase(
        "audit-event-recorded",
        "logging-monitoring",
        "the verification event appears in the operator audit export",
        _page("logging-monitoring"),
        _audit_event_recorded,
        prepare=_with_audit_export,
    ),
)


def run_false_positive_suite(
    cases: tuple[FalsePositiveCase, ...] = BENIGN_CASES,
) -> FalsePositiveReport:
    """Evaluate every benign case through the production planner and evaluator."""
    results: list[FalsePositiveResult] = []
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
            FalsePositiveResult(
                case_id=case.case_id,
                skill_id=case.skill_id,
                scenario=case.scenario,
                outcome=outcome,
                confidence=confidence,
                rationale=rationale,
            )
        )
    return FalsePositiveReport(tuple(results), tuple(errors))
