# SPDX-License-Identifier: AGPL-3.0-only
"""Deterministic evaluators: observations in, a presence/absence verdict out.

These functions never call the network. A `vulnerable` verdict always names the
observation that produced it; absence is only returned when the probe actually
exercised the class and the expected control was observed.
"""

from __future__ import annotations

import re
from urllib.parse import parse_qsl, urlsplit

from prometheus.sqli import sql_error_signal
from prometheus.verification.contracts import SkillContract
from prometheus.verification.models import (
    Confidence,
    Observation,
    ProbeContext,
    ProbeRequest,
    VerdictOutcome,
)

Evaluation = tuple[VerdictOutcome, Confidence, str]


def _obs(observations: tuple[Observation, ...], label: str) -> Observation | None:
    return next((item for item in observations if item.label == label), None)


def _first(observations: tuple[Observation, ...]) -> Observation | None:
    for item in observations:
        if item.label in {"probe", "frame", "handshake", "no_token", "update"}:
            return item
    return observations[0] if observations else None


def _request_value(request: ProbeRequest, parameter: str | None) -> str:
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


def _same_body(a: Observation | None, b: Observation | None) -> bool:
    return bool(a and b and a.body and b.body and a.body.strip() == b.body.strip())


def _equivalent(a: Observation | None, b: Observation | None) -> bool:
    """Two completed responses agree on status and body text."""
    return bool(a and b and a.ok and b.ok and a.status == b.status and a.body.strip() == b.body.strip())


def _markup_state(observation: Observation | None, markup: str) -> str | None:
    """Classify how a harmless markup marker appears: 'raw', 'encoded' or None."""
    if not markup or observation is None or observation.ok is False:
        return None
    if markup in observation.body:
        return "raw"
    encoded = markup.replace("&", "&amp;").replace("<", "&lt;").replace(">", "&gt;")
    if encoded != markup and encoded in observation.body:
        return "encoded"
    return None


_ERROR_PATTERNS = {
    "nosql-injection": re.compile(
        r"mongo(?:server)?error|bson|castto(?:objectid|string)|\$where|unknown operator", re.I
    ),
    "ldap-injection": re.compile(r"ldap|invalid filter|protocol error|javax\.naming|ldap_search", re.I),
    "xpath-injection": re.compile(r"xpath(?:exception)?|unknown error in xpath|xpath syntax", re.I),
}

_STACK_PATTERNS = re.compile(
    r"(?:traceback \(most recent call last\)|stack trace|at [\w.$]+\([\w.]+:\d+\)|"
    r"sqlstate|ora-\d{4,5}|you have an error in your sql syntax|"
    r"/(?:var|home|usr|app|srv)/[\w./-]+|"
    r"werkzeug|django|laravel|node_modules)",
    re.I,
)

_PATH_ONLY_PATTERN = re.compile(r"/(?:var|home|usr|app|srv)/[\w./-]+", re.I)

_ERROR_CONTEXT_PATTERN = re.compile(
    r"traceback|stack trace|sqlstate|ora-\d|sql syntax|werkzeug|django|laravel|node_modules|exception",
    re.I,
)

_SECRET_PATTERNS = (
    re.compile(r"AKIA[0-9A-Z]{16}"),
    re.compile(r"-----BEGIN (?:RSA |EC |OPENSSH )?PRIVATE KEY-----"),
    re.compile(r"\beyJ[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{10,}\b"),
    re.compile(r"(?i)(?:api[_-]?key|secret|password)\s*[:=]\s*['\"]?[A-Za-z0-9_\-]{16,}"),
)

_UNCLAIMED_FINGERPRINTS = (
    "nosuchbucket",
    "no such bucket",
    "there isn't a github pages site here",
    "repository not found",
    "no such app",
    "heroku | no such app",
    "this domain is not configured",
    "project not found",
)


def evaluate(
    contract: SkillContract,
    context: ProbeContext,
    observations: tuple[Observation, ...],
    requests: tuple[ProbeRequest, ...],
) -> Evaluation:
    fn = _EVALUATORS.get(contract.kind)
    if fn is None:
        return "inconclusive", "low", f"no evaluator for kind {contract.kind!r}"
    return fn(contract, context, observations, requests)


# --------------------------------------------------------------------------- #
# Reflection / template / injection
# --------------------------------------------------------------------------- #


def _reflection_eval(contract, context, observations, requests) -> Evaluation:
    probe = _obs(observations, "probe") or _first(observations)
    if probe is None or probe.error or probe.status is None:
        return "inconclusive", "low", "the probe request did not complete"
    value = _request_value(requests[0], context.parameter) if requests else ""
    if probe.callback_hits:
        return "vulnerable", "high", "the payload triggered the operator callback, proving execution"

    markup_request = next((item for item in requests if item.label == "markup"), None)
    if markup_request is not None:
        markup = _request_value(markup_request, context.parameter)
        markup_obs = _obs(observations, "markup")
        state = _markup_state(markup_obs, markup)
        if state == "raw":
            content_type = markup_obs.header("content-type").casefold() if markup_obs else ""
            if content_type and "html" not in content_type:
                return (
                    "inconclusive",
                    "low",
                    "harmless markup was reflected, but the response is not HTML; the execution context is unproven",
                )
            return (
                "vulnerable",
                "medium",
                "harmless HTML markup was reflected without encoding; the response does not escape angle "
                "brackets, so attacker markup would be parsed. Script execution was not attempted; confirm "
                "the exact output context before reporting.",
            )
        if state == "encoded":
            return "not_vulnerable", "high", "the harmless markup was HTML-encoded in the response"
        return (
            "inconclusive",
            "low",
            "the harmless markup was not reflected; stored, DOM-based or deferred reflection cannot be excluded",
        )

    if value and value in probe.body:
        executable = bool(re.search(r"<[a-zA-Z]|on(?:error|load)\s*=", value))
        if executable:
            return "vulnerable", "medium", "the executable payload is reflected unencoded in the response"
        if "INERT_MARKER_" in value:
            return (
                "inconclusive",
                "low",
                "the inert marker is reflected but no markup probe established the output context",
            )
        return "vulnerable", "low", "the supplied value is reflected unencoded"
    if value and (value.replace("<", "&lt;").replace(">", "&gt;") in probe.body):
        return "not_vulnerable", "high", "the payload is HTML-encoded in the response"
    return (
        "inconclusive",
        "low",
        "the supplied value was not reflected in this response; stored or deferred reflection cannot be excluded",
    )


def _template_eval(contract, context, observations, requests) -> Evaluation:
    probe = _obs(observations, "probe")
    baseline = _obs(observations, "baseline")
    if probe is None or probe.error or probe.status is None:
        return "inconclusive", "low", "the template probe did not complete"
    if probe.callback_hits:
        return "vulnerable", "high", "the template payload triggered the operator callback"
    value = _request_value(requests[-1], context.parameter) if requests else ""
    rendered = value.replace("{{7*7}}", "49") if "{{7*7}}" in value else ""
    if rendered and rendered in probe.body:
        return "vulnerable", "high", "the arithmetic expression was evaluated by the template engine"
    if value and value in probe.body:
        return "not_vulnerable", "high", "the template expression is rendered literally"
    if baseline is not None and baseline.status == probe.status:
        return "not_vulnerable", "medium", "no evaluation result appeared and the baseline response is equivalent"
    return "inconclusive", "low", "the probe response is ambiguous"


def _syntax_eval(contract, context, observations, requests) -> Evaluation:
    baseline = _obs(observations, "baseline")
    control = _obs(observations, "control")
    probe = _obs(observations, "probe")
    if probe is None or probe.error or probe.status is None:
        return "inconclusive", "low", "the syntax probe did not complete"
    if baseline is None or control is None:
        return "inconclusive", "low", "baseline or control observation is missing"
    if contract.skill_id == "sql-injection":
        signals = sql_error_signal(baseline.body, control.body, probe.body)
        if signals:
            return (
                "vulnerable",
                "high",
                "a database error new to the quote response was observed: " + ", ".join(signals),
            )
    else:
        pattern = _ERROR_PATTERNS.get(contract.skill_id)
        if (
            pattern
            and pattern.search(probe.body)
            and not pattern.search(baseline.body)
            and not pattern.search(control.body)
        ):
            return "vulnerable", "high", "a parser error new to the probe response was observed"
    if contract.skill_id == "sql-injection":
        true_obs = _obs(observations, "true")
        false_obs = _obs(observations, "false")
        if true_obs is not None and false_obs is not None and true_obs.ok and false_obs.ok:
            true_matches = _equivalent(true_obs, baseline) or _equivalent(true_obs, control)
            false_matches = _equivalent(false_obs, baseline) or _equivalent(false_obs, control)
            if not _equivalent(true_obs, false_obs) and true_matches and not false_matches:
                return (
                    "vulnerable",
                    "medium",
                    "the true-condition probe matched the baseline while the false-condition probe did not; "
                    "the value appears to change SQL logic",
                )
    if (
        probe.status is not None
        and baseline.status is not None
        and probe.status != baseline.status
        and probe.status >= 500
        and baseline.status < 500
    ):
        return "vulnerable", "medium", "the probe produced a server error the baseline did not"
    if _same_body(baseline, probe) and _same_body(control, probe):
        return "not_vulnerable", "medium", "baseline, control and probe responses are equivalent"
    return "inconclusive", "low", "the probe response differs but no syntax error was observed"


def _command_eval(contract, context, observations, requests) -> Evaluation:
    baseline = _obs(observations, "baseline")
    probe = _obs(observations, "probe")
    if probe is None or probe.error or probe.status is None:
        return "inconclusive", "low", "the command probe did not complete"
    value = _request_value(requests[-1], context.parameter) if requests else ""
    token_match = re.search(r"SAFE_CMD_[A-Z0-9]+", value.upper())
    if (
        token_match
        and token_match.group(0) in probe.body.upper()
        and (baseline is None or token_match.group(0) not in baseline.body.upper())
    ):
        if value and value.upper() in probe.body.upper():
            return "inconclusive", "low", "the probe value is reflected; command execution is not proven"
        return "vulnerable", "high", "the command-layer marker appears without the reflected probe value"
    if baseline is not None and probe.elapsed_ms > max(1_000, baseline.elapsed_ms * 3):
        return "vulnerable", "low", "the probe produced a disproportionate timing difference"
    if baseline is not None and probe.status == baseline.status and probe.body == baseline.body:
        return "not_vulnerable", "medium", "the command marker did not appear and responses are equivalent"
    return "inconclusive", "low", "the command probe response is ambiguous"


# --------------------------------------------------------------------------- #
# Authorization / authentication
# --------------------------------------------------------------------------- #


def _authz_pair_eval(contract, context, observations, requests) -> Evaluation:
    if contract.skill_id == "authorization" and not context.identity_urls:
        low = _obs(observations, "owner_a")
        if low is None or low.error or low.status is None:
            return "inconclusive", "low", "the low-privilege request did not complete"
        if low.success:
            return "vulnerable", "high", "the lowest-privilege identity reached the privileged function"
        if low.denied:
            return "not_vulnerable", "high", "the lowest-privilege identity was denied"
        return "inconclusive", "low", "the low-privilege response is ambiguous"

    owner_a = _obs(observations, "owner_a")
    owner_b = _obs(observations, "owner_b")
    cross_a = _obs(observations, "cross_a_to_b")
    cross_b = _obs(observations, "cross_b_to_a")
    if cross_a is None or cross_a.error or cross_a.status is None:
        return "inconclusive", "low", "the cross-account request did not complete"
    if owner_b is None or owner_b.error:
        return "inconclusive", "low", "the victim-owner baseline did not complete"
    # A successful status alone does not show that the other identity received
    # the object: soft-404 pages, redirects to a landing page and generic error
    # pages all return 2xx. Require the victim-owner response body.
    exposed = cross_a.success and owner_b.success and _same_body(cross_a, owner_b)
    reverse = (
        cross_b is not None
        and cross_b.success
        and owner_a is not None
        and owner_a.success
        and _same_body(cross_b, owner_a)
    )
    if exposed or reverse:
        return "vulnerable", "high", "one identity received another identity's object response"
    if cross_a.denied or (cross_b is not None and cross_b.denied):
        return "not_vulnerable", "high", "the cross-account request was denied"
    return "inconclusive", "low", "the cross-account status is ambiguous"


def _auth_reject_eval(contract, context, observations, requests) -> Evaluation:
    valid = _obs(observations, "valid")
    invalid = _obs(observations, "invalid")
    unsigned = _obs(observations, "unsigned")
    after_logout = _obs(observations, "after_logout")
    if contract.skill_id == "password-reset":
        reset = _obs(observations, "probe")
        if reset is None or reset.error or reset.status is None:
            return "inconclusive", "low", "the reset-token probe did not complete"
        body = reset.body.casefold()
        rejected_copy = ("invalid", "expired", "not found", "unknown token", "error", "denied")
        # Many reset endpoints return a generic 200 page for every token. Only
        # copy that shows the token was accepted (a password form or a changed
        # password) proves acceptance.
        accepted_copy = (
            "new password",
            "confirm password",
            "change password",
            "password changed",
            "password updated",
            "password reset",
        )
        if reset.success:
            if any(word in body for word in rejected_copy):
                return "not_vulnerable", "high", "the reset endpoint rejected the invalid token"
            if any(word in body for word in accepted_copy):
                return "vulnerable", "medium", "the reset endpoint accepted a token it should reject"
            return (
                "inconclusive",
                "low",
                "the reset endpoint returned success without evidence that it accepted the token",
            )
        if reset.denied or any(word in body for word in rejected_copy):
            return "not_vulnerable", "high", "the reset endpoint rejected the invalid token"
        return "inconclusive", "low", "the reset-token response is ambiguous"
    if contract.skill_id == "session-management":
        if after_logout is None:
            return "inconclusive", "low", "no logout URL was supplied, so session lifetime cannot be tested"
        if after_logout.success and valid is not None and _same_body(after_logout, valid):
            return "vulnerable", "high", "the session returned the same protected content after logout"
        if after_logout.denied:
            return "not_vulnerable", "high", "the session was rejected after logout"
        if after_logout.success:
            return "inconclusive", "low", "the post-logout response succeeded but did not match the protected content"
        return "inconclusive", "low", "the post-logout response is ambiguous"
    if contract.skill_id == "jwt":
        if unsigned is not None and unsigned.success and valid is not None and _same_body(unsigned, valid):
            return "vulnerable", "high", "an unsigned token returned the same protected content as the valid token"
        if unsigned is not None and unsigned.denied:
            return "not_vulnerable", "high", "the unsigned token was rejected"
        if unsigned is not None and unsigned.success:
            return "inconclusive", "low", "the unsigned token succeeded but did not match the protected content"
        return "inconclusive", "low", "the unsigned-token response is ambiguous"
    if invalid is None:
        return "inconclusive", "low", "no invalid-credential observation was produced"
    if invalid.success and valid is not None and _same_body(invalid, valid):
        return "vulnerable", "high", "an invalid or partial credential returned the valid identity's content"
    if valid is not None and valid.denied:
        return "inconclusive", "low", "the valid test identity was also denied; the account may be invalid"
    if invalid.denied:
        return "not_vulnerable", "high", "the invalid credential was rejected"
    if invalid.success:
        return "inconclusive", "low", "the invalid credential got a success status but not the protected content"
    return "inconclusive", "low", "the invalid-credential response is ambiguous"


def _csrf_eval(contract, context, observations, requests) -> Evaluation:
    probe = _obs(observations, "no_token")
    if probe is None or probe.error or probe.status is None:
        return "inconclusive", "low", "the tokenless state-change request did not complete"
    body = probe.body.casefold()
    # Some frameworks refuse with a 200 status and an error page. A token name
    # alone is not enough, because a success page can carry a token for the
    # next form; the page must also carry a refusal word.
    if any(name in body for name in ("csrf", "anti-forgery", "xsrf")) and any(
        word in body for word in ("invalid", "missing", "failed", "required", "expired", "forbidden", "denied")
    ):
        return "not_vulnerable", "high", "the state-changing request was refused without a valid anti-CSRF token"
    if probe.success:
        return "vulnerable", "high", "the state-changing request succeeded without an anti-CSRF token"
    if probe.denied:
        return "not_vulnerable", "high", "the tokenless state-changing request was denied"
    return "inconclusive", "low", "the tokenless response is ambiguous"


def _mass_assignment_eval(contract, context, observations, requests) -> Evaluation:
    update = _obs(observations, "update")
    readback = _obs(observations, "readback")
    if update is None or update.error or update.status is None:
        return "inconclusive", "low", "the field-injection update did not complete"
    if update.denied or update.status in {400, 409, 422}:
        return "not_vulnerable", "high", "the update carrying a non-editable field was rejected"
    if not update.success:
        return "inconclusive", "low", "the update failed without a clear rejection of the non-editable field"
    if readback is not None and "prometheus-probe" in readback.body:
        return "vulnerable", "high", "the non-editable field was persisted and read back"
    if "prometheus-probe" in update.body:
        return "vulnerable", "medium", "the response reflects the non-editable field value"
    return "inconclusive", "low", "the update succeeded but persistence could not be confirmed"


def _sequence_eval(contract, context, observations, requests) -> Evaluation:
    skip = _obs(observations, "skip_final")
    if skip is None or skip.error or skip.status is None:
        return "inconclusive", "low", "the out-of-order workflow step did not complete"
    if skip.success:
        return "vulnerable", "medium", "the final workflow step completed without its prerequisite steps"
    if skip.denied or skip.status in {400, 409, 422}:
        return "not_vulnerable", "high", "the final step was refused when the earlier steps were skipped"
    return "inconclusive", "low", "the out-of-order workflow response is ambiguous"


# --------------------------------------------------------------------------- #
# Headers, redirects, caching, CORS, framing
# --------------------------------------------------------------------------- #


def _redirect_eval(contract, context, observations, requests) -> Evaluation:
    probe = _obs(observations, "probe") or _first(observations)
    if probe is None or probe.error or probe.status is None:
        return "inconclusive", "low", "the redirect probe did not complete"
    location = probe.header("location")
    destination = _request_value(requests[0], context.parameter) if requests else ""
    target_host = urlsplit(destination).hostname or ""
    if location:
        location_host = urlsplit(location).hostname or ""
        if target_host and (location_host == target_host or target_host in location):
            return "vulnerable", "high", "the Location header points at the supplied external destination"
        # A protocol-relative value such as //evil.example.com is external even
        # though it starts with a slash.
        if location.startswith("//"):
            return "not_vulnerable", "medium", "the redirect target is not the supplied external host"
        if location.startswith("/") or not location_host:
            return "not_vulnerable", "high", "the redirect was rewritten to a relative in-scope path"
        return "not_vulnerable", "medium", "the redirect target is not the supplied external host"
    if destination and destination in probe.body:
        return "vulnerable", "medium", "the external destination is reflected into a client-side redirect surface"
    return "not_vulnerable", "medium", "no external redirect was observed"


def _cors_eval(contract, context, observations, requests) -> Evaluation:
    if not any(item.ok for item in observations):
        return "inconclusive", "low", "the CORS observations did not complete"
    if len(observations) != len(requests):
        return (
            "inconclusive",
            "low",
            "the CORS origin pair is incomplete; a missing observation cannot clear or confirm",
        )
    for observation, request in zip(observations, requests, strict=True):
        origin = next((value for name, value in request.headers if name.casefold() == "origin"), "")
        allow_origin = observation.header("access-control-allow-origin")
        allow_credentials = observation.header("access-control-allow-credentials").casefold()
        if origin and allow_origin in {origin, "*"}:
            if allow_origin == origin and allow_credentials == "true":
                return "vulnerable", "high", "an arbitrary origin is reflected with credentials allowed"
            if allow_origin == "*" and allow_credentials == "true":
                return "vulnerable", "high", "a wildcard origin is combined with credentials"
    if any(item.header("access-control-allow-origin") for item in observations):
        return "not_vulnerable", "high", "CORS origins are restricted or credentials are not allowed"
    return "not_vulnerable", "medium", "no permissive CORS headers were returned"


def _frame_eval(contract, context, observations, requests) -> Evaluation:
    probe = _first(observations)
    if probe is None or probe.error or probe.status is None:
        return "inconclusive", "low", "the framing observation did not complete"
    if not probe.success:
        return "inconclusive", "low", "the framing observation was not a successful page response"
    xfo = probe.header("x-frame-options").casefold()
    csp = probe.header("content-security-policy").casefold()
    if xfo in {"deny", "sameorigin"} or "frame-ancestors" in csp:
        return "not_vulnerable", "high", "framing protection is present"
    return "vulnerable", "medium", "no X-Frame-Options or CSP frame-ancestors directive was observed"


def _cache_hit(observation: Observation) -> bool:
    """A cache indicator that shows this response came from a stored entry."""
    x_cache = observation.header("x-cache").casefold()
    age = observation.header("age").strip()
    return "hit" in x_cache or (age.isdigit() and int(age) > 0)


def _cache_key_eval(contract, context, observations, requests) -> Evaluation:
    baseline = _obs(observations, "baseline")
    variant = _obs(observations, "variant")
    direct = _obs(observations, "variant_direct")
    if baseline is None or variant is None or direct is None or not baseline.ok or not variant.ok or not direct.ok:
        return "inconclusive", "low", "the cache comparison did not complete"
    if not (variant.header("x-cache") or variant.header("age")):
        return "inconclusive", "low", "no cache indicator was present, so cache-key behaviour is unproven"
    if not _cache_hit(variant):
        return "inconclusive", "low", "the changed request was not served from the cache"
    # A cache reusing the baseline entry is only deceptive if the changed
    # component would have changed the response. The bypass fetch shows that:
    # when it equals the baseline, the application ignores the component and
    # reuse is the correct behaviour, not an omitted cache key.
    if _same_body(direct, baseline):
        return (
            "not_vulnerable",
            "high",
            "the changed component does not affect the response, so the reused cache entry is correct",
        )
    if _same_body(baseline, variant):
        return (
            "vulnerable",
            "medium",
            "the cache served the baseline response for a component that changes the bypass response; the "
            "component is not part of the cache key",
        )
    return "not_vulnerable", "high", "the cache kept a separate entry for the changed component"


def _cache_poison_eval(contract, context, observations, requests) -> Evaluation:
    clean = _obs(observations, "clean")
    if clean is None or clean.error:
        return "inconclusive", "low", "the clean cache follow-up did not complete"
    marker = context.fixture_marker
    poison = _obs(observations, "poison")
    token = re.search(r"prometheus-[0-9a-f]+", poison.body) if poison is not None else None
    if (marker and marker in clean.body) or (token and token.group(0) in clean.body):
        return "vulnerable", "high", "the unkeyed marker was served to a clean follow-up request"
    cache_indicator = (clean.header("x-cache") + clean.header("age")).casefold()
    if not cache_indicator:
        return "inconclusive", "low", "the clean response carried no cache indicator, so absence is unproven"
    return "not_vulnerable", "medium", "the unkeyed marker did not appear in the cached response"


def _host_header_eval(contract, context, observations, requests) -> Evaluation:
    if not any(item.ok for item in observations):
        return "inconclusive", "low", "the host-header observations did not complete"
    for observation in observations:
        if observation.error:
            continue
        host_match = re.search(
            r"https?://prometheus-[0-9a-f]+\.example\.com",
            observation.body,
            re.I,
        )
        if host_match:
            return "vulnerable", "high", "the attacker-supplied host appears in an absolute security URL"
    return "not_vulnerable", "medium", "the supplied host did not appear in an absolute security URL"


def _header_split_eval(contract, context, observations, requests) -> Evaluation:
    probe = _obs(observations, "probe")
    if probe is None or probe.error:
        return "inconclusive", "low", "the header-injection probe did not complete"
    for name in probe.headers:
        if name.startswith("x-probe-"):
            return "vulnerable", "high", "an injected response header line was observed"
    if re.search(r"x-probe-[0-9a-f]+:", probe.body, re.I):
        return "vulnerable", "medium", "the injected header appears inside the response body"
    return "not_vulnerable", "high", "no injected header line was observed"


# --------------------------------------------------------------------------- #
# Files, uploads, callbacks, race, smuggling, amplification
# --------------------------------------------------------------------------- #


def _inclusion_eval(contract, context, observations, requests) -> Evaluation:
    marker = context.fixture_marker
    # A path-like probe value that appears verbatim in the body means the input
    # was reflected, not resolved to a file. The marker is part of that value.
    reflected_values = {
        value
        for request in requests
        if request.label != "baseline"
        for value in (_request_value(request, context.parameter),)
        if value and ("/" in value or "\\" in value)
    }
    if not any(item.ok for item in observations):
        return "inconclusive", "low", "the traversal observations did not complete"
    for observation in observations:
        if observation.error:
            continue
        if marker and marker in observation.body:
            if any(value in observation.body for value in reflected_values):
                return (
                    "inconclusive",
                    "low",
                    "the traversal value was reflected in the response; the marker does not prove file inclusion",
                )
            return "vulnerable", "high", "the traversal marker resolved to the fixture content"
    probe = _obs(observations, "probe")
    if probe is None or probe.status is None:
        return "inconclusive", "low", "the traversal probe did not complete"
    if probe.status in {400, 401, 403, 404}:
        return "not_vulnerable", "high", "the traversal attempt was rejected"
    return "not_vulnerable", "medium", "no file outside the intended set was returned"


def _upload_eval(contract, context, observations, requests) -> Evaluation:
    probe = _first(observations)
    if probe is None or probe.error or probe.status is None:
        return "inconclusive", "low", "the upload probe did not complete"
    marker = context.fixture_marker
    if probe.success and marker and marker in probe.body:
        return "vulnerable", "high", "the uploaded fixture content was accepted and returned"
    if probe.success:
        return "inconclusive", "low", "the upload was accepted but retrieval was not confirmed"
    return "not_vulnerable", "high", "the disallowed upload was rejected"


def _callback_eval(contract, context, observations, requests) -> Evaluation:
    if any(item.callback_hits for item in observations):
        return "vulnerable", "high", "the operator callback received a request from the target"
    if any(item.error for item in observations):
        return "inconclusive", "low", "the callback probe did not complete"
    if any(item.status is not None for item in observations):
        return "not_vulnerable", "medium", "no callback request arrived during the observation window"
    return "inconclusive", "low", "the callback probe produced no usable observation"


def _race_eval(contract, context, observations, requests) -> Evaluation:
    if len(observations) < 2:
        return "inconclusive", "low", "the race pair did not produce two observations"
    successes = [item for item in observations if item.success]
    refused = [item for item in observations if item.denied or item.status in {400, 409, 422}]
    if len(successes) == 2:
        return "vulnerable", "high", "both concurrent requests satisfied the one-time rule"
    if refused:
        return "not_vulnerable", "high", "one concurrent request was refused"
    return "inconclusive", "low", "the concurrent responses are ambiguous"


def _smuggling_eval(contract, context, observations, requests) -> Evaluation:
    probe = _first(observations)
    if probe is None or probe.error:
        return "inconclusive", "low", "the framing probe did not complete"
    if (
        any(name.startswith("x-probe-smuggled") for name in probe.headers)
        or "x-probe-smuggled" in probe.body.casefold()
    ):
        return "vulnerable", "high", "a smuggled request line was processed by the back end"
    if probe.status in {400, 501}:
        return "not_vulnerable", "medium", "the front end rejected the mismatched framing"
    return "inconclusive", "low", "framing disagreement could not be established with this probe"


def _amplification_eval(contract, context, observations, requests) -> Evaluation:
    baseline = _obs(observations, "baseline")
    probe = _obs(observations, "probe")
    if baseline is None or probe is None or probe.error:
        return "inconclusive", "low", "the amplification comparison did not complete"
    baseline_size = max(1, len(baseline.body))
    ratio = len(probe.body) / baseline_size
    if len(probe.body) > 100_000 and ratio > 10:
        return "vulnerable", "medium", "a small input produced a disproportionately large response"
    if probe.elapsed_ms > max(3_000, baseline.elapsed_ms * 5):
        return "vulnerable", "low", "a small input produced disproportionate processing time"
    return "not_vulnerable", "medium", "response size and time stayed proportional"


# --------------------------------------------------------------------------- #
# API inventory, GraphQL, WebSocket, JWT, session
# --------------------------------------------------------------------------- #


def _api_inventory_eval(contract, context, observations, requests) -> Evaluation:
    soft_404 = _obs(observations, "soft_404")
    if soft_404 is None or not soft_404.ok:
        return "inconclusive", "low", "the soft-404 baseline did not complete"
    routes = [item for item in observations if item.label != "soft_404"]
    if not routes:
        return "inconclusive", "low", "no undocumented route was supplied"
    for observation in routes:
        if observation.error:
            continue
        if observation.success and observation.body.strip() and not _same_body(observation, soft_404):
            return (
                "vulnerable",
                "medium",
                "an undocumented route returned content that differs from the soft-404 baseline; confirm it is "
                "not intended public",
            )
    if all(item.status in {401, 403, 404} for item in routes):
        return "not_vulnerable", "high", "every undocumented route was denied or absent"
    return "inconclusive", "low", "no undocumented route was confirmed reachable"


_CREDENTIAL_FIELD = re.compile(
    r'"(?:password|passwordHash|passwd|apiKey|api_key|secret|clientSecret|ssn|creditCard|mfaSecret)"\s*:\s*"[^"]+"'
)


def _graphql_eval(contract, context, observations, requests) -> Evaluation:
    introspection = _obs(observations, "introspection")
    sensitive = _obs(observations, "sensitive")
    if sensitive is not None and sensitive.success:
        # The planned query is `viewer`: the caller's own identity. Returning the
        # caller's own email or role is normal, so it is only a finding when the
        # operator declared the field sensitive or when a credential-class field
        # is present.
        declared = context.expected_field
        if declared:
            pattern = re.compile(rf'"{re.escape(declared)}"\s*:\s*"[^"]+"')
            if pattern.search(sensitive.body):
                return "vulnerable", "high", f"the operator-declared sensitive field {declared!r} was returned"
        if _CREDENTIAL_FIELD.search(sensitive.body):
            return "vulnerable", "high", "a credential-class field was returned to the test identity"
    if introspection is not None and introspection.success and "__schema" in introspection.body:
        return "vulnerable", "medium", "introspection exposes the schema to the caller"
    if observations and all(item.denied or (item.status or 0) == 400 for item in observations):
        return "not_vulnerable", "high", "introspection and sensitive queries were refused"
    return "inconclusive", "low", "the GraphQL responses are ambiguous"


def _websocket_eval(contract, context, observations, requests) -> Evaluation:
    probe = _first(observations)
    if probe is None or probe.error or probe.status is None:
        return "inconclusive", "low", "the WebSocket handshake did not complete"
    if probe.status == 101:
        return "vulnerable", "high", "the WebSocket handshake accepted an untrusted origin"
    if probe.denied:
        return "not_vulnerable", "high", "the WebSocket handshake was refused"
    return "inconclusive", "low", "the handshake response is ambiguous"


# --------------------------------------------------------------------------- #
# Local-only checks: source, exposure, errors, headers, crypto, DNS
# --------------------------------------------------------------------------- #


def _source_trace_eval(contract, context, observations, requests) -> Evaluation:
    source = context.source_text or ""
    if not source.strip():
        return "inconclusive", "low", "no source text was supplied"
    parameter = context.parameter or ""
    sink_patterns = {
        "dom-clobbering": r"(?:window|document)\s*\[[^\]]+\]|getElementById|querySelector",
        "prototype-pollution": r"Object\.assign|_\.merge|\$\.extend|deepmerge|merge\(",
        "unsafe-api-consumption": r"(?:fetch|axios\.(?:get|post)|request)\s*\(",
        "client-side-redirect": r"location(?:\.href)?\s*=|location\.(?:assign|replace)|window\.open",
        "deserialization": r"(?:pickle|yaml\.load|ObjectMapper|readObject|deserialize)\s*\(",
    }
    sink = re.search(sink_patterns.get(contract.skill_id, r"."), source, re.I)
    if sink is None:
        return "not_vulnerable", "medium", "the supplied source contains no sink for this class"
    nearby = source[max(0, sink.start() - 400) : sink.end() + 400]
    sanitizer = re.search(
        r"encodeURIComponent|sanitize|escapeHtml|DOMPurify|allowlist|isSafe|validate",
        nearby,
        re.I,
    )
    if sanitizer:
        return "not_vulnerable", "medium", "the sink is guarded by an allowlist or encoder nearby"
    # The parameter must reach the sink. A parameter name that appears elsewhere
    # in the file (a query-string parser, a log line, a single-letter variable)
    # is not a tainted path. Require an identifier match in the statements
    # around the sink, not merely somewhere in the excerpt.
    if parameter:
        sink_line = source.count("\n", 0, sink.start())
        lines = source.splitlines()
        local = "\n".join(lines[max(0, sink_line - 1) : sink_line + 2])
        if re.search(rf"(?<![A-Za-z0-9_$]){re.escape(parameter)}(?![A-Za-z0-9_$])", local):
            return "vulnerable", "medium", "a request-controlled value reaches the sink without a guard"
    return "inconclusive", "low", "a sink exists but the tainted input path is not visible in the excerpt"


def _type_confusion_eval(contract, context, observations, requests) -> Evaluation:
    probe = _first(observations)
    if probe is None or probe.error or probe.status is None:
        return "inconclusive", "low", "the type-confusion probe did not complete"
    if probe.status >= 500:
        return "vulnerable", "low", "an unexpected type caused an unhandled server error"
    if probe.success:
        return "inconclusive", "low", "the wrong-type value was accepted, but object behaviour was not observed"
    return "not_vulnerable", "medium", "the wrong-type value was rejected"


def _error_eval(contract, context, observations, requests) -> Evaluation:
    probe = _first(observations)
    if probe is None or probe.error or probe.status is None:
        return "inconclusive", "low", "the malformed-input probe did not complete"
    error_status = probe.status >= 400
    for match in _STACK_PATTERNS.finditer(probe.body):
        token = match.group(0)
        # A normal page often links to paths such as /app/main.js. That is not
        # error disclosure unless the response is an error or names an
        # exception, trace or framework diagnostic.
        if not error_status and _PATH_ONLY_PATTERN.fullmatch(token) and not _ERROR_CONTEXT_PATTERN.search(probe.body):
            continue
        return "vulnerable", "high", f"the error response disclosed internals: {token[:60]!r}"
    if not error_status:
        return "not_vulnerable", "medium", "the malformed input did not produce an error response"
    return "not_vulnerable", "medium", "the error response disclosed no internal implementation detail"


def _header_security_eval(contract, context, observations, requests) -> Evaluation:
    probe = _first(observations)
    if probe is None or probe.error or probe.status is None:
        return "inconclusive", "low", "the header observation did not complete"
    if not probe.success:
        return "inconclusive", "low", "the header observation was not a successful response"
    missing = []
    if context.target_url.startswith("https://") and not probe.header("strict-transport-security"):
        missing.append("HSTS")
    if not probe.header("x-content-type-options"):
        missing.append("X-Content-Type-Options")
    if not probe.header("x-frame-options") and "frame-ancestors" not in probe.header("content-security-policy"):
        missing.append("frame protection")
    if missing:
        return "vulnerable", "medium", "required security headers are missing: " + ", ".join(missing)
    return "not_vulnerable", "high", "the expected security headers are present"


def _exposure_eval(contract, context, observations, requests) -> Evaluation:
    usable = [
        observation for observation in observations if observation.error is None and observation.status is not None
    ]
    if not usable:
        return "inconclusive", "low", "no completed response was available for exposure analysis"
    for observation in usable:
        for pattern in _SECRET_PATTERNS:
            match = pattern.search(observation.body)
            if match:
                return "vulnerable", "high", "a concrete secret or credential pattern was observed"
    return "not_vulnerable", "medium", "no secret or credential pattern was observed"


def _crypto_eval(contract, context, observations, requests) -> Evaluation:
    probe = _first(observations)
    source = context.source_text or ""
    weak = re.search(r"\b(?:md5|sha1|des|rc4)\b", source, re.I)
    if weak:
        return "vulnerable", "high", f"the source uses a weak primitive: {weak.group(0)}"
    random_use = re.search(r"\brandom\.random\b", source, re.I)
    if random_use:
        # A non-cryptographic PRNG is only a finding when it feeds a security
        # value. Jitter, sampling and animation offsets are not weak crypto.
        window = source[max(0, random_use.start() - 200) : random_use.end() + 200]
        if re.search(
            r"token|secret|password|passwd|salt|nonce|session|api[-_]?key|otp|reset|csrf|signature",
            window,
            re.I,
        ):
            return "vulnerable", "high", "the source uses a non-cryptographic random source for a security value"
    if source.strip():
        return "not_vulnerable", "medium", "no weak primitive was observed in the supplied source"
    if probe is not None and probe.success:
        if context.target_url.startswith("https://") and not probe.header("strict-transport-security"):
            return "vulnerable", "medium", "the HTTPS deployment does not send HSTS"
        return "not_vulnerable", "medium", "no weak primitive was observed in the reachable deployment"
    return "inconclusive", "low", "no source or successful TLS observation was available"


def _dns_claim_eval(contract, context, observations, requests) -> Evaluation:
    probe = _first(observations)
    if probe is None or probe.error or probe.status is None:
        return "inconclusive", "low", "the hostname did not return a usable response"
    body = probe.body.casefold()
    for fingerprint in _UNCLAIMED_FINGERPRINTS:
        if fingerprint in body:
            return "vulnerable", "high", "the hostname serves an unclaimed third-party fingerprint"
    if probe.status == 404:
        return "inconclusive", "low", "the hostname returned 404 without a recognised takeover fingerprint"
    if not probe.success:
        return "inconclusive", "low", "the hostname returned an error that is not a takeover fingerprint"
    return "not_vulnerable", "medium", "the hostname serves live owned content"


def _audit_eval(contract, context, observations, requests) -> Evaluation:
    events = context.extra.get("audit_events", "").strip()
    if not events:
        return "inconclusive", "low", "no operator audit export was supplied"
    from prometheus.verification.planner import audit_marker

    marker = audit_marker(context)
    if marker.casefold() in events.casefold():
        return "not_vulnerable", "high", "the verification event is present in the audit export"
    return "vulnerable", "medium", "the verification event is absent from the audit export"


_EVALUATORS = {
    "reflection": _reflection_eval,
    "template_eval": _template_eval,
    "syntax_diff": _syntax_eval,
    "command": _command_eval,
    "authz_pair": _authz_pair_eval,
    "auth_reject": _auth_reject_eval,
    "csrf": _csrf_eval,
    "mass_assignment": _mass_assignment_eval,
    "state_sequence": _sequence_eval,
    "redirect": _redirect_eval,
    "cors": _cors_eval,
    "frame": _frame_eval,
    "cache_key": _cache_key_eval,
    "cache_poison": _cache_poison_eval,
    "host_header": _host_header_eval,
    "header_split": _header_split_eval,
    "inclusion": _inclusion_eval,
    "upload": _upload_eval,
    "callback": _callback_eval,
    "race": _race_eval,
    "smuggling": _smuggling_eval,
    "amplification": _amplification_eval,
    "api_inventory": _api_inventory_eval,
    "graphql": _graphql_eval,
    "websocket": _websocket_eval,
    "jwt": _auth_reject_eval,
    "session": _auth_reject_eval,
    "source_trace": _source_trace_eval,
    "source_sink": _source_trace_eval,
    "type_confusion": _type_confusion_eval,
    "error_disclosure": _error_eval,
    "header_security": _header_security_eval,
    "exposure": _exposure_eval,
    "crypto": _crypto_eval,
    "dns_claim": _dns_claim_eval,
    "audit_events": _audit_eval,
}
