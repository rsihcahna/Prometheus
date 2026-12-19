# SPDX-License-Identifier: AGPL-3.0-only
"""Per-skill request planners. Each planner emits only bounded, in-scope requests."""

from __future__ import annotations

import base64
import hashlib
import json
from urllib.parse import urlencode, urlsplit, urlunsplit

from prometheus.verification.callback import probe_url
from prometheus.verification.contracts import SkillContract
from prometheus.verification.models import ProbeContext, ProbeRequest

_MAX_PARAM_VALUE = 1_200


def _token(context: ProbeContext, label: str) -> str:
    seed = f"{context.skill_id}:{label}:{context.target_url}".encode()
    return hashlib.sha256(seed).hexdigest()[:12]


def _marker(context: ProbeContext, label: str = "marker") -> str:
    return context.fixture_marker or f"SAFE_{_token(context, label).upper()}"


def _callback_base(context: ProbeContext) -> str:
    if context.callback is None:
        raise ValueError("this probe requires an operator callback")
    return context.callback.base_url.rstrip("/")


def _with_param(url: str, parameter: str | None, value: str) -> str:
    parts = urlsplit(url)
    if parameter is None:
        return url
    query = [
        (key, item)
        for key, item in (pair.split("=", 1) if "=" in pair else (pair, "") for pair in parts.query.split("&") if pair)
    ]
    query = [(key, item) for key, item in query if key != parameter]
    query.append((parameter, value[:_MAX_PARAM_VALUE]))
    return urlunsplit(parts._replace(query=urlencode(query)))


def _request(
    context: ProbeContext,
    label: str,
    *,
    value: str | None = None,
    method: str | None = None,
    headers: tuple[tuple[str, str], ...] = (),
    body: bytes | None = None,
    content_type: str | None = None,
    identity: str | None = None,
    url: str | None = None,
) -> ProbeRequest:
    selected_method = (method or context.method).upper()
    target = url or context.target_url
    if value is not None and selected_method in {"GET", "HEAD"}:
        target = _with_param(target, context.parameter, value)
    elif value is not None and body is None and context.parameter is not None:
        body = urlencode({context.parameter: value}).encode("ascii")
        content_type = content_type or "application/x-www-form-urlencoded"
    return ProbeRequest(
        label=label,
        method=selected_method,
        url=target,
        headers=headers,
        body=body,
        content_type=content_type,
        identity=identity,
    )


def _form(fields: dict[str, str]) -> bytes:
    return urlencode(fields).encode("ascii")


def _json(payload: dict[str, object]) -> bytes:
    return json.dumps(payload, separators=(",", ":")).encode("utf-8")


def _reflection(context: ProbeContext, contract: SkillContract) -> tuple[ProbeRequest, ...]:
    """Text marker plus a harmless markup marker; never a script payload by default.

    The markup marker is an unknown custom element. It cannot execute, and it
    makes encoding observable: a raw reflection means the response does not
    escape angle brackets, an encoded reflection means it does.
    """
    token = _token(context, "xss")
    if context.extra.get("active_xss") == "1":
        if context.callback is not None:
            payload = f'"><img src=x onerror=fetch("{probe_url(context.callback)}")>'
        else:
            payload = '"><img src=x onerror=alert(1)>'
        return (_request(context, "probe", value=payload),)
    marker = f"INERT_MARKER_{token.upper()}"
    return (
        _request(context, "probe", value=marker),
        _request(context, "markup", value=f"<prometheus-inert>{marker}</prometheus-inert>"),
    )


def _template_eval(context: ProbeContext, contract: SkillContract) -> tuple[ProbeRequest, ...]:
    token = _token(context, "ssti").upper()
    return (
        _request(context, "baseline", value=context.baseline_value),
        _request(context, "probe", value="{{7*7}}SAFE_TEMPLATE_" + token),
    )


_SYNTAX_PROBES = {
    # Baseline, control, syntax probe, then a true/false condition pair for
    # non-destructive boolean-blind comparison.
    "sql-injection": (
        "SAFE_SQLI_A",
        "SAFE_SQLI_A_control",
        "SAFE_SQLI_A'",
        "SAFE_SQLI_A' AND '1'='1",
        "SAFE_SQLI_A' AND '1'='2",
    ),
    "nosql-injection": ("SAFE_NOSQL_A", "SAFE_NOSQL_B", "SAFE_NOSQL_A[$ne]"),
    "ldap-injection": ("SAFE_LDAP_A", "SAFE_LDAP_B", "SAFE_LDAP_A*"),
    "xpath-injection": ("SAFE_XPATH_A", "SAFE_XPATH_B", "SAFE_XPATH_A' or '1'='1"),
}


def _syntax_diff(context: ProbeContext, contract: SkillContract) -> tuple[ProbeRequest, ...]:
    values = _SYNTAX_PROBES[contract.skill_id]
    if contract.skill_id == "sql-injection":
        baseline, control, probe, true_value, false_value = values
        return (
            _request(context, "baseline", value=baseline),
            _request(context, "control", value=control),
            _request(context, "probe", value=probe),
            _request(context, "true", value=true_value),
            _request(context, "false", value=false_value),
        )
    baseline, control, probe = values
    return (
        _request(context, "baseline", value=baseline),
        _request(context, "control", value=control),
        _request(context, "probe", value=probe),
    )


def _command(context: ProbeContext, contract: SkillContract) -> tuple[ProbeRequest, ...]:
    token = _token(context, "cmd").upper()
    probe = context.probe_value or f";printf SAFE_CMD_{token}"
    return (
        _request(context, "baseline", value=context.baseline_value),
        _request(context, "probe", value=probe),
    )


def _identity_headers(context: ProbeContext, index: int) -> tuple[tuple[str, str], ...]:
    if index >= len(context.identities):
        return ()
    return context.identities[index].headers


def _identity_label(context: ProbeContext, index: int) -> str | None:
    if index >= len(context.identities):
        return None
    return context.identities[index].label


def _authz_pair(context: ProbeContext, contract: SkillContract) -> tuple[ProbeRequest, ...]:
    urls = context.identity_urls or (context.target_url, context.target_url)
    first_url = urls[0]
    second_url = urls[1] if len(urls) > 1 else urls[0]
    requests: list[ProbeRequest] = [
        ProbeRequest("owner_a", context.method.upper(), first_url, identity=_identity_label(context, 0)),
        ProbeRequest("owner_b", context.method.upper(), second_url, identity=_identity_label(context, 1)),
        ProbeRequest("cross_a_to_b", context.method.upper(), second_url, identity=_identity_label(context, 0)),
        ProbeRequest("cross_b_to_a", context.method.upper(), first_url, identity=_identity_label(context, 1)),
    ]
    return tuple(requests)


def _auth_reject(context: ProbeContext, contract: SkillContract) -> tuple[ProbeRequest, ...]:
    token = _token(context, "auth").upper()
    identity = _identity_headers(context, 0)
    if contract.skill_id == "mfa":
        partial = next(
            (item for item in context.identities if item.label in {"mfa-partial", "mfa_partial"}),
            None,
        )
        invalid = partial.headers if partial is not None else ()
    else:
        invalid = tuple(
            (name, f"Bearer INVALID_{token}" if name.casefold() == "authorization" else f"session=INVALID_{token}")
            for name, _value in identity
        ) or (("Authorization", f"Bearer INVALID_{token}"),)
    requests = [
        ProbeRequest(
            "valid", context.method.upper(), context.target_url, headers=identity, identity=_identity_label(context, 0)
        ),
        ProbeRequest("invalid", context.method.upper(), context.target_url, headers=invalid),
    ]
    if context.reset_url:
        requests.append(
            ProbeRequest(
                "probe",
                "POST",
                context.reset_url,
                body=_form({context.token_field or "token": f"INVALID_{token}"}),
                content_type="application/x-www-form-urlencoded",
            )
        )
    if context.callback is not None:
        requests.append(
            ProbeRequest(
                "probe",
                "GET",
                _with_param(context.target_url, context.parameter, context.callback.base_url + "/" + token),
            )
        )
    return tuple(requests)


def _redirect(context: ProbeContext, contract: SkillContract) -> tuple[ProbeRequest, ...]:
    destination = (
        _callback_base(context) + "/" + _token(context, "redirect")
        if context.callback is not None
        else f"https://prometheus-{_token(context, 'redirect')}.example.com/"
    )
    return (_request(context, "probe", value=destination),)


def _cors(context: ProbeContext, contract: SkillContract) -> tuple[ProbeRequest, ...]:
    token = _token(context, "cors")
    return (
        _request(context, "origin_a", headers=(("Origin", f"https://a-{token}.example.com"),)),
        _request(context, "origin_b", headers=(("Origin", f"https://b-{token}.example.com"),)),
    )


def _frame(context: ProbeContext, contract: SkillContract) -> tuple[ProbeRequest, ...]:
    return (_request(context, "frame", method="GET"),)


def _cache_key(context: ProbeContext, contract: SkillContract) -> tuple[ProbeRequest, ...]:
    token = _token(context, "cache")
    variant = _with_param(context.target_url, "cache_probe", token)
    # Do not send Cache-Control: no-cache on the variant. That header asks the
    # cache to revalidate, so the response could never show a reused entry.
    # The bypass fetch answers the prior question: does this component change
    # the response at all? A reused entry only proves a bad key if it does.
    return (
        _request(context, "baseline"),
        ProbeRequest("variant", "GET", variant),
        ProbeRequest("variant_direct", "GET", variant, headers=(("Cache-Control", "no-cache"),)),
    )


def _cache_poison(context: ProbeContext, contract: SkillContract) -> tuple[ProbeRequest, ...]:
    token = _token(context, "poison")
    return (
        ProbeRequest(
            "poison", "GET", context.target_url, headers=(("X-Forwarded-Host", f"prometheus-{token}.example.com"),)
        ),
        ProbeRequest("clean", "GET", context.target_url),
    )


def _host_header(context: ProbeContext, contract: SkillContract) -> tuple[ProbeRequest, ...]:
    token = _token(context, "host")
    host = f"prometheus-{token}.example.com"
    return (
        ProbeRequest("host", "GET", context.target_url, headers=(("Host", host),)),
        ProbeRequest("forwarded", "GET", context.target_url, headers=(("X-Forwarded-Host", host),)),
    )


def _header_split(context: ProbeContext, contract: SkillContract) -> tuple[ProbeRequest, ...]:
    token = _token(context, "split")
    value = f"SAFE_A\r\nX-Probe-{token}: 1"
    return (
        _request(context, "baseline", value=context.baseline_value),
        _request(context, "probe", value=value),
    )


def _inclusion(context: ProbeContext, contract: SkillContract) -> tuple[ProbeRequest, ...]:
    marker = _marker(context, "include")
    return (
        _request(context, "baseline", value="SAFE_INCLUDE_A"),
        _request(context, "probe", value=f"../../{marker}"),
        _request(context, "absolute", value=f"/etc/{marker}"),
    )


def _upload(context: ProbeContext, contract: SkillContract) -> tuple[ProbeRequest, ...]:
    token = _token(context, "upload")
    marker = _marker(context, "upload")
    boundary = f"----prometheus{token}"
    body = (
        f"--{boundary}\r\n"
        f'Content-Disposition: form-data; name="file"; filename="safe_{token}.txt"\r\n'
        "Content-Type: text/plain\r\n\r\n"
        f"{marker}\r\n"
        f"--{boundary}--\r\n"
    ).encode()
    return (
        ProbeRequest(
            "upload",
            "POST",
            context.target_url,
            body=body,
            content_type=f"multipart/form-data; boundary={boundary}",
            identity=_identity_label(context, 0),
        ),
    )


def _type_confusion(context: ProbeContext, contract: SkillContract) -> tuple[ProbeRequest, ...]:
    identity = _identity_label(context, 0)
    return (
        ProbeRequest(
            "baseline",
            "POST",
            context.target_url,
            body=_json({"safe": "prometheus-baseline"}),
            content_type="application/json",
            identity=identity,
        ),
        ProbeRequest(
            "probe",
            "POST",
            context.target_url,
            body=_json({"safe": ["prometheus", "probe"]}),
            content_type="application/json",
            identity=identity,
        ),
    )


def _callback(context: ProbeContext, contract: SkillContract) -> tuple[ProbeRequest, ...]:
    if context.callback is None:
        raise ValueError("this probe requires an operator callback")
    destination = probe_url(context.callback)
    if context.skill_id == "xxe":
        body = (
            '<?xml version="1.0" encoding="UTF-8"?>'
            f'<!DOCTYPE safe [<!ENTITY probe SYSTEM "{destination}">]>'
            "<safe>&probe;</safe>"
        ).encode()
        return (ProbeRequest("probe", "POST", context.target_url, body=body, content_type="application/xml"),)
    return (_request(context, "probe", value=destination),)


def _race(context: ProbeContext, contract: SkillContract) -> tuple[ProbeRequest, ...]:
    identity = _identity_label(context, 0)
    return (
        ProbeRequest("race_a", "POST", context.target_url, identity=identity),
        ProbeRequest("race_b", "POST", context.target_url, identity=identity),
    )


def _smuggling(context: ProbeContext, contract: SkillContract) -> tuple[ProbeRequest, ...]:
    token = _token(context, "smuggle")
    body = (
        f"0\r\n\r\nGET /{token} HTTP/1.1\r\nHost: {urlsplit(context.target_url).hostname}\r\n"
        f"X-Probe-Smuggled: {token}\r\n\r\n"
    ).encode("ascii")
    return (
        ProbeRequest(
            "probe",
            "POST",
            context.target_url,
            body=body,
            content_type="text/plain",
            identity=_identity_label(context, 0),
        ),
    )


def _amplification(context: ProbeContext, contract: SkillContract) -> tuple[ProbeRequest, ...]:
    token = _token(context, "amp").upper()
    return (
        _request(context, "baseline", value="SAFE_AMP_A"),
        _request(context, "probe", value=f"SAFE_AMP_{token}"),
    )


def _api_inventory(context: ProbeContext, contract: SkillContract) -> tuple[ProbeRequest, ...]:
    undocumented = tuple(route for route in context.observed_routes if route not in context.documented_routes)[:5]
    parts = urlsplit(context.target_url)
    # A random path gives the soft-404 baseline. Many servers return a 200
    # shell for every unknown path, so a 200 alone does not show a route.
    soft_404 = urlunsplit((parts.scheme, parts.netloc, f"/prometheus-{_token(context, 'inventory')}-not-found", "", ""))
    requests = [ProbeRequest("soft_404", "GET", soft_404)]
    requests.extend(ProbeRequest(f"route_{index}", "GET", route) for index, route in enumerate(undocumented))
    return tuple(requests)


def _graphql(context: ProbeContext, contract: SkillContract) -> tuple[ProbeRequest, ...]:
    introspection: dict[str, object] = {
        "query": "{ __schema { types { name } } }",
    }
    sensitive: dict[str, object] = {
        "query": "{ viewer { email role } }",
    }
    return (
        ProbeRequest(
            "introspection",
            "POST",
            context.target_url,
            body=_json(introspection),
            content_type="application/json",
            identity=_identity_label(context, 0),
        ),
        ProbeRequest(
            "sensitive",
            "POST",
            context.target_url,
            body=_json(sensitive),
            content_type="application/json",
            identity=_identity_label(context, 0),
        ),
    )


def _mass_assignment(context: ProbeContext, contract: SkillContract) -> tuple[ProbeRequest, ...]:
    field = context.expected_field or "role"
    identity = _identity_label(context, 0)
    update = ProbeRequest(
        "update",
        "PATCH",
        context.target_url,
        body=_json({field: "prometheus-probe", "safe": "unchanged"}),
        content_type="application/json",
        identity=identity,
    )
    readback = ProbeRequest("readback", "GET", context.target_url, identity=identity)
    return (update, readback)


def _state_sequence(context: ProbeContext, contract: SkillContract) -> tuple[ProbeRequest, ...]:
    steps = tuple(step.strip() for step in context.extra.get("state_steps", "").split(",") if step.strip())
    if not steps:
        steps = (context.target_url,)
    identity = _identity_label(context, 0)
    # Send the final step alone. Success means the earlier prerequisites were
    # not enforced; refusal means the workflow still guards its terminal step.
    return (ProbeRequest("skip_final", "POST", steps[-1], identity=identity),)


def _csrf(context: ProbeContext, contract: SkillContract) -> tuple[ProbeRequest, ...]:
    return (ProbeRequest("no_token", "POST", context.target_url, identity=_identity_label(context, 0)),)


def _session(context: ProbeContext, contract: SkillContract) -> tuple[ProbeRequest, ...]:
    identity = _identity_label(context, 0)
    requests = [
        ProbeRequest("valid", "GET", context.target_url, identity=identity),
    ]
    if context.logout_url:
        requests.append(ProbeRequest("logout", "GET", context.logout_url, identity=identity))
        requests.append(ProbeRequest("after_logout", "GET", context.target_url, identity=identity))
    return tuple(requests)


def _jwt(context: ProbeContext, contract: SkillContract) -> tuple[ProbeRequest, ...]:
    token = context.extra.get("jwt", "")
    if not token:
        return ()
    try:
        header, payload, _signature = token.split(".")
        import base64

        decoded = json.loads(base64.urlsafe_b64decode(payload + "=" * (-len(payload) % 4)))
        unsigned_header = (
            base64.urlsafe_b64encode(json.dumps({"alg": "none", "typ": "JWT"}).encode("utf-8"))
            .rstrip(b"=")
            .decode("ascii")
        )
        unsigned = f"{unsigned_header}.{payload}."
        _ = decoded
    except (ValueError, json.JSONDecodeError):
        unsigned = "eyJhbGciOiJub25lIiwidHlwIjoiSldUIn0.e30."
    return (
        ProbeRequest("valid", "GET", context.target_url, identity=_identity_label(context, 0)),
        ProbeRequest("unsigned", "GET", context.target_url, headers=(("Authorization", f"Bearer {unsigned}"),)),
    )


def _websocket(context: ProbeContext, contract: SkillContract) -> tuple[ProbeRequest, ...]:
    token = _token(context, "ws")
    # RFC 6455 requires a base64-encoded 16-byte nonce. A non-base64 value makes
    # a compliant server reject the handshake before it checks the origin.
    key = base64.b64encode(hashlib.sha256(token.encode("ascii")).digest()[:16]).decode("ascii")
    headers = (
        ("Connection", "Upgrade"),
        ("Upgrade", "websocket"),
        ("Sec-WebSocket-Key", key),
        ("Sec-WebSocket-Version", "13"),
        ("Origin", f"https://origin-{token}.example.com"),
    )
    return (ProbeRequest("handshake", "GET", context.target_url, headers=headers),)


def _single(context: ProbeContext, contract: SkillContract) -> tuple[ProbeRequest, ...]:
    return (_request(context, "probe"),)


def _error_probe(context: ProbeContext, contract: SkillContract) -> tuple[ProbeRequest, ...]:
    value = context.probe_value or "SAFE_ERROR_'\"<>[]{}"
    return (_request(context, "probe", value=value),)


def audit_marker(context: ProbeContext) -> str:
    """Deterministic audit marker so a later export can be matched to this probe."""

    return "SAFE_AUDIT_" + _token(context, "audit").upper()


def _audit_events(context: ProbeContext, contract: SkillContract) -> tuple[ProbeRequest, ...]:
    body = _form({"prometheus_audit": audit_marker(context)})
    return (
        ProbeRequest("probe", "POST", context.target_url, body=body, content_type="application/x-www-form-urlencoded"),
    )


_PLANNERS = {
    "reflection": _reflection,
    "template_eval": _template_eval,
    "syntax_diff": _syntax_diff,
    "command": _command,
    "authz_pair": _authz_pair,
    "auth_reject": _auth_reject,
    "redirect": _redirect,
    "cors": _cors,
    "frame": _frame,
    "cache_key": _cache_key,
    "cache_poison": _cache_poison,
    "host_header": _host_header,
    "header_split": _header_split,
    "inclusion": _inclusion,
    "upload": _upload,
    "callback": _callback,
    "race": _race,
    "smuggling": _smuggling,
    "amplification": _amplification,
    "api_inventory": _api_inventory,
    "graphql": _graphql,
    "mass_assignment": _mass_assignment,
    "state_sequence": _state_sequence,
    "csrf": _csrf,
    "session": _session,
    "jwt": _jwt,
    "websocket": _websocket,
    "source_trace": lambda context, contract: (),
    "source_sink": lambda context, contract: (),
    "type_confusion": _type_confusion,
    "error_disclosure": _error_probe,
    "header_security": _single,
    "exposure": _single,
    "crypto": _single,
    "dns_claim": _single,
    "audit_events": _audit_events,
}


def build_requests(contract: SkillContract, context: ProbeContext) -> tuple[ProbeRequest, ...]:
    planner = _PLANNERS.get(contract.kind)
    if planner is None:
        raise ValueError(f"no planner for verification kind {contract.kind!r}")
    return planner(context, contract)
