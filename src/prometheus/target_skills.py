# SPDX-License-Identifier: AGPL-3.0-only
"""Automatic skillfile selection from recorded target facts.

The selector reads only saved URL, media-type and response-body facts. It is
deterministic and advisory: a selected skillfile guides analysis and grants no
execution authority. Scope, policy, budget and evidence rules still apply.
"""

from __future__ import annotations

import re
from dataclasses import dataclass
from urllib.parse import parse_qsl, urlsplit

from prometheus.skills import SkillFile

MAX_AUTO_SKILLS = 3
MAX_CATALOG_SKILLS = 48
MAX_AUTO_CHUNKS = 2
MAX_AUTO_JOBS = MAX_AUTO_SKILLS * MAX_AUTO_CHUNKS
_SCAN_LIMIT = 2_000_000

_STATIC_SUFFIXES = (".css", ".png", ".jpg", ".jpeg", ".gif", ".svg", ".ico", ".woff", ".woff2", ".ttf", ".map")
_STATIC_MEDIA_PREFIXES = ("image/", "font/", "audio/", "video/")
_URL_PARAMETER_NAMES = frozenset(
    {"url", "uri", "callback", "destination", "image_url", "feed", "return_url", "next", "redirect"}
)
_FILESYSTEM_PARAMETER_NAMES = frozenset({"file", "path", "filename", "template", "document", "page", "include"})
_SESSION_PATH_SEGMENTS = frozenset({"login", "signin", "session", "auth", "logout", "signout", "oauth"})

# Each trigger names the recorded feature, the skillfiles it justifies and a
# short reason for the operator. A trigger selects analysis guidance only.
_TRIGGERS: tuple[tuple[str, tuple[str, ...], str], ...] = (
    ("form_observation", ("csrf",), "HTML form with input fields"),
    ("csrf_observation", ("csrf",), "form carries a CSRF token field"),
    ("file_upload_observation", ("file-upload", "xxe"), "file upload field or multipart form"),
    ("graphql_observation", ("graphql", "idor", "authorization"), "GraphQL endpoint or query"),
    ("jwt_observation", ("jwt", "session-management", "authentication"), "JWT or bearer token"),
    ("oauth_observation", ("oauth-oidc", "open-redirect"), "OAuth or OpenID parameters"),
    ("template_observation", ("ssti",), "server-side template expression"),
    ("xml_observation", ("xxe",), "XML document type or entity"),
    ("websocket_observation", ("websocket",), "WebSocket endpoint"),
    ("prototype_observation", ("prototype-pollution", "dom-clobbering"), "prototype or DOM name lookup"),
    ("postmessage_observation", ("unsafe-api-consumption",), "postMessage listener"),
    ("sensitive_content_observation", ("error-handling", "sensitive-exposure"), "stack trace or debug output"),
    ("api_doc_observation", ("api-inventory",), "OpenAPI or Swagger document"),
    ("password_field_observation", ("sql-injection", "authentication"), "password field in saved form"),
    ("sql_context", ("sql-injection",), "SQL statement or database error"),
    ("weak_crypto_observation", ("weak-cryptography",), "weak hash or random source"),
    ("cache_observation", ("cache-poisoning", "cache-deception"), "cache header handling"),
    ("host_header_observation", ("host-header",), "forwarded or host header handling"),
    ("cors_observation", ("cors",), "CORS response header"),
    ("cookie_observation", ("session-management", "authentication"), "session cookie handling"),
    ("business_observation", ("business-logic", "mass-assignment", "race-condition"), "price, quantity or role field"),
    ("smuggling_observation", ("request-smuggling",), "transfer-encoding handling"),
    ("client_redirect_observation", ("client-side-redirect", "open-redirect"), "client-side redirect"),
    ("framing_observation", ("clickjacking",), "frame markup or framing-policy text"),
    ("process_api_observation", ("command-injection",), "process execution API in saved source"),
    ("deserialization_observation", ("deserialization",), "deserialization API in saved source"),
    ("filesystem_parameter", ("file-inclusion",), "file or path input name"),
    ("response_header_observation", ("header-injection",), "response header construction in saved source"),
    ("ldap_observation", ("ldap-injection",), "directory service API or error"),
    ("logging_observation", ("logging-monitoring",), "saved audit-logging configuration"),
    ("mfa_observation", ("mfa",), "MFA route or one-time-code field"),
    ("nosql_observation", ("nosql-injection",), "document database API or error"),
    ("password_reset_observation", ("password-reset",), "password-reset route or token field"),
    ("resource_limit_observation", ("resource-consumption",), "saved resource-limit or retry metadata"),
    ("business_observation", ("sensitive-business-flow",), "business input fields"),
    ("unconfigured_domain_observation", ("subdomain-takeover",), "unconfigured-domain response text"),
    ("xpath_observation", ("xpath-injection",), "XPath API or error in saved source"),
)

# Observations that most pages or routes carry. They justify analysis, but they
# do not distinguish one vulnerability class from another, so they must not
# outrank a class-specific recorded feature.
_GENERIC_OBSERVATIONS = frozenset(
    {
        "api_endpoint",
        "html_response",
        "input_parameter",
        "session_observation",
        "static_resource",
        "technology_observation",
    }
)
_SPECIFIC_TRIGGER_SCORE = 60

# A specific marker (a token, form control or document type) outranks a generic
# page context, so the bounded selection does not spend its slots on weak hints.
_SPECIFIC_TRIGGERS = frozenset(
    {
        "csrf_observation",
        "file_upload_observation",
        "graphql_observation",
        "jwt_observation",
        "oauth_observation",
        "template_observation",
        "xml_observation",
        "websocket_observation",
        "prototype_observation",
        "postmessage_observation",
        "api_doc_observation",
        "password_field_observation",
        "sql_context",
        "weak_crypto_observation",
    }
)


@dataclass(frozen=True, slots=True)
class TargetProfile:
    """Bounded recorded facts about one saved page."""

    url: str
    media_type: str | None
    features: frozenset[str]
    evidence: tuple[tuple[str, str], ...]

    def has(self, feature: str) -> bool:
        return feature in self.features


@dataclass(frozen=True, slots=True)
class SkillSelection:
    """One automatic skillfile choice with its recorded reasons."""

    skill_id: str
    score: int
    reasons: tuple[str, ...]


def profile_target(url: str, media_type: str | None, text: str) -> TargetProfile:
    """Derive deterministic features from a saved page; never fetch or execute."""
    features, evidence = _url_features(url)
    normalized_type = (media_type or "").split(";")[0].strip().casefold()
    if normalized_type.startswith(_STATIC_MEDIA_PREFIXES) or urlsplit(url).path.casefold().endswith(_STATIC_SUFFIXES):
        return TargetProfile(url, media_type, frozenset(), ())
    if normalized_type == "text/html":
        features.add("html_response")
        evidence.append(("html_response", "HTML response"))
    body_features, body_evidence = _body_features(text[:_SCAN_LIMIT])
    features.update(body_features)
    evidence.extend(body_evidence)
    return TargetProfile(url, media_type, frozenset(features), tuple(evidence))


def _metadata_score(observations: tuple[str, ...]) -> int:
    """Rank a metadata match without letting a generic page context dominate.

    A catalog entry that only records observations nearly every page carries is
    weak evidence. Without the cap, several such entries tie with each other and
    with a specific trigger, and the alphabet decides which guidance is loaded.
    """
    specific = len(set(observations) - _GENERIC_OBSERVATIONS)
    if not specific:
        return min(50 + 10 * len(observations), _SPECIFIC_TRIGGER_SCORE - 1)
    return min(85, 50 + 10 * len(observations) + 5 * specific)


def select_target_skills(
    profile: TargetProfile,
    skills: tuple[SkillFile, ...],
    *,
    maximum: int = MAX_AUTO_SKILLS,
) -> tuple[SkillSelection, ...]:
    """Rank the skillfiles that the recorded page facts justify.

    Structured skill metadata is used when present. Skillfiles without that
    metadata use the explicit trigger catalog, so the whole local catalog can
    guide analysis without an operator choosing a class at the start.

    This is advisory selection for analysis guidance only. It deliberately
    does not consult ``selection.manual_only``: that flag restricts the
    indicator-rule selection path (see the catalog audit's
    ``never_auto_selectable_skills``), while advisory consideration of the
    whole catalog was the operator's §0.18 choice. Selection here grants no
    execution authority; dispatch remains gated by contracts and policy.
    """
    if type(maximum) is not int or not 1 <= maximum <= MAX_CATALOG_SKILLS:
        raise ValueError(f"Automatic skill selection supports one to {MAX_CATALOG_SKILLS} skillfiles")
    if not profile.features:
        return ()
    reasons: dict[str, list[str]] = {}
    scores: dict[str, int] = {}

    def add(skill_id: str, score: int, reason: str) -> None:
        if skill_id not in skills_by_id:
            return
        scores[skill_id] = max(scores.get(skill_id, 0), score)
        reasons.setdefault(skill_id, []).append(reason)

    skills_by_id = {skill.skill_id: skill for skill in skills}
    for skill in skills:
        metadata = skill.metadata.intelligence
        if metadata is None or metadata.review_status != "author_reviewed":
            continue
        if not set(metadata.relevant_observations) <= profile.features:
            continue
        add(
            skill.skill_id,
            _metadata_score(metadata.relevant_observations),
            "recorded " + ", ".join(metadata.relevant_observations),
        )
    for feature, skill_ids, reason in _TRIGGERS:
        if profile.has(feature):
            base = 60 if feature in _SPECIFIC_TRIGGERS else 40
            for offset, skill_id in enumerate(skill_ids):
                add(skill_id, max(30, base - 5 * offset), reason)
    rows = [
        SkillSelection(skill_id=skill_id, score=score, reasons=tuple(dict.fromkeys(reasons[skill_id])))
        for skill_id, score in scores.items()
    ]
    rows.sort(key=lambda row: (-row.score, row.skill_id))
    return tuple(rows[:maximum])


def _url_features(url: str) -> tuple[set[str], list[tuple[str, str]]]:
    features: set[str] = set()
    evidence: list[tuple[str, str]] = []
    try:
        parts = urlsplit(url)
        names = {key.casefold() for key, _value in parse_qsl(parts.query, max_num_fields=50)}
    except ValueError:
        return features, evidence
    segments = [segment.casefold() for segment in parts.path.split("/") if segment]
    if names:
        features.add("input_parameter")
        evidence.append(("input_parameter", "URL query parameters"))
    if any(segment in {"api", "graphql", "gql", "rest", "rpc", "v1", "v2", "v3"} for segment in segments) or re.search(
        r"/api(?:/|\b)", parts.path, re.I
    ):
        features.add("api_endpoint")
        evidence.append(("api_endpoint", "API route"))
    if any(
        segment.isdigit() or re.fullmatch(r"[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}", segment)
        for segment in segments
    ):
        features.add("object_path")
        evidence.append(("object_path", "object identifier in path"))
    if names & _URL_PARAMETER_NAMES:
        features.add("url_parameter")
        evidence.append(("url_parameter", "URL or redirect parameter"))
    if names & _FILESYSTEM_PARAMETER_NAMES:
        features.add("filesystem_parameter")
        evidence.append(("filesystem_parameter", "file or path parameter"))
    # Route stems ignore a trailing file extension, so /login.jsp and
    # /signin.php count as session routes just like /login does.
    stems = [segment.split(".", 1)[0] for segment in segments]
    if any(stem in _SESSION_PATH_SEGMENTS for stem in stems):
        features.add("session_observation")
        evidence.append(("session_observation", "session or sign-in route"))
    if any(stem in {"mfa", "2fa", "totp", "otp"} for stem in stems):
        features.add("mfa_observation")
        evidence.append(("mfa_observation", "MFA route"))
    if any(stem.replace("_", "-") in {"reset-password", "forgot-password", "password-reset"} for stem in stems):
        features.add("password_reset_observation")
        evidence.append(("password_reset_observation", "password-reset route"))
    return features, evidence


def _body_features(text: str) -> tuple[set[str], list[tuple[str, str]]]:
    features: set[str] = set()
    evidence: list[tuple[str, str]] = []
    lowered = text.casefold()

    def mark(feature: str, label: str) -> None:
        features.add(feature)
        evidence.append((feature, label))

    if re.search(r"<form\b", lowered) and re.search(r"<input\b", lowered):
        mark("form_observation", "HTML form with input fields")
        mark("input_parameter", "form input fields")
    if re.search(r"""<input[^>]+type\s*=\s*["']?password\b""", lowered):
        mark("password_field_observation", "password input field")
    if re.search(r"""<input[^>]+type\s*=\s*["']?file""", lowered) or "multipart/form-data" in lowered:
        mark("file_upload_observation", "file upload field or multipart form")
    if "__schema" in lowered or re.search(r'"query"\s*:', lowered) or re.search(r"/(?:graphql|gql)\b", lowered):
        mark("graphql_observation", "GraphQL endpoint or query")
    if re.search(r"eyj[a-z0-9_-]{8,}\.[a-z0-9_-]{8,}\.", text, re.I) or "bearer " in lowered:
        mark("jwt_observation", "JWT or bearer token")
    if re.search(r"/oauth|openid|response_type\s*=|client_id\s*=", lowered):
        mark("oauth_observation", "OAuth or OpenID parameters")
    if re.search(r"""name\s*=\s*["']?(?:csrf|_token|authenticity_token)""", lowered):
        mark("csrf_observation", "form carries a CSRF token field")
    if re.search(r"\{\{|\$\{|<%", text):
        mark("template_observation", "server-side template expression")
    if re.search(r"<!doctype[^>]*\[|<!entity\b", lowered):
        mark("xml_observation", "XML document type or entity")
    if "new websocket" in lowered or "wss://" in lowered:
        mark("websocket_observation", "WebSocket endpoint")
    if "__proto__" in lowered or "constructor.prototype" in lowered:
        mark("prototype_observation", "prototype or DOM name lookup")
    if "postmessage" in lowered:
        mark("postmessage_observation", "postMessage listener")
    if re.search(r"sql syntax|sqlstate|ora-\d{4,}|pg::|unterminated quoted string", lowered) or re.search(
        r"\bselect\b[^\n]{0,200}\bfrom\b", lowered
    ):
        mark("sql_context", "SQL statement or database error")
    if re.search(
        r"stack trace|traceback \(most recent|debug mode|at [\w.$]+\([\w.]+:\d+\)|internal server error detail", lowered
    ):
        mark("sensitive_content_observation", "stack trace or debug output")
    if re.search(
        r"/swagger\b|swagger-ui|openapi\.ya?ml|openapi\.json|\"openapi\"\s*:|['\"]swagger['\"]\s*:",
        lowered,
    ):
        mark("api_doc_observation", "OpenAPI or Swagger document")
    if re.search(r"\bmd5\b|\bsha1\b|math\.random", lowered):
        mark("weak_crypto_observation", "weak hash or random source")
    if re.search(r"x-cache|cf-cache-status|vary\s*:", lowered):
        mark("cache_observation", "cache header handling")
    if re.search(r"x-forwarded-host|forwarded\s*:", lowered):
        mark("host_header_observation", "forwarded or host header handling")
    if "access-control-allow-origin" in lowered:
        mark("cors_observation", "CORS response header")
    if "set-cookie" in lowered or "document.cookie" in lowered:
        mark("cookie_observation", "session cookie handling")
    if re.search(r"""<input[^>]+name\s*=\s*["']?(?:price|quantity|amount|coupon|discount|role)""", lowered):
        mark("business_observation", "price, quantity or role field")
    if "transfer-encoding" in lowered:
        mark("smuggling_observation", "transfer-encoding handling")
    if re.search(r'http-equiv\s*=\s*["\']?refresh|window\.location\s*=|location\.hash', lowered):
        mark("client_redirect_observation", "client-side redirect")
    advisory_patterns = (
        ("framing_observation", r"<iframe\b|frame-ancestors|x-frame-options", "frame markup or framing-policy text"),
        (
            "process_api_observation",
            r"\b(?:subprocess\.(?:run|popen|call)|child_process|os\.system)\b",
            "process execution API",
        ),
        (
            "deserialization_observation",
            r"\b(?:pickle\.loads|unserialize|objectinputstream|binaryformatter)\b",
            "deserialization API",
        ),
        (
            "response_header_observation",
            r"\b(?:setheader|add_header|response\.headers)\b",
            "response header construction",
        ),
        ("ldap_observation", r"\b(?:ldap_search|ldapsearch|ldapexception)\b|ldap://", "directory service API or error"),
        (
            "logging_observation",
            r'audit logging disabled|"audit_logging"\s*:\s*false',
            "saved audit-logging configuration",
        ),
        (
            "mfa_observation",
            r"""autocomplete\s*=\s*["']one-time-code|name\s*=\s*["'](?:otp|totp|mfa_code)\b""",
            "one-time-code field",
        ),
        ("nosql_observation", r"\b(?:mongodb|mongoose|bsonerror|mongoservererror)\b", "document database API or error"),
        (
            "password_reset_observation",
            r"""name\s*=\s*["'](?:reset_token|password_reset_token)\b""",
            "password-reset token field",
        ),
        (
            "resource_limit_observation",
            r"\bretry-after\b|\brate[_ -]?limit(?:ing|ed)?\b|\bmax_upload_size\b",
            "resource-limit or retry metadata",
        ),
        (
            "unconfigured_domain_observation",
            r"\bunconfigured (?:custom )?domain\b|\bdomain (?:is )?not configured\b",
            "unconfigured-domain response text",
        ),
        (
            "xpath_observation",
            r"\b(?:xpathexception|xpatherror|domxpath|xpathcontext|lxml\.etree\.xpath)\b",
            "XPath API or error",
        ),
    )
    for feature, pattern, label in advisory_patterns:
        if re.search(pattern, lowered):
            mark(feature, label)
    return features, evidence
