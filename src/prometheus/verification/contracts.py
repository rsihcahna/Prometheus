# SPDX-License-Identifier: AGPL-3.0-only
"""Skill -> validator contract table for native verification.

Every skillfile maps to exactly one validator id here. `required` names the
authorized inputs a class needs before it can return a verdict; missing inputs
produce BLOCKED with the exact list, never a guessed answer.
"""

from __future__ import annotations

from dataclasses import dataclass

from prometheus.policy import ActivityClass
from prometheus.probe_contracts import methods_for


@dataclass(frozen=True, slots=True)
class SkillContract:
    skill_id: str
    validator_id: str
    kind: str
    action_class: ActivityClass
    required: tuple[str, ...]
    objective: str

    @property
    def methods(self) -> tuple[str, ...]:
        return methods_for(self.validator_id)


CONTRACTS: dict[str, SkillContract] = {
    "api-inventory": SkillContract(
        "api-inventory",
        "api_inventory_diff_v1",
        "api_inventory",
        "active_validation",
        ("target_url", "documented_routes", "observed_routes"),
        "Decide whether an undocumented route is reachable beyond its intended authorization.",
    ),
    "authentication": SkillContract(
        "authentication",
        "auth_matrix_v1",
        "auth_reject",
        "active_validation",
        ("target_url", "identities:1", "invalid_credential"),
        "Decide whether an invalid, expired or revoked credential is accepted.",
    ),
    "authorization": SkillContract(
        "authorization",
        "role_matrix_v1",
        "authz_pair",
        "active_validation",
        ("target_url", "identities:2"),
        "Decide whether a low-privilege principal can perform a privileged function.",
    ),
    "business-logic": SkillContract(
        "business-logic",
        "business_logic_state_v1",
        "state_sequence",
        "active_validation",
        ("target_url", "identities:1", "state_steps"),
        "Decide whether a workflow step can be skipped, replayed or reordered.",
    ),
    "cache-deception": SkillContract(
        "cache-deception",
        "cache_key_diff_v1",
        "cache_key",
        "low_impact_validation",
        ("target_url",),
        "Decide whether a cache key omits a component that changes the response.",
    ),
    "cache-poisoning": SkillContract(
        "cache-poisoning",
        "cache_poison_v1",
        "cache_poison",
        "active_validation",
        ("target_url",),
        "Decide whether an unkeyed marker is persisted into a shared cached response.",
    ),
    "clickjacking": SkillContract(
        "clickjacking",
        "frame_protection_v1",
        "frame",
        "low_impact_validation",
        ("target_url",),
        "Decide whether framing protection is present on a sensitive page.",
    ),
    "client-side-redirect": SkillContract(
        "client-side-redirect",
        "client_redirect_trace_v1",
        "source_trace",
        "low_impact_validation",
        ("source", "parameter"),
        "Decide whether an attacker value reaches a client-side navigation sink.",
    ),
    "command-injection": SkillContract(
        "command-injection",
        "command_boundary_v1",
        "command",
        "active_validation",
        ("target_url", "parameter"),
        "Decide whether a request value reaches an operating-system command as syntax.",
    ),
    "cors": SkillContract(
        "cors",
        "cors_origin_matrix_v1",
        "cors",
        "low_impact_validation",
        ("target_url",),
        "Decide whether an arbitrary origin is granted credentialed cross-origin access.",
    ),
    "csrf": SkillContract(
        "csrf",
        "csrf_state_change_v1",
        "csrf",
        "active_validation",
        ("target_url", "identities:1", "state_change"),
        "Decide whether a state-changing request is accepted without a valid anti-CSRF control.",
    ),
    "deserialization": SkillContract(
        "deserialization",
        "deserialization_type_v1",
        "type_confusion",
        "active_validation",
        ("target_url", "source", "parameter"),
        "Decide whether attacker serialized data is accepted as an unexpected type.",
    ),
    "dom-clobbering": SkillContract(
        "dom-clobbering",
        "dom_clobber_map_v1",
        "source_sink",
        "low_impact_validation",
        ("source",),
        "Decide whether a named DOM element can shadow a variable used in a sink.",
    ),
    "error-handling": SkillContract(
        "error-handling",
        "error_disclosure_v1",
        "error_disclosure",
        "low_impact_validation",
        ("target_url", "parameter"),
        "Decide whether malformed input discloses internal implementation detail.",
    ),
    "file-inclusion": SkillContract(
        "file-inclusion",
        "inclusion_boundary_v1",
        "inclusion",
        "active_validation",
        ("target_url", "parameter", "fixture_marker"),
        "Decide whether an include parameter can select a file outside its intended set.",
    ),
    "file-upload": SkillContract(
        "file-upload",
        "upload_boundary_v1",
        "upload",
        "active_validation",
        ("target_url", "identities:1", "fixture_marker"),
        "Decide whether a disallowed file type, name or location is accepted.",
    ),
    "graphql": SkillContract(
        "graphql",
        "graphql_authz_v1",
        "graphql",
        "active_validation",
        ("target_url", "identities:1"),
        "Decide whether the schema or a resolver exposes fields beyond the caller role.",
    ),
    "header-injection": SkillContract(
        "header-injection",
        "header_split_v1",
        "header_split",
        "active_validation",
        ("target_url", "parameter"),
        "Decide whether a CRLF-bearing value reaches a response header.",
    ),
    "host-header": SkillContract(
        "host-header",
        "host_header_trust_v1",
        "host_header",
        "low_impact_validation",
        ("target_url",),
        "Decide whether an untrusted Host or forwarding header changes a security URL.",
    ),
    "idor": SkillContract(
        "idor",
        "idor_pairwise_v1",
        "authz_pair",
        "active_validation",
        ("target_url", "identities:2", "identity_urls:2"),
        "Decide whether one principal can act on an object owned by another.",
    ),
    "jwt": SkillContract(
        "jwt",
        "jwt_verification_v1",
        "jwt",
        "active_validation",
        ("target_url", "identities:1", "jwt"),
        "Decide whether the service accepts a token it should reject.",
    ),
    "ldap-injection": SkillContract(
        "ldap-injection",
        "ldap_filter_boundary_v1",
        "syntax_diff",
        "active_validation",
        ("target_url", "parameter"),
        "Decide whether a request value becomes LDAP filter syntax.",
    ),
    "logging-monitoring": SkillContract(
        "logging-monitoring",
        "audit_event_check_v1",
        "audit_events",
        "active_validation",
        ("target_url",),
        "Decide whether security events are recorded and alerted on.",
    ),
    "mass-assignment": SkillContract(
        "mass-assignment",
        "mass_assignment_v1",
        "mass_assignment",
        "active_validation",
        ("target_url", "identities:1", "expected_field"),
        "Decide whether an update endpoint accepts a non-editable field.",
    ),
    "mfa": SkillContract(
        "mfa",
        "mfa_enforcement_v1",
        "auth_reject",
        "active_validation",
        ("target_url", "identities:1", "mfa_partial"),
        "Decide whether every required authentication factor is enforced.",
    ),
    "nosql-injection": SkillContract(
        "nosql-injection",
        "nosql_operator_v1",
        "syntax_diff",
        "active_validation",
        ("target_url", "parameter"),
        "Decide whether a request value is interpreted as a query operator.",
    ),
    "oauth-oidc": SkillContract(
        "oauth-oidc",
        "oauth_binding_v1",
        "redirect",
        "low_impact_validation",
        ("target_url", "parameter", "callback"),
        "Decide whether the authorization endpoint redirects to an unregistered URI.",
    ),
    "open-redirect": SkillContract(
        "open-redirect",
        "redirect_allowlist_v1",
        "redirect",
        "low_impact_validation",
        ("target_url", "parameter"),
        "Decide whether the redirect parameter accepts an external destination.",
    ),
    "password-reset": SkillContract(
        "password-reset",
        "reset_token_v1",
        "auth_reject",
        "active_validation",
        ("target_url", "reset_url"),
        "Decide whether a reset token is predictable, reusable or mis-scoped.",
    ),
    "path-traversal": SkillContract(
        "path-traversal",
        "path_boundary_v1",
        "inclusion",
        "active_validation",
        ("target_url", "parameter", "fixture_marker"),
        "Decide whether a path parameter selects a file outside its directory.",
    ),
    "prototype-pollution": SkillContract(
        "prototype-pollution",
        "prototype_merge_v1",
        "source_sink",
        "low_impact_validation",
        ("source", "parameter"),
        "Decide whether attacker keys reach an object merge that mutates a prototype.",
    ),
    "race-condition": SkillContract(
        "race-condition",
        "race_pair_v1",
        "race",
        "active_validation",
        ("target_url", "identities:1", "state_change"),
        "Decide whether two concurrent requests both satisfy a one-time check.",
    ),
    "request-smuggling": SkillContract(
        "request-smuggling",
        "smuggling_desync_v1",
        "smuggling",
        "active_validation",
        ("target_url", "identities:1"),
        "Decide whether front-end and back-end disagree about message boundaries.",
    ),
    "resource-consumption": SkillContract(
        "resource-consumption",
        "resource_amplification_v1",
        "amplification",
        "active_validation",
        ("target_url", "parameter"),
        "Decide whether a small bounded input causes disproportionate server work.",
    ),
    "security-misconfiguration": SkillContract(
        "security-misconfiguration",
        "header_security_observation_v1",
        "header_security",
        "low_impact_validation",
        ("target_url",),
        "Decide whether an expected security control is absent or weakened.",
    ),
    "sensitive-business-flow": SkillContract(
        "sensitive-business-flow",
        "flow_state_v1",
        "state_sequence",
        "active_validation",
        ("target_url", "identities:1", "state_steps"),
        "Decide whether a sensitive flow can complete out of order or without authorization.",
    ),
    "sensitive-exposure": SkillContract(
        "sensitive-exposure",
        "exposure_scan_v1",
        "exposure",
        "low_impact_validation",
        ("target_url",),
        "Decide whether real secrets, credentials or personal data are exposed.",
    ),
    "session-management": SkillContract(
        "session-management",
        "session_lifecycle_v1",
        "session",
        "active_validation",
        ("target_url", "identities:1", "logout_url"),
        "Decide whether a session can be fixed, replayed or kept alive after it should end.",
    ),
    "sql-injection": SkillContract(
        "sql-injection",
        "sql_syntax_probe_v1",
        "syntax_diff",
        "active_validation",
        ("target_url", "parameter"),
        "Decide whether a request value changes SQL syntax rather than remaining data.",
    ),
    "ssrf": SkillContract(
        "ssrf",
        "ssrf_callback_v1",
        "callback",
        "active_validation",
        ("target_url", "parameter", "callback"),
        "Decide whether the server can be directed to an operator callback.",
    ),
    "ssti": SkillContract(
        "ssti",
        "template_eval_v1",
        "template_eval",
        "active_validation",
        ("target_url", "parameter"),
        "Decide whether a request value is evaluated by a template engine.",
    ),
    "subdomain-takeover": SkillContract(
        "subdomain-takeover",
        "subdomain_claim_v1",
        "dns_claim",
        "low_impact_validation",
        ("target_url",),
        "Decide whether a hostname resolves to an unclaimed third-party resource.",
    ),
    "unsafe-api-consumption": SkillContract(
        "unsafe-api-consumption",
        "external_data_trust_v1",
        "source_sink",
        "low_impact_validation",
        ("source",),
        "Decide whether external API data is trusted without validation.",
    ),
    "weak-cryptography": SkillContract(
        "weak-cryptography",
        "crypto_profile_v1",
        "crypto",
        "low_impact_validation",
        ("target_url",),
        "Decide whether the deployment uses a primitive inappropriate for the asset.",
    ),
    "websocket": SkillContract(
        "websocket",
        "websocket_authz_v1",
        "websocket",
        "active_validation",
        ("target_url",),
        "Decide whether a WebSocket handshake rejects an untrusted Origin.",
    ),
    "xpath-injection": SkillContract(
        "xpath-injection",
        "xpath_boundary_v1",
        "syntax_diff",
        "active_validation",
        ("target_url", "parameter"),
        "Decide whether a request value becomes XPath syntax.",
    ),
    "xss": SkillContract(
        "xss",
        "inert_marker_xss_v1",
        "reflection",
        "active_validation",
        ("target_url", "parameter"),
        "Decide whether attacker input reaches an executable HTML context unencoded.",
    ),
    "xxe": SkillContract(
        "xxe",
        "xxe_entity_v1",
        "callback",
        "active_validation",
        ("target_url", "callback"),
        "Decide whether the XML parser resolves external entities.",
    ),
}


def contract_for(skill_id: str) -> SkillContract:
    try:
        return CONTRACTS[skill_id]
    except KeyError as exc:
        raise ValueError(f"skill {skill_id!r} has no verification contract") from exc
