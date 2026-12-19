# SPDX-License-Identifier: AGPL-3.0-only
"""Cross-Identity / AuthZ Differential Tester using ScopeAwareClient.

Replays in-scope read candidates across configured environment-backed identities
(user A, optional user B, and optional unauthenticated baseline) through the frozen
PolicyEngine and ScopeAwareClient. Secret values are redacted before audit logging,
evidence storage, or operator output. Flagged differences create unverified candidate
findings for human review and never mark impact as verified automatically.
"""

from __future__ import annotations

import hashlib
import json
import os
from collections.abc import Mapping
from types import SimpleNamespace
from typing import Any
from urllib.parse import urlsplit

import httpx
from pydantic import BaseModel, ConfigDict, Field

from prometheus.evidence import EvidenceLedger, EvidenceRecord
from prometheus.findings import (
    FindingAsset,
    FindingClaim,
    FindingConfidence,
    FindingLedger,
    FindingRecord,
)
from prometheus.intelligence.target import TargetDossier, TargetIntelligenceBuilder
from prometheus.network import ScopeAwareClient
from prometheus.policy import PolicyEngine
from prometheus.probe_contracts import HEADER_ALLOWLIST, SENSITIVE_HEADERS
from prometheus.redaction import redact_sensitive_text
from prometheus.scope import RunScopeSnapshot, ScopeViolation


class AuthzContract(BaseModel):
    model_config = ConfigDict(extra="forbid", frozen=True, str_strip_whitespace=True)


class IdentitySpec(AuthzContract):
    label: str = Field(min_length=1, max_length=40)
    header_name: str = Field(default="Authorization", min_length=1, max_length=64)
    env_var: str | None = Field(default=None, max_length=80)


class ResolvedIdentity(AuthzContract):
    label: str
    headers: tuple[tuple[str, str], ...] = ()
    configured: bool = False


class IdentityReadinessReport(AuthzContract):
    identities: tuple[tuple[str, str | None, bool], ...]
    ready_count: int
    can_run_unauth_diff: bool
    can_run_cross_user_diff: bool


class ResponseSnapshot(AuthzContract):
    identity_label: str
    request_id: str | None = None
    status_code: int
    body_bytes: int
    body_sha256: str
    json_keys: tuple[str, ...] = ()
    excerpt: str = ""


class AuthzDiffAnomaly(AuthzContract):
    target_url: str
    method: str
    anomaly_kind: str
    summary: str
    baseline_identity: str
    compared_identity: str
    baseline_status: int
    compared_status: int
    finding_id: str | None = None
    evidence_ids: tuple[str, ...] = ()


class AuthzDiffResult(AuthzContract):
    run_id: str
    targets_tested: int
    requests_sent: int
    identities_used: tuple[str, ...]
    anomalies: tuple[AuthzDiffAnomaly, ...] = ()
    skipped_reasons: tuple[str, ...] = ()


def check_identity_readiness(
    *,
    auth_a_env: str = "PROMETHEUS_AUTH_A",
    auth_b_env: str = "PROMETHEUS_AUTH_B",
    header_name: str = "Authorization",
    environ: Mapping[str, str] | None = None,
) -> IdentityReadinessReport:
    """Inspect environment-variable readiness without disclosing credential values."""
    env = os.environ if environ is None else environ
    norm_header = header_name.strip().lower()
    if norm_header not in HEADER_ALLOWLIST:
        raise ValueError(f"auth header {header_name!r} is not in HEADER_ALLOWLIST")
    specs = (
        ("user_a", auth_a_env, bool(env.get(auth_a_env, "").strip())),
        ("user_b", auth_b_env, bool(env.get(auth_b_env, "").strip())),
    )
    a_ready = specs[0][2]
    b_ready = specs[1][2]
    return IdentityReadinessReport(
        identities=specs,
        ready_count=int(a_ready) + int(b_ready),
        can_run_unauth_diff=a_ready,
        can_run_cross_user_diff=a_ready and b_ready,
    )


def resolve_identities(
    *,
    auth_a_env: str | None = "PROMETHEUS_AUTH_A",
    auth_b_env: str | None = "PROMETHEUS_AUTH_B",
    header_name: str = "Authorization",
    include_unauth: bool = True,
    environ: Mapping[str, str] | None = None,
) -> tuple[ResolvedIdentity, ...]:
    """Load in-memory headers from environment variables for authorized authz replay."""
    env = os.environ if environ is None else environ
    norm_header = header_name.strip().lower()
    if norm_header not in HEADER_ALLOWLIST:
        raise ValueError(f"auth header {header_name!r} is not allowlisted")

    resolved: list[ResolvedIdentity] = []
    for label, env_var in (("user_a", auth_a_env), ("user_b", auth_b_env)):
        if not env_var:
            continue
        raw_val = env.get(env_var, "").strip()
        if not raw_val:
            continue
        if "\r" in raw_val or "\n" in raw_val:
            raise ValueError(f"environment credential {env_var} contains invalid line breaks")
        resolved.append(
            ResolvedIdentity(
                label=label,
                headers=((header_name.strip(), raw_val),),
                configured=True,
            )
        )
    if include_unauth:
        resolved.append(ResolvedIdentity(label="unauthenticated", headers=(), configured=True))
    return tuple(resolved)


def _json_leaf_keys(payload: Any, prefix: str = "", depth: int = 0) -> tuple[str, ...]:
    if depth > 4:
        return ()
    keys: set[str] = set()
    if isinstance(payload, dict):
        for k, v in list(payload.items())[:50]:
            full = f"{prefix}.{k}" if prefix else str(k)
            keys.add(full)
            keys.update(_json_leaf_keys(v, full, depth + 1))
    elif isinstance(payload, list) and payload:
        keys.update(_json_leaf_keys(payload[0], f"{prefix}[]", depth + 1))
    return tuple(sorted(keys))[:60]


def _snapshot_response(
    identity_label: str,
    response: httpx.Response,
    pii_patterns: tuple[str, ...],
    *,
    request_id: str | None = None,
) -> ResponseSnapshot:
    body = bytes(response.content)
    text = body.decode("utf-8", errors="replace")
    keys: tuple[str, ...] = ()
    try:
        parsed = json.loads(text)
    except (ValueError, json.JSONDecodeError):
        parsed = None
    if parsed is not None:
        keys = _json_leaf_keys(parsed)
    redacted = redact_sensitive_text(text, pii_patterns=pii_patterns)[:400]
    return ResponseSnapshot(
        identity_label=identity_label,
        request_id=request_id,
        status_code=response.status_code,
        body_bytes=len(body),
        body_sha256=hashlib.sha256(body).hexdigest(),
        json_keys=keys,
        excerpt=redacted,
    )


def _compare_pair(
    url: str,
    baseline: ResponseSnapshot,
    compared: ResponseSnapshot,
    *,
    sensitive_or_id_hint: bool,
) -> tuple[str, str] | None:
    """Return (anomaly_kind, summary) when a differential response suggests an authz gap."""
    if baseline.status_code not in {200, 201}:
        return None
    if compared.status_code not in {200, 201}:
        return None

    # Ignore completely empty trivial responses.
    if baseline.body_bytes == 0 and compared.body_bytes == 0:
        return None

    key_overlap = 0.0
    if baseline.json_keys and compared.json_keys:
        b_set, c_set = set(baseline.json_keys), set(compared.json_keys)
        key_overlap = len(b_set & c_set) / max(1, len(b_set | c_set))

    same_hash = baseline.body_sha256 == compared.body_sha256
    size_close = abs(baseline.body_bytes - compared.body_bytes) <= max(64, int(0.2 * max(1, baseline.body_bytes)))

    if compared.identity_label == "unauthenticated":
        if sensitive_or_id_hint and (same_hash or key_overlap >= 0.7 or size_close):
            return (
                "unauthenticated_access_parity",
                (
                    f"Unauthenticated GET {url} returned HTTP {compared.status_code} matching "
                    f"{baseline.identity_label} structure (key_overlap={key_overlap:.2f})."
                ),
            )
        return None

    if same_hash or key_overlap >= 0.75:
        return (
            "cross_identity_access_parity",
            (
                f"Secondary identity {compared.identity_label!r} received HTTP {compared.status_code} "
                f"matching {baseline.identity_label!r} structure on {url} "
                f"(same_hash={same_hash}, key_overlap={key_overlap:.2f})."
            ),
        )
    return None


class AuthzDiffRunner:
    """Execute bounded cross-identity differential GET probes through ScopeAwareClient."""

    def __init__(
        self,
        database,
        snapshot: RunScopeSnapshot,
        *,
        data_root: str = "recon_data",
        pii_patterns: tuple[str, ...] = (),
        resolver=None,
        _test_transport: httpx.BaseTransport | None = None,
    ) -> None:
        self.database = database
        self.snapshot = snapshot
        self.data_root = data_root
        self.pii_patterns = pii_patterns
        self._resolver = resolver
        self._test_transport = _test_transport

    def _check_policy_preflight(self) -> None:
        policy = self.snapshot.program.execution_policy
        if "active_validation" not in self.snapshot.program.activity.permitted_classes:
            raise ValueError("cross-identity diff requires active_validation in permitted_classes")
        if not policy.tools.low_impact_validation:
            raise ValueError("cross-identity diff requires execution_policy.tools.low_impact_validation=true")
        if not (
            policy.vulnerability_validation.authentication_test_accounts or policy.vulnerability_validation.idor_bola
        ):
            raise ValueError("cross-identity diff requires authentication_test_accounts or idor_bola in frozen policy")

    def run(
        self,
        run_id: str,
        identities: tuple[ResolvedIdentity, ...],
        *,
        candidate_urls: tuple[str, ...] | None = None,
        max_targets: int = 12,
        dossier: TargetDossier | None = None,
    ) -> AuthzDiffResult:
        if not 1 <= max_targets <= 50:
            raise ValueError("max_targets must be between 1 and 50")
        self.database.require_active_assessment(run_id, self.snapshot)
        self._check_policy_preflight()

        auth_identities = [item for item in identities if item.label != "unauthenticated" and item.headers]
        if not auth_identities:
            raise ValueError("at least one authenticated identity (e.g. PROMETHEUS_AUTH_A) is required")
        if len(identities) < 2:
            raise ValueError("at least two identity contexts are required for differential comparison")

        if dossier is None and candidate_urls is None:
            dossier = TargetIntelligenceBuilder(
                self.database,
                data_root=self.data_root,
                pii_patterns=self.pii_patterns,
            ).build(run_id)

        targets: list[tuple[str, bool]] = []
        skipped: list[str] = []
        if candidate_urls:
            for raw in candidate_urls[:max_targets]:
                try:
                    norm = self.snapshot.check_url(raw)
                    targets.append((norm.url, True))
                except ScopeViolation as exc:
                    skipped.append(f"skipped out-of-scope target ({exc})")
        elif dossier is not None:
            seen_urls: set[str] = set()
            prioritized = [ep for ep in dossier.endpoints if ep.method == "GET"]
            for ep in prioritized:
                if ep.url in seen_urls:
                    continue
                try:
                    norm = self.snapshot.check_url(ep.url)
                except ScopeViolation:
                    continue
                seen_urls.add(norm.url)
                hint = bool(ep.interest_tags) or ep.url in dossier.high_value_targets
                targets.append((norm.url, hint))
                if len(targets) >= max_targets:
                    break

        observer = self.database.request_observer(
            run_id,
            self.snapshot.scope_hash,
            maximum_requests=min(
                self.snapshot.program.limits.maximum_requests,
                self.snapshot.program.execution_policy.limits.max_requests_per_run,
            ),
            minimum_interval_seconds=1.0
            / min(
                self.snapshot.program.limits.requests_per_second,
                self.snapshot.program.execution_policy.limits.requests_per_host_per_second,
            ),
        )
        recorded_request_ids: list[str] = []

        def tracking_observer(event) -> None:
            observer(event)
            if event.stage == "started":
                recorded_request_ids.append(event.request_id)

        client = ScopeAwareClient(
            self.snapshot,
            resolver=self._resolver,
            _test_transport=self._test_transport,
            request_observer=tracking_observer,
            max_redirects=0,
            requests_per_second=min(
                self.snapshot.program.limits.requests_per_second,
                self.snapshot.program.execution_policy.limits.requests_per_host_per_second,
            ),
        )

        baseline_identity = auth_identities[0]
        other_identities = [item for item in identities if item.label != baseline_identity.label]
        anomalies: list[AuthzDiffAnomaly] = []
        requests_sent = 0
        targets_tested = 0

        try:
            for url, sensitive_hint in targets:
                decision = PolicyEngine(self.snapshot).evaluate(
                    tool_name="auth_matrix_v1",
                    action_class="active_validation",
                    target_url=url,
                    method="GET",
                    request_budget_cost=1,
                )
                self.database.record_policy_decision(run_id, self.snapshot.scope_hash, decision)
                if not decision.allowed:
                    skipped.append(f"{url}: {decision.reason}")
                    continue

                snapshots: dict[str, ResponseSnapshot] = {}
                auth_token = SimpleNamespace(
                    allowed=True,
                    validator_id="auth_matrix_v1",
                    method="GET",
                    target_url=url,
                )
                for identity in (baseline_identity, *other_identities):
                    hdr_dict = {
                        k: v
                        for k, v in identity.headers
                        if k.casefold() in HEADER_ALLOWLIST or k.casefold() in SENSITIVE_HEADERS
                    }
                    response = client.request(
                        "GET",
                        url,
                        headers=hdr_dict or None,
                        validator_id="auth_matrix_v1",
                        action_class="active_validation",
                        authorization=auth_token,
                    )
                    requests_sent += 1
                    snapshots[identity.label] = _snapshot_response(
                        identity.label,
                        response,
                        self.pii_patterns,
                        request_id=recorded_request_ids[-1] if recorded_request_ids else None,
                    )
                    response.close()

                targets_tested += 1
                base_snap = snapshots[baseline_identity.label]
                for identity in other_identities:
                    comp_snap = snapshots[identity.label]
                    verdict = _compare_pair(url, base_snap, comp_snap, sensitive_or_id_hint=sensitive_hint)
                    if verdict is None:
                        continue
                    kind, summary = verdict
                    finding_id, ev_ids = self._persist_candidate(
                        run_id=run_id,
                        url=url,
                        kind=kind,
                        summary=summary,
                        baseline=base_snap,
                        compared=comp_snap,
                    )
                    anomalies.append(
                        AuthzDiffAnomaly(
                            target_url=url,
                            method="GET",
                            anomaly_kind=kind,
                            summary=summary,
                            baseline_identity=base_snap.identity_label,
                            compared_identity=comp_snap.identity_label,
                            baseline_status=base_snap.status_code,
                            compared_status=comp_snap.status_code,
                            finding_id=finding_id,
                            evidence_ids=ev_ids,
                        )
                    )
        finally:
            client.close()

        return AuthzDiffResult(
            run_id=run_id,
            targets_tested=targets_tested,
            requests_sent=requests_sent,
            identities_used=tuple(i.label for i in identities),
            anomalies=tuple(anomalies),
            skipped_reasons=tuple(dict.fromkeys(skipped)),
        )

    def _persist_candidate(
        self,
        *,
        run_id: str,
        url: str,
        kind: str,
        summary: str,
        baseline: ResponseSnapshot,
        compared: ResponseSnapshot,
    ) -> tuple[str, tuple[str, str]]:
        ev_ledger = EvidenceLedger(self.database)
        base_ev = EvidenceRecord(
            run_id=run_id,
            scope_hash=self.snapshot.scope_hash,
            kind="http_response",
            epistemic_state="observed",
            request_id=baseline.request_id,
            source_url=url,
            source_reference=f"AuthZ diff baseline ({baseline.identity_label}, HTTP {baseline.status_code})",
            capture_method="authz_differential_matrix_v1",
            content_hash=baseline.body_sha256,
            excerpt=baseline.excerpt,
        )
        comp_ev = EvidenceRecord(
            run_id=run_id,
            scope_hash=self.snapshot.scope_hash,
            kind="http_response",
            epistemic_state="observed",
            request_id=compared.request_id,
            source_url=url,
            source_reference=f"AuthZ diff comparison ({compared.identity_label}, HTTP {compared.status_code})",
            capture_method="authz_differential_matrix_v1",
            content_hash=compared.body_sha256,
            excerpt=compared.excerpt,
        )
        ev_ledger.add(base_ev)
        ev_ledger.add(comp_ev)

        key = f"{run_id}|{kind}|{url}|{baseline.identity_label}|{compared.identity_label}"
        finding_id = "authz-" + hashlib.sha256(key.encode("utf-8")).hexdigest()[:28]
        with self.database.transaction() as conn:
            exists = conn.execute(
                "SELECT 1 FROM findings WHERE finding_id=?",
                (finding_id,),
            ).fetchone()
        if exists is None:
            parsed = urlsplit(url)
            finding = FindingRecord(
                finding_id=finding_id,
                run_id=run_id,
                scope_hash=self.snapshot.scope_hash,
                program_id=self.snapshot.program.program_id,
                title=f"Candidate Authorization Differential ({kind}) on {parsed.path or '/'}",
                vulnerability_type="IDOR_BOLA",
                asset=FindingAsset(
                    host=parsed.hostname or self.snapshot.program.scope.in_scope_hosts[0],
                    scheme=parsed.scheme if parsed.scheme in {"http", "https"} else None,
                    port=parsed.port,
                    path=parsed.path or "/",
                ),
                status="candidate",
                confidence=FindingConfidence(
                    label="medium",
                    score=0.5,
                    rationale=("Cross-identity response parity observed; manual authorization review required."),
                ),
                claims=(
                    FindingClaim(
                        claim_id="authz-parity",
                        text=summary,
                        evidence_ids=(base_ev.evidence_id, comp_ev.evidence_id),
                        epistemic_state="observed",
                    ),
                ),
                evidence_ids=(base_ev.evidence_id, comp_ev.evidence_id),
                summary=summary,
                impact_summary="Potential broken object/function level authorization; unverified until human review.",
                skill_id="authz_differential_tester",
                skill_version="1.0.0",
                skill_hash=hashlib.sha256(b"authz_differential_tester:1.0.0").hexdigest(),
            )
            FindingLedger(self.database).add(finding)
        return finding_id, (base_ev.evidence_id, comp_ev.evidence_id)
