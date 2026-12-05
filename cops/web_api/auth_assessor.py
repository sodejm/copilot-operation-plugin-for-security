"""Assessment engine for E05.02 authentication, authorization, JWT, OAuth/OIDC, and mass assignment."""

from __future__ import annotations

import base64
import hashlib
import hmac
import json
from typing import Any

from .auth_models import (
    AccessAssertionResult,
    AccessControlReport,
    AccessOutcome,
    AuthBoundaryType,
    ControlledIdentity,
    ExpectedAccessRule,
    TokenOrOAuthFinding,
)
from .models import ReplayBudget, ReplayRequest
from .replay import BoundedReplayer, ReplayDispatcher, ReplayPolicy


def _b64url_decode(segment: str) -> bytes:
    padded = segment + "=" * ((4 - len(segment) % 4) % 4)
    return base64.urlsafe_b64decode(padded.encode("ascii"))


def audit_jwt_structure(token: str, *, weak_secrets: tuple[str, ...] = ("secret", "changeme", "dev-key")) -> list[TokenOrOAuthFinding]:
    """Audit a test JWT for alg=none, missing exp, or weak HMAC secrets without logging the raw token."""
    findings: list[TokenOrOAuthFinding] = []
    parts = token.split(".")
    if len(parts) < 2:
        findings.append(
            TokenOrOAuthFinding(
                finding_id="jwt-malformed",
                boundary_type=AuthBoundaryType.JWT_VALIDATION,
                target="jwt",
                outcome=AccessOutcome.INCOMPLETE,
                detail="Malformed JWT structure",
            )
        )
        return findings

    try:
        header = json.loads(_b64url_decode(parts[0]).decode("utf-8"))
        claims = json.loads(_b64url_decode(parts[1]).decode("utf-8"))
    except Exception:
        findings.append(
            TokenOrOAuthFinding(
                finding_id="jwt-decode-error",
                boundary_type=AuthBoundaryType.JWT_VALIDATION,
                target="jwt",
                outcome=AccessOutcome.INCOMPLETE,
                detail="Unable to decode JWT header or claims",
            )
        )
        return findings

    alg = str(header.get("alg", "")).lower()
    if alg == "none" or (len(parts) == 3 and parts[2] == ""):
        findings.append(
            TokenOrOAuthFinding(
                finding_id="jwt-alg-none",
                boundary_type=AuthBoundaryType.JWT_VALIDATION,
                target="jwt.header.alg",
                outcome=AccessOutcome.VULNERABLE,
                detail="JWT uses unsigned alg=none or empty signature",
            )
        )
    if "exp" not in claims:
        findings.append(
            TokenOrOAuthFinding(
                finding_id="jwt-missing-exp",
                boundary_type=AuthBoundaryType.JWT_VALIDATION,
                target="jwt.claims.exp",
                outcome=AccessOutcome.VULNERABLE,
                detail="JWT lacks an expiration (exp) claim",
            )
        )
    if alg == "hs256" and len(parts) == 3 and parts[2]:
        signing_input = f"{parts[0]}.{parts[1]}".encode("ascii")
        for secret in weak_secrets:
            sig = base64.urlsafe_b64encode(
                hmac.new(secret.encode("utf-8"), signing_input, hashlib.sha256).digest()
            ).rstrip(b"=").decode("ascii")
            if hmac.compare_digest(sig, parts[2]):
                findings.append(
                    TokenOrOAuthFinding(
                        finding_id="jwt-weak-hmac",
                        boundary_type=AuthBoundaryType.JWT_VALIDATION,
                        target="jwt.signature",
                        outcome=AccessOutcome.VULNERABLE,
                        detail="JWT HS256 signature matches a known weak dictionary secret",
                    )
                )
                break
    return findings


def audit_oauth_params(params: dict[str, Any], *, allowed_redirect_hosts: frozenset[str]) -> list[TokenOrOAuthFinding]:
    """Check OAuth/OIDC authorization request parameters for missing state/PKCE or unvalidated redirect_uri."""
    findings: list[TokenOrOAuthFinding] = []
    if not params.get("state"):
        findings.append(
            TokenOrOAuthFinding(
                finding_id="oauth-missing-state",
                boundary_type=AuthBoundaryType.OAUTH_OIDC,
                target="oauth.state",
                outcome=AccessOutcome.VULNERABLE,
                detail="OAuth authorization request lacks CSRF state parameter",
            )
        )
    redirect_uri = str(params.get("redirect_uri", ""))
    if redirect_uri:
        from urllib.parse import urlparse

        rhost = (urlparse(redirect_uri).hostname or "").lower()
        if rhost not in {h.lower() for h in allowed_redirect_hosts}:
            findings.append(
                TokenOrOAuthFinding(
                    finding_id="oauth-open-redirect",
                    boundary_type=AuthBoundaryType.OAUTH_OIDC,
                    target="oauth.redirect_uri",
                    outcome=AccessOutcome.VULNERABLE,
                    detail=f"OAuth redirect_uri host '{rhost}' is outside allowed_redirect_hosts",
                )
            )
    return findings


def assess_access_control(
    *,
    identities: list[ControlledIdentity],
    matrix: list[ExpectedAccessRule],
    policy: ReplayPolicy,
    dispatcher: ReplayDispatcher,
    app_variant: str = "unknown",
    report_id: str = "auth-report-001",
    test_jwts: list[str] | None = None,
    oauth_requests: list[dict[str, Any]] | None = None,
) -> AccessControlReport:
    """Evaluate expected-access matrix across controlled identities without passing unassessed cases."""
    id_map = {i.role_id: i for i in identities}
    report = AccessControlReport(report_id=report_id, app_variant=app_variant)

    required_roles = {r.role_id for r in matrix}
    missing = sorted(required_roles - set(id_map.keys()))
    report.missing_identities = missing
    report.identities_tested = sorted(required_roles & set(id_map.keys()))

    replayer = BoundedReplayer(
        policy=policy,
        budget=ReplayBudget(max_requests=max(len(matrix) * 2, 10)),
        dispatcher=dispatcher,
    )

    for idx, rule in enumerate(matrix):
        if rule.role_id not in id_map:
            report.assertions.append(
                AccessAssertionResult(
                    endpoint_id=rule.endpoint_id,
                    role_id=rule.role_id,
                    boundary_type=rule.boundary_type,
                    expected_allowed=rule.expected_allowed,
                    observed_status=0,
                    observed_allowed=False,
                    outcome=AccessOutcome.INCOMPLETE,
                    evidence_summary=f"Missing controlled identity '{rule.role_id}'; cannot pass unassessed case",
                )
            )
            continue

        identity = id_map[rule.role_id]
        req = ReplayRequest(
            request_id=f"auth-{idx}",
            method=rule.method,
            url=rule.url,
            role_id=rule.role_id,
            headers=dict(rule.headers),
            body=rule.body,
        )
        tx = replayer.replay_batch([req], transcript_id=f"{report_id}-{idx}")
        if not tx.records:
            report.assertions.append(
                AccessAssertionResult(
                    endpoint_id=rule.endpoint_id,
                    role_id=rule.role_id,
                    boundary_type=rule.boundary_type,
                    expected_allowed=rule.expected_allowed,
                    observed_status=0,
                    observed_allowed=False,
                    outcome=AccessOutcome.INCOMPLETE,
                    evidence_summary="Request blocked or unexecuted; missing observable response",
                )
            )
            continue

        rec = tx.records[0]
        status = int(rec["status_code"])
        observed_allowed = 200 <= status < 300

        # Expired session must not be allowed
        effective_expected = False if identity.is_expired else rule.expected_allowed

        if observed_allowed and not effective_expected:
            outcome = AccessOutcome.PRIVILEGE_BOUNDARY_FAILURE
            detail = f"Role '{rule.role_id}' received HTTP {status} when access should be denied"
        elif observed_allowed and effective_expected and rule.shared_access:
            outcome = AccessOutcome.INTENDED_SHARED_ACCESS
            detail = f"Role '{rule.role_id}' accessed shared resource (HTTP {status}) as permitted by matrix"
        elif observed_allowed == effective_expected:
            outcome = AccessOutcome.REMEDIATED if app_variant == "remediated" else AccessOutcome.PASS
            detail = f"Observed HTTP {status} matches expected_allowed={effective_expected}"
        else:
            outcome = AccessOutcome.INCOMPLETE
            detail = f"Expected allowed={effective_expected} but observed HTTP {status}"

        report.assertions.append(
            AccessAssertionResult(
                endpoint_id=rule.endpoint_id,
                role_id=rule.role_id,
                boundary_type=rule.boundary_type,
                expected_allowed=effective_expected,
                observed_status=status,
                observed_allowed=observed_allowed,
                outcome=outcome,
                evidence_summary=detail,
            )
        )

    for jwt_tok in test_jwts or []:
        report.token_and_flow_findings.extend(audit_jwt_structure(jwt_tok))

    for oauth_req in oauth_requests or []:
        report.token_and_flow_findings.extend(
            audit_oauth_params(oauth_req, allowed_redirect_hosts=policy.allowed_hosts)
        )

    if missing or any(a.outcome == AccessOutcome.INCOMPLETE for a in report.assertions):
        report.status = "incomplete"
    return report
