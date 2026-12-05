"""Unit tests for E05.02-E05.06 web/API assessment domains and JWT/OAuth/CORS checks."""

from __future__ import annotations

import base64
import json

from cops.web_api import (
    AccessOutcome,
    AuthBoundaryType,
    ControlledIdentity,
    ExpectedAccessRule,
    OfflineSyntheticWebDispatcher,
    ReplayPolicy,
    WorkflowBoundaryType,
    WorkflowCase,
    WorkflowOutcome,
    assess_access_control,
    assess_browser_and_workflows,
    audit_jwt_structure,
    audit_oauth_params,
)


def _b64(obj: dict) -> str:
    return base64.urlsafe_b64encode(json.dumps(obj).encode("utf-8")).rstrip(b"=").decode("ascii")


def test_jwt_alg_none_and_oauth_checks():
    none_jwt = f"{_b64({'alg': 'none', 'typ': 'JWT'})}.{_b64({'sub': 'alice'})}."
    findings = audit_jwt_structure(none_jwt)
    ids = {f.finding_id for f in findings}
    assert "jwt-alg-none" in ids
    assert "jwt-missing-exp" in ids

    oauth_findings = audit_oauth_params(
        {"client_id": "app", "redirect_uri": "https://evil.attacker.local/cb"},
        allowed_redirect_hosts=frozenset({"app.local"}),
    )
    oauth_ids = {f.finding_id for f in oauth_findings}
    assert "oauth-missing-state" in oauth_ids
    assert "oauth-open-redirect" in oauth_ids


def test_expired_session_and_cors_null_origin():
    disp = OfflineSyntheticWebDispatcher()
    disp.register("GET", "https://app.local/me", role_id="expired_user", status_code=200, body="should-fail")
    report = assess_access_control(
        identities=[ControlledIdentity("expired_user", "user", "cred://exp", is_expired=True)],
        matrix=[ExpectedAccessRule("me", "GET", "https://app.local/me", "expired_user", True, boundary_type=AuthBoundaryType.SESSION_HANDLING)],
        policy=ReplayPolicy(allowed_hosts=frozenset({"app.local"}), allowed_identities=frozenset({"expired_user"})),
        dispatcher=disp,
    )
    assert report.assertions[0].outcome == AccessOutcome.PRIVILEGE_BOUNDARY_FAILURE

    disp.register(
        "GET",
        "https://app.local/api/data",
        role_id="alice",
        status_code=200,
        headers={"Access-Control-Allow-Origin": "null", "Access-Control-Allow-Credentials": "true"},
        body="data",
    )
    wf = assess_browser_and_workflows(
        cases=[WorkflowCase("cors-1", WorkflowBoundaryType.CORS, "GET", "https://app.local/api/data", headers={"Origin": "null"})],
        policy=ReplayPolicy(allowed_hosts=frozenset({"app.local"}), allowed_identities=frozenset({"alice"})),
        dispatcher=disp,
    )
    assert wf.findings[0].outcome == WorkflowOutcome.CONFIRMED
