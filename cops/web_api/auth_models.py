"""Data models for E05.02 web/API authentication and authorization assessment."""

from __future__ import annotations

from dataclasses import asdict, dataclass, field
from enum import Enum
from typing import Any


class AuthBoundaryType(str, Enum):
    IDOR_OBJECT = "idor_object"
    FUNCTION_AUTH = "function_authorization"
    SESSION_HANDLING = "session_handling"
    JWT_VALIDATION = "jwt_validation"
    OAUTH_OIDC = "oauth_oidc"
    MASS_ASSIGNMENT = "mass_assignment"


class AccessOutcome(str, Enum):
    PASS = "pass"
    INTENDED_SHARED_ACCESS = "intended_shared_access"
    PRIVILEGE_BOUNDARY_FAILURE = "privilege_boundary_failure"
    VULNERABLE = "vulnerable"
    REMEDIATED = "remediated"
    INCOMPLETE = "incomplete"


@dataclass(frozen=True)
class ControlledIdentity:
    """Controlled test identity with credential reference (no raw secrets)."""

    role_id: str
    privilege_level: str  # e.g., admin, user_a, user_b, anonymous, expired_user
    credential_ref: str
    is_expired: bool = False

    def to_dict(self) -> dict[str, Any]:
        return asdict(self)


@dataclass(frozen=True)
class ExpectedAccessRule:
    """Explicit expected-access matrix entry for an endpoint and identity."""

    endpoint_id: str
    method: str
    url: str
    role_id: str
    expected_allowed: bool
    shared_access: bool = False
    boundary_type: AuthBoundaryType = AuthBoundaryType.IDOR_OBJECT
    body: str = ""
    headers: dict[str, str] = field(default_factory=dict)

    def to_dict(self) -> dict[str, Any]:
        d = asdict(self)
        d["boundary_type"] = self.boundary_type.value
        return d


@dataclass(frozen=True)
class AccessAssertionResult:
    """Application-observable result for one expected-access rule."""

    endpoint_id: str
    role_id: str
    boundary_type: AuthBoundaryType
    expected_allowed: bool
    observed_status: int
    observed_allowed: bool
    outcome: AccessOutcome
    evidence_summary: str

    def to_dict(self) -> dict[str, Any]:
        d = asdict(self)
        d["boundary_type"] = self.boundary_type.value
        d["outcome"] = self.outcome.value
        return d


@dataclass(frozen=True)
class TokenOrOAuthFinding:
    """Finding for JWT, OAuth/OIDC, or mass-assignment boundary checks."""

    finding_id: str
    boundary_type: AuthBoundaryType
    target: str
    outcome: AccessOutcome
    detail: str

    def to_dict(self) -> dict[str, Any]:
        d = asdict(self)
        d["boundary_type"] = self.boundary_type.value
        d["outcome"] = self.outcome.value
        return d


@dataclass
class AccessControlReport:
    """Consolidated E05.02 authentication and authorization assessment report."""

    report_id: str
    app_variant: str  # vulnerable, protected, remediated
    identities_tested: list[str] = field(default_factory=list)
    missing_identities: list[str] = field(default_factory=list)
    assertions: list[AccessAssertionResult] = field(default_factory=list)
    token_and_flow_findings: list[TokenOrOAuthFinding] = field(default_factory=list)
    status: str = "completed"  # completed, incomplete

    def to_dict(self) -> dict[str, Any]:
        return {
            "report_id": self.report_id,
            "app_variant": self.app_variant,
            "identities_tested": list(self.identities_tested),
            "missing_identities": list(self.missing_identities),
            "assertions": [a.to_dict() for a in self.assertions],
            "token_and_flow_findings": [f.to_dict() for f in self.token_and_flow_findings],
            "status": self.status,
        }
