"""E05.05 request-routing and backend boundary assessment (SSRF, smuggling, host-header/cache, protocol)."""

from __future__ import annotations

from dataclasses import asdict, dataclass, field
from enum import Enum
from typing import Any
from urllib.parse import quote, urlparse

from .models import ReplayBudget, ReplayRequest
from .replay import BoundedReplayer, ReplayDispatcher, ReplayPolicy


class BackendBoundaryType(str, Enum):
    SSRF = "ssrf"
    REQUEST_SMUGGLING = "request_smuggling"
    HOST_HEADER_CACHE = "host_header_cache"
    PROTOCOL_TRANSITION = "protocol_transition"


class BackendOutcome(str, Enum):
    CONFIRMED = "confirmed"
    REMEDIATED = "remediated"
    NEGATIVE = "negative"
    DENIED_OUT_OF_SCOPE = "denied_out_of_scope"


@dataclass(frozen=True)
class FrontendBackendTopology:
    """Explicit frontend/proxy/backend topology for routing boundary tests."""

    frontend_host: str
    backend_host: str
    proxy_hops: tuple[str, ...] = ()

    def to_dict(self) -> dict[str, Any]:
        return {
            "frontend_host": self.frontend_host,
            "backend_host": self.backend_host,
            "proxy_hops": list(self.proxy_hops),
        }


@dataclass(frozen=True)
class BackendBoundaryCase:
    case_id: str
    boundary_type: BackendBoundaryType
    method: str
    url: str
    correlation_token: str
    callback_or_backend_url: str = ""
    host_header_override: str = ""
    role_id: str = "tester"

    def to_dict(self) -> dict[str, Any]:
        d = asdict(self)
        d["boundary_type"] = self.boundary_type.value
        return d


@dataclass(frozen=True)
class BackendBoundaryFinding:
    case_id: str
    boundary_type: BackendBoundaryType
    correlation_token: str
    outcome: BackendOutcome
    negative_control_passed: bool
    detail: str

    def to_dict(self) -> dict[str, Any]:
        d = asdict(self)
        d["boundary_type"] = self.boundary_type.value
        d["outcome"] = self.outcome.value
        return d


@dataclass
class BackendBoundaryReport:
    report_id: str
    topology: FrontendBackendTopology
    findings: list[BackendBoundaryFinding] = field(default_factory=list)
    denied_destinations: list[str] = field(default_factory=list)

    def to_dict(self) -> dict[str, Any]:
        return {
            "report_id": self.report_id,
            "topology": self.topology.to_dict(),
            "findings": [f.to_dict() for f in self.findings],
            "denied_destinations": list(self.denied_destinations),
        }


def assess_backend_boundaries(
    *,
    topology: FrontendBackendTopology,
    cases: list[BackendBoundaryCase],
    policy: ReplayPolicy,
    dispatcher: ReplayDispatcher,
    allowed_backend_hosts: frozenset[str] = frozenset(),
    report_id: str = "backend-report-001",
    is_retest: bool = False,
) -> BackendBoundaryReport:
    """Assess SSRF, smuggling, host-header/cache, and protocol boundaries with strict scope bounds."""
    report = BackendBoundaryReport(report_id=report_id, topology=topology)
    replayer = BoundedReplayer(
        policy=policy,
        budget=ReplayBudget(max_requests=max(len(cases) * 3, 10)),
        dispatcher=dispatcher,
    )
    allowed_lower = {h.lower() for h in allowed_backend_hosts} | {topology.backend_host.lower()}

    for case in cases:
        if case.callback_or_backend_url:
            dest_host = (urlparse(case.callback_or_backend_url).hostname or "").lower()
            if dest_host not in allowed_lower:
                report.denied_destinations.append(case.callback_or_backend_url)
                report.findings.append(
                    BackendBoundaryFinding(
                        case_id=case.case_id,
                        boundary_type=case.boundary_type,
                        correlation_token=case.correlation_token,
                        outcome=BackendOutcome.DENIED_OUT_OF_SCOPE,
                        negative_control_passed=True,
                        detail=f"Destination host '{dest_host}' denied (outside engagement backend/callback scope)",
                    )
                )
                continue

        headers = {"X-Correlation-ID": case.correlation_token}
        if case.host_header_override:
            headers["Host"] = case.host_header_override

        sep = "&" if "?" in case.url else "?"
        probe_url = (
            f"{case.url}{sep}target={quote(case.callback_or_backend_url)}"
            if case.callback_or_backend_url
            else case.url
        )

        tx = replayer.replay_batch(
            [
                ReplayRequest(
                    request_id=f"{case.case_id}-probe",
                    method=case.method,
                    url=probe_url,
                    role_id=case.role_id,
                    headers=headers,
                ),
                ReplayRequest(
                    request_id=f"{case.case_id}-neg",
                    method=case.method,
                    url=case.url,
                    role_id=case.role_id,
                    headers={"X-Correlation-ID": f"{case.correlation_token}-neg"},
                ),
            ],
            transcript_id=f"{report_id}-{case.case_id}",
        )

        if len(tx.records) < 2:
            report.findings.append(
                BackendBoundaryFinding(
                    case_id=case.case_id,
                    boundary_type=case.boundary_type,
                    correlation_token=case.correlation_token,
                    outcome=BackendOutcome.DENIED_OUT_OF_SCOPE,
                    negative_control_passed=True,
                    detail="Backend boundary probe blocked by scope guard",
                )
            )
            continue

        probe_body = tx.records[0]["body_excerpt"]
        neg_body = tx.records[1]["body_excerpt"]
        probe_status = int(tx.records[0]["status_code"])

        correlated_effect = (200 <= probe_status < 300) and (case.correlation_token in probe_body)
        neg_clean = case.correlation_token not in neg_body

        if correlated_effect and neg_clean:
            outcome = BackendOutcome.CONFIRMED
            detail = "Correlated backend/routing effect observed with clean negative control"
        elif is_retest and not correlated_effect:
            outcome = BackendOutcome.REMEDIATED
            detail = f"Fixed variant blocked routing/backend effect (HTTP {probe_status})"
        else:
            outcome = BackendOutcome.NEGATIVE
            detail = f"No correlated backend boundary effect observed (HTTP {probe_status})"

        report.findings.append(
            BackendBoundaryFinding(
                case_id=case.case_id,
                boundary_type=case.boundary_type,
                correlation_token=case.correlation_token,
                outcome=outcome,
                negative_control_passed=neg_clean,
                detail=detail,
            )
        )
    return report
