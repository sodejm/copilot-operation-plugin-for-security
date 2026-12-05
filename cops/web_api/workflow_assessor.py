"""E05.06 browser and business workflow assessment (XSS, CSRF, CORS, race conditions, invariants)."""

from __future__ import annotations

from dataclasses import asdict, dataclass, field
from enum import Enum
from typing import Any

from .models import ReplayBudget, ReplayRequest
from .replay import BoundedReplayer, ReplayDispatcher, ReplayPolicy


class WorkflowBoundaryType(str, Enum):
    XSS = "xss"
    CSRF = "csrf"
    CORS = "cors"
    RACE_CONDITION = "race_condition"
    BUSINESS_LOGIC = "business_logic"


class WorkflowOutcome(str, Enum):
    CONFIRMED = "confirmed"
    INPUT_REFLECTED_NOT_EXECUTED = "input_reflected_not_executed"
    REMEDIATED = "remediated"
    NEGATIVE = "negative"
    UNCERTAIN_CLEANUP = "uncertain_cleanup"


@dataclass(frozen=True)
class ConcurrencyBudget:
    """Deterministic concurrency, transaction, and timing bounds."""

    max_concurrent: int = 5
    max_transactions: int = 10
    timeout_seconds: float = 5.0

    def to_dict(self) -> dict[str, Any]:
        return asdict(self)


@dataclass(frozen=True)
class WorkflowCase:
    """Browser or business-logic workflow test case with expected business invariant."""

    case_id: str
    boundary_type: WorkflowBoundaryType
    method: str
    url: str
    role_id: str = "alice"
    headers: dict[str, str] = field(default_factory=dict)
    body: str = ""
    expected_invariant: str = ""
    canary_marker: str = ""
    executed_effect_marker: str = ""
    reverse_url: str = ""
    concurrency_count: int = 1

    def to_dict(self) -> dict[str, Any]:
        d = asdict(self)
        d["boundary_type"] = self.boundary_type.value
        return d


@dataclass(frozen=True)
class WorkflowFinding:
    case_id: str
    boundary_type: WorkflowBoundaryType
    outcome: WorkflowOutcome
    attempted_input_observed: bool
    executed_effect_observed: bool
    invariant_preserved: bool
    transaction_reversed: bool
    detail: str

    def to_dict(self) -> dict[str, Any]:
        d = asdict(self)
        d["boundary_type"] = self.boundary_type.value
        d["outcome"] = self.outcome.value
        return d


@dataclass
class BusinessWorkflowReport:
    report_id: str
    budget: ConcurrencyBudget
    findings: list[WorkflowFinding] = field(default_factory=list)

    def to_dict(self) -> dict[str, Any]:
        return {
            "report_id": self.report_id,
            "budget": self.budget.to_dict(),
            "findings": [f.to_dict() for f in self.findings],
        }


def assess_browser_and_workflows(
    *,
    cases: list[WorkflowCase],
    policy: ReplayPolicy,
    dispatcher: ReplayDispatcher,
    budget: ConcurrencyBudget | None = None,
    report_id: str = "workflow-report-001",
    is_retest: bool = False,
) -> BusinessWorkflowReport:
    """Assess XSS, CSRF, CORS, race conditions, and business logic with invariant & cleanup tracking."""
    cbudget = budget or ConcurrencyBudget()
    report = BusinessWorkflowReport(report_id=report_id, budget=cbudget)
    replayer = BoundedReplayer(
        policy=policy,
        budget=ReplayBudget(max_requests=max(cbudget.max_transactions * 2, 20), timeout_seconds=cbudget.timeout_seconds),
        dispatcher=dispatcher,
    )

    for case in cases:
        tx_count = min(max(case.concurrency_count, 1), cbudget.max_concurrent, cbudget.max_transactions)
        reqs = [
            ReplayRequest(
                request_id=f"{case.case_id}-{i}",
                method=case.method,
                url=case.url,
                role_id=case.role_id,
                headers=dict(case.headers),
                body=case.body,
            )
            for i in range(tx_count)
        ]
        tx = replayer.replay_batch(reqs, transcript_id=f"{report_id}-{case.case_id}")
        if not tx.records:
            report.findings.append(
                WorkflowFinding(
                    case_id=case.case_id,
                    boundary_type=case.boundary_type,
                    outcome=WorkflowOutcome.NEGATIVE,
                    attempted_input_observed=False,
                    executed_effect_observed=False,
                    invariant_preserved=True,
                    transaction_reversed=True,
                    detail="Workflow request blocked or unexecuted",
                )
            )
            continue

        last = tx.records[-1]
        body = last["body_excerpt"]
        resp_headers = {k.lower(): v for k, v in last["response_headers"].items()}
        status = int(last["status_code"])

        attempted_observed = bool(case.canary_marker and case.canary_marker in body)
        executed_observed = bool(case.executed_effect_marker and case.executed_effect_marker in body)

        # CORS check: reflected untrusted or null Origin with credentials
        if case.boundary_type == WorkflowBoundaryType.CORS:
            acao = resp_headers.get("access-control-allow-origin", "")
            acac = resp_headers.get("access-control-allow-credentials", "").lower()
            req_origin = case.headers.get("Origin", "")
            if acao and (acao == req_origin or acao == "null") and (acac == "true" or acao == "null"):
                executed_observed = True

        # Race condition check: more than 1 concurrent transaction succeeded when invariant allows 1
        if case.boundary_type == WorkflowBoundaryType.RACE_CONDITION:
            success_count = sum(1 for r in tx.records if 200 <= int(r["status_code"]) < 300)
            if success_count > 1:
                executed_observed = True

        reversed_ok = True
        if case.reverse_url:
            rev_tx = replayer.replay_batch(
                [ReplayRequest(request_id=f"{case.case_id}-rev", method="POST", url=case.reverse_url, role_id=case.role_id)],
                transcript_id=f"{report_id}-{case.case_id}-rev",
            )
            reversed_ok = bool(rev_tx.records and 200 <= int(rev_tx.records[0]["status_code"]) < 300)

        if not reversed_ok:
            outcome = WorkflowOutcome.UNCERTAIN_CLEANUP
            detail = "Assessment-owned canary transaction could not be verified as reversed"
        elif executed_observed:
            outcome = WorkflowOutcome.CONFIRMED
            detail = f"Executed application effect observed (HTTP {status})"
        elif attempted_observed and not executed_observed:
            outcome = WorkflowOutcome.INPUT_REFLECTED_NOT_EXECUTED
            detail = "Attempted input reflected without executed application/DOM effect"
        elif is_retest:
            outcome = WorkflowOutcome.REMEDIATED
            detail = f"Remediated workflow preserved business invariant (HTTP {status})"
        else:
            outcome = WorkflowOutcome.NEGATIVE
            detail = f"Business invariant preserved (HTTP {status})"

        report.findings.append(
            WorkflowFinding(
                case_id=case.case_id,
                boundary_type=case.boundary_type,
                outcome=outcome,
                attempted_input_observed=attempted_observed,
                executed_effect_observed=executed_observed,
                invariant_preserved=not executed_observed,
                transaction_reversed=reversed_ok,
                detail=detail,
            )
        )
    return report
