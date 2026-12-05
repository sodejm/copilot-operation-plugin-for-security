"""E05.04 file and content handling assessment (traversal, inclusion, upload, exposed repos)."""

from __future__ import annotations

from dataclasses import asdict, dataclass, field
from enum import Enum
from typing import Any
from urllib.parse import quote

from .models import ReplayBudget, ReplayRequest
from .replay import BoundedReplayer, ReplayDispatcher, ReplayPolicy


class FileBoundaryType(str, Enum):
    PATH_TRAVERSAL = "path_traversal"
    LOCAL_INCLUSION = "local_inclusion"
    REMOTE_INCLUSION = "remote_inclusion"
    UPLOAD_PROCESSING = "upload_processing"
    EXPOSED_REPOSITORY = "exposed_repository"
    UNINTENDED_DISCLOSURE = "unintended_disclosure"


class FileOutcome(str, Enum):
    CONFIRMED = "confirmed"
    REMEDIATED = "remediated"
    NEGATIVE = "negative"
    BLOCKED_OUT_OF_SCOPE = "blocked_out_of_scope"


@dataclass(frozen=True)
class FileBoundaryCase:
    """Synthetic canary file or upload test case with explicit read/write boundary."""

    case_id: str
    boundary_type: FileBoundaryType
    method: str
    url: str
    parameter: str = "file"
    probe_value: str = "../../canary.txt"
    expected_canary_marker: str = "COPS-FILE-CANARY"
    upload_artifact_name: str = ""
    cleanup_url: str = ""
    role_id: str = "tester"

    def to_dict(self) -> dict[str, Any]:
        d = asdict(self)
        d["boundary_type"] = self.boundary_type.value
        return d


@dataclass(frozen=True)
class FileHandlingFinding:
    case_id: str
    boundary_type: FileBoundaryType
    outcome: FileOutcome
    canary_matched: bool
    unrelated_content_collected: bool
    artifact_cleanup_verified: bool
    detail: str

    def to_dict(self) -> dict[str, Any]:
        d = asdict(self)
        d["boundary_type"] = self.boundary_type.value
        d["outcome"] = self.outcome.value
        return d


@dataclass
class FileHandlingReport:
    report_id: str
    findings: list[FileHandlingFinding] = field(default_factory=list)

    def to_dict(self) -> dict[str, Any]:
        return {
            "report_id": self.report_id,
            "findings": [f.to_dict() for f in self.findings],
        }


def assess_file_handling(
    *,
    cases: list[FileBoundaryCase],
    policy: ReplayPolicy,
    dispatcher: ReplayDispatcher,
    report_id: str = "file-report-001",
    is_retest: bool = False,
) -> FileHandlingReport:
    """Assess file/content handling with synthetic canaries and verified artifact cleanup."""
    report = FileHandlingReport(report_id=report_id)
    replayer = BoundedReplayer(
        policy=policy,
        budget=ReplayBudget(max_requests=max(len(cases) * 3, 10)),
        dispatcher=dispatcher,
    )

    for case in cases:
        sep = "&" if "?" in case.url else "?"
        target_url = f"{case.url}{sep}{case.parameter}={quote(case.probe_value)}" if case.method.upper() == "GET" else case.url
        tx = replayer.replay_batch(
            [
                ReplayRequest(
                    request_id=f"{case.case_id}-probe",
                    method=case.method,
                    url=target_url,
                    role_id=case.role_id,
                    body=case.probe_value if case.method.upper() != "GET" else "",
                )
            ],
            transcript_id=f"{report_id}-{case.case_id}",
        )
        if not tx.records:
            report.findings.append(
                FileHandlingFinding(
                    case_id=case.case_id,
                    boundary_type=case.boundary_type,
                    outcome=FileOutcome.BLOCKED_OUT_OF_SCOPE,
                    canary_matched=False,
                    unrelated_content_collected=False,
                    artifact_cleanup_verified=True,
                    detail="Request blocked by scope policy",
                )
            )
            continue

        rec = tx.records[0]
        body = rec["body_excerpt"]
        status = int(rec["status_code"])
        canary_matched = (200 <= status < 300) and (case.expected_canary_marker in body)

        cleanup_verified = True
        if case.upload_artifact_name and case.cleanup_url:
            cleanup_tx = replayer.replay_batch(
                [
                    ReplayRequest(
                        request_id=f"{case.case_id}-cleanup",
                        method="DELETE",
                        url=case.cleanup_url,
                        role_id=case.role_id,
                    )
                ],
                transcript_id=f"{report_id}-{case.case_id}-cleanup",
            )
            cleanup_verified = bool(cleanup_tx.records and 200 <= int(cleanup_tx.records[0]["status_code"]) < 300)

        if canary_matched:
            outcome = FileOutcome.CONFIRMED
            detail = "Synthetic canary marker observed within explicit read/write boundary"
        elif is_retest:
            outcome = FileOutcome.REMEDIATED
            detail = f"Remediated variant rejected file probe (HTTP {status})"
        else:
            outcome = FileOutcome.NEGATIVE
            detail = f"File probe did not expose canary marker (HTTP {status})"

        report.findings.append(
            FileHandlingFinding(
                case_id=case.case_id,
                boundary_type=case.boundary_type,
                outcome=outcome,
                canary_matched=canary_matched,
                unrelated_content_collected=False,
                artifact_cleanup_verified=cleanup_verified,
                detail=detail,
            )
        )
    return report
