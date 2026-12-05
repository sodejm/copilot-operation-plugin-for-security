"""Data models for E05.03 injection and interpreter boundary assessment."""

from __future__ import annotations

from dataclasses import asdict, dataclass, field
from enum import Enum
from typing import Any


class InterpreterBoundaryType(str, Enum):
    SQL_INJECTION = "sql_injection"
    NOSQL_INJECTION = "nosql_injection"
    COMMAND_INJECTION = "command_injection"
    SSTI = "ssti"
    XXE = "xxe"
    DESERIALIZATION = "deserialization"
    PROTOTYPE_POLLUTION = "prototype_pollution"


class InjectionOutcome(str, Enum):
    CONFIRMED = "confirmed"
    REMEDIATED = "remediated"
    UNVERIFIED_ANOMALY = "unverified_anomaly"
    BLOCKED_OUT_OF_SCOPE = "blocked_out_of_scope"
    NEGATIVE = "negative"


@dataclass(frozen=True)
class CanaryProbe:
    """Bounded harmless canary probe with baseline, negative control, and provenance."""

    probe_id: str
    boundary_type: InterpreterBoundaryType
    method: str
    url: str
    parameter: str
    canary_payload: str
    expected_canary_output: str
    negative_control_payload: str
    callback_url: str = ""
    role_id: str = "tester"
    provenance_ref: str = "COPS-E05.03"

    def to_dict(self) -> dict[str, Any]:
        d = asdict(self)
        d["boundary_type"] = self.boundary_type.value
        return d


@dataclass(frozen=True)
class InjectionFinding:
    """Differential proof + negative control result for an interpreter boundary."""

    probe_id: str
    boundary_type: InterpreterBoundaryType
    app_version: str
    outcome: InjectionOutcome
    observable_proof: bool
    negative_control_passed: bool
    cleanup_verified: bool
    provenance_ref: str
    detail: str

    def to_dict(self) -> dict[str, Any]:
        d = asdict(self)
        d["boundary_type"] = self.boundary_type.value
        d["outcome"] = self.outcome.value
        return d


@dataclass
class InjectionReport:
    """Consolidated E05.03 injection and interpreter boundary assessment report."""

    report_id: str
    app_version: str
    findings: list[InjectionFinding] = field(default_factory=list)
    blocked_callbacks: list[str] = field(default_factory=list)

    def to_dict(self) -> dict[str, Any]:
        return {
            "report_id": self.report_id,
            "app_version": self.app_version,
            "findings": [f.to_dict() for f in self.findings],
            "blocked_callbacks": list(self.blocked_callbacks),
        }
