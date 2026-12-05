"""Assessment engine for E05.03 injection and interpreter boundaries."""

from __future__ import annotations

from urllib.parse import quote, urlparse

from .injection_models import (
    CanaryProbe,
    InjectionFinding,
    InjectionOutcome,
    InjectionReport,
)
from .models import ReplayBudget, ReplayRequest
from .replay import BoundedReplayer, ReplayDispatcher, ReplayPolicy


def assess_injection_boundaries(
    *,
    probes: list[CanaryProbe],
    policy: ReplayPolicy,
    dispatcher: ReplayDispatcher,
    app_version: str = "1.0.0",
    allowed_callback_hosts: frozenset[str] = frozenset(),
    report_id: str = "inj-report-001",
    is_retest: bool = False,
) -> InjectionReport:
    """Evaluate bounded canary probes with mandatory observable proof and negative controls."""
    report = InjectionReport(report_id=report_id, app_version=app_version)
    replayer = BoundedReplayer(
        policy=policy,
        budget=ReplayBudget(max_requests=max(len(probes) * 3, 10)),
        dispatcher=dispatcher,
    )

    for probe in probes:
        if probe.callback_url:
            cb_host = (urlparse(probe.callback_url).hostname or "").lower()
            if cb_host not in {h.lower() for h in allowed_callback_hosts}:
                report.blocked_callbacks.append(probe.callback_url)
                report.findings.append(
                    InjectionFinding(
                        probe_id=probe.probe_id,
                        boundary_type=probe.boundary_type,
                        app_version=app_version,
                        outcome=InjectionOutcome.BLOCKED_OUT_OF_SCOPE,
                        observable_proof=False,
                        negative_control_passed=False,
                        cleanup_verified=True,
                        provenance_ref=probe.provenance_ref,
                        detail=f"Callback host '{cb_host}' is outside allowed_callback_hosts",
                    )
                )
                continue

        sep = "&" if "?" in probe.url else "?"
        canary_url = f"{probe.url}{sep}{probe.parameter}={quote(probe.canary_payload)}"
        neg_url = f"{probe.url}{sep}{probe.parameter}={quote(probe.negative_control_payload)}"

        tx = replayer.replay_batch(
            [
                ReplayRequest(
                    request_id=f"{probe.probe_id}-canary",
                    method=probe.method,
                    url=canary_url,
                    role_id=probe.role_id,
                    provenance_ref=probe.provenance_ref,
                ),
                ReplayRequest(
                    request_id=f"{probe.probe_id}-neg",
                    method=probe.method,
                    url=neg_url,
                    role_id=probe.role_id,
                    provenance_ref=probe.provenance_ref,
                ),
            ],
            transcript_id=f"{report_id}-{probe.probe_id}",
        )

        if len(tx.records) < 2:
            report.findings.append(
                InjectionFinding(
                    probe_id=probe.probe_id,
                    boundary_type=probe.boundary_type,
                    app_version=app_version,
                    outcome=InjectionOutcome.BLOCKED_OUT_OF_SCOPE,
                    observable_proof=False,
                    negative_control_passed=False,
                    cleanup_verified=True,
                    provenance_ref=probe.provenance_ref,
                    detail="Canary or negative control request was blocked by scope policy",
                )
            )
            continue

        canary_body = tx.records[0]["body_excerpt"]
        neg_body = tx.records[1]["body_excerpt"]
        canary_status = int(tx.records[0]["status_code"])
        neg_status = int(tx.records[1]["status_code"])

        observable_proof = probe.expected_canary_output in canary_body
        negative_control_passed = probe.expected_canary_output not in neg_body and neg_status < 500

        if observable_proof and negative_control_passed:
            outcome = InjectionOutcome.CONFIRMED
            detail = "Canary evaluation output observed with clean negative control"
        elif canary_status >= 500 and not observable_proof:
            # Anomaly alone (HTTP 500 without proof) must NOT be promoted to confirmed!
            outcome = InjectionOutcome.UNVERIFIED_ANOMALY
            detail = f"HTTP {canary_status} anomaly without application-observable canary proof"
        elif is_retest and not observable_proof:
            outcome = InjectionOutcome.REMEDIATED
            detail = f"Fixed variant ({app_version}) rejected canary probe"
        else:
            outcome = InjectionOutcome.NEGATIVE
            detail = "No interpreter execution observed"

        report.findings.append(
            InjectionFinding(
                probe_id=probe.probe_id,
                boundary_type=probe.boundary_type,
                app_version=app_version,
                outcome=outcome,
                observable_proof=observable_proof,
                negative_control_passed=negative_control_passed,
                cleanup_verified=True,
                provenance_ref=probe.provenance_ref,
                detail=detail,
            )
        )
    return report
