"""Tests for specialist discovery and offline advisory routing."""

from __future__ import annotations

import json
from dataclasses import replace

import pytest

from cops.routing.catalog import get_specialist
from cops.routing.classifier import route_request
from cops.routing.cli import main as cli_main
from cops.routing.triad import assemble_triad_plan


def test_route_kql_engineer():
    """Verify routing for Sentinel KQL tasks."""
    decision = route_request("Please help write a high-performance KQL query for Sentinel")
    assert decision.primary_profile.id == "cops-sentinel-kql-engineer"
    assert decision.criticality == "normal"
    assert not decision.interactive_authorization_required
    assert decision.triad_plan is None
    assert "author-sentinel-kql" in decision.recommended_skills


def test_route_pentest_specialist_and_triad():
    """Critical penetration-test requests receive an offline advisory review plan."""
    decision = route_request("Plan an authorized penetration test on internal web services")
    assert decision.primary_profile.id == "cops-pentest-specialist"
    assert decision.criticality == "critical"
    assert not decision.interactive_authorization_required
    assert decision.triad_plan is not None

    triad = decision.triad_plan
    assert triad.primary.specialist_id == "cops-pentest-specialist"
    assert triad.skeptic.specialist_id == "cops-detection-engineer"
    assert triad.auditor.specialist_id == "cops-compliance-auditor"
    assert len(triad.handoff_steps) == 7


def test_route_redteam_operator():
    """Verify routing for red team adversary emulation."""
    decision = route_request("Model red team lateral movement to crown jewels using assumed breach")
    assert decision.primary_profile.id == "cops-redteam-operator"
    assert decision.criticality == "critical"
    assert decision.triad_plan is not None
    assert decision.triad_plan.skeptic.specialist_id == "cops-threat-hunter"


def test_route_incident_responder():
    """Verify routing for containment and incident response."""
    decision = route_request("We have a ransomware incident: calculate blast radius and plan host isolation")
    assert decision.primary_profile.id == "cops-incident-responder"
    assert decision.criticality == "critical"
    assert not decision.interactive_authorization_required
    assert decision.triad_plan is not None
    assert decision.triad_plan.skeptic.specialist_id == "cops-soc-analyst"
    assert decision.triad_plan.auditor.specialist_id == "cops-forensic-collector"


def test_route_forensics_evidence_collector():
    """Verify routing for evidence capture and data collection."""
    decision = route_request("We need to capture forensic evidence envelopes and generate an acquisition receipt")
    assert decision.primary_profile.id == "cops-forensic-collector"
    assert decision.criticality == "normal"
    assert not decision.interactive_authorization_required


def test_route_identity_governance():
    """Verify routing for Entra ID privilege escalation."""
    decision = route_request("Audit Entra ID service principal privilege escalation and toxic combinations")
    assert decision.primary_profile.id == "cops-identity-specialist"
    assert decision.criticality == "critical"
    assert decision.triad_plan is not None
    assert decision.triad_plan.skeptic.specialist_id == "cops-redteam-operator"


@pytest.mark.parametrize(
    "query",
    [
        "Analyze an Active Directory privilege path from this approved offline export",
        "Review an Active Directory trust boundary in this approved offline export",
    ],
)
def test_route_active_directory_path_and_boundary(query):
    """Full Active Directory phrases select the offline AD specialist."""
    decision = route_request(query)
    assert decision.primary_profile.id == "cops-ad-specialist"
    assert not decision.interactive_authorization_required


def test_route_fallback():
    """Verify that an ambiguous query asks for clarification without a silent fallback."""
    decision = route_request("hello, what should we do today?")
    assert decision.status == "clarification_required"
    assert decision.primary_profile is None
    assert decision.confidence < 0.65


def test_direct_profile_mention():
    """Verify that referencing an explicit profile ID matches with high confidence."""
    decision = route_request("Let's talk to cops-logging-architect about audit logs")
    assert decision.primary_profile.id == "cops-logging-architect"
    assert decision.confidence == 0.99


def test_cli_routing_and_listing(capsys):
    """Verify CLI commands run without error."""
    # Test list command
    ret = cli_main(["list"])
    assert ret == 0
    out = capsys.readouterr().out
    assert "cops-pentest-specialist" in out
    assert "cops-sentinel-kql-engineer" in out

    # Test info command
    ret = cli_main(["info", "cops-sentinel-kql-engineer"])
    assert ret == 0
    out = capsys.readouterr().out
    assert "Primary Plugin" in out

    # Test route command
    ret = cli_main(["route", "How do I optimize KQL in Sentinel?", "--json"])
    assert ret == 0
    out = capsys.readouterr().out
    parsed = json.loads(out)
    assert parsed["primary_profile"]["id"] == "cops-sentinel-kql-engineer"


@pytest.mark.parametrize(
    ("domain", "evidence_context"),
    [
        ("offensive-security", "vulnerability evidence"),
        ("incident-forensics", "incident timelines"),
        ("identity-exposure", "identity entitlement exports"),
        ("logging", "supplied evidence"),
    ],
)
def test_triad_roles_are_offline_advisory_reviews(domain, evidence_context):
    profile = replace(get_specialist("cops-pentest-specialist"), domain=domain)
    plan = assemble_triad_plan(profile, "Review this saved evidence")
    assert evidence_context in plan.primary.review_focus
    assert "offline" in plan.primary.review_focus
    assert "no agents or tools are launched" in plan.handoff_steps[0]
    assert "absent or unverifiable evidence remains unresolved" in plan.handoff_steps[5]
    assert "no execution access or evidence certification" in plan.handoff_steps[6]
    assert "no certification or authorization is issued" in plan.auditor.deliverable
    rendered = json.dumps(plan.to_dict()).lower()
    for retired_guidance in (
        "draft vulnerability pocs",
        "execute scoped offensive",
        "operator authorization receipt",
        "cryptographically signed roe",
        "auditor seals and issues",
        "cryptographic evidence audit stamp",
    ):
        assert retired_guidance not in rendered


def test_cli_critical_routing_exposes_advisory_boundary(capsys):
    assert cli_main(["route", "cops-pentest-specialist", "--json"]) == 0
    decision = json.loads(capsys.readouterr().out)
    assert decision["primary_profile"]["id"] == "cops-pentest-specialist"
    # Criticality remains advisory; offline routing requires no execution approval.
    assert decision["interactive_authorization_required"] is False
    assert decision["criticality"] == "critical"
    assert set(decision["triad_plan"]) == {
        "task_description",
        "criticality",
        "primary",
        "skeptic",
        "auditor",
        "handoff_steps",
    }
    assert "Advisory only" in decision["triad_plan"]["handoff_steps"][0]
    assert "no execution access" in decision["triad_plan"]["handoff_steps"][-1]
