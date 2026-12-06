"""Offline advisory review roles for critical specialist-routing decisions."""

from __future__ import annotations

from pathlib import Path

from .catalog import get_specialist
from .models import SpecialistProfile, TriadExecutionPlan, TriadMember


def assemble_triad_plan(
    primary_profile: SpecialistProfile,
    task_description: str,
    registry_path: Path | None = None,
) -> TriadExecutionPlan:
    """Describe advisory review roles using the retained Triad response shape.

    This function only assembles text; it does not launch agents or tooling,
    authorize actions, or certify supplied evidence.
    """
    defaults = primary_profile.triad_defaults or {}
    skeptic_id = defaults.get("skeptic_profile_id", "cops-threat-hunter")
    auditor_id = defaults.get("auditor_profile_id", "cops-compliance-auditor")

    skeptic_profile = get_specialist(skeptic_id, registry_path)
    auditor_profile = get_specialist(auditor_id, registry_path)

    # Domain labels identify advisory profiles, not available execution engines.
    if primary_profile.domain == "offensive-security":
        primary_focus = (
            "Review supplied vulnerability evidence and defensive detection coverage offline; record missing context."
        )
        skeptic_focus = "Challenge vulnerability assumptions and compare benign explanations against supplied evidence."
        auditor_focus = "Review supplied evidence provenance, scope descriptions, and unresolved coverage gaps."
    elif primary_profile.domain == "incident-forensics":
        primary_focus = "Review supplied incident timelines and evidence offline; draft containment recommendations for human review."
        skeptic_focus = (
            "Challenge inferred incident impact and document alternatives and uncertainty in supplied records."
        )
        auditor_focus = "Review recorded chain of custody and identify missing evidence or provenance."
    elif primary_profile.domain == "identity-exposure":
        primary_focus = (
            "Analyze supplied identity entitlement exports offline and document candidate privilege relationships."
        )
        skeptic_focus = "Compare claimed privilege relationships with constraints recorded in supplied exports; flag missing tenant context."
        auditor_focus = "Review supplied least-privilege evidence, available hashes, and stated policy requirements."
    else:
        primary_focus = "Review supplied evidence offline and formulate findings with explicit limitations."
        skeptic_focus = "Challenge assumptions, evaluate benign alternatives, and check for confirmation bias."
        auditor_focus = "Review supplied provenance, available evidence hashes, and reproducibility limits."

    primary_member = TriadMember(
        role="primary",
        specialist_id=primary_profile.id,
        display_name=primary_profile.display_name,
        review_focus=primary_focus,
        deliverable="Offline evidence review with candidate findings and explicit limitations.",
    )
    skeptic_member = TriadMember(
        role="skeptic",
        specialist_id=skeptic_profile.id,
        display_name=skeptic_profile.display_name,
        review_focus=skeptic_focus,
        deliverable="Review notes identifying disputed claims, missing context, and benign alternatives.",
    )
    auditor_member = TriadMember(
        role="auditor",
        specialist_id=auditor_profile.id,
        display_name=auditor_profile.display_name,
        review_focus=auditor_focus,
        deliverable="Evidence provenance review with unresolved gaps; no certification or authorization is issued.",
    )

    handoff_steps = (
        f"1. Advisory only: Router proposes Primary Specialist ({primary_profile.id}); no agents or tools are launched.",
        "2. Primary drafts an offline review from supplied evidence, noting provenance and limitations.",
        f"3. Proposed Domain Skeptic ({skeptic_profile.id}) reviews the draft's assumptions and alternatives.",
        "4. Disputed or unsupported claims remain candidate findings with explicit evidence gaps.",
        f"5. Proposed Evidence Auditor ({auditor_profile.id}) reviews the reconciled evidence references.",
        "6. Auditor compares available hashes and provenance records; absent or unverifiable evidence remains unresolved.",
        "7. Record advisory findings and remaining uncertainty; this review grants no execution access or evidence certification.",
    )

    return TriadExecutionPlan(
        task_description=task_description,
        criticality="critical",
        primary=primary_member,
        skeptic=skeptic_member,
        auditor=auditor_member,
        handoff_steps=handoff_steps,
    )
