"""Capability reconciliation and truth-in-advertising auditor for COPS."""

from __future__ import annotations

import json
from pathlib import Path
from typing import Any

from cops.evidence.canonical import EvidenceError, canonical, utc_now
from cops.evidence.validation import _check

from .models import CapabilityEntry, CapabilityTruthError

ROOT: Path = Path(__file__).resolve().parents[2]


# Synthetic fixtures prove offline parsing, not laboratory readiness.

# Plugins categorized as 'planned' are scoping and planning only
PLANNED_PLUGIN_IDS: set[str] = {
    "attack-surface-planner",
    "offensive-engagement-workbench",
}


def build_capability_registry(root: Path = ROOT) -> dict[str, Any]:
    """Inspect all plugins, specialist profiles, and scenarios to build the reconciled capability registry."""
    capabilities: list[dict[str, Any]] = []

    # 1. Inspect Plugins
    plugins_index_path = root / "catalog" / "plugins.json"
    if not plugins_index_path.is_file():
        raise CapabilityTruthError("missing_catalog", f"plugins index missing at {plugins_index_path}")
    plugins_index = json.loads(plugins_index_path.read_text(encoding="utf-8"))

    for p in plugins_index["plugins"]:
        pid = p["id"]
        pkg_path = root / p["path"] / "package.json"
        if not pkg_path.is_file():
            raise CapabilityTruthError("missing_package", f"package.json missing for plugin {pid} at {pkg_path}")
        pkg = json.loads(pkg_path.read_text(encoding="utf-8"))

        support = pkg.get("support", {})
        live_int = support.get("live_integration", "unverified")

        # Determine mode
        if live_int == "validated":
            mode = "live-validated"
            # A manifest is a claim, not verified execution evidence. Keep the
            # claim visible so the audit rejects it until a verifier is added.
            live_verified = False
        elif pid in PLANNED_PLUGIN_IDS:
            mode = "planned"
            live_verified = False
        else:
            mode = "import"
            live_verified = False

        # Limitations / boundaries
        limitations = pkg.get("limitations", [])
        boundaries = "; ".join(limitations) if limitations else pkg.get("summary", "Offline security capability.")

        # Evidence requirements
        if mode == "import":
            ev_reqs = [
                "Local static file/manifest parsing",
                "Deterministic AST/schema validation",
                "Zero live service mutation",
            ]
        elif mode == "live-validated":
            ev_reqs = [
                "cops.evidence/v1 receipt bundle",
                "Operator authorization receipt",
                "Live environment execution log",
            ]
        else:
            ev_reqs = ["Supplied local scope or evidence", "Offline planning output; no execution evidence"]

        entry = CapabilityEntry(
            id=pid,
            name=pkg.get("display_name", p["name"]),
            kind="plugin",
            mode=mode,
            domain=p.get("primary_category", "general"),
            validation_status="validated" if support.get("structural_validation") == "validated" else "unverified",
            truth_boundaries=boundaries,
            evidence_requirements=ev_reqs,
            live_evidence_verified=live_verified,
        )
        capabilities.append(entry.to_dict())

    # 2. Inspect Specialist Agent Profiles
    agents_registry_path = root / "agents" / "registry.json"
    if not agents_registry_path.is_file():
        raise CapabilityTruthError("missing_agents_registry", f"agents registry missing at {agents_registry_path}")
    agents_reg = json.loads(agents_registry_path.read_text(encoding="utf-8"))

    for spec in agents_reg["specialists"]:
        entry = CapabilityEntry(
            id=spec["id"],
            name=spec["display_name"],
            kind="specialist",
            mode="planned",  # Specialist profiles are advisory/planning personas
            domain=spec.get("domain", "cybersecurity"),
            validation_status="validated",
            truth_boundaries=(
                "Offline advisory and supplied-evidence review profile. Active execution, "
                "worker dispatch and authorization issuance are retired."
            ),
            evidence_requirements=[
                "Specialist profile frontmatter validation",
                "Canonical routing metadata and explicit handoff capability mapping",
                "Contract file presence",
            ],
            live_evidence_verified=False,
        )
        capabilities.append(entry.to_dict())

    # 3. Inspect Canonical Scenarios
    scenarios_path = root / "catalog" / "scenarios.json"
    if not scenarios_path.is_file():
        raise CapabilityTruthError("missing_scenarios", f"scenarios registry missing at {scenarios_path}")
    scenarios_data = json.loads(scenarios_path.read_text(encoding="utf-8"))

    for s in scenarios_data["scenarios"]:
        mode = "live-validated" if s.get("coverage_mode") == "live-validated" else "planned"
        live_verified = False

        bounds = "Historical catalog reference only; no supported scenario execution, adapters, workers or laboratory readiness."
        ev_reqs = [
            f"Pinned research source {s.get('provenance', {}).get('source_id', 'unknown')}",
            "MITRE ATT&CK technique mapping",
            "Historical catalog metadata; no execution evidence implied",
        ]

        entry = CapabilityEntry(
            id=s["scenario_id"],
            name=s["title"],
            kind="scenario",
            mode=mode,
            domain=s.get("family_id", "security-scenario"),
            validation_status="validated",
            truth_boundaries=bounds,
            evidence_requirements=ev_reqs,
            live_evidence_verified=live_verified,
        )
        capabilities.append(entry.to_dict())

    # Summarize
    by_kind = {
        "plugin": sum(1 for c in capabilities if c["kind"] == "plugin"),
        "specialist": sum(1 for c in capabilities if c["kind"] == "specialist"),
        "scenario": sum(1 for c in capabilities if c["kind"] == "scenario"),
    }
    by_mode = {
        "planned": sum(1 for c in capabilities if c["mode"] == "planned"),
        "import": sum(1 for c in capabilities if c["mode"] == "import"),
        "laboratory": sum(1 for c in capabilities if c["mode"] == "laboratory"),
        "live-validated": sum(1 for c in capabilities if c["mode"] == "live-validated"),
    }

    doc = {
        "schema_version": "cops.capabilities/v1",
        "updated_at": utc_now(),
        "summary": {
            "total_capabilities": len(capabilities),
            "by_kind": by_kind,
            "by_mode": by_mode,
        },
        "capabilities": capabilities,
    }

    # Validate against schema
    schema_path = root / "catalog" / "schemas" / "capability-registry.schema.json"
    if schema_path.is_file():
        schema = json.loads(schema_path.read_text(encoding="utf-8"))
        try:
            canonical(doc)
            _check(doc, schema)
        except EvidenceError as err:
            raise CapabilityTruthError(err.code, f"capability registry schema validation failed: {err}") from err

    return doc


def audit_capabilities(root: Path = ROOT, registry_data: dict[str, Any] | None = None) -> dict[str, Any]:
    """Perform deterministic truth-in-advertising audit across all capabilities.

    Rules enforced:
    1. Unverified Live Claims: No capability may claim 'live-validated' mode or 'live_integration: validated'
       without verified live evidence records.
    2. Truth Boundaries: Every capability must specify non-empty truth boundaries.
    3. Descriptive Drift: IDs and summary counts must match the canonical catalogs.
    4. Specialist Advisory Constraints: Specialists provide offline advice and registered offline skill commands only.
    """
    if registry_data is None:
        registry_data = build_capability_registry(root)

    capabilities = registry_data["capabilities"]
    summary = registry_data["summary"]

    # Rule 1: No unverified live-validated claims
    for cap in capabilities:
        cid = cap["id"]
        mode = cap["mode"]
        live_verified = cap.get("live_evidence_verified", False)

        if mode == "live-validated" or live_verified:
            raise CapabilityTruthError(
                "unverified_live_claim",
                f"Capability '{cid}' claims verified live execution, but no live-evidence verifier is registered.",
            )

        # Check for empty boundaries
        if not cap.get("truth_boundaries", "").strip():
            raise CapabilityTruthError("missing_truth_boundary", f"Capability '{cid}' has empty truth_boundaries.")

    # Rule 2: Check plugin package.json live_integration values directly
    plugins_index_path = root / "catalog" / "plugins.json"
    if plugins_index_path.is_file():
        plugins_index = json.loads(plugins_index_path.read_text(encoding="utf-8"))
        for p in plugins_index["plugins"]:
            pkg_path = root / p["path"] / "package.json"
            if pkg_path.is_file():
                pkg = json.loads(pkg_path.read_text(encoding="utf-8"))
                support = pkg.get("support", {})
                live_int = support.get("live_integration")
                if live_int == "validated":
                    raise CapabilityTruthError(
                        "unverified_live_integration",
                        f"Plugin '{p['id']}' claims live_integration: validated, but no live-evidence verifier is registered.",
                    )

    # Rule 3: Compare identities as well as totals; equal counts can hide missing entries.
    sources = {
        "plugin": ("catalog/plugins.json", "plugins", "id"),
        "specialist": ("agents/registry.json", "specialists", "id"),
        "scenario": ("catalog/scenarios.json", "scenarios", "scenario_id"),
    }
    expected_counts = {}
    for kind, (relative, key, id_key) in sources.items():
        source = json.loads((root / relative).read_text(encoding="utf-8"))
        expected = {entry[id_key] for entry in source[key]}
        actual = [cap["id"] for cap in capabilities if cap["kind"] == kind]
        expected_counts[kind] = len(expected)
        if len(actual) != len(set(actual)) or set(actual) != expected:
            raise CapabilityTruthError("catalog_descriptive_drift", f"{kind} IDs differ from {relative}.")
    actual_modes = {
        mode: sum(cap["mode"] == mode for cap in capabilities)
        for mode in ("planned", "import", "laboratory", "live-validated")
    }
    if (
        summary["by_kind"] != expected_counts
        or summary["total_capabilities"] != len(capabilities)
        or summary["by_mode"] != actual_modes
    ):
        raise CapabilityTruthError("catalog_descriptive_drift", "Summary counts differ from canonical entries.")

    return {
        "status": "valid",
        "total_capabilities": summary["total_capabilities"],
        "by_kind": summary["by_kind"],
        "by_mode": summary["by_mode"],
    }


def generate_capability_matrix_markdown(registry_data: dict[str, Any], root: Path = ROOT) -> str:
    """Render a clean Markdown capability matrix distinguishing the 4 operational modes."""
    # Maturity belongs to package metadata; keep the versioned capability schema unchanged.
    plugins = json.loads((root / "catalog/plugins.json").read_text(encoding="utf-8"))["plugins"]
    maturity = {
        plugin["id"]: json.loads((root / plugin["path"] / "package.json").read_text(encoding="utf-8"))["maturity"]
        for plugin in plugins
    }
    caps = registry_data["capabilities"]
    summary = registry_data["summary"]

    lines: list[str] = [
        "## Capability Truth-in-Advertising Mode Matrix",
        "",
        "COPS enforces strict truthfulness regarding the operational readiness of all capabilities.",
        "Capabilities are classified into four explicit operational modes:",
        "",
        "- **`planned`**: Specification, routing persona, or scoping defined; no autonomous runtime execution.",
        "- **`import`**: Offline telemetry, code AST, diff, or export manifest ingestion only; zero live service mutation.",
        "- **`laboratory`**: Reserved historical classification; the laboratory engine is retired and unsupported.",
        "- **`live-validated`**: Reserved historical classification; current live execution is retired and unsupported.",
        "",
        f"**Audit Status**: Validated across {summary['total_capabilities']} capabilities "
        f"({summary['by_kind']['plugin']} plugins, {summary['by_kind']['specialist']} specialist profiles, {summary['by_kind']['scenario']} scenarios).",
        "",
        "| ID | Capability Name | Kind | Maturity | Operational Mode | Practical Truth Boundary |",
        "| :--- | :--- | :---: | :---: | :---: | :--- |",
    ]

    for c in caps:
        boundaries = c["truth_boundaries"]
        # Truncate long descriptions if needed for clean table formatting
        if len(boundaries) > 120:
            boundaries = boundaries[:117] + "..."
        lines.append(
            f"| `{c['id']}` | **{c['name']}** | {c['kind']} | {maturity.get(c['id'], '—')} | `{c['mode']}` | {boundaries} |"
        )

    lines.append("")
    return "\n".join(lines)
