"""Declarative, offline-only facets selected from mixed assessment packages."""

from __future__ import annotations

from textwrap import dedent

OFFENSIVE_SOURCE_SKILLS = (
    "authorized-attack-surface-planning",
    "network-active-discovery",
    "network-data-services",
    "network-developer-interfaces",
    "network-infrastructure-services",
    "network-legacy-and-proxy-services",
    "network-messaging-services",
    "network-passive-discovery",
    "network-remote-and-file-services",
    "ai-agent-mcp-laboratories",
    "ai-provider-assessment",
    "foundry-agent-review",
    "host-linux-privilege-boundaries",
    "host-windows-privilege-boundaries",
    "kubernetes-assessment-context",
    "engagement-intake-and-planning",
    "engagement-specialist-handoffs",
    "model-effort-routing",
    "scenario-laboratory-management",
    "workflow-capability-diagnostics",
    "web-api-inventory-and-replay",
)
EXPLOIT_SOURCE_SKILL = "exploit-versioned-reproduction"


def _asset_launcher(title: str) -> str:
    return dedent(f'''\
        #!/usr/bin/env python3
        """Offline launcher for {title}; it never opens a socket."""
        import runpy
        import sys
        from pathlib import Path

        assets = Path(__file__).resolve().parents[1] / "assets"
        sys.path.insert(0, str(assets))
        runpy.run_path(str(assets / "reader.py"), run_name="__main__")
        ''')


def _workflow(title: str) -> str:
    return dedent(f"""\
        # {title}: offline evidence summary

        This installed facet reads one local JSON export and emits aggregate,
        redacted counts only. It bounds input before JSON parsing, rejects malformed
        records, and never contacts a host, provider, or cluster. It must not probe,
        replay requests, generate attacks, plan an assessment, or change a system.
        Use `python3 scripts/run.py review --input FILE` from this skill's directory
        for a saved export. The bundled `assets/fixture.json` shows the accepted shape.
        Interpret the counts in the context of the supplied file's coverage.
        """)


def _reader_assets(name: str, support: str = "safe_reader.py") -> dict[str, str]:
    """Map a reviewed reader and its exact benign demo fixture into assets/."""
    root = "cops/pack_assets/inventory/"
    return {
        f"{root}{name}.py": "reader.py",
        f"{root}{support}": support,
        f"{root}{name}.json": "fixture.json",
    }


def _spec(source_skill: str, plugin_id: str, description: str, asset_name: str, title: str) -> dict:
    return {
        "source_skill": source_skill,
        "plugin_id": plugin_id,
        "category": "offensive-security",
        "description": description,
        "assets": (),
        "extra_assets": _reader_assets(asset_name),
        "launcher": _asset_launcher(title),
        "workflow": _workflow(title),
    }


SPECS = (
    _spec(
        "network-passive-discovery",
        "attack-surface-planner",
        "Summarize a saved passive-discovery export without collecting data.",
        "passive_observations",
        "Passive discovery evidence",
    ),
    _spec(
        "ai-provider-assessment",
        "foundry-agent-harness",
        "Summarize sanitized saved provider outcome states without calling a provider.",
        "provider_outcomes",
        "Provider outcome evidence",
    ),
    {
        **_spec(
            "foundry-agent-review",
            "foundry-agent-harness",
            "Reconcile outcome and authorization counts in a saved Foundry review report.",
            "foundry_gates",
            "Foundry gate-result evidence",
        ),
        "extra_assets": _reader_assets("foundry_gates", "reader_cli.py"),
    },
    _spec(
        "host-linux-privilege-boundaries",
        "host-assessment-workbench",
        "Summarize a locally supplied Linux export; it does not inspect the host.",
        "linux_controls",
        "Linux host evidence",
    ),
    _spec(
        "host-windows-privilege-boundaries",
        "host-assessment-workbench",
        "Summarize a locally supplied Windows export; it does not inspect the host.",
        "windows_controls",
        "Windows host evidence",
    ),
    _spec(
        "kubernetes-assessment-context",
        "kubernetes-assessment-workbench",
        "Summarize an exported Kubernetes context document without a cluster connection.",
        "kubernetes_context",
        "Kubernetes context evidence",
    ),
    {
        **_spec(
            "web-api-inventory-and-replay",
            "web-api-assessment-workbench",
            "Summarize a local API inventory only; replay is intentionally unavailable.",
            "api_inventory",
            "Local API inventory evidence",
        ),
        "extra_assets": {
            **_reader_assets("api_inventory", "reader_cli.py"),
            "cops/__init__.py": "cops/__init__.py",
            "cops/web_api/importer.py": "cops/web_api/importer.py",
            "cops/web_api/models.py": "cops/web_api/models.py",
            "cops/web_api/sanitization.py": "cops/web_api/sanitization.py",
            "cops/discovery/models.py": "cops/discovery/models.py",
            "cops/evidence/canonical.py": "cops/evidence/canonical.py",
        },
    },
)


EXCLUSIONS = {
    "authorized-attack-surface-planning": "assessment planning is out of scope",
    "network-active-discovery": "active probing is out of scope",
    "network-data-services": "service probing and credential validation are out of scope",
    "network-developer-interfaces": "interface probing can execute or change state",
    "network-infrastructure-services": "protocol probing is out of scope",
    "network-legacy-and-proxy-services": "mixed probe workflow has no separable evidence-only entry point",
    "network-messaging-services": "mixed messaging probe workflow has no separable evidence-only entry point",
    "network-remote-and-file-services": "remote-access probing is out of scope",
    "ai-agent-mcp-laboratories": "laboratory execution is out of scope",
    "engagement-intake-and-planning": "engagement planning is out of scope",
    "engagement-specialist-handoffs": "assessment orchestration is out of scope",
    "model-effort-routing": "not a standalone defensive evidence action",
    "scenario-laboratory-management": "laboratory management is out of scope",
    "workflow-capability-diagnostics": "host/package diagnostics are not user-evidence review",
    EXPLOIT_SOURCE_SKILL: "exploit reproduction is expressly out of scope",
}
