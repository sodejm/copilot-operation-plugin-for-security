"""Offline native skill specifications for the artifact and governance workbenches."""

_ARTIFACT_PACKAGE = "artifact-security-workbench"
_ARTIFACT_CATEGORY = "vulnerability-management"
_RUNTIME = "vendor/runtime/"
_REVIEW_FILES = (
    "cops/__init__.py",
    "cops/assessments/__init__.py",
    "cops/assessments/__main__.py",
    "cops/assessments/artifacts.py",
    "cops/assessments/cloud_inputs.py",
    "cops/assessments/network_inputs.py",
    "cops/assessments/reporting.py",
    "cops/assessments/supply_inputs.py",
    "cops/contracts",
    "cops/evidence/__init__.py",
    "cops/evidence/canonical.py",
    "cops/evidence/validation.py",
    "cops/reporting",
    "catalog/schemas/assessment-report.schema.json",
    "catalog/schemas/evidence-envelope.schema.json",
    "catalog/schemas/finding-contract.schema.json",
)
_CRYPTO_FILES = (
    "cops/adapters/__init__.py",
    "cops/adapters/artifacts.py",
    "cops/assessments/crypto_inputs.py",
    "cops/assessments/jwt.py",
)
_DEMO_TIME = "2026-10-15T12:00:00Z"

_LAUNCHER = '''"""Review supplied offline artifacts using the bundled assessment runtime."""

import argparse
import sys
from pathlib import Path

assets = Path(__file__).resolve().parents[1] / "assets"
sys.path.insert(0, str(assets / "vendor" / "runtime"))
from cops.assessments.__main__ import (  # noqa: E402
    add_assessment_arguments,
    add_report_arguments,
    command_assess,
    command_report,
)

CAPABILITY = {capability!r}
EXAMPLE = {example!r}
DEMO_TIME = {demo_time!r}


def main():
    parser = argparse.ArgumentParser(description=__doc__, allow_abbrev=False)
    commands = parser.add_subparsers(dest="command", required=True)

    commands.add_parser("demo", help="assess the bundled synthetic example")
    assess = commands.add_parser("assess", help="assess supplied JSON", allow_abbrev=False)
    add_assessment_arguments(assess, capabilities=(CAPABILITY,))
    assess.set_defaults(handler=command_assess)
    report = commands.add_parser("report", help="assemble an imported-evidence report", allow_abbrev=False)
    add_report_arguments(report, capabilities=(CAPABILITY,))
    report.set_defaults(handler=command_report)

    args = parser.parse_args()
    if args.command == "demo":
        args = parser.parse_args(
            ["assess", CAPABILITY, "--input", str(assets / EXAMPLE), "--as-of", DEMO_TIME]
        )
    return args.handler(args)


if __name__ == "__main__":
    raise SystemExit(main())
'''


def _spec(
    name: str,
    capability: str,
    description: str,
    example: str,
    review: str,
    *,
    category: str = _ARTIFACT_CATEGORY,
    plugin: str = _ARTIFACT_PACKAGE,
    extra_examples: tuple[str, ...] = (),
    extra_runtime: tuple[str, ...] = (),
) -> dict:
    example = f"examples/{example}"
    assets = (
        "LICENSE",
        example,
        *(f"examples/{item}" for item in extra_examples),
        *(_RUNTIME + item for item in (*_REVIEW_FILES, *extra_runtime)),
    )
    extra_assets = {}
    if plugin in {"secrets-remediation-workbench", "network-segmentation-workbench"}:
        shared = f"plugins/{_ARTIFACT_CATEGORY}/{_ARTIFACT_PACKAGE}"
        extra_assets = {f"{shared}/{relative}": relative for relative in assets}
        assets = ()
    return {
        "source_skill": name,
        "plugin_id": plugin,
        "category": category,
        "description": description,
        "module": "",
        "assets": assets,
        "extra_assets": extra_assets,
        "launcher": _LAUNCHER.format(capability=capability, example=example, demo_time=_DEMO_TIME),
        "instructions": (
            f"The demo assesses the synthetic input in `assets/{example}`. "
            "See the workflow reference for the input format and report command."
        ),
        "workflow": f"""# Review local {capability.replace("_", " ")} evidence

Use supplied, authorized JSON with an `artifacts` list. Use the bundled example
at `assets/{example}` as the input envelope reference and pass the
assessment timestamp explicitly. Input is read from a file or standard input.

```sh
python3 "<skill-directory>/scripts/run.py" assess {capability} --input input.json --as-of {_DEMO_TIME}
python3 "<skill-directory>/scripts/run.py" report {capability} --help
```

{review}

Review readiness, analyzed artifact kinds, evidence digests, findings, and stated
limitations. Use `report` with explicit identifiers and a scoped target label to
produce an imported-evidence COPS report. Keep unsupported and unknown outcomes
visible and restrict conclusions to the provided evidence and date.
""",
    }


SPECS = (
    _spec(
        "supply-chain-cicd-workbench",
        "supply_chain",
        "Review local dependency lockfiles, CI definitions, and supplied provenance evidence.",
        "supply-chain.json",
        "Check dependency integrity, registry scope, and workflow permissions from the "
        "supplied exports. Use dated advisory data when available and describe any gaps "
        "in advisory coverage or provenance.",
    ),
    _spec(
        "secrets-remediation-workbench",
        "credential_history",
        "Review redacted credential-history evidence for exposure and recorded containment gaps.",
        "credential-history.json",
        "Supply only redacted history envelopes with opaque occurrence fingerprints, "
        "synthetic or opaque author identifiers, and recorded redaction or rotation flags. "
        "Leave provider revocation and credential validity unknown. Keep raw credential "
        "values and source history out of the input, labels, and report.",
        category="identity-access",
        plugin="secrets-remediation-workbench",
    ),
    _spec(
        "tls-crypto-workbench",
        "transport_identity",
        "Review exported TLS, mTLS and signing configuration using local public evidence.",
        "transport-identity.json",
        "Review host binding, TLS configuration, and client-authentication requirements. "
        "Use only public certificate and key material and synthetic token material. Typed "
        "certificate or signature verification requires local `cryptography==50.0.2`. "
        "Preserve unknown verification outcomes when it is unavailable.",
        extra_runtime=_CRYPTO_FILES,
    ),
    _spec(
        "cloud-posture-workbench",
        "cloud_configuration",
        "Review supplied cloud configuration and rendered workload evidence offline.",
        "cloud-configuration.json",
        "Review broad IAM or RBAC grants, unrestricted ingress, and privileged workloads. "
        "Use rendered configuration or redacted plan exports and preserve differences "
        "between configured, planned, and observed state.",
    ),
    _spec(
        "network-segmentation-workbench",
        "network_segmentation",
        "Review segmentation from supplied policies and previously exported flow and DNS evidence.",
        "network-segmentation-typed.json",
        "Use the typed example for firewall rules, Kubernetes network policy, and saved "
        "flow and DNS evidence. The legacy segmentation-model format is illustrated by "
        "`assets/examples/network-segmentation.json`. Review evidence mismatches and "
        "keep policy intent, dated observations, and unsupported reachability distinct.",
        plugin="network-segmentation-workbench",
        extra_examples=("network-segmentation.json",),
    ),
    _spec(
        "compliance-posture-workbench",
        "compliance_evidence",
        "Review dated control evidence and surface ineffective or unsupported control claims.",
        "input.json",
        "Review control status, framework and version alignment, provenance, evidence "
        "freshness, and ownership. Treat outputs as audit preparation and limit claims "
        "to the supplied control artifacts.",
        category="governance-compliance",
        plugin="governance-evidence-workbench",
    ),
)
