"""Draft deterministic logging guidance from local collector JSON, without deployment."""

from __future__ import annotations

import argparse
import json
import os
import runpy
import stat
import sys
from pathlib import Path

LIMIT = 1024 * 1024
WEB = frozenset(
    {
        "Python Framework: Flask",
        "Python Framework: Django",
        "Python Framework: FastAPI",
        "Java Framework: Spring Boot",
        "Node.js Framework: express",
        "Node.js Framework: fastify",
        "Node.js Framework: koa",
        "Node.js Framework: @nestjs/core",
        "Node.js Framework: next",
    }
)
CLOUD = frozenset({"AWS", "GCP", "Azure", "Oracle Cloud"})
LANGUAGES = frozenset({"Python", "JavaScript", "TypeScript", "Java", "Go", "C#", "Ruby", "PHP", "HCL"})


def require(condition: bool, message: str) -> None:
    if not condition:
        raise ValueError(message)


def unique_object(pairs: list) -> dict:
    result = {}
    for key, value in pairs:
        require(key not in result, "duplicate JSON key")
        result[key] = value
    return result


def reject_constant(_value: str) -> None:
    raise ValueError("non-finite JSON constant")


def read_context(path: Path) -> dict:
    if os.name == "nt":
        assets = Path(__file__).resolve().parents[1]
        collector = runpy.run_path(str(assets / "skills/repository-context/scripts/collect-repository-context.py"))
        descriptor = collector["open_windows_regular_file"](path)
    else:
        require(
            hasattr(os, "O_NOFOLLOW") and hasattr(os, "O_NONBLOCK"),
            "safe no-follow file reads are unavailable on this platform",
        )
        descriptor = os.open(path, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK)
    try:
        opened = os.fstat(descriptor)
        require(stat.S_ISREG(opened.st_mode), "context must be a regular file")
        require(opened.st_size <= LIMIT, "context exceeds 1 MiB limit")
        data = bytearray()
        while len(data) <= LIMIT:
            chunk = os.read(descriptor, min(65536, LIMIT + 1 - len(data)))
            if not chunk:
                break
            data.extend(chunk)
        require(len(data) <= LIMIT, "context exceeds 1 MiB limit")
        finished = os.fstat(descriptor)
        require(
            (opened.st_size, opened.st_mtime_ns, opened.st_ctime_ns)
            == (finished.st_size, finished.st_mtime_ns, finished.st_ctime_ns),
            "context changed during read",
        )
    finally:
        os.close(descriptor)
    return json.loads(data.decode("utf-8"), object_pairs_hook=unique_object, parse_constant=reject_constant)


def recommendation(
    identifier: str,
    title: str,
    environment: str,
    events: list[str],
    steps: list[str],
    validation: str,
    *,
    diagnostic: bool = False,
) -> dict:
    production = environment == "production"
    return {
        "id": identifier,
        "title": title,
        "priority": "P2" if diagnostic else "P1",
        "logging_tier": "tier3_forensic_debug" if diagnostic else "tier1_baseline",
        "environment_applicability": [environment],
        "security_value": "Candidate triage context; coverage and alert utility require local validation.",
        "cost_impact": "Potentially high if enabled broadly" if diagnostic else "Volume and ingestion price unmeasured",
        "recommended_retention": "Disabled by default in production; time-box approved diagnostics"
        if diagnostic and production
        else "Calibrate retention against local policy, data classification and measured volume",
        "relevant_systems_components": ["application logging"],
        "candidate_implementation_files": [],
        "events_to_capture": events,
        "avoid_or_suppress": [
            "Passwords, tokens, authorization headers, cookies, raw request bodies, query payloads and personal data",
            "High-cardinality success/debug events without a measured use case",
        ],
        "technical_steps": steps,
        "example_config": {
            "format": "JSON",
            "environment": environment,
            "debug_enabled_by_default": environment == "development" and diagnostic,
            "fields": [
                "timestamp",
                "event_name",
                "event_category",
                "severity",
                "correlation_id",
                "pseudonymous_actor_id",
                "action",
                "target_type",
                "outcome",
            ],
        },
        "alert_triage_use_cases": ["Correlate denied operations and unusual failure bursts; tune thresholds locally"],
        "validation_steps": [
            validation,
            "Measure event rate, redaction failures and SIEM ingestion cost before rollout",
        ],
        "acceptance_criteria": [
            "Synthetic success/failure events are searchable with correlation IDs",
            "Sensitive-field tests show no raw secret or payload values",
        ],
        "rollout_rollback": "Test in development, stage a limited canary, then revert configuration if cost or redaction checks fail",
        "assumptions_prerequisites": [
            "Analyst maps guidance to actual implementation files and ownership",
            "Retention, access control, event names and alert thresholds need local approval",
        ],
    }


def draft(context: object, environment: str) -> dict:
    require(isinstance(context, dict), "context must be a JSON object")
    require(environment in {"production", "staging", "development"}, "invalid environment")
    languages = context.get("languages")
    require(
        isinstance(languages, dict) and len(languages) <= 100, "languages must be an object with at most 100 entries"
    )
    require(
        all(
            isinstance(key, str) and len(key) <= 256 and type(value) is int and 0 <= value <= 1000000
            for key, value in languages.items()
        ),
        "language counts must be bounded nonnegative integers",
    )
    for key in ("frameworks_and_libraries", "iac_and_cloud"):
        values = context.get(key)
        require(
            isinstance(values, list)
            and len(values) <= 1000
            and all(isinstance(value, str) and len(value) <= 256 for value in values),
            key + " must be a bounded list of strings",
        )
    coverage = context.get("coverage", "unknown")
    require(coverage in ("complete", "partial", "unknown"), "invalid coverage")
    incomplete = context.get("incomplete_coverage")
    require(incomplete is None or type(incomplete) is bool, "incomplete_coverage must be boolean")
    # Missing coverage metadata cannot establish a complete scan. Preserve every partial indicator.
    coverage = (
        "partial" if coverage == "partial" or incomplete is True or context.get("partial_scan_notice") else coverage
    )
    if coverage == "complete" and incomplete is None:
        coverage = "unknown"
    recognized_web = sorted(WEB.intersection(context["frameworks_and_libraries"]))
    recognized_cloud = sorted(CLOUD.intersection(context["iac_and_cloud"]))
    recommendations = [
        recommendation(
            "LOG-BASELINE",
            "Structured security-event baseline",
            environment,
            ["Authentication failures", "Authorization denials", "Security-relevant configuration changes"],
            [
                "Map event producers and their owners before implementation",
                "Use JSON events with stable event names, UTC timestamps and request correlation",
                "Redact at the producer and restrict access at the log sink",
            ],
            "Exercise synthetic allowed/denied operations in a controlled local test and inspect emitted fields",
        ),
        recommendation(
            "LOG-DIAGNOSTICS",
            "Bound diagnostic logging",
            environment,
            ["Sanitized diagnostic event codes during an approved investigation window"],
            ["Gate debug events by environment and expiry", "Rate-limit repetitive diagnostics and bound field sizes"],
            "Verify debug defaults and expiry using synthetic events",
            diagnostic=True,
        ),
    ]
    if recognized_web:
        recommendations.append(
            recommendation(
                "LOG-WEB",
                "Correlate web security outcomes",
                environment,
                ["Route-template and status-class summaries", "Authentication and authorization decisions"],
                [
                    "Attach correlation IDs at request boundaries",
                    "Log route templates instead of raw URLs or parameters",
                    "Aggregate successful traffic; retain relevant denials subject to local policy",
                ],
                "Send synthetic requests in a controlled test; verify correlation and absence of bodies or tokens",
            )
        )
    if recognized_cloud:
        item = recommendation(
            "LOG-CLOUD",
            "Verify cloud audit pipeline coverage",
            environment,
            ["Administrative policy changes", "Audit-sink configuration changes", "Denied privileged operations"],
            [
                "Inventory existing audit sources and sinks from approved exports",
                "Check event-time, actor and outcome mapping with synthetic exported events",
                "Document source-to-SIEM gaps before proposing configuration changes",
            ],
            "Trace a synthetic exported administrative event through a local pipeline fixture",
        )
        item["relevant_systems_components"] = recognized_cloud
        recommendations.append(item)
    return {
        "schema": "cops.logging-recommendations/v1",
        "status": "draft_requires_analyst_review",
        "executive_summary_and_context": {
            "environment": environment,
            "context_coverage": coverage,
            "recognized_languages": sorted(key for key in languages if key in LANGUAGES and languages[key]),
            "recognized_web_frameworks": recognized_web,
            "recognized_clouds": recognized_cloud,
            "coverage_note": "Coverage is reported by the input collector, not independently verified.",
        },
        "environment_calibration_strategy": {
            "production": "Baseline security outcomes; debug disabled by default and enabled only in a time-boxed investigation",
            "staging": "Validate event schema, redaction and measured volume before a production canary",
            "development": "Use synthetic events and bounded diagnostics; never copy production secrets",
        },
        "prioritized_logging_recommendations": recommendations,
        "implementation_plan_and_order": [
            "Map candidates to actual files and owners",
            "Validate redaction and correlation locally",
            "Measure volume and approve retention",
            "Stage a canary with rollback criteria",
        ],
        "cost_notes_and_siem_integration": {
            "estimate_status": "unmeasured",
            "guidance": "Measure events/day, mean bytes/event and sink pricing; tune filters before rollout",
            "mapping": "Map timestamp, event category, pseudonymous actor, action, target type, correlation ID and outcome to the chosen SIEM schema",
        },
        "limitations": [
            "Deterministic technology rules, not implementation or compliance analysis",
            "Unknown technologies may need additional recommendations",
            "No missing-log finding, affordability claim or deployed coverage is established",
            "No code, network, credentials, configuration or remediation execution",
        ],
    }


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    commands = parser.add_subparsers(dest="command", required=True)
    commands.add_parser("demo", help="Draft from bundled synthetic context")
    recommend = commands.add_parser("recommend", help="Draft from local repository-context JSON")
    recommend.add_argument("--context", type=Path, required=True)
    recommend.add_argument("--environment", choices=("production", "staging", "development"), required=True)
    recommend.add_argument("--output", type=Path, help="New output file; existing files are never overwritten")
    args = parser.parse_args(argv)
    try:
        if args.command == "demo":
            result = draft(
                read_context(Path(__file__).resolve().parents[1] / "fixtures/logging-context.json"), "production"
            )
        else:
            result = draft(read_context(args.context), args.environment)
        rendered = json.dumps(result, indent=2, sort_keys=True) + "\n"
        output = getattr(args, "output", None)
        if output is None:
            print(rendered, end="")
        else:
            descriptor = os.open(output, os.O_WRONLY | os.O_CREAT | os.O_EXCL | getattr(os, "O_NOFOLLOW", 0), 0o600)
            with os.fdopen(descriptor, "w", encoding="utf-8") as stream:
                stream.write(rendered)
        return 0
    except OSError, ValueError, RecursionError:
        # Input paths and JSON values may contain secrets or terminal escapes.
        print(
            "error: invalid or unsafe context/output; use a bounded regular JSON file and a new output path",
            file=sys.stderr,
        )
        return 1


if __name__ == "__main__":
    raise SystemExit(main())
