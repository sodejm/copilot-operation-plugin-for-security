"""Small local CLI. It never imports a network client."""

from __future__ import annotations

import argparse
import hashlib
import json
import sys
from pathlib import Path

from .core import GateError, analyze, canonical, query_intent
from .ingestion import IngestError, Limits, parse_json as bounded_json, read_regular
from .report import markdown

LEGACY_REPORT_FILES = (
    "report.json",
    "graph.json",
    "report.md",
    "remediation-ledger.json",
)


def add_ingestion_flags(command):
    for name in ("file-bytes", "total-bytes", "files", "line-bytes", "records", "json-depth"):
        command.add_argument("--max-" + name, type=int)


def ingestion_overrides(args):
    return {
        name: value
        for name in ("file_bytes", "total_bytes", "files", "line_bytes", "records", "json_depth")
        if (value := getattr(args, "max_" + name, None)) is not None
    }


def add_search_flags(command):
    for name in ("expansions", "frontier", "complete-paths", "partial-paths", "emitted-paths", "report-bytes"):
        command.add_argument("--max-" + name, type=int)


def search_overrides(args):
    return {
        name: value
        for name in ("expansions", "frontier", "complete_paths", "partial_paths", "emitted_paths", "report_bytes")
        if (value := getattr(args, "max_" + name, None)) is not None
    }


def _parse_platforms(value: str) -> tuple[str, ...]:
    from .indicators import SUPPORTED_PLATFORMS

    parts = tuple(p.strip().lower() for p in value.split(",") if p.strip())
    if not parts or any(p not in SUPPORTED_PLATFORMS for p in parts):
        raise GateError(f"unsupported platform list: {value}")
    return parts


def _run_blast_radius(args) -> int:
    from .azure.blast_radius import analyze_manifest_blast_radius
    from .azure.model import AzureError
    from .azure.report import write_files
    from .blast_radius import analyze_blast_radius, analyze_imported_graph, blast_radius_markdown, trace_identity_blast_radius
    from .indicators import derive_indicators, indicators_markdown

    output_dir = args.output or args.output_dir
    if output_dir is None:
        raise GateError("--output or --output-dir is required")
    sources_supplied = sum(bool(x) for x in (args.input, args.azure_manifest, args.from_adapter_export))
    if sources_supplied != 1:
        raise GateError("specify exactly one of --input, --azure-manifest, or --from-adapter-export")

    platforms = _parse_platforms(args.platforms)
    if args.azure_manifest:
        if not args.as_of:
            raise GateError("--as-of is required with --azure-manifest")
        report = analyze_manifest_blast_radius(
            args.azure_manifest,
            args.as_of,
            args.identity,
            tenant=args.tenant,
            limits=ingestion_overrides(args) or None,
            max_hops=args.max_hops,
            max_paths=args.max_paths,
            pseudonymize=args.pseudonymize,
        )
    elif args.from_adapter_export:
        if not args.adapter_source:
            raise GateError("--adapter-source is required with --from-adapter-export")
        from .adapters import AdapterError, import_adapter_export

        try:
            imported = import_adapter_export(
                args.adapter_source,
                args.from_adapter_export,
                scope=args.scope or args.tenant or "adapter-scope",
                tenant=args.tenant,
                as_of=args.as_of,
                limits=ingestion_overrides(args) or None,
            )
        except AdapterError as exc:
            raise GateError(str(exc)) from None
        if args.adapter_source == "azure":
            report = analyze_manifest_blast_radius(
                args.from_adapter_export,
                args.as_of,
                args.identity,
                tenant=args.tenant,
                limits=ingestion_overrides(args) or None,
                max_hops=args.max_hops,
                max_paths=args.max_paths,
                pseudonymize=args.pseudonymize,
            )
        else:
            graph_input = imported.get("graph_input") or {}
            if isinstance(graph_input.get("records"), list):
                report = analyze_imported_graph(
                    imported,
                    args.identity,
                    as_of=args.as_of,
                    search_limits=search_overrides(args) or None,
                    max_depth=args.max_hops or 8,
                )
            elif "nodes" in graph_input and "edges" in graph_input:
                report = trace_identity_blast_radius(
                    graph_input["nodes"],
                    graph_input["edges"],
                    args.identity,
                    max_depth=args.max_hops or 8,
                )
            else:
                raise GateError("imported adapter export did not produce a normalized graph")
    else:
        report = analyze_blast_radius(
            args.input,
            args.identity,
            limits=ingestion_overrides(args) or None,
            search_limits=search_overrides(args) or None,
            max_depth=args.max_hops or 8,
        )

    contents: dict[str, bytes] = {
        "blast-radius.json": canonical(report),
        "blast-radius.md": blast_radius_markdown(report).encode("utf-8"),
    }
    indicator_doc = None
    if not args.no_indicators:
        indicator_doc = derive_indicators(
            report,
            platforms=platforms,
            tenant=args.tenant,
            workspace_id=args.workspace_id,
            time_window_hours=args.time_window_hours,
        )
        contents["indicators.json"] = canonical(indicator_doc)
        contents["indicators.md"] = indicators_markdown(indicator_doc).encode("utf-8")

    marker = {
        "schema_version": "attackpath.completion/v1",
        "run_id": report["run_id"],
        "status": "complete" if report["status"] == "complete_within_model" else report["status"],
        "files": {name: hashlib.sha256(data).hexdigest() for name, data in contents.items()},
    }
    contents["completion.json"] = canonical(marker)
    limit = search_overrides(args).get("report_bytes", 33554432)
    try:
        write_files(output_dir, contents, limit)
    except AzureError as err:
        raise GateError(f"output validation failed: {err}") from err
    summary = {
        "run_id": report["run_id"],
        "status": report["status"],
        "mode": report["mode"],
        "root_identity": report["root_identity"]["query"],
        "resolution_status": report["root_identity"]["resolution_status"],
        "total_paths": report["summary"]["total_paths"],
        "choke_points": report["summary"]["choke_points_count"],
        "indicators": indicator_doc["indicator_count"] if indicator_doc else 0,
        "output_dir": str(output_dir),
    }
    print(json.dumps(summary, sort_keys=True))
    return 0


def _run_derive_indicators(args) -> int:
    from .azure.model import AzureError
    from .azure.report import write_files
    from .indicators import derive_indicators, indicators_markdown

    output_dir = args.output or args.output_dir
    if output_dir is None:
        raise GateError("--output or --output-dir is required")
    platforms = _parse_platforms(args.platforms)
    report_path = Path(args.report).absolute()
    policy = Limits.from_values(ingestion_overrides(args) or None)
    try:
        raw = read_regular(report_path.parent, report_path.name, policy.file_bytes).data
        analysis = bounded_json(raw, policy, max_bytes=policy.file_bytes)
    except IngestError as exc:
        raise GateError(str(exc)) from None
    doc = derive_indicators(
        analysis,
        platforms=platforms,
        tenant=args.tenant,
        workspace_id=args.workspace_id,
        time_window_hours=args.time_window_hours,
    )
    contents = {
        "indicators.json": canonical(doc),
        "indicators.md": indicators_markdown(doc).encode("utf-8"),
    }
    marker = {
        "schema_version": "attackpath.completion/v1",
        "run_id": doc["source_run_id"],
        "status": "complete",
        "files": {name: hashlib.sha256(data).hexdigest() for name, data in contents.items()},
    }
    contents["completion.json"] = canonical(marker)
    try:
        write_files(output_dir, contents, 33554432)
    except AzureError as err:
        raise GateError(f"output validation failed: {err}") from err
    print(json.dumps({"source_run_id": doc["source_run_id"], "indicators": doc["indicator_count"], "output_dir": str(output_dir)}, sort_keys=True))
    return 0


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description="Offline attack path workbench")
    commands = parser.add_subparsers(dest="command", required=True)
    run = commands.add_parser("analyze", help="Analyze a local manifest and export")
    run.add_argument("input", type=Path)
    run.add_argument("--output-dir", required=True, type=Path)
    add_ingestion_flags(run)
    add_search_flags(run)
    intent = commands.add_parser("query-intent", help="Produce an unrendered Wiz query intent")
    intent.add_argument("--start", required=True)
    intent.add_argument("--target", required=True)
    intent.add_argument("--scope", required=True)
    azure = commands.add_parser("analyze-azure", help="Analyze local Azure SDK evidence")
    azure.add_argument("--input", required=True, type=Path)
    azure.add_argument("--as-of", required=True)
    azure.add_argument("--output", required=True, type=Path)
    add_ingestion_flags(azure)
    collection = commands.add_parser("plan-azure-collection", help="Produce a read-only Azure collection plan")
    collection.add_argument("--scope-file", required=True, type=Path)
    collection.add_argument("--output", required=True, type=Path)

    br = commands.add_parser(
        "analyze-blast-radius",
        aliases=["analyze-identity"],
        help="Analyze defensive principal-rooted identity blast radius and potential indicators",
    )
    br.add_argument("--identity", required=True)
    br.add_argument("--input", type=Path)
    br.add_argument("--azure-manifest", type=Path)
    br.add_argument("--from-adapter-export", type=Path)
    br.add_argument("--adapter-source", choices=("wiz", "sentinel", "splunk", "azure"))
    br.add_argument("--scope")
    br.add_argument("--as-of")
    br.add_argument("--tenant")
    br.add_argument("--output", type=Path)
    br.add_argument("--output-dir", type=Path)
    br.add_argument("--no-indicators", action="store_true")
    br.add_argument("--platforms", default="sentinel,splunk,azure,wiz")
    br.add_argument("--workspace-id", default="<WORKSPACE_ID>")
    br.add_argument("--time-window-hours", type=int, default=24)
    br.add_argument("--max-hops", type=int)
    br.add_argument("--max-paths", type=int)
    br.add_argument("--pseudonymize", action="store_true")
    add_ingestion_flags(br)
    add_search_flags(br)

    ind = commands.add_parser("derive-indicators", help="Derive defensive environment indicators from a report")
    ind.add_argument("--report", required=True, type=Path)
    ind.add_argument("--output", type=Path)
    ind.add_argument("--output-dir", type=Path)
    ind.add_argument("--platforms", default="sentinel,splunk,azure,wiz")
    ind.add_argument("--tenant")
    ind.add_argument("--workspace-id", default="<WORKSPACE_ID>")
    ind.add_argument("--time-window-hours", type=int, default=24)
    add_ingestion_flags(ind)

    args = parser.parse_args(argv)
    if args.command in ("analyze-azure", "plan-azure-collection"):
        from .azure.model import AzureError
        from .azure.report import analyze as analyze_azure
        from .azure.report import write_files

        try:
            if args.command == "analyze-azure":
                result = analyze_azure(args.input, args.as_of, args.output, ingestion_overrides(args))
            else:
                from .azure.collection import plan

                result = plan(args.scope_file)
                write_files(args.output, {"collection-plan.json": result}, 4194304)
                result = {"requests": len(result["requests"])}
            print(json.dumps(result, sort_keys=True))
            return 0
        except (AzureError, OSError, ValueError, RecursionError):
            # Source values, local paths and SDK diagnostics are not safe to echo.
            print("attack-path-workbench: Azure input or output validation failed", file=sys.stderr)
            return 2

    if args.command in ("analyze-blast-radius", "analyze-identity"):
        from .azure.model import AzureError

        try:
            return _run_blast_radius(args)
        except (GateError, AzureError, OSError, ValueError, RecursionError):
            print("attack-path-workbench: blast-radius input or output validation failed", file=sys.stderr)
            return 2

    if args.command == "derive-indicators":
        try:
            return _run_derive_indicators(args)
        except (GateError, OSError, ValueError, RecursionError):
            print("attack-path-workbench: indicator derivation input or output validation failed", file=sys.stderr)
            return 2

    try:
        if args.command == "query-intent":
            sys.stdout.buffer.write(canonical(query_intent(args.start, args.target, args.scope)))
            return 0
        if args.output_dir.exists():
            raise GateError(f"output directory exists: {args.output_dir}")
        report = analyze(args.input, ingestion_overrides(args), search_overrides(args))
        ledger = {
            "schema_version": "attackpath.ledger/v1",
            "run_id": report["run"]["run_id"],
            "actions": report["actions"],
        }
        contents = {
            "report.json": canonical(report),
            "graph.json": canonical(report["graph"]),
            "report.md": markdown(report).encode("utf-8"),
            "remediation-ledger.json": canonical(ledger),
        }
        marker = {
            "schema_version": "attackpath.completion/v1",
            "run_id": report["run"]["run_id"],
            "status": "complete",
            "files": {name: hashlib.sha256(contents[name]).hexdigest() for name in LEGACY_REPORT_FILES},
        }
        # The completion marker is deliberately last and hashes the exact bytes
        # passed to the descriptor-anchored writer for all four legacy reports.
        contents["completion.json"] = canonical(marker)
        from .azure.model import AzureError
        from .azure.report import write_files

        limit = search_overrides(args).get("report_bytes", 33554432)
        try:
            write_files(args.output_dir, contents, limit)
        except AzureError as err:
            raise GateError(f"output validation failed: {err}") from err
        print(json.dumps({"run_id": report["run"]["run_id"], "output_dir": str(args.output_dir)}, sort_keys=True))
        return 0
    except (GateError, OSError, RecursionError):
        print("attack-path-workbench: input or output validation failed", file=sys.stderr)
        return 2


if __name__ == "__main__":
    raise SystemExit(main())
