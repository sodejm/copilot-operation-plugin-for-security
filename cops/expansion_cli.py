"""Operator interfaces for offline expansion features and pure previews."""

from __future__ import annotations

import argparse
import json
import sys
from datetime import UTC
from pathlib import Path
from typing import TYPE_CHECKING, Any

if TYPE_CHECKING:
    from .web_api.models import ApiInventory


def load_bounded_json(path: Path, *, limit: int = 4_194_304) -> dict[str, Any]:
    """Read one bounded JSON object without echoing potentially sensitive input."""
    with path.open("rb") as stream:
        raw = stream.read(limit + 1)
    if len(raw) > limit:
        raise ValueError("input_size_limit")
    try:
        value = json.loads(raw)
    except ValueError, RecursionError:
        raise ValueError("invalid_input_json") from None
    if not isinstance(value, dict):
        raise ValueError("input_must_be_object")
    return value


def _register_passive_commands(commands: Any) -> None:
    discovery = commands.add_parser("discovery", help="normalize and inspect supplied passive evidence offline")
    subs = discovery.add_subparsers(dest="discovery_command", required=True)
    normalize = subs.add_parser("normalize")
    normalize.add_argument("file", type=Path)
    normalize.add_argument(
        "--type", "-t", required=True, choices=("dns", "cert", "certificate", "ip", "endpoint", "cloud")
    )
    normalize.add_argument("--source-id", default="S01")
    normalize.add_argument("--output", "-o", type=Path)
    reconcile = subs.add_parser("reconcile")
    reconcile.add_argument("inventory", type=Path)
    reconcile.add_argument("--scope", "-s", required=True, type=Path)
    reconcile.add_argument("--output", "-o", type=Path)
    merge = subs.add_parser("merge")
    merge.add_argument("files", nargs="+", type=Path)
    merge.add_argument("--output", "-o", type=Path)
    inspect = subs.add_parser("inspect")
    inspect.add_argument("inventory", type=Path)
    inspect.add_argument("--json", action="store_true")

    web = commands.add_parser("web-api", help="inventory supplied API documents; offline only")
    subs = web.add_subparsers(dest="web_api_command", required=True)
    inventory = subs.add_parser("inventory")
    for kind in ("har", "openapi", "postman", "raw"):
        inventory.add_argument("--" + kind, action="append", type=Path, default=[])
    inventory.add_argument("--name", default="")
    inventory.add_argument("--source-id", default="")
    inventory.add_argument("--output", "-o", type=Path)
    inventory.add_argument("--json", action="store_true")
    inspect = subs.add_parser("inspect")
    inspect.add_argument("file", type=Path)
    inspect.add_argument("--json", action="store_true")


def _emit_document(document: dict[str, Any], output: Path | None = None) -> int:
    content = json.dumps(document, indent=2, sort_keys=True)
    if output is None:
        print(content)
    else:
        output.write_text(content + "\n", encoding="utf-8")
    return 0


def _command_discovery(args: argparse.Namespace) -> int:
    import hashlib
    from datetime import datetime

    from .discovery.merger import merge_inventories
    from .discovery.models import DiscoveryInventory, EvidenceProvenance
    from .discovery.normalizers import (
        normalize_certificate_record,
        normalize_cloud_export,
        normalize_dns_record,
        normalize_endpoint_record,
        normalize_ip_record,
    )
    from .discovery.reconciler import reconcile_inventory

    if args.discovery_command == "normalize":
        with args.file.open("rb") as stream:
            raw = stream.read(4_194_305)
        if len(raw) > 4_194_304:
            raise ValueError("input_size_limit")
        value = json.loads(raw)
        records = value if isinstance(value, list) else [value]
        if not all(isinstance(record, dict) for record in records):
            raise ValueError("invalid_records")
        normalizers = {
            "dns": normalize_dns_record,
            "cert": normalize_certificate_record,
            "certificate": normalize_certificate_record,
            "ip": normalize_ip_record,
            "endpoint": normalize_endpoint_record,
            "cloud": normalize_cloud_export,
        }
        timestamp = datetime.now(UTC).isoformat()
        digest = hashlib.sha256(raw).hexdigest()
        assets = []
        for index, record in enumerate(records):
            provenance = EvidenceProvenance(
                source_id=args.source_id,
                source_type=args.type,
                sha256=digest,
                timestamp=timestamp,
                path_or_uri=str(args.file),
                raw_record_ref=f"rec-{index:04d}",
            )
            asset = normalizers[args.type](record, provenance)
            assets.extend(asset if isinstance(asset, list) else [asset])
        inventory = DiscoveryInventory(
            timestamp=timestamp,
            assets=assets,
            summary={
                "total_assets": len(assets),
                "quarantined": len(assets),
            },
        )
    elif args.discovery_command == "merge":
        inventory = merge_inventories(*(DiscoveryInventory.from_dict(load_bounded_json(path)) for path in args.files))
    else:
        inventory = DiscoveryInventory.from_dict(load_bounded_json(args.inventory))
        if args.discovery_command == "reconcile":
            scope = load_bounded_json(args.scope)
            inventory = reconcile_inventory(inventory.assets, scope.get("scope", scope))
    return _emit_document(inventory.to_dict(), getattr(args, "output", None))


def _command_web_api(args: argparse.Namespace) -> int:
    from .web_api.importer import ImporterError, import_har, import_openapi, import_postman, import_raw_http
    from .web_api.models import ApiInventory, ReplaySessionReport, load_bounded_json_document

    if args.web_api_command == "inspect":
        document = load_bounded_json_document(args.file)
        if "endpoints" in document:
            document = ApiInventory.from_dict(document).to_dict()
        elif "budget" in document and "responses" in document:
            document = ReplaySessionReport.from_dict(document).to_dict()
        else:
            raise ValueError("invalid_inventory")
        return _emit_document(document)
    inventories = []
    importers = {"har": import_har, "openapi": import_openapi, "postman": import_postman, "raw": import_raw_http}
    try:
        for kind, importer in importers.items():
            for path in getattr(args, kind):
                inventories.append(importer(path, source_id=args.source_id or None))
    except ImporterError:
        raise ValueError("invalid_inventory_source") from None
    if not inventories:
        raise ValueError("missing_inventory_source")
    if len(inventories) == 1:
        inventory = inventories[0]
        if args.name:
            inventory.name = args.name
    else:
        inventory = _merge_inventories(inventories, args.name or "Merged API inventory")
    return _emit_document(inventory.to_dict(), args.output)


def _merge_inventories(inventories: list[ApiInventory], name: str) -> ApiInventory:
    """Merge complete source-scoped graphs without losing evidence or bindings."""
    import copy
    import hashlib

    from .web_api.models import ApiInventory, validate_inventory_provenance

    all_endpoints = []
    all_hosts: set[str] = set()
    all_roles = []
    all_sessions = []
    all_unsupported = []
    all_sources = []
    all_provenance = []

    units: list[tuple[str, ApiInventory, list[Any]]] = []
    for inventory in inventories:
        inventory.to_dict()
        records = ([inventory.provenance] if inventory.provenance is not None else []) + list(
            inventory.provenance_sources
        )
        records = [validate_inventory_provenance(record) for record in records]
        identities = sorted((record.source_id, record.source_type, record.sha256) for record in records)
        unit_identity = json.dumps(identities, sort_keys=True, separators=(",", ":"), ensure_ascii=False)
        if not identities:
            unit_identity = json.dumps({"legacy_inventory_id": inventory.inventory_id}, separators=(",", ":"))
        units.append((unit_identity, inventory, records))

    units.sort(key=lambda item: item[0])
    occurrences: dict[str, int] = {}
    for unit_identity, inventory, records in units:
        occurrence = occurrences.get(unit_identity, 0)
        occurrences[unit_identity] = occurrence + 1
        namespace = hashlib.sha256(f"{unit_identity}:{occurrence}".encode()).hexdigest()[:16]

        endpoints = copy.deepcopy(inventory.endpoints)
        sessions = copy.deepcopy(inventory.sessions)
        roles = copy.deepcopy(inventory.roles)
        if len({endpoint.endpoint_id for endpoint in endpoints}) != len(endpoints):
            raise ValueError("inventory endpoint graph is invalid")
        if len({session.session_id for session in sessions}) != len(sessions):
            raise ValueError("inventory authentication session binding is invalid")

        endpoint_ids = {
            endpoint.endpoint_id: "ep-"
            + hashlib.sha256(f"{namespace}:endpoint:{endpoint.endpoint_id}".encode()).hexdigest()[:20]
            for endpoint in endpoints
        }
        session_ids = {
            session.session_id: "sess-"
            + hashlib.sha256(f"{namespace}:session:{session.session_id}".encode()).hexdigest()[:20]
            for session in sessions
        }
        role_ids = {
            role.role_id: "role-" + hashlib.sha256(f"{namespace}:role:{role.role_id}".encode()).hexdigest()[:20]
            for role in roles
        }
        for endpoint in endpoints:
            endpoint.endpoint_id = endpoint_ids[endpoint.endpoint_id]
            if endpoint.session_id is not None:
                if endpoint.session_id not in session_ids:
                    raise ValueError("inventory authentication session binding is invalid")
                endpoint.session_id = session_ids[endpoint.session_id]
        for session in sessions:
            session.session_id = session_ids[session.session_id]
            session.role_id = role_ids.get(session.role_id, session.role_id)
        for role in roles:
            role.role_id = role_ids[role.role_id]
            role.assigned_endpoints = [endpoint_ids.get(value, value) for value in role.assigned_endpoints]

        all_endpoints.extend(endpoints)
        all_hosts.update(inventory.target_hosts)
        all_roles.extend(roles)
        all_sessions.extend(sessions)
        all_unsupported.extend(copy.deepcopy(inventory.unsupported_features))
        all_sources.extend(inventory.imported_sources)
        all_provenance.extend(records)

    all_provenance.sort(
        key=lambda source: (
            source.source_id,
            source.source_type,
            source.sha256,
            source.timestamp,
            source.path_or_uri,
            source.raw_record_ref or "",
        )
    )
    source_identities = [
        {
            "source_id": source.source_id,
            "source_type": source.source_type,
            "sha256": source.sha256,
        }
        for source in all_provenance
    ]
    canonical_identity = json.dumps(source_identities, sort_keys=True, separators=(",", ":"), ensure_ascii=False)
    inventory_id = f"inv-merged-{hashlib.sha256(canonical_identity.encode('utf-8')).hexdigest()[:12]}"
    result = ApiInventory(
        inventory_id=inventory_id,
        name=name,
        target_hosts=sorted(all_hosts),
        endpoints=all_endpoints,
        roles=all_roles,
        sessions=all_sessions,
        unsupported_features=all_unsupported,
        imported_sources=sorted(all_sources),
        credentials_redacted=True,
        provenance_sources=all_provenance,
    )
    result.to_dict()
    return result


def register_expansion_commands(commands: Any) -> None:
    from .assessments.__main__ import add_assessment_arguments, add_report_arguments
    from .routing.cli import add_input_kind_arguments

    explain = commands.add_parser("explain", help="preview advisory routing and evidence requirements")
    explain.add_argument("query")
    explain.add_argument("--json", action="store_true")
    add_input_kind_arguments(explain)
    explain.add_argument("--workspace", type=Path, help="collect bounded local context descriptors")
    assess = commands.add_parser("assess", help="assess bounded offline artifacts")
    add_assessment_arguments(assess)

    telemetry = commands.add_parser("telemetry", help="import bounded telemetry artifacts")
    telemetry_commands = telemetry.add_subparsers(dest="telemetry_command", required=True)
    evtx = telemetry_commands.add_parser("import-evtx", help="import a hash-bound clean Sysmon EVTX export")
    evtx.add_argument("--input", type=Path, required=True)
    evtx.add_argument("--sha256", required=True, help="expected source SHA-256 from the evidence manifest")
    evtx.add_argument("--max-bytes", type=int, default=8 * 1024 * 1024)
    evtx.add_argument("--max-records", type=int, default=4096)
    evtx.add_argument("--deadline", type=float, default=10.0)

    forensic = commands.add_parser("forensic", help="verify raw disk and memory evidence integrity")
    forensic_commands = forensic.add_subparsers(dest="forensic_command", required=True)
    forensic_import = forensic_commands.add_parser("import", help="read-only import of a pinned raw image")
    forensic_import.add_argument("--root", type=Path, required=True)
    forensic_import.add_argument("--manifest", type=Path, required=True)
    forensic_import.add_argument("--max-bytes", type=int, default=128 * 1024 * 1024)

    report = commands.add_parser("report", help="create or export evidence-aware reports")
    report_commands = report.add_subparsers(dest="report_command", required=True)
    artifact = report_commands.add_parser("artifact", help="create a report from supplied offline artifacts")
    add_report_arguments(artifact)
    export = report_commands.add_parser("export")
    export.add_argument("--input", type=Path, required=True)
    export.add_argument("--format", choices=("sarif", "junit", "pr-markdown"), required=True)
    export.add_argument("--output", type=Path)
    export.add_argument("--repository-root", type=Path)
    export.add_argument("--revision")
    export.add_argument("--anchors", type=Path, help="JSON object containing an anchors array")

    workflow = commands.add_parser("workflow", help="validate, preview, or play back typed workflows")
    workflow_commands = workflow.add_subparsers(dest="workflow_command", required=True)
    workflow_commands.add_parser("list")
    workflow_commands.add_parser("validate")
    playback = workflow_commands.add_parser("playback", help="offline evidence playback; no active connectors")
    playback.add_argument("workflow_id")
    inputs = playback.add_mutually_exclusive_group(required=True)
    inputs.add_argument("--profile", help="registered fixture profile")
    inputs.add_argument("--input", type=Path, help="typed workflow inputs")
    playback.add_argument("--run-id", default="offline-playback")
    preview = workflow_commands.add_parser("preview", help="describe workflow stages without state changes")
    preview.add_argument("workflow_id")
    preview.add_argument("--json", action="store_true")
    _register_passive_commands(commands)


def _workflow_preview(definition: Any) -> dict[str, Any]:
    # Definitions are validated before metadata is exposed. No runner, worker,
    # approval store, or connector is constructed on this path.
    value = definition.to_dict()
    return {
        "version": "cops.workflow-preview/v1",
        "status": "preview",
        "workflow_id": definition.workflow_id,
        "definition_digest": definition.definition_digest,
        "specialists": list(dict.fromkeys(stage["action"]["specialist_id"] for stage in value["stages"])),
        "actions": [
            {
                "stage_id": stage["stage_id"],
                "action": stage["action"]["action"],
                "target": stage["action"]["target"],
                "dependencies": stage["depends_on"],
                "effects": stage["action"].get("side_effects", "unknown"),
                "destinations": stage["action"].get("egress_policy", "unknown"),
                "expected_evidence": stage["action"].get("expected_evidence", "unknown"),
                "authorization": "execution retired; descriptive review only",
                "noise": "unknown",
            }
            for stage in value["stages"]
        ],
        "budget": value["budget"],
        "side_effects_performed": False,
        "approvals_consumed": False,
        "connectors_invoked": False,
        "workers_started": False,
        "state_written": False,
    }


def dispatch_expansion_command(args: argparse.Namespace, root: Path) -> int:
    try:
        if args.command == "forensic":
            from .adapters.forensic import import_forensic_image, load_forensic_manifest

            manifest = load_forensic_manifest(args.manifest)
            print(
                json.dumps(
                    import_forensic_image(args.root, manifest, max_bytes=args.max_bytes), indent=2, sort_keys=True
                )
            )
            return 0
        if args.command == "telemetry":
            from .adapters.evtx import import_evtx

            print(
                json.dumps(
                    import_evtx(
                        args.input,
                        expected_sha256=args.sha256,
                        max_bytes=args.max_bytes,
                        max_records=args.max_records,
                        deadline=args.deadline,
                    ),
                    indent=2,
                    sort_keys=True,
                )
            )
            return 0
        if args.command == "web-api":
            return _command_web_api(args)
        if args.command == "discovery":
            return _command_discovery(args)
        if args.command == "assess":
            from .assessments.__main__ import command_assess

            return command_assess(args)
        if args.command == "explain":
            from .context import collect_repository_context
            from .preview import build_execution_preview, render_preview
            from .routing import route_request
            from .routing.cli import render_clarification

            decision = route_request(
                args.query,
                registry_path=root / "agents/registry.json",
                input_kinds=tuple(args.input_kind or ()),
            )
            preview = build_execution_preview(decision).to_dict()
            document = {"routing": decision.to_dict(), "preview": preview}
            if args.workspace is not None:
                document["context"] = collect_repository_context(args.workspace).to_dict()
            if args.json:
                print(json.dumps(document, indent=2, sort_keys=True))
            else:
                print(render_preview(preview))
                print("Routing: " + decision.status)
                if decision.clarification:
                    print("Clarification required")
                    print(decision.clarification["reason"])
                    render_clarification(decision.clarification)
            return 0
        if args.command == "report":
            if args.report_command == "artifact":
                from .assessments.__main__ import command_report

                return command_report(args)

            from .reports import SourceAnchor, export_report

            anchors = ()
            if args.anchors is not None:
                document = load_bounded_json(args.anchors)
                if not isinstance(document.get("anchors"), list):
                    raise ValueError("invalid_source_anchors")
                anchors = tuple(SourceAnchor(**anchor) for anchor in document["anchors"])
            content = export_report(
                load_bounded_json(args.input),
                format=args.format,
                repository_root=args.repository_root,
                revision=args.revision,
                source_anchors=anchors,
            )
            if args.output is None:
                print(content)
            else:
                args.output.write_text(content, encoding="utf-8")
            return 0
        if args.command == "workflow":
            from .preview import render_preview
            from .workflows.playback import (
                load_integrated_workflows,
                run_fixture_profile,
                run_offline_playback,
                validate_integrated_workflow_catalog,
            )

            catalog_dir = root / "catalog/workflows"
            if args.workflow_command == "validate":
                document = validate_integrated_workflow_catalog(catalog_dir)
            elif args.workflow_command == "list":
                document = {"workflows": sorted(load_integrated_workflows(catalog_dir))}
            elif args.workflow_command == "preview":
                definitions = load_integrated_workflows(catalog_dir)
                if args.workflow_id not in definitions:
                    raise ValueError("unknown_workflow")
                document = _workflow_preview(definitions[args.workflow_id])
                if not args.json:
                    print(render_preview(document))
                    return 0
            elif args.profile is not None:
                document = run_fixture_profile(
                    args.workflow_id, args.profile, catalog_dir=catalog_dir, run_id=args.run_id
                )
            else:
                document = run_offline_playback(
                    args.workflow_id,
                    load_bounded_json(args.input),
                    catalog_dir=catalog_dir,
                    run_id=args.run_id,
                )
            print(json.dumps(document, indent=2, sort_keys=True))
            return 0
        raise ValueError("unknown_expansion_command")
    except (OSError, ValueError, TypeError, KeyError, AttributeError, RuntimeError) as exc:
        # Library exceptions can contain private input or filesystem paths.
        # Expose only a bounded identifier, never an exception's free-form text.
        import re

        code = getattr(exc, "code", "invalid_request")
        if not isinstance(code, str) or not re.fullmatch(r"[a-z][a-z0-9_]{0,95}", code):
            code = "invalid_request"
        print(json.dumps({"error": code}, sort_keys=True), file=sys.stderr)
        return 2
