"""CLI handlers for E05 web application and API assessment."""

from __future__ import annotations

import argparse
import json
from pathlib import Path
from typing import Any

from .auth_assessor import assess_access_control
from .auth_models import AuthBoundaryType, ControlledIdentity, ExpectedAccessRule
from .file_assessor import FileBoundaryCase, FileBoundaryType, assess_file_handling
from .importer import import_graphql, import_har, import_openapi, import_websocket_log
from .injection_assessor import assess_injection_boundaries
from .injection_models import CanaryProbe, InterpreterBoundaryType
from .models import ProtocolType, ReplayBudget, ReplayRequest
from .replay import BoundedReplayer, OfflineSyntheticWebDispatcher, ReplayDispatcher, ReplayPolicy, StandardHttpReplayDispatcher
from .routing_assessor import BackendBoundaryCase, BackendBoundaryType, FrontendBackendTopology, assess_backend_boundaries
from .workflow_assessor import ConcurrencyBudget, WorkflowBoundaryType, WorkflowCase, assess_browser_and_workflows


def _load_dispatcher(synthetic_routes: Path | None) -> ReplayDispatcher:
    if not synthetic_routes:
        return StandardHttpReplayDispatcher()
    routes_raw = json.loads(synthetic_routes.read_text(encoding="utf-8"))
    dispatcher = OfflineSyntheticWebDispatcher()
    for r in routes_raw:
        dispatcher.register(
            method=r.get("method", "GET"),
            url=r["url"],
            status_code=int(r.get("status_code", 200)),
            headers=r.get("headers", {}),
            body=r.get("body", ""),
            ws_responses=tuple(r.get("ws_responses", ())),
            role_id=r.get("role_id"),
        )
    return dispatcher


def _emit(payload: dict[str, Any], output: Path | None) -> int:
    text = json.dumps(payload, indent=2, sort_keys=True)
    if output:
        output.write_text(text + "\n", encoding="utf-8")
    else:
        print(text)
    return 0


def build_web_api_parser(subparsers: Any) -> None:
    """Register `cops web-api` subcommands."""
    wa = subparsers.add_parser("web-api", help="Web application and API assessment (E05).")
    wa_sub = wa.add_subparsers(dest="web_api_command", required=True)

    inv_p = wa_sub.add_parser("inventory", help="Import and model web/API application inventories.")
    inv_p.add_argument("--input", required=True, type=Path)
    inv_p.add_argument("--format", choices=["har", "openapi", "graphql", "websocket"], required=True)
    inv_p.add_argument("--app-name", default="web-api-app")
    inv_p.add_argument("--output", type=Path)

    rep_p = wa_sub.add_parser("replay", help="Execute bounded HTTP/GraphQL/WebSocket replay.")
    rep_p.add_argument("--requests", required=True, type=Path)
    rep_p.add_argument("--allowed-hosts", required=True)
    rep_p.add_argument("--allowed-identities", default="anonymous")
    rep_p.add_argument("--max-requests", type=int, default=50)
    rep_p.add_argument("--max-redirects", type=int, default=3)
    rep_p.add_argument("--scope-ref", default="ROE-WEB-API")
    rep_p.add_argument("--synthetic-routes", type=Path)
    rep_p.add_argument("--output", type=Path)

    for cmd_name, help_text in [
        ("access-control", "Validate authentication, authorization, JWT, OAuth, and mass assignment."),
        ("injection", "Validate injection and interpreter boundaries with canary proofs."),
        ("file-handling", "Validate file traversal, inclusion, upload, and disclosure boundaries."),
        ("backend-boundaries", "Validate SSRF, request smuggling, host-header/cache, and protocol boundaries."),
        ("workflows", "Validate browser (XSS/CSRF/CORS) and business-logic workflows."),
    ]:
        p = wa_sub.add_parser(cmd_name, help=help_text)
        p.add_argument("--spec", required=True, type=Path, help="Assessment case/matrix JSON file.")
        p.add_argument("--allowed-hosts", required=True)
        p.add_argument("--allowed-identities", default="alice,bob,tester")
        p.add_argument("--synthetic-routes", type=Path)
        p.add_argument("--retest", action="store_true")
        p.add_argument("--output", type=Path)


def command_web_api(args: argparse.Namespace, *, root: Path | None = None) -> int:
    """Execute `cops web-api` subcommands."""
    _ = root
    cmd = args.web_api_command
    if cmd == "inventory":
        raw = json.loads(args.input.read_text(encoding="utf-8"))
        importers = {
            "har": import_har,
            "openapi": import_openapi,
            "graphql": import_graphql,
            "websocket": import_websocket_log,
        }
        inv = importers[args.format](raw, app_name=args.app_name, source_ref=str(args.input))
        return _emit(inv.to_dict(), args.output)

    hosts = frozenset(h.strip() for h in args.allowed_hosts.split(",") if h.strip())
    identities = frozenset(i.strip() for i in args.allowed_identities.split(",") if i.strip())
    policy = ReplayPolicy(allowed_hosts=hosts, allowed_identities=identities)
    dispatcher = _load_dispatcher(args.synthetic_routes)

    if cmd == "replay":
        raw_reqs = json.loads(args.requests.read_text(encoding="utf-8"))
        reqs = [
            ReplayRequest(
                request_id=str(item.get("request_id", f"req-{i}")),
                method=str(item.get("method", "GET")),
                url=str(item["url"]),
                protocol=ProtocolType(item.get("protocol", "https")),
                role_id=str(item.get("role_id", "anonymous")),
                headers=dict(item.get("headers", {})),
                body=str(item.get("body", "")),
                graphql_operation=str(item.get("graphql_operation", "")),
                ws_messages=tuple(item.get("ws_messages", ())),
                provenance_ref=str(item.get("provenance_ref", "")),
            )
            for i, item in enumerate(raw_reqs)
        ]
        replayer = BoundedReplayer(
            policy=policy,
            budget=ReplayBudget(max_requests=args.max_requests, max_redirects=args.max_redirects),
            dispatcher=dispatcher,
        )
        return _emit(replayer.replay_batch(reqs, scope_ref=args.scope_ref).to_dict(), args.output)

    spec = json.loads(args.spec.read_text(encoding="utf-8"))
    if cmd == "access-control":
        c_ids = [ControlledIdentity(**i) for i in spec.get("identities", [])]
        rules = [
            ExpectedAccessRule(
                endpoint_id=r["endpoint_id"],
                method=r["method"],
                url=r["url"],
                role_id=r["role_id"],
                expected_allowed=bool(r["expected_allowed"]),
                shared_access=bool(r.get("shared_access", False)),
                boundary_type=AuthBoundaryType(r.get("boundary_type", "idor_object")),
                body=r.get("body", ""),
                headers=r.get("headers", {}),
            )
            for r in spec.get("matrix", [])
        ]
        return _emit(
            assess_access_control(
                identities=c_ids,
                matrix=rules,
                policy=policy,
                dispatcher=dispatcher,
                app_variant=spec.get("app_variant", "remediated" if args.retest else "vulnerable"),
                test_jwts=spec.get("test_jwts"),
                oauth_requests=spec.get("oauth_requests"),
            ).to_dict(),
            args.output,
        )

    if cmd == "injection":
        probes = [
            CanaryProbe(
                probe_id=p["probe_id"],
                boundary_type=InterpreterBoundaryType(p["boundary_type"]),
                method=p["method"],
                url=p["url"],
                parameter=p["parameter"],
                canary_payload=p["canary_payload"],
                expected_canary_output=p["expected_canary_output"],
                negative_control_payload=p["negative_control_payload"],
                callback_url=p.get("callback_url", ""),
                role_id=p.get("role_id", "tester"),
            )
            for p in spec.get("probes", [])
        ]
        return _emit(
            assess_injection_boundaries(
                probes=probes,
                policy=policy,
                dispatcher=dispatcher,
                app_version=spec.get("app_version", "1.0.0"),
                allowed_callback_hosts=frozenset(spec.get("allowed_callback_hosts", [])),
                is_retest=args.retest,
            ).to_dict(),
            args.output,
        )

    if cmd == "file-handling":
        cases = [
            FileBoundaryCase(
                case_id=c["case_id"],
                boundary_type=FileBoundaryType(c["boundary_type"]),
                method=c["method"],
                url=c["url"],
                parameter=c.get("parameter", "file"),
                probe_value=c.get("probe_value", "../../canary.txt"),
                expected_canary_marker=c.get("expected_canary_marker", "COPS-FILE-CANARY"),
                upload_artifact_name=c.get("upload_artifact_name", ""),
                cleanup_url=c.get("cleanup_url", ""),
                role_id=c.get("role_id", "tester"),
            )
            for c in spec.get("cases", [])
        ]
        return _emit(
            assess_file_handling(cases=cases, policy=policy, dispatcher=dispatcher, is_retest=args.retest).to_dict(),
            args.output,
        )

    if cmd == "backend-boundaries":
        topo = FrontendBackendTopology(
            frontend_host=spec["topology"]["frontend_host"],
            backend_host=spec["topology"]["backend_host"],
            proxy_hops=tuple(spec["topology"].get("proxy_hops", ())),
        )
        cases = [
            BackendBoundaryCase(
                case_id=c["case_id"],
                boundary_type=BackendBoundaryType(c["boundary_type"]),
                method=c["method"],
                url=c["url"],
                correlation_token=c["correlation_token"],
                callback_or_backend_url=c.get("callback_or_backend_url", ""),
                host_header_override=c.get("host_header_override", ""),
                role_id=c.get("role_id", "tester"),
            )
            for c in spec.get("cases", [])
        ]
        return _emit(
            assess_backend_boundaries(
                topology=topo,
                cases=cases,
                policy=policy,
                dispatcher=dispatcher,
                allowed_backend_hosts=frozenset(spec.get("allowed_backend_hosts", [])),
                is_retest=args.retest,
            ).to_dict(),
            args.output,
        )

    if cmd == "workflows":
        cases = [
            WorkflowCase(
                case_id=c["case_id"],
                boundary_type=WorkflowBoundaryType(c["boundary_type"]),
                method=c["method"],
                url=c["url"],
                role_id=c.get("role_id", "alice"),
                headers=c.get("headers", {}),
                body=c.get("body", ""),
                expected_invariant=c.get("expected_invariant", ""),
                canary_marker=c.get("canary_marker", ""),
                executed_effect_marker=c.get("executed_effect_marker", ""),
                reverse_url=c.get("reverse_url", ""),
                concurrency_count=int(c.get("concurrency_count", 1)),
            )
            for c in spec.get("cases", [])
        ]
        return _emit(
            assess_browser_and_workflows(
                cases=cases,
                policy=policy,
                dispatcher=dispatcher,
                budget=ConcurrencyBudget(**spec.get("budget", {})),
                is_retest=args.retest,
            ).to_dict(),
            args.output,
        )

    return 2
