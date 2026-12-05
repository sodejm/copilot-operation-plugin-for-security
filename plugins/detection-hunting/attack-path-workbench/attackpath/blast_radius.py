"""Principal-rooted identity blast radius for illustrative and normalized local graphs."""

from __future__ import annotations

import hashlib
from collections import defaultdict, deque
from html import escape
from pathlib import Path
from typing import Any

from . import VERSION
from .core import GateError, build_graph, canonical, digest, file_hash, normalize, validate_input
from .ingestion import IngestError, Limits, RunBudget, parse_json as bounded_json, read_regular
from .search import SearchLimits, bounded_json_bytes

CLASSIFICATIONS = ("modelled_reachable", "conditional", "latent", "blocked", "unknown")
RANK_ORDER = {name: idx for idx, name in enumerate(CLASSIFICATIONS)}


def _empty_bucket() -> dict[str, list[dict[str, Any]]]:
    return {
        "scopes": [],
        "resources": [],
        "data_planes": [],
        "permissions": [],
        "downstream_identities": [],
    }


def _record_item(
    bucket_map: dict[tuple[str, str], dict[str, Any]],
    key: tuple[str, str],
    base: dict[str, Any],
    path_id: str,
    evidence: list[str],
) -> None:
    existing = bucket_map.get(key)
    if existing is None:
        item = dict(base)
        item["via_path_ids"] = [path_id]
        item["evidence_refs"] = sorted(set(evidence))
        bucket_map[key] = item
    else:
        existing["via_path_ids"] = sorted(set(existing["via_path_ids"] + [path_id]))
        existing["evidence_refs"] = sorted(set(existing["evidence_refs"] + evidence))


def trace_identity_blast_radius(
    nodes: dict[str, dict[str, Any]],
    edges: list[dict[str, Any]],
    identity: str,
    *,
    limits: SearchLimits | None = None,
    max_depth: int = 8,
    run_meta: dict[str, Any] | None = None,
) -> dict[str, Any]:
    """Compute bounded forward reachability and choke points starting from an identity node."""
    limits = limits or SearchLimits()
    if max_depth <= 0:
        raise GateError("max_depth must be positive")
    meta = run_meta or {}

    adjacency: dict[str, list[dict[str, Any]]] = defaultdict(list)
    dependencies: dict[str, list[dict[str, Any]]] = defaultdict(list)
    for edge in edges:
        if edge["record"]["relation"] == "service_depends_on":
            dependencies[edge["record"]["to"]].append(edge)
        else:
            adjacency[edge["record"]["from"]].append(edge)
    for rows in adjacency.values():
        rows.sort(key=lambda e: (e["record"]["id"], e["evidence_id"]))

    root_node = nodes.get(identity)
    partial_reasons: list[str] = []
    if root_node is None:
        resolution_status = "principal_not_found"
        resolved = []
    elif root_node["record"]["node_type"] != "identity":
        resolution_status = "not_an_identity"
        resolved = []
    else:
        resolution_status = "resolved" if root_node["class"] == "observed" else "hypothesis_root"
        resolved = [
            {
                "tenant": root_node["scope"],
                "id": identity,
                "principal_type": "identity",
                "display_name": identity,
                "user_principal_name": None,
                "evidence_refs": [root_node["evidence_id"]],
            }
        ]

    reach_maps: dict[str, dict[str, dict[tuple[str, str], dict[str, Any]]]] = {
        cls: {k: {} for k in _empty_bucket()} for cls in CLASSIFICATIONS
    }
    paths: dict[str, dict[str, Any]] = {}
    expansions = 0

    if resolved:
        root_scope = root_node["scope"]
        root_gaps = [f"{identity}: hypothetical root identity"] if root_node["class"] == "hypothesis" else []
        queue: deque[tuple[str, list[str], list[dict[str, Any]], frozenset[str], list[str], list[str]]] = deque(
            [(identity, [identity], [], frozenset({"identity_root"}), root_gaps, [root_node["evidence_id"]])]
        )
        while queue:
            if expansions >= limits.expansions:
                partial_reasons.append("expansion_limit")
                break
            current, visited, steps, caps, gaps, ev_refs = queue.popleft()
            expansions += 1
            if len(steps) >= max_depth:
                partial_reasons.append("path_depth_limit")
                continue
            for edge in adjacency.get(current, []):
                row = edge["record"]
                dest = row["to"]
                if dest in visited:
                    continue
                missing = sorted(set(row["preconditions"]) - caps)
                step_gaps = list(gaps)
                if missing:
                    step_gaps.append(f"{row['id']}: missing capability {', '.join(missing)}")
                if edge["class"] == "hypothesis":
                    step_gaps.append(f"{row['id']}: hypothetical relationship")
                if nodes[dest]["class"] == "hypothesis":
                    step_gaps.append(f"{dest}: hypothetical node")

                if edge["class"] == "hypothesis" or nodes[dest]["class"] == "hypothesis":
                    cls = "unknown"
                elif missing:
                    cls = "conditional"
                else:
                    cls = "modelled_reachable"

                step_obj = {
                    "rule": row["relation"],
                    "version": VERSION,
                    "resource": dest,
                    "effect": row["postcondition"],
                    "edge_id": row["id"],
                    "from": current,
                    "to": dest,
                    "relation": row["relation"],
                    "preconditions": row["preconditions"],
                    "missing_preconditions": missing,
                    "postcondition": row["postcondition"],
                    "support": edge["class"],
                    "evidence_ref": edge["evidence_id"],
                    "supporting_evidence_refs": [edge["evidence_id"]],
                    "prerequisites": [
                        {
                            "decision": "allowed" if cls == "modelled_reachable" else "unknown",
                            "reasons": sorted(set(step_gaps)),
                            "evidence": [edge["evidence_id"], nodes[dest]["evidence_id"]],
                            "cuts": [row["id"]],
                            "assumptions": [],
                        }
                    ],
                }
                next_steps = steps + [step_obj]
                next_ev = sorted(set(ev_refs + [edge["evidence_id"], nodes[dest]["evidence_id"]]))
                dest_type = nodes[dest]["record"]["node_type"]
                target_kind = (
                    "downstream_identity"
                    if dest_type == "identity"
                    else "data_plane"
                    if dest_type == "data"
                    else "resource"
                )
                target_summary = {
                    "kind": target_kind,
                    "tenant": nodes[dest]["scope"],
                    "id": dest,
                    "scope": nodes[dest]["scope"],
                    "node_type": dest_type,
                }
                if len(paths) >= limits.complete_paths:
                    partial_reasons.append("path_limit")
                    break
                pid = "BR-" + digest([identity, target_summary, next_steps, cls])[:16]
                paths[pid] = {
                    "path_id": pid,
                    "classification": cls,
                    "rank": RANK_ORDER[cls],
                    "start": {"tenant": root_scope, "id": identity},
                    "target_summary": target_summary,
                    "steps": next_steps,
                    "evidence": next_ev,
                    "assumptions": [],
                    "uncertainty": sorted(set(step_gaps)),
                    "cuts": [s["edge_id"] for s in next_steps],
                }
                _record_item(
                    reach_maps[cls]["scopes"],
                    (nodes[dest]["scope"], nodes[dest]["scope"]),
                    {"tenant": nodes[dest]["scope"], "scope": nodes[dest]["scope"], "role": row["relation"]},
                    pid,
                    next_ev,
                )
                _record_item(
                    reach_maps[cls]["permissions"],
                    (nodes[dest]["scope"], f"{row['relation']}|{dest}|{row['postcondition']}"),
                    {
                        "tenant": nodes[dest]["scope"],
                        "plane": "data" if dest_type == "data" else "control",
                        "scope": dest,
                        "action": f"{row['relation']}:{row['postcondition']}",
                    },
                    pid,
                    next_ev,
                )
                if dest_type == "identity":
                    _record_item(
                        reach_maps[cls]["downstream_identities"],
                        (nodes[dest]["scope"], dest),
                        {"tenant": nodes[dest]["scope"], "id": dest, "via_rule": row["relation"]},
                        pid,
                        next_ev,
                    )
                elif dest_type == "data":
                    _record_item(
                        reach_maps[cls]["data_planes"],
                        (nodes[dest]["scope"], dest),
                        {
                            "tenant": nodes[dest]["scope"],
                            "resource_id": dest,
                            "type": "data",
                            "actions": [row["postcondition"]],
                        },
                        pid,
                        next_ev,
                    )
                else:
                    _record_item(
                        reach_maps[cls]["resources"],
                        (nodes[dest]["scope"], dest),
                        {"tenant": nodes[dest]["scope"], "id": dest, "type": dest_type, "scope": nodes[dest]["scope"]},
                        pid,
                        next_ev,
                    )
                    if cls == "modelled_reachable":
                        for dep in dependencies.get(dest, []):
                            svc_id = dep["record"]["from"]
                            if dep["class"] == "observed" and nodes[svc_id]["class"] == "observed":
                                _record_item(
                                    reach_maps[cls]["resources"],
                                    (nodes[svc_id]["scope"], svc_id),
                                    {
                                        "tenant": nodes[svc_id]["scope"],
                                        "id": svc_id,
                                        "type": "service",
                                        "scope": nodes[svc_id]["scope"],
                                    },
                                    pid,
                                    next_ev + [dep["evidence_id"], nodes[svc_id]["evidence_id"]],
                                )

                if len(queue) >= limits.frontier:
                    partial_reasons.append("frontier_limit")
                    break
                queue.append(
                    (
                        dest,
                        visited + [dest],
                        next_steps,
                        caps | {row["postcondition"]},
                        step_gaps,
                        next_ev,
                    )
                )
            if "path_limit" in partial_reasons or "frontier_limit" in partial_reasons:
                break

    ordered_paths = sorted(paths.values(), key=lambda p: (p["rank"], len(p["steps"]), p["path_id"]))[: limits.emitted_paths]
    if len(paths) > limits.emitted_paths:
        partial_reasons.append("emitted_path_limit")

    reachability = {}
    summary_by_cls = {}
    for cls in CLASSIFICATIONS:
        bucket = {
            category: sorted(items.values(), key=lambda item: digest(item))
            for category, items in reach_maps[cls].items()
        }
        reachability[cls] = bucket
        summary_by_cls[cls] = {
            "scopes_count": len(bucket["scopes"]),
            "resources_count": len(bucket["resources"]),
            "data_planes_count": len(bucket["data_planes"]),
            "control_permissions_count": sum(1 for p in bucket["permissions"] if p.get("plane") != "data"),
            "data_permissions_count": sum(1 for p in bucket["permissions"] if p.get("plane") == "data"),
            "downstream_identities_count": len(bucket["downstream_identities"]),
            "paths_count": sum(1 for p in ordered_paths if p["classification"] == cls),
        }

    # Choke points: shared edges/intermediate nodes across discovered reachable/conditional paths
    by_edge: dict[str, list[dict[str, Any]]] = defaultdict(list)
    by_node: dict[str, list[dict[str, Any]]] = defaultdict(list)
    for p in ordered_paths:
        if p["classification"] not in ("modelled_reachable", "conditional"):
            continue
        for st in p["steps"]:
            by_edge[st["edge_id"]].append(p)
            if st["from"] != identity:
                by_node[st["from"]].append(p)

    choke_points: list[dict[str, Any]] = []
    for eid, covered in by_edge.items():
        targets = {p["target_summary"]["id"] for p in covered}
        identities = {p["target_summary"]["id"] for p in covered if p["target_summary"]["kind"] == "downstream_identity"}
        scopes = {p["target_summary"]["scope"] for p in covered}
        ev = sorted({ref for p in covered for ref in p["evidence"]})
        sample_step = next(st for st in covered[0]["steps"] if st["edge_id"] == eid)
        choke_points.append(
            {
                "choke_point_id": "CP-" + digest(["edge", eid])[:16],
                "kind": "edge",
                "label": f"{sample_step['relation']}: {sample_step['from']} -> {sample_step['to']}",
                "family": sample_step["relation"],
                "tenant": covered[0]["start"]["tenant"],
                "object_id": eid,
                "scope": covered[0]["start"]["tenant"],
                "cut_key": eid,
                "paths_covered": len(covered),
                "path_ids": sorted(p["path_id"] for p in covered),
                "targets_affected": len(targets),
                "scopes_affected": len(scopes),
                "downstream_identities_affected": len(identities),
                "evidence_refs": ev,
                "owner_validation_required": True,
            }
        )
    for nid, covered in by_node.items():
        if len(covered) < 2:
            continue
        targets = {p["target_summary"]["id"] for p in covered}
        identities = {p["target_summary"]["id"] for p in covered if p["target_summary"]["kind"] == "downstream_identity"}
        scopes = {p["target_summary"]["scope"] for p in covered}
        ev = sorted({ref for p in covered for ref in p["evidence"]})
        choke_points.append(
            {
                "choke_point_id": "CP-" + digest(["node", nid])[:16],
                "kind": "intermediate_node",
                "label": f"node: {nid}",
                "family": nodes[nid]["record"]["node_type"],
                "tenant": nodes[nid]["scope"],
                "object_id": nid,
                "scope": nodes[nid]["scope"],
                "cut_key": nid,
                "paths_covered": len(covered),
                "path_ids": sorted(p["path_id"] for p in covered),
                "targets_affected": len(targets),
                "scopes_affected": len(scopes),
                "downstream_identities_affected": len(identities),
                "evidence_refs": ev,
                "owner_validation_required": True,
            }
        )
    choke_points.sort(
        key=lambda c: (-c["targets_affected"], -c["paths_covered"], -c["downstream_identities_affected"], c["choke_point_id"])
    )
    choke_points = choke_points[:64]

    if resolution_status not in ("resolved", "hypothesis_root", "unresolved_in_directory"):
        report_status = "unresolved_identity"
        if resolution_status not in partial_reasons:
            partial_reasons.append(resolution_status)
    elif partial_reasons:
        report_status = "partial"
    else:
        report_status = "complete_within_model"

    report = {
        "schema_version": "attackpath.blast_radius/v1",
        "mode": "illustrative_graph",
        "as_of": meta.get("as_of", "1970-01-01T00:00:00Z"),
        "status": report_status,
        "partial_reasons": sorted(set(partial_reasons)),
        "root_identity": {
            "query": identity,
            "resolution_status": resolution_status,
            "resolved_principals": resolved,
        },
        "summary": {
            "by_classification": summary_by_cls,
            "total_paths": len(ordered_paths),
            "choke_points_count": len(choke_points),
        },
        "reachability": reachability,
        "paths": ordered_paths,
        "choke_points": choke_points,
        "conditional_access_context": {
            "evaluated": False,
            "status": "not_applicable_illustrative_graph",
            "note": "Illustrative graph exports do not model Entra Conditional Access runtime policy.",
            "policies": [],
            "authentication_strengths": [],
        },
        "coverage": meta.get("coverage", []),
        "limits": {**limits.receipt_limits(), "effective_max_depth": max_depth, "expansions_used": expansions},
        "limitations": [
            "Strictly defensive structural blast-radius modeling; does not prove exploitation or attacker activity.",
            "Conditional paths indicate missing preconditions and require verification.",
            "Choke points reflect structural routes in the supplied export; owner validation is required before remediation.",
        ],
        "evidence_ledger": meta.get("evidence_ledger", {"schema_version": "attackpath.graph.ledger/v1", "records": []}),
    }
    report["run_id"] = "BR-" + digest(report)[:16]
    return report


def analyze_blast_radius(
    input_path: Path | str,
    identity: str,
    *,
    limits: dict[str, int] | None = None,
    search_limits: dict[str, int] | None = None,
    max_depth: int = 8,
) -> dict[str, Any]:
    """Load an illustrative/normalized local manifest and compute principal-rooted blast radius."""
    try:
        policy = Limits.from_values(limits)
        search_policy = SearchLimits.from_values(search_limits)
        budget = RunBudget(policy)
        manifest = Path(input_path).absolute()
        input_bytes = read_regular(manifest.parent, manifest.name, min(262144, policy.file_bytes), budget).data
        raw_input = bounded_json(input_bytes, policy, max_bytes=min(262144, policy.file_bytes))
    except (IngestError, ValueError) as exc:
        raise GateError(str(exc)) from None
    context, sources = validate_input(raw_input, manifest.parent, budget, require_crown_jewels=False)
    facts, quarantine, counts = normalize(context, sources)
    nodes, _, edges, graph_errors = build_graph(facts, context["crown_jewels"])
    exported_at = sources[0][0]["exported_at"]
    coverage = [
        {"source_id": src["source_id"], "declared_coverage": src["coverage"], "independently_verified_complete": False}
        for src, _, _ in sources
    ]
    ledger_records = [
        {
            "evidence_id": f["evidence_id"],
            "source_id": f["source"]["source_id"],
            "file_sha256": f["source"]["file_sha256"],
            "record_pointer": f["source"]["record_pointer"],
            "observed_at": f["observation_time"],
            "class": f["class"],
        }
        for f in sorted(facts, key=lambda x: x["evidence_id"])
    ]
    report = trace_identity_blast_radius(
        nodes,
        edges,
        identity,
        limits=search_policy,
        max_depth=max_depth,
        run_meta={
            "as_of": exported_at,
            "coverage": coverage,
            "evidence_ledger": {
                "schema_version": "attackpath.graph.ledger/v1",
                "rule_sha256": file_hash(Path(__file__).resolve()),
                "input_sha256": hashlib.sha256(input_bytes).hexdigest(),
                "reconciliation": counts,
                "quarantine": quarantine,
                "graph_exclusions": graph_errors,
                "records": ledger_records,
            },
        },
    )
    bounded_json_bytes(report, search_policy.report_bytes)
    return report


def analyze_imported_graph(
    imported: dict[str, Any],
    identity: str,
    *,
    as_of: str | None = None,
    search_limits: dict[str, int] | None = None,
    max_depth: int = 8,
) -> dict[str, Any]:
    """Compute principal-rooted blast radius from an adapter offline-import bundle (`graph_input`)."""
    graph_input = imported.get("graph_input")
    if not isinstance(graph_input, dict) or not isinstance(graph_input.get("records"), list):
        raise GateError("imported adapter export did not produce normalized graph records")
    search_policy = SearchLimits.from_values(search_limits)
    scope = str(imported.get("scope") or "adapter-scope")
    records = graph_input["records"]
    observed_dates = [str(r["observed_at"]) for r in records if isinstance(r, dict) and r.get("observed_at")]
    exported_at = as_of or (max(observed_dates) if observed_dates else "1970-01-01T00:00:00Z")
    source_meta = {
        "source_id": str(imported.get("source_kind") or "adapter-export"),
        "scope": scope,
        "sha256": hashlib.sha256(canonical(graph_input)).hexdigest(),
        "exported_at": exported_at,
        "coverage": "complete" if not imported.get("quarantine") else "partial",
    }
    context = {"scope": scope, "crown_jewels": []}
    facts, quarantine, counts = normalize(context, [(source_meta, Path("."), graph_input)])
    nodes, _, edges, graph_errors = build_graph(facts, [])
    ledger_records = [
        {
            "evidence_id": f["evidence_id"],
            "source_id": f["source"]["source_id"],
            "file_sha256": f["source"]["file_sha256"],
            "record_pointer": f["source"]["record_pointer"],
            "observed_at": f["observation_time"],
            "class": f["class"],
        }
        for f in sorted(facts, key=lambda x: x["evidence_id"])
    ]
    combined_quarantine = list(imported.get("quarantine", [])) + quarantine
    report = trace_identity_blast_radius(
        nodes,
        edges,
        identity,
        limits=search_policy,
        max_depth=max_depth,
        run_meta={
            "as_of": exported_at,
            "coverage": [
                {
                    "source_id": source_meta["source_id"],
                    "declared_coverage": source_meta["coverage"],
                    "independently_verified_complete": False,
                }
            ],
            "evidence_ledger": {
                "schema_version": "attackpath.graph.ledger/v1",
                "rule_sha256": file_hash(Path(__file__).resolve()),
                "input_sha256": source_meta["sha256"],
                "reconciliation": counts,
                "quarantine": combined_quarantine,
                "graph_exclusions": graph_errors,
                "records": ledger_records,
            },
        },
    )
    uncertainty = [str(u) for u in imported.get("uncertainty", []) if u]
    if uncertainty:
        report["limitations"] = report["limitations"] + [u for u in uncertainty if u not in report["limitations"]]
    bounded_json_bytes(report, search_policy.report_bytes)
    return report


def blast_radius_markdown(report: dict[str, Any]) -> str:
    """Render a deterministic defensive Markdown summary for attackpath.blast_radius/v1."""
    lines = [
        "# Defensive Identity Blast-Radius Analysis",
        "",
        f"- Run ID: `{escape(str(report['run_id']))}`",
        f"- Mode: `{escape(str(report['mode']))}`",
        f"- Status: `{escape(str(report['status']))}`",
        f"- As of: `{escape(str(report['as_of']))}`",
        f"- Root identity query: `{escape(str(report['root_identity']['query']))}` "
        f"(`{escape(str(report['root_identity']['resolution_status']))}`)",
        "",
        "## Reachability Summary",
        "",
        "| Classification | Scopes | Resources | Data Planes | Control Perms | Data Perms | Downstream Identities | Paths |",
        "|---|---:|---:|---:|---:|---:|---:|---:|",
    ]
    for cls in CLASSIFICATIONS:
        row = report["summary"]["by_classification"][cls]
        lines.append(
            f"| {cls} | {row['scopes_count']} | {row['resources_count']} | {row['data_planes_count']} | "
            f"{row['control_permissions_count']} | {row['data_permissions_count']} | "
            f"{row['downstream_identities_count']} | {row['paths_count']} |"
        )
    lines += ["", "## Top Choke Points", ""]
    if not report["choke_points"]:
        lines.append("None identified in supplied model.")
    for cp in report["choke_points"][:15]:
        lines.append(
            f"- **{escape(str(cp['label']))}** (`{escape(str(cp['kind']))}`): "
            f"affects {cp['targets_affected']} targets across {cp['paths_covered']} paths "
            f"(downstream identities: {cp['downstream_identities_affected']}; owner validation required)"
        )
    lines += ["", "## Limitations", ""]
    for lim in report["limitations"]:
        lines.append(f"- {escape(str(lim))}")
    return "\n".join(lines) + "\n"
