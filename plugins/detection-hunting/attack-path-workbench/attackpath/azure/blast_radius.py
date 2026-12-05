"""Principal-rooted Azure/Entra identity blast radius and choke-point analysis."""

from __future__ import annotations

from collections import defaultdict
from pathlib import Path
from typing import Any

from .identity import conditional_access_context, directory_grants
from .input import load
from .model import Budget, Decision, arm, object_id, stable
from .permissions import principal_grants
from .report import CUT_FAMILIES, pseudonymize as _pseudonymize
from .rules import combine, step, transitions

CLASSIFICATIONS = ("modelled_reachable", "conditional", "latent", "blocked", "unknown")
RANK_ORDER = {name: idx for idx, name in enumerate(CLASSIFICATIONS)}


def _classify(decision: Decision) -> str:
    if decision.state == "denied":
        return "blocked"
    if decision.state == "latent_eligibility":
        return "latent"
    if decision.state == "unknown":
        gaps = [r for r in decision.reasons if not r.startswith("required_operation:")]
        return "conditional" if gaps and all(r.startswith("runtime_missing:") for r in gaps) else "unknown"
    return "modelled_reachable"


def resolve_principal(graph, principal: str, *, tenant: str | None = None) -> tuple[list[dict[str, Any]], str]:
    """Resolve an identity query (ID, UPN, appId, displayName, or ARM ID) to tenant-qualified principals."""
    if not isinstance(principal, str) or not principal.strip():
        return [], "invalid_query"
    needle = principal.strip().lower()
    matches: dict[tuple[str, str], dict[str, Any]] = {}

    def record(row_tenant: str, pid: str, ptype: str, row_obj=None, *, display_name=None, upn=None):
        key = (row_tenant, pid.lower())
        existing = matches.get(key)
        ev = list(row_obj.evidence) if row_obj is not None else []
        if existing is None:
            matches[key] = {
                "tenant": row_tenant,
                "id": pid,
                "principal_type": ptype,
                "display_name": display_name,
                "user_principal_name": upn,
                "evidence_refs": sorted(set(ev)),
            }
        else:
            existing["evidence_refs"] = sorted(set(existing["evidence_refs"] + ev))
            if not existing.get("display_name") and display_name:
                existing["display_name"] = display_name
            if not existing.get("user_principal_name") and upn:
                existing["user_principal_name"] = upn

    family_types = (
        ("users", "user"),
        ("groups", "group"),
        ("service_principals", "service_principal"),
        ("applications", "application"),
    )
    matched_app_ids: set[tuple[str, str]] = set()
    for family, ptype in family_types:
        for row in graph.rows(family, tenant):
            graph.tick()
            d = row.data
            candidates = {
                str(d.get("id", "")).lower(),
                str(d.get("appId", "")).lower(),
                str(d.get("userPrincipalName", "")).lower(),
                str(d.get("mail", "")).lower(),
                str(d.get("displayName", "")).lower(),
                str(d.get("name", "")).lower(),
            }
            candidates.discard("")
            if needle in candidates:
                if family == "applications" and d.get("appId"):
                    matched_app_ids.add((row.tenant, str(d["appId"]).lower()))
                else:
                    record(
                        row.tenant,
                        d["id"],
                        ptype,
                        row,
                        display_name=d.get("displayName") or d.get("name"),
                        upn=d.get("userPrincipalName") or d.get("mail"),
                    )

    if matched_app_ids:
        for sp in graph.rows("service_principals", tenant):
            graph.tick()
            app_id = str(sp.data.get("appId", "")).lower()
            if (sp.tenant, app_id) in matched_app_ids:
                record(
                    sp.tenant,
                    sp.data["id"],
                    "service_principal",
                    sp,
                    display_name=sp.data.get("displayName"),
                )

    for row in graph.rows("resources", tenant):
        graph.tick()
        d = row.data
        p = row.properties
        mi = d.get("identity", {})
        rtype = str(d.get("type", "")).lower()
        if rtype == "microsoft.managedidentity/userassignedidentities":
            pid = p.get("principalId")
            candidates = {
                str(d.get("id", "")).lower(),
                str(pid or "").lower(),
                str(d.get("name", "")).lower(),
            }
            candidates.discard("")
            if needle in candidates and pid:
                record(row.tenant, pid, "managed_identity", row, display_name=d.get("name") or d.get("id"))
        elif mi.get("principalId") and str(mi["principalId"]).lower() == needle:
            record(row.tenant, mi["principalId"], "managed_identity", row, display_name=d.get("name") or d.get("id"))

    if matches:
        return sorted(matches.values(), key=lambda m: (m["tenant"], m["id"])), "resolved"

    # Fallback: check whether principal appears as a principalId in entitlement rows or fall back to observed tenants.
    observed_tenants = set()
    for fam in ("role_assignments", "directory_assignments", "pim_active", "pim_eligible", "app_role_assignments", "group_members", "owners"):
        for row in graph.rows(fam, tenant):
            graph.tick()
            observed_tenants.add(row.tenant)
            p = row.properties
            if str(p.get("principalId", row.data.get("id", ""))).lower() == needle:
                record(row.tenant, principal.strip(), "unresolved_principal", row)
    if matches:
        return sorted(matches.values(), key=lambda m: (m["tenant"], m["id"])), "unresolved_in_directory"

    return [], "principal_not_found"


def _empty_bucket() -> dict[str, list[dict[str, Any]]]:
    return {
        "scopes": [],
        "resources": [],
        "data_planes": [],
        "permissions": [],
        "downstream_identities": [],
    }


def _record_item(bucket_map: dict[tuple[str, str], dict[str, Any]], key: tuple[str, str], base: dict[str, Any], path_id: str, evidence: list[str]):
    existing = bucket_map.get(key)
    if existing is None:
        item = dict(base)
        item["via_path_ids"] = [path_id]
        item["evidence_refs"] = sorted(set(evidence))
        bucket_map[key] = item
    else:
        existing["via_path_ids"] = sorted(set(existing["via_path_ids"] + [path_id]))
        existing["evidence_refs"] = sorted(set(existing["evidence_refs"] + evidence))


def _compute_choke_points(paths: list[dict[str, Any]], graph) -> list[dict[str, Any]]:
    rows_by_key = {r.key: r for r in graph.objects if r.family in CUT_FAMILIES}
    active_paths = [p for p in paths if p["classification"] in ("modelled_reachable", "conditional", "latent")]
    by_cut: dict[str, list[dict[str, Any]]] = defaultdict(list)
    by_step: dict[tuple[str, str], list[dict[str, Any]]] = defaultdict(list)

    for p in active_paths:
        for cut in p["cuts"]:
            if cut in rows_by_key:
                by_cut[cut].append(p)
        for st in p["steps"]:
            if st["rule"] not in ("rbac_assignment", "directory_role_assignment", "target_permission"):
                by_step[(st["rule"], st["resource"])].append(p)

    choke_points: list[dict[str, Any]] = []
    for cut, covered in by_cut.items():
        row = rows_by_key[cut]
        targets = {p["target_summary"]["id"] for p in covered}
        scopes = {p["target_summary"].get("scope") for p in covered if p["target_summary"].get("scope")}
        identities = {
            p["target_summary"]["id"]
            for p in covered
            if p["target_summary"]["kind"] == "downstream_identity"
        }
        choke_points.append({
            "choke_point_id": "CP-" + stable(["cut", cut])[:16],
            "kind": "observed_entitlement",
            "label": f"{row.family}: {row.data['id']}",
            "family": row.family,
            "tenant": row.tenant,
            "object_id": row.data["id"],
            "scope": row.properties.get("scope", row.properties.get("directoryScopeId")),
            "cut_key": cut,
            "paths_covered": len(covered),
            "path_ids": sorted(p["path_id"] for p in covered),
            "targets_affected": len(targets),
            "scopes_affected": len(scopes),
            "downstream_identities_affected": len(identities),
            "evidence_refs": sorted(row.evidence),
            "owner_validation_required": True,
        })

    for (rule, resource), covered in by_step.items():
        if len(covered) < 2:
            continue
        targets = {p["target_summary"]["id"] for p in covered}
        scopes = {p["target_summary"].get("scope") for p in covered if p["target_summary"].get("scope")}
        identities = {
            p["target_summary"]["id"]
            for p in covered
            if p["target_summary"]["kind"] == "downstream_identity"
        }
        ev = sorted({ref for p in covered for ref in p["evidence"]})
        choke_points.append({
            "choke_point_id": "CP-" + stable(["step", rule, resource])[:16],
            "kind": "transition_bottleneck",
            "label": f"{rule} @ {resource}",
            "family": rule,
            "tenant": covered[0]["start"]["tenant"],
            "object_id": resource,
            "scope": resource if str(resource).startswith("/") else None,
            "cut_key": None,
            "paths_covered": len(covered),
            "path_ids": sorted(p["path_id"] for p in covered),
            "targets_affected": len(targets),
            "scopes_affected": len(scopes),
            "downstream_identities_affected": len(identities),
            "evidence_refs": ev,
            "owner_validation_required": True,
        })

    choke_points.sort(
        key=lambda c: (
            -c["targets_affected"],
            -c["paths_covered"],
            -c["downstream_identities_affected"],
            c["choke_point_id"],
        )
    )
    return choke_points[:64]


def analyze_identity_blast_radius(
    graph,
    principal: str,
    *,
    tenant: str | None = None,
    max_hops: int | None = None,
    max_paths: int | None = None,
    include_choke_points: bool = True,
) -> dict[str, Any]:
    """Compute principal-rooted blast radius across RBAC, directory roles, app roles, workload pivots, federation, and Lighthouse."""
    hops = graph.limits["hops"] if max_hops is None else min(max_hops, graph.limits["hops"])
    path_cap = graph.limits["paths"] if max_paths is None else min(max_paths, graph.limits["paths"])
    if hops <= 0 or path_cap <= 0:
        raise ValueError("max_hops and max_paths must be positive")

    resolved, resolution_status = resolve_principal(graph, principal, tenant=tenant)
    ca_context = conditional_access_context(graph, tenant)

    paths: dict[str, dict[str, Any]] = {}
    reach_maps: dict[str, dict[str, dict[tuple[str, str], dict[str, Any]]]] = {
        cls: {k: {} for k in _empty_bucket()} for cls in CLASSIFICATIONS
    }

    def add_path(start_info: dict[str, Any], target_summary: dict[str, Any], steps_list: list[dict[str, Any]], decisions: list[Decision]):
        if len(paths) >= path_cap:
            raise Budget("path_limit")
        combined = combine(decisions)
        cls = _classify(combined)
        if ca_context["policies"] and cls == "modelled_reachable":
            combined.reasons.append("conditional_access_not_evaluated")
        pid = "BR-" + stable([start_info, target_summary, steps_list, cls])[:16]
        ev = sorted(set(combined.evidence))
        paths[pid] = {
            "path_id": pid,
            "classification": cls,
            "rank": RANK_ORDER[cls],
            "start": start_info,
            "target_summary": target_summary,
            "steps": steps_list,
            "evidence": ev,
            "assumptions": sorted(set(combined.assumptions)),
            "uncertainty": sorted(set(combined.reasons)),
            "cuts": sorted(set(combined.cuts)),
        }
        return pid, cls, ev

    try:
        for start in resolved:
            queue = [(start["tenant"], start["id"], [], [], {object_id(start["tenant"], start["id"])})]
            cursor = 0
            while cursor < len(queue):
                graph.tick()
                cur_tenant, cur_principal, cur_steps, cur_decisions, visited = queue[cursor]
                cursor += 1

                # 1. Azure RBAC assignments (direct, group-inherited, PIM active/eligible)
                for grant in principal_grants(graph, cur_tenant, cur_principal, scenario=graph.scenario):
                    graph.tick()
                    g_step = step(
                        "pim_rbac_assignment" if grant["family"].startswith("pim_") else "rbac_assignment",
                        grant["scope"],
                        [grant["decision"]],
                        "azure_rbac_entitlement",
                    )
                    chain = cur_steps + [g_step]
                    ds = cur_decisions + [grant["decision"]]
                    target_summary = {
                        "kind": "scope",
                        "tenant": cur_tenant,
                        "id": grant["scope"],
                        "scope": grant["scope"],
                        "role": grant["role_name"] or grant["role_definition_id"],
                    }
                    pid, cls, ev = add_path(start, target_summary, chain, ds)
                    _record_item(
                        reach_maps[cls]["scopes"],
                        (cur_tenant, grant["scope"]),
                        {"tenant": cur_tenant, "scope": grant["scope"], "role": target_summary["role"]},
                        pid,
                        ev,
                    )
                    for action in grant["actions"]:
                        _record_item(
                            reach_maps[cls]["permissions"],
                            (cur_tenant, f"control|{grant['scope']}|{action}"),
                            {"tenant": cur_tenant, "plane": "control", "scope": grant["scope"], "action": action},
                            pid,
                            ev,
                        )
                    for data_action in grant["data_actions"]:
                        _record_item(
                            reach_maps[cls]["permissions"],
                            (cur_tenant, f"data|{grant['scope']}|{data_action}"),
                            {"tenant": cur_tenant, "plane": "data", "scope": grant["scope"], "action": data_action},
                            pid,
                            ev,
                        )
                    # Map observed resources covered by this RBAC scope
                    for res in graph.rows("resources", cur_tenant):
                        graph.tick()
                        res_id = arm(res.data["id"])
                        if not graph.contains(grant["scope"], res_id, cur_tenant):
                            continue
                        res_type = res.data.get("type", "")
                        _record_item(
                            reach_maps[cls]["resources"],
                            (cur_tenant, res_id),
                            {"tenant": cur_tenant, "id": res_id, "type": res_type, "scope": grant["scope"]},
                            pid,
                            ev + res.evidence,
                        )
                        if grant["data_actions"] and res_type.lower() in (
                            "microsoft.keyvault/vaults",
                            "microsoft.storage/storageaccounts",
                        ):
                            _record_item(
                                reach_maps[cls]["data_planes"],
                                (cur_tenant, res_id),
                                {
                                    "tenant": cur_tenant,
                                    "resource_id": res_id,
                                    "type": res_type,
                                    "actions": list(grant["data_actions"]),
                                    "rbac_enforced": res.properties.get("enableRbacAuthorization"),
                                },
                                pid,
                                ev + res.evidence,
                            )

                # 2. Entra Directory Role assignments
                for dgrant in directory_grants(graph, cur_tenant, cur_principal, scenario=graph.scenario):
                    graph.tick()
                    d_step = step(
                        "directory_role_assignment",
                        dgrant["directory_scope"],
                        [dgrant["decision"]],
                        "entra_directory_entitlement",
                    )
                    chain = cur_steps + [d_step]
                    ds = cur_decisions + [dgrant["decision"]]
                    target_summary = {
                        "kind": "directory_scope",
                        "tenant": cur_tenant,
                        "id": dgrant["directory_scope"],
                        "scope": dgrant["directory_scope"],
                        "role": dgrant["role_name"] or dgrant["role_definition_id"],
                    }
                    pid, cls, ev = add_path(start, target_summary, chain, ds)
                    _record_item(
                        reach_maps[cls]["scopes"],
                        (cur_tenant, dgrant["directory_scope"]),
                        {"tenant": cur_tenant, "scope": dgrant["directory_scope"], "role": target_summary["role"]},
                        pid,
                        ev,
                    )
                    for action in dgrant["allowed_actions"]:
                        _record_item(
                            reach_maps[cls]["permissions"],
                            (cur_tenant, f"directory|{dgrant['directory_scope']}|{action}"),
                            {"tenant": cur_tenant, "plane": "directory", "scope": dgrant["directory_scope"], "action": action},
                            pid,
                            ev,
                        )

                if len(cur_steps) >= hops:
                    continue

                # 3. Structural transitions & downstream identity pivots
                for transition in transitions(graph, cur_tenant, cur_principal, target=None):
                    graph.tick()
                    reasons_set = set(transition["decision"].reasons)
                    if (
                        "no_applicable_grant" in reasons_set or "directory_permission_not_established" in reasons_set
                    ) and not any("deny" in r for r in reasons_set):
                        continue
                    chain = cur_steps + transition["steps"]
                    ds = cur_decisions + [transition["decision"]]
                    if len(chain) > hops:
                        graph.partial.append("path_depth_limit")
                        continue
                    if transition.get("terminal"):
                        dest_tenant = transition.get("tenant", cur_tenant)
                        res = transition.get("resource", "")
                        plane = transition.get("plane", "control")
                        action = transition.get("action", "")
                        target_summary = {
                            "kind": "data_plane" if plane == "data" else "api_permission" if plane == "api" else "scope",
                            "tenant": dest_tenant,
                            "id": res,
                            "scope": res,
                            "action": action,
                        }
                        pid, cls, ev = add_path(start, target_summary, chain, ds)
                        if plane == "data":
                            _record_item(
                                reach_maps[cls]["data_planes"],
                                (dest_tenant, res),
                                {"tenant": dest_tenant, "resource_id": res, "type": "data_plane", "actions": [action]},
                                pid,
                                ev,
                            )
                        else:
                            _record_item(
                                reach_maps[cls]["scopes"],
                                (dest_tenant, res),
                                {"tenant": dest_tenant, "scope": res, "role": transition.get("resource_display_name") or action},
                                pid,
                                ev,
                            )
                        _record_item(
                            reach_maps[cls]["permissions"],
                            (dest_tenant, f"{plane}|{res}|{action}"),
                            {"tenant": dest_tenant, "plane": plane, "scope": res, "action": action},
                            pid,
                            ev,
                        )
                    else:
                        dest_tenant = transition["tenant"]
                        dest_principal = transition["principal"]
                        dest_oid = object_id(dest_tenant, dest_principal)
                        target_summary = {
                            "kind": "downstream_identity",
                            "tenant": dest_tenant,
                            "id": dest_principal,
                            "scope": transition["steps"][-1]["resource"] if transition["steps"] else None,
                        }
                        pid, cls, ev = add_path(start, target_summary, chain, ds)
                        _record_item(
                            reach_maps[cls]["downstream_identities"],
                            (dest_tenant, dest_principal.lower()),
                            {
                                "tenant": dest_tenant,
                                "id": dest_principal,
                                "via_rule": transition["steps"][-1]["rule"] if transition["steps"] else "transition",
                            },
                            pid,
                            ev,
                        )
                        if cls in ("modelled_reachable", "conditional", "latent") and dest_oid not in visited and len(chain) < hops:
                            if len(queue) >= graph.limits["expansions"]:
                                raise Budget("queue_limit")
                            queue.append((dest_tenant, dest_principal, chain, ds, visited | {dest_oid}))
    except Budget as exc:
        graph.partial.append(str(exc))

    ordered_paths = sorted(paths.values(), key=lambda p: (p["rank"], len(p["steps"]), p["path_id"]))
    reachability = {}
    summary_by_cls = {}
    for cls in CLASSIFICATIONS:
        bucket = {
            category: sorted(items.values(), key=lambda item: stable(item))
            for category, items in reach_maps[cls].items()
        }
        reachability[cls] = bucket
        summary_by_cls[cls] = {
            "scopes_count": len(bucket["scopes"]),
            "resources_count": len(bucket["resources"]),
            "data_planes_count": len(bucket["data_planes"]),
            "control_permissions_count": sum(1 for p in bucket["permissions"] if p.get("plane") in ("control", "directory", "api")),
            "data_permissions_count": sum(1 for p in bucket["permissions"] if p.get("plane") == "data"),
            "downstream_identities_count": len(bucket["downstream_identities"]),
            "paths_count": sum(1 for p in ordered_paths if p["classification"] == cls),
        }

    choke_points = _compute_choke_points(ordered_paths, graph) if include_choke_points else []
    if resolution_status not in ("resolved", "hypothesis_root", "unresolved_in_directory"):
        report_status = "unresolved_identity"
        partial_reasons = sorted(set(graph.partial) | {resolution_status})
    elif graph.partial:
        report_status = "partial"
        partial_reasons = sorted(set(graph.partial))
    else:
        report_status = "complete_within_model"
        partial_reasons = []
    report = {
        "schema_version": "attackpath.blast_radius/v1",
        "mode": "azure_entitlements",
        "as_of": graph.as_of,
        "status": report_status,
        "partial_reasons": partial_reasons,
        "root_identity": {
            "query": principal,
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
        "conditional_access_context": ca_context,
        "coverage": graph.coverage,
        "limits": {**graph.limits, "effective_max_hops": hops, "effective_max_paths": path_cap},
        "limitations": [
            "Strictly defensive structural blast-radius modeling; does not prove exploitation or attacker activity.",
            "Missing, stale, conflicting, conditioned, or incomplete evidence cannot establish reachability.",
            ca_context["note"],
            "Choke points identify shared entitlements/bottlenecks across discovered routes; owner validation is required before remediation.",
        ],
        "evidence_ledger": {"schema_version": "attackpath.azure.ledger/v1", "records": graph.ledger},
    }
    if graph.scenario.get("pseudonymize"):
        report = _pseudonymize(report)
        report["privacy"] = "deterministic pseudonyms; topology and evidence hashes remain linkable"
    report["run_id"] = "BR-" + stable(report)[:16]
    return report


def analyze_manifest_blast_radius(
    manifest: Path | str,
    as_of: str,
    principal: str,
    *,
    tenant: str | None = None,
    limits: dict[str, int] | None = None,
    max_hops: int | None = None,
    max_paths: int | None = None,
    pseudonymize: bool = False,
) -> dict[str, Any]:
    """Load a verified local Azure bundle manifest and compute identity blast radius."""
    graph = load(manifest, as_of, limits)
    if pseudonymize:
        graph.scenario["pseudonymize"] = True
    return analyze_identity_blast_radius(
        graph,
        principal,
        tenant=tenant,
        max_hops=max_hops,
        max_paths=max_paths,
    )
