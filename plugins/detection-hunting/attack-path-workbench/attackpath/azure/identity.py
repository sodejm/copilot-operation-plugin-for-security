"""Direct membership witnesses and temporal/PIM decisions."""

from .._runtime.cops.evidence.canonical import timestamp
from .model import Decision


def find(graph, family, tenant, predicate):
    for row in graph.rows(family, tenant):
        graph.tick()
        if predicate(row):
            return row
    return None


def membership(graph, tenant, principal):
    found = {principal.lower(): ([], [])}
    queue = [(principal.lower(), 0)]
    for child, depth in queue:
        for row in graph.rows("group_members", tenant):
            graph.tick()
            if row.data["id"].lower() != child or row.quality:
                continue
            parent = row.data["groupId"].lower()
            if parent in found:
                continue
            if depth >= graph.limits["hops"]:
                graph.partial.append("membership_depth_limit")
                continue
            refs, cuts = found[child]
            found[parent] = (refs + row.evidence, cuts + [row.key])
            queue.append((parent, depth + 1))
    return found


def temporal(graph, row, scenario=None):
    p = row.properties
    if row.quality:
        return Decision("unknown", row.quality, row.evidence, [row.key])
    now = timestamp(graph.as_of)
    for name, sign in (("startDateTime", 1), ("endDateTime", -1)):
        if p.get(name):
            value = timestamp(p[name])
            if (sign == 1 and value > now) or (sign == -1 and value <= now):
                return Decision("denied", ["future_or_expired"], row.evidence, [row.key])
    if row.family != "pim_eligible":
        return Decision("allowed", [], row.evidence, [row.key])
    refs, cuts = list(row.evidence), [row.key]
    policy_id = p.get("policyId")
    if not policy_id:
        assignment = find(
            graph,
            "pim_policy_assignments",
            row.tenant,
            lambda r: (
                not r.quality
                and r.data.get("plane") == row.data.get("plane")
                and r.properties.get("roleDefinitionId", "").lower() == p["roleDefinitionId"].lower()
                and str(r.properties.get("scope", r.properties.get("scopeId"))).lower()
                == str(p.get("scope", p.get("directoryScopeId"))).lower()
            ),
        )
        if assignment:
            policy_id = assignment.properties.get("policyId")
            refs += assignment.evidence
            cuts.append(assignment.key)
    policy = find(
        graph,
        "pim_policies",
        row.tenant,
        lambda r: (
            r.data["id"].lower() == (policy_id or "").lower()
            and not r.quality
            and r.data.get("plane") == row.data.get("plane")
        ),
    )
    if policy is None:
        return Decision("latent_eligibility", ["activation_policy_unknown"], refs, cuts)
    requirements = policy.data.get("requirements", {})
    activation = (scenario or {}).get("activations", {}).get(row.data["id"], {})
    required = ("approval", "mfa", "authentication_context")
    known = (
        all(type(requirements.get(k)) is bool for k in required)
        and type(requirements.get("max_duration_minutes")) is int
    )
    fulfilled = (
        known
        and not requirements.get("extra_requirements", True)
        and type(activation.get("duration_minutes")) is int
        and 0 < activation["duration_minutes"] <= requirements["max_duration_minutes"]
        and all(not requirements[k] or activation.get(k) is True for k in required)
    )
    return Decision(
        "allowed" if fulfilled else "latent_eligibility",
        [] if fulfilled else ["activation_requirements_unfulfilled"],
        refs + policy.evidence,
        cuts + [policy.key],
        ["activation:" + row.key] if fulfilled else [],
    )


def directory(graph, tenant, principal, action, scope, scenario=None):
    principals = {principal.lower(): ([], [])}
    for member in graph.rows("group_members", tenant):
        graph.tick()
        if member.data["id"].lower() != principal.lower() or member.quality:
            continue
        group = find(
            graph,
            "groups",
            tenant,
            lambda g, member=member: g.data["id"].lower() == member.data.get("groupId", "").lower(),
        )
        if group and not group.quality and group.data.get("isAssignableToRole") is True:
            principals[group.data["id"].lower()] = (member.evidence + group.evidence, [member.key, group.key])
    witnesses, unknown, latent = [], [], []
    for row in (
        graph.rows("directory_assignments", tenant)
        + graph.rows("pim_eligible", tenant)
        + graph.rows("pim_active", tenant)
    ):
        graph.tick()
        p = row.properties
        if p.get("directoryScopeId") is None or p.get("principalId", "").lower() not in principals:
            continue
        assignment_scope = p["directoryScopeId"]
        # Administrative units contain users, groups and devices, never application objects.
        if assignment_scope.lower().startswith("/administrativeunits/") and action.lower().startswith(
            ("microsoft.directory/applications/", "microsoft.directory/serviceprincipals/")
        ):
            unknown += row.evidence
            continue
        scope_refs, scope_cuts = [], []
        if assignment_scope.lower() not in ("/", scope.lower()):
            if not assignment_scope.lower().startswith("/administrativeunits/"):
                continue
            unit = assignment_scope.split("/")[-1].lower()
            member = find(
                graph,
                "administrative_members",
                tenant,
                lambda r, unit=unit: (
                    not r.quality and r.data["objectId"].lower() == unit and "/" + r.data["id"].lower() == scope.lower()
                ),
            )
            if not member:
                continue
            scope_refs, scope_cuts = member.evidence, [member.key]
        definition = find(
            graph, "directory_definitions", tenant, lambda r, p=p: r.data["id"].lower() == p["roleDefinitionId"].lower()
        )
        if not definition or definition.quality:
            unknown += row.evidence
            continue
        # Only exact actions and the universal wildcard have established semantics.
        actions = [
            a.lower()
            for item in definition.data.get("rolePermissions", [])
            for a in item.get("allowedResourceActions", [])
        ]
        if action.lower() not in actions and "*" not in actions:
            if any("*" in a for a in actions):
                unknown += definition.evidence
            continue
        valid = temporal(graph, row, scenario)
        refs, cuts = principals[p["principalId"].lower()]
        d = Decision(
            valid.state,
            valid.reasons,
            valid.evidence + definition.evidence + refs + scope_refs,
            valid.cuts + [definition.key] + cuts + scope_cuts,
            valid.assumptions,
        )
        if d.state == "allowed":
            witnesses.append(d)
        elif d.state == "latent_eligibility":
            latent.append(d)
        elif d.state == "unknown":
            unknown += d.evidence
    if witnesses:
        return sorted(witnesses, key=lambda d: d.evidence)[0]
    if latent:
        return latent[0]
    return Decision("unknown", ["directory_permission_not_established"], unknown)


def app_roles(graph, tenant, principal):
    """Collect witnessed app_role_assignments for principal and its witnessed groups."""
    principals = membership(graph, tenant, principal)
    results = []
    for row in graph.rows("app_role_assignments", tenant):
        graph.tick()
        p = row.properties
        pid = str(p.get("principalId", "")).lower()
        if pid not in principals:
            continue
        refs, cuts = principals[pid]
        resource_id = p.get("resourceId", "")
        app_role_id = p.get("appRoleId", "")
        target_sp = (
            find(
                graph,
                "service_principals",
                tenant,
                lambda r, rid=str(resource_id).lower(): r.data["id"].lower() == rid,
            )
            if resource_id
            else None
        )
        if row.quality:
            decision = Decision("unknown", list(row.quality), row.evidence + refs, [row.key] + cuts)
        elif not resource_id or not app_role_id:
            decision = Decision("unknown", ["missing_app_role_fields"], row.evidence + refs, [row.key] + cuts)
        elif target_sp is None or target_sp.quality:
            extra = target_sp.evidence if target_sp else []
            reasons = list(target_sp.quality) if target_sp and target_sp.quality else ["target_service_principal_unresolved"]
            decision = Decision("unknown", reasons, row.evidence + refs + extra, [row.key] + cuts)
        else:
            decision = Decision(
                "allowed",
                [],
                row.evidence + refs + target_sp.evidence,
                [row.key] + cuts + [target_sp.key],
            )
        results.append(
            {
                "row": row,
                "principal_id": p.get("principalId"),
                "resource_id": resource_id,
                "resource_display_name": target_sp.data.get("displayName") if target_sp else None,
                "resource_app_id": target_sp.data.get("appId") if target_sp else None,
                "app_role_id": app_role_id,
                "decision": decision,
            }
        )
    return sorted(results, key=lambda item: (str(item["resource_id"]), str(item["app_role_id"]), item["row"].key))


def conditional_access_context(graph, tenant=None):
    """Summarize observed Conditional Access and authentication strength context without claiming runtime enforcement."""
    ca_rows = graph.rows("conditional_access", tenant)
    strength_rows = graph.rows("authentication_strengths", tenant)
    policies = []
    for row in ca_rows:
        graph.tick()
        policies.append(
            {
                "id": row.data.get("id"),
                "tenant": row.tenant,
                "display_name": row.data.get("displayName"),
                "state": row.properties.get("state", "unknown"),
                "evidence": list(row.evidence),
                "quality": list(row.quality),
            }
        )
    strengths = []
    for row in strength_rows:
        graph.tick()
        strengths.append(
            {
                "id": row.data.get("id"),
                "tenant": row.tenant,
                "display_name": row.data.get("displayName"),
                "evidence": list(row.evidence),
                "quality": list(row.quality),
            }
        )
    evaluated = False
    note = (
        "Conditional Access and authentication strengths are observed policy context only; "
        "runtime enforcement, sign-in risk, and device state are not evaluated."
    )
    return {
        "evaluated": evaluated,
        "status": "context_only_not_evaluated" if (policies or strengths) else "no_policies_observed",
        "note": note,
        "policies": sorted(policies, key=lambda item: (str(item["tenant"]), str(item["id"]))),
        "authentication_strengths": sorted(strengths, key=lambda item: (str(item["tenant"]), str(item["id"]))),
    }


def directory_grants(graph, tenant, principal, scenario=None):
    """Enumerate all witnessed Entra directory role assignments (direct, role-assignable group, PIM)."""
    principals = {principal.lower(): ([], [])}
    for member in graph.rows("group_members", tenant):
        graph.tick()
        if member.data["id"].lower() != principal.lower() or member.quality:
            continue
        group = find(
            graph,
            "groups",
            tenant,
            lambda g, member=member: g.data["id"].lower() == member.data.get("groupId", "").lower(),
        )
        if group and not group.quality and group.data.get("isAssignableToRole") is True:
            principals[group.data["id"].lower()] = (member.evidence + group.evidence, [member.key, group.key])
    grants = []
    for row in (
        graph.rows("directory_assignments", tenant)
        + graph.rows("pim_eligible", tenant)
        + graph.rows("pim_active", tenant)
    ):
        graph.tick()
        p = row.properties
        if p.get("directoryScopeId") is None or p.get("principalId", "").lower() not in principals:
            continue
        refs, cuts = principals[p["principalId"].lower()]
        definition = find(
            graph, "directory_definitions", tenant, lambda r, p=p: r.data["id"].lower() == p["roleDefinitionId"].lower()
        )
        if not definition or definition.quality:
            extra = definition.evidence if definition else []
            reasons = list(definition.quality) if definition and definition.quality else ["directory_definition_missing"]
            grants.append({
                "row": row,
                "family": row.family,
                "directory_scope": p["directoryScopeId"],
                "role_definition_id": p.get("roleDefinitionId"),
                "role_name": None,
                "allowed_actions": [],
                "decision": Decision("unknown", reasons, row.evidence + refs + extra, [row.key] + cuts),
            })
            continue
        actions = sorted({
            a
            for item in definition.data.get("rolePermissions", [])
            for a in item.get("allowedResourceActions", [])
        })
        valid = temporal(graph, row, scenario)
        grants.append({
            "row": row,
            "family": row.family,
            "directory_scope": p["directoryScopeId"],
            "role_definition_id": p.get("roleDefinitionId"),
            "role_name": definition.data.get("displayName"),
            "allowed_actions": actions,
            "decision": Decision(
                valid.state,
                valid.reasons,
                valid.evidence + definition.evidence + refs,
                valid.cuts + [definition.key] + cuts,
                valid.assumptions,
            ),
        })
    return sorted(grants, key=lambda g: (str(g["directory_scope"]), str(g["role_definition_id"]), g["row"].key))
