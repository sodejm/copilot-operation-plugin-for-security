"""Review saved Kubernetes access observations without connecting to a cluster."""

from pathlib import Path

from safe_reader import run


def summarize(value):
    plan = value.get("plan")
    observation = value.get("observation")
    if value.get("mode") != "offline" or not isinstance(plan, dict) or not isinstance(observation, dict):
        raise ValueError
    namespaces, surfaces = plan.get("namespaces"), plan.get("surfaces")
    namespace_access, surface_access = observation.get("namespace_access"), observation.get("surface_access")
    if not all(
        isinstance(items, list) and len(items) <= 2_000
        for items in (namespaces, surfaces, namespace_access, surface_access)
    ):
        raise ValueError
    for item in namespaces + surfaces:
        if not isinstance(item, str) or not item:
            raise ValueError
    statuses = {"accessible": 0, "denied": 0, "unknown": 0}
    for items, key in ((namespace_access, "namespace"), (surface_access, "surface")):
        for item in items:
            if not isinstance(item, dict) or not isinstance(item.get(key), str) or item.get("status") not in statuses:
                raise ValueError
            statuses[item["status"]] += 1
    return {
        "declared_namespace_count": len(namespaces),
        "declared_surface_count": len(surfaces),
        "access_status_counts": statuses,
    }


if __name__ == "__main__":
    raise SystemExit(run("kubernetes-assessment-context", summarize, Path(__file__).with_name("fixture.json")))
