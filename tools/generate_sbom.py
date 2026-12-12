#!/usr/bin/env python3
"""Generate the COPS Python runtime SBOM from its universal uv lock."""

from __future__ import annotations

import argparse
import hashlib
import json
import re
import sys
import tomllib
from pathlib import Path
from urllib.parse import quote

ROOT = Path(__file__).resolve().parents[1]
OUTPUT = "sbom.cdx.json"
PYPI = "https://pypi.org/simple"


def normalized_name(name: str) -> str:
    return re.sub(r"[-_.]+", "-", name).lower()


def component(package: dict, kind: str) -> dict:
    name = package["name"]
    version = package["version"]
    purl = f"pkg:pypi/{quote(name, safe='')}@{quote(version, safe='')}"
    return {"type": kind, "bom-ref": purl, "name": name, "version": version, "purl": purl}


def reachable(packages: dict, root: str, extras: list[str]) -> dict[str, set[str]]:
    """Select the union of packages that can be installed across supported environments."""
    pending = [(root, extras)]
    selected: dict[str, set[str]] = {}
    while pending:
        name, active_extras = pending.pop()
        if name in selected and selected[name].issuperset(active_extras):
            continue
        selected.setdefault(name, set()).update(active_extras)
        package = packages[name]
        edges = list(package.get("dependencies", []))
        for extra in active_extras:
            edges.extend(package.get("optional-dependencies", {}).get(extra, []))
        pending.extend((edge["name"], edge.get("extra", [])) for edge in edges)
    return selected


def generate(root: Path) -> bytes:
    manifest = (root / "pyproject.toml").read_bytes()
    lock_bytes = (root / "uv.lock").read_bytes()
    project = tomllib.loads(manifest.decode("utf-8"))["project"]
    lock = tomllib.loads(lock_bytes.decode("utf-8"))
    if lock["version"] != 1 or lock.get("revision") != 5:
        raise ValueError("unsupported uv lock format")

    packages = {entry["name"]: entry for entry in lock["package"]}
    if len(packages) != len(lock["package"]):
        raise ValueError("the uv lock contains multiple resolutions for one package")
    root_name = normalized_name(project["name"])
    local = packages[root_name]
    if local["source"] != {"editable": "."} or local["version"] != project["version"]:
        raise ValueError("the uv lock root does not match pyproject.toml")

    active = reachable(packages, root_name, sorted(local.get("optional-dependencies", {})))
    required = reachable(packages, root_name, [])
    components = {}
    for name in sorted(active):
        package = packages[name]
        if name != root_name and package["source"] != {"registry": PYPI}:
            raise ValueError(f"unsupported package source for {name}")
        entry = component(package, "application" if name == root_name else "library")
        if name not in required:
            entry["scope"] = "optional"
        components[name] = entry

    dependencies = []
    for name, entry in components.items():
        package = packages[name]
        edges = [(None, edge) for edge in package.get("dependencies", [])]
        for extra in sorted(active[name]):
            optional_edges = package.get("optional-dependencies", {}).get(extra, [])
            edges.extend((extra, edge) for edge in optional_edges)
        refs = set()
        conditions = set()
        for extra, edge in edges:
            target = components[edge["name"]]["bom-ref"]
            refs.add(target)
            condition = {"ref": target}
            if extra:
                condition["extra"] = extra
            if "marker" in edge:
                condition["marker"] = edge["marker"]
            if "extra" in edge:
                condition["targetExtras"] = sorted(edge["extra"])
            if len(condition) > 1:
                conditions.add(json.dumps(condition, sort_keys=True))
        if conditions:
            entry["properties"] = [
                {"name": "cops:dependency:condition", "value": value} for value in sorted(conditions)
            ]
        dependencies.append({"ref": entry["bom-ref"], "dependsOn": sorted(refs)})

    bom = {
        "$schema": "http://cyclonedx.org/schema/bom-1.6.schema.json",
        "bomFormat": "CycloneDX",
        "specVersion": "1.6",
        "version": 1,
        "metadata": {
            "component": components.pop(root_name),
            "properties": [
                {"name": f"cops:input:sha256:{name}", "value": hashlib.sha256(contents).hexdigest()}
                for name, contents in (("pyproject.toml", manifest), ("uv.lock", lock_bytes))
            ],
        },
        "components": list(components.values()),
        "dependencies": dependencies,
    }
    return (json.dumps(bom, indent=2) + "\n").encode("utf-8")


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--check", action="store_true", help="fail if the tracked SBOM is stale")
    args = parser.parse_args()
    output = ROOT / OUTPUT
    try:
        expected = generate(ROOT)
        if args.check:
            if not output.is_file() or output.read_bytes() != expected:
                print(
                    f"{OUTPUT} is missing or stale. Run python tools/generate_sbom.py.",
                    file=sys.stderr,
                )
                return 1
            print(f"{OUTPUT} is current.")
        else:
            output.write_bytes(expected)
            print(f"Wrote {OUTPUT}.")
    except (KeyError, OSError, TypeError, ValueError) as error:
        print(f"Cannot generate {OUTPUT} from pyproject.toml and uv.lock: {error}", file=sys.stderr)
        return 1
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
