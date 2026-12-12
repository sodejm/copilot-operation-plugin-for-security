#!/usr/bin/env python3
"""Exercise the installed run store and bundled schemas outside the checkout.

This script runs with the wheel's isolated interpreter and Python's isolated
mode. Its state directory is supplied by the offline wheel acceptance check.
"""

from __future__ import annotations

import json
import sys
from pathlib import Path

import cops
from cops.catalog import ROOT
from cops.orchestration_store import RunConflict, RunStore, error_response, run_response


def main(state_root: Path) -> None:
    package = Path(cops.__file__).resolve()
    if not package.is_relative_to(Path(sys.prefix).resolve()):
        raise AssertionError("orchestration smoke did not import the installed wheel")

    run_schema = json.loads((ROOT / "catalog/schemas/orchestration-run.schema.json").read_text(encoding="utf-8"))
    response_schema = json.loads((ROOT / "catalog/schemas/mcp-response.schema.json").read_text(encoding="utf-8"))
    if run_schema["$id"] != "https://github.com/sodejm/cops/catalog/schemas/orchestration-run.schema.json":
        raise AssertionError("installed orchestration schema has an unexpected identity")
    if response_schema["$id"] != "https://github.com/sodejm/cops/catalog/schemas/mcp-response.schema.json":
        raise AssertionError("installed response schema has an unexpected identity")
    if run_schema["properties"]["schema_version"]["const"] != "cops.orchestration-run/v1":
        raise AssertionError("installed orchestration schema has an unexpected version")
    if any(
        branch["properties"]["schema_version"]["const"] != "cops.mcp-response/v1" for branch in response_schema["oneOf"]
    ):
        raise AssertionError("installed response schema has an unexpected version")

    checkout = state_root.parent / "checkout"
    checkout.mkdir(mode=0o700)
    evidence = b'{ "source": "installed-wheel", "value": 1 }'
    store = RunStore(state_root, checkout, "b" * 64)
    run = store.create_run("a" * 64)
    run = store.append_transition(
        run["run_id"], 0, {"handoff_id": "h1", "from_actor": "planner", "to_actor": "reviewer"}, evidence
    )
    reopened = RunStore(state_root, checkout, "b" * 64).read_run(run["run_id"])
    if reopened != run or reopened["evidence"][0]["json"].encode("utf-8") != evidence:
        raise AssertionError("installed run did not survive reopen with exact evidence")
    if run_response(reopened)["run"] != reopened or error_response(RunConflict())["error"]["code"] != "conflict":
        raise AssertionError("installed response helpers returned inconsistent payloads")


if __name__ == "__main__":
    if len(sys.argv) != 2:
        raise SystemExit("usage: installed_orchestration_store_smoke.py STATE_ROOT")
    main(Path(sys.argv[1]).resolve())
