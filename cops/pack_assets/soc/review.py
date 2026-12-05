"""Read-only entry points for the installed SOC pack; no provider or action CLI."""

from __future__ import annotations

import argparse
import hashlib
import json
import os
import re
import stat
import sys
from collections import Counter
from datetime import UTC, datetime
from pathlib import Path

MAX_BYTES = 1_048_576


def _reject(*_args):
    raise ValueError("invalid_local_evidence")


def _pairs(pairs):
    result = {}
    for key, value in pairs:
        if key in result:
            _reject()
        result[key] = value
    return result


def read_json(path):
    """Bound reads from one regular file, rejecting symlinks and raced replacements."""
    path = Path(path)
    before = path.lstat()
    if not stat.S_ISREG(before.st_mode) or before.st_size > MAX_BYTES:
        _reject()
    flags = os.O_RDONLY | getattr(os, "O_NOFOLLOW", 0) | getattr(os, "O_NONBLOCK", 0)
    descriptor = os.open(path, flags)
    with os.fdopen(descriptor, "rb") as stream:
        opened = os.fstat(stream.fileno())
        if not stat.S_ISREG(opened.st_mode) or (before.st_dev, before.st_ino) != (opened.st_dev, opened.st_ino):
            _reject()
        data = stream.read(MAX_BYTES + 1)
    if len(data) > MAX_BYTES:
        _reject()
    return json.loads(data.decode("utf-8"), object_pairs_hook=_pairs, parse_constant=_reject)


def _timestamp(value):
    if (
        not isinstance(value, str)
        or not re.fullmatch(r"\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}(?:\.\d+)?(?:Z|[+-]\d{2}:\d{2})", value)
        or len(value) > 40
    ):
        _reject()
    result = datetime.fromisoformat(value.replace("Z", "+00:00"))
    if result.tzinfo is None:
        _reject()
    return result.astimezone(UTC)


def inventory_review(value):
    # Intentionally reuse only the canonical contract and coverage helpers. The
    # canonical analyze() performs path queries and is outside this installed facet.
    from adwb.inventory import _coverage, _validate

    if not isinstance(value, dict) or value.get("queries") != []:
        _reject()
    scope, _, _, edges, _, references = _validate(value)
    nodes, collections = references["nodes"], references["collections"]
    coverage = _coverage(scope, collections)
    return {
        "mode": "inventory_provenance_review",
        "node_counts": dict(sorted(Counter(n["kind"] for n in nodes.values()).items())),
        "edge_counts": dict(sorted(Counter(e["kind"] for e in edges).items())),
        "support_counts": dict(sorted(Counter(e["support"] for e in edges).items())),
        "collection_count": len(collections),
        "coverage": {kind: dict(sorted(Counter(statuses.values()).items())) for kind, statuses in coverage.items()},
        "limitations": ["Declared collection coverage is unverified.", "No path search or reachability assessment."],
    }


def validate_saved_plan(plan, *, now=None):
    """Static cops.ir-plan/v1 compatibility checker; contains no action implementation."""
    fields = {
        "schema",
        "action",
        "tenant",
        "target",
        "parameters",
        "expected_state",
        "desired_state",
        "expires_at",
        "nonce",
        "approver_assertion",
        "plan_hash",
    }
    if not isinstance(plan, dict) or set(plan) != fields or plan["schema"] != "cops.ir-plan/v1":
        _reject()
    for key in ("tenant", "target", "nonce", "approver_assertion"):
        value = plan[key]
        if not isinstance(value, str) or not re.fullmatch(r"[A-Za-z0-9_.@-]{1,128}", value):
            _reject()
    states = {"isolate-host": ("active", "isolated"), "revoke-session": ("valid", "revoked")}
    action = plan["action"]
    if (
        not isinstance(action, str)
        or action not in states
        or (plan["expected_state"], plan["desired_state"]) != states[action]
    ):
        _reject()
    if not isinstance(plan["parameters"], dict) or plan["parameters"]:
        _reject()
    expiry = plan["expires_at"]
    if not isinstance(expiry, str) or len(expiry) > 40:
        _reject()
    parsed = datetime.fromisoformat(expiry.replace("Z", "+00:00"))
    if parsed.tzinfo is None or parsed.astimezone(UTC) <= (now or datetime.now(UTC)):
        _reject()
    body = {key: value for key, value in plan.items() if key != "plan_hash"}
    expected = hashlib.sha256(
        json.dumps(body, sort_keys=True, separators=(",", ":"), ensure_ascii=True).encode()
    ).hexdigest()
    if not isinstance(plan["plan_hash"], str) or plan["plan_hash"] != expected:
        _reject()
    return plan


def plan_review(value):
    plan = validate_saved_plan(value)
    return {
        "mode": "saved_plan_static_review",
        "plan_hash": plan["plan_hash"],
        "action": plan["action"],
        "expires_at": plan["expires_at"],
        "integrity": "matches_content_hash",
        "approval_provenance": "unverified_operator_assertion",
        "limitations": [
            "A content hash and an approver assertion do not establish authorization.",
            "Fixture state, permissions, replay, and execution readiness were not checked.",
            "No action, dry run, receipt, or fixture mutation was performed.",
        ],
    }


def _check_claim(claim, schema):
    """Enforce this published claim schema, including its referenced timestamps."""
    properties = schema["properties"]
    if not isinstance(claim, dict) or set(claim) != set(schema["required"]):
        _reject()
    for key in ("source", "assertion"):
        if claim[key] not in properties[key]["enum"]:
            _reject()
    for key in ("observed_at", "retrieved_at", "expires_at"):
        if claim[key] is not None or key == "retrieved_at":
            _timestamp(claim[key])
    restrictions = claim["sharing_restrictions"]
    rule = properties["sharing_restrictions"]
    if not isinstance(restrictions, list) or not rule["minItems"] <= len(restrictions) <= 100:
        _reject()
    if any(not isinstance(item, str) or not re.fullmatch(rule["items"]["pattern"], item) for item in restrictions):
        _reject()
    if len(set(restrictions)) != len(restrictions):
        _reject()
    confidence = claim["confidence"]
    if confidence is not None and (
        type(confidence) not in (int, float)
        or not properties["confidence"]["minimum"] <= confidence <= properties["confidence"]["maximum"]
    ):
        _reject()
    provenance = claim["provenance"]
    if provenance is not None and (
        not isinstance(provenance, str) or len(provenance) > properties["provenance"]["maxLength"]
    ):
        _reject()


def claim_review(value, assets, *, as_of):
    if (
        not isinstance(value, dict)
        or set(value) != {"schema", "indicator_digest", "partial", "claims"}
        or value["schema"] != "cops.ti-claim-review/v1"
        or not isinstance(value["indicator_digest"], str)
        or not re.fullmatch(r"[0-9a-f]{64}", value["indicator_digest"])
        or type(value["partial"]) is not bool
        or not isinstance(value["claims"], list)
        or len(value["claims"]) > 1000
    ):
        _reject()
    schema = read_json(assets / "schemas/claim.schema.json")
    records = []
    for index, claim in enumerate(value["claims"]):
        _check_claim(claim, schema)
        flags = []
        for key in ("observed_at", "expires_at", "provenance", "confidence"):
            if claim[key] is None:
                flags.append(key + "_unknown")
        if "unknown" in claim["sharing_restrictions"]:
            flags.append("sharing_permissions_unknown")
        for key in ("observed_at", "retrieved_at"):
            if claim[key] is not None and _timestamp(claim[key]) > as_of:
                flags.append(key + "_after_review_time")
        expiry = claim["expires_at"]
        records.append(
            {
                "index": index,
                "source": claim["source"],
                "assertion": claim["assertion"],
                "confidence": claim["confidence"],
                "sharing_restrictions": claim["sharing_restrictions"],
                "expiry": "unknown" if expiry is None else "expired" if _timestamp(expiry) <= as_of else "unexpired",
                "flags": flags,
            }
        )
    assertions = {c["assertion"] for c in value["claims"]}
    return {
        "mode": "saved_normalized_claim_review",
        "indicator_digest": value["indicator_digest"],
        "as_of": as_of.isoformat(),
        "partial": value["partial"],
        "claims": records,
        "conflicting_assertions": {"malicious", "context"} <= assertions,
        "limitations": [
            "Source claims and their association with the supplied digest are operator assertions, not verified provenance.",
            "Confidence values are source-specific; they are not combined into a verdict.",
            "Missing, empty, expired, or partial evidence cannot establish benignness or absence.",
            "No raw response normalization, provider lookup, cache refresh, or sharing approval was performed.",
        ],
    }


def demo_input(facet, assets):
    if facet in {"planning", "review"}:
        return read_json(assets / "examples/case.json")
    if facet == "inventory":
        return read_json(assets / "fixtures/inventory.json")
    if facet == "response":
        return read_json(assets / "fixtures/plan.json")
    claim = {
        "source": "misp",
        "assertion": "malicious",
        "observed_at": None,
        "retrieved_at": "2026-01-01T00:00:00Z",
        "sharing_restrictions": ["unknown"],
        "confidence": None,
        "expires_at": None,
        "provenance": None,
    }
    return {
        "schema": "cops.ti-claim-review/v1",
        "indicator_digest": "0" * 64,
        "partial": True,
        "claims": [claim, {**claim, "assertion": "context"}],
    }


def main(facet, assets):
    commands = {"planning": ("validate", "next"), "review": ("report",)}.get(facet, ("review",))
    parser = argparse.ArgumentParser(description="Offline saved-evidence review; use sanitized local JSON only.")
    parser.add_argument("command", choices=("demo", *commands))
    parser.add_argument("input", nargs="?", help="one regular local JSON file, at most 1 MiB")
    if facet == "intelligence":
        parser.add_argument("--as-of", help="RFC3339 review time; defaults to current UTC time")
    args = parser.parse_args()
    if (args.command == "demo") == (args.input is not None):
        parser.error("demo takes no input; other commands require one local file")
    try:
        value = demo_input(facet, assets) if args.command == "demo" else read_json(args.input)
        if facet in {"planning", "review"}:
            from investigationwb.engine import digest, next_steps, report, validate

            if args.command == "validate":
                result = {"status": "valid", "snapshot_hash": digest(validate(value))}
            else:
                result = report(value) if facet == "review" else next_steps(value)
        elif facet == "inventory":
            result = inventory_review(value)
        elif facet == "response":
            result = plan_review(value)
        else:
            when = _timestamp(args.as_of) if args.as_of else datetime.now(UTC)
            result = claim_review(value, assets, as_of=when)
        print(json.dumps(result, sort_keys=True, allow_nan=False))
        return 0
    except ValueError, TypeError, KeyError, OSError, RecursionError, OverflowError:
        # Never echo local paths, source text, aliases, raw indicators, or provider data.
        print('{"error":"invalid_local_evidence"}', file=sys.stderr)
        return 2
