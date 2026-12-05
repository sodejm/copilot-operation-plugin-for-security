"""Offline export importers, normalizers, and defensive indicator correlation."""

from __future__ import annotations

import csv
import io
import re
from datetime import UTC, datetime, timedelta, timezone
from pathlib import Path
from typing import Any

from .._runtime.cops.evidence import build_envelope
from .._runtime.cops.evidence.canonical import EvidenceError, canonical, decode_json, digest, timestamp, utc_now
from ..ingestion import IngestError, Limits, RunBudget, read_regular

_DISALLOWED_CONTROL = re.compile(r"[\x00-\x08\x0b\x0c\x0e-\x1f\x7f]")
_ISO_TZ_RE = re.compile(r"^(\d{4}-\d{2}-\d{2}[T ]\d{2}:\d{2}:\d{2})(?:\.(\d+))?(Z|[+-]\d{2}:?\d{2})?$")

_WIZ_NODE_TYPE_MAP = {
    "asset": "asset",
    "compute": "asset",
    "virtual_machine": "asset",
    "vm": "asset",
    "container": "asset",
    "host": "asset",
    "subscription": "asset",
    "resource_group": "asset",
    "data": "data",
    "bucket": "data",
    "storage": "data",
    "database": "data",
    "secret": "data",
    "key_vault": "data",
    "service": "service",
    "application_service": "service",
    "workload": "service",
    "identity": "identity",
    "user": "identity",
    "group": "identity",
    "service_account": "identity",
    "service_principal": "identity",
    "managed_identity": "identity",
    "role": "identity",
    "application": "identity",
}

_WIZ_RELATION_MAP = {
    "reachable_from": ("reachable_from", ["network_reachability"], "network_reachability"),
    "exposed_to": ("reachable_from", ["network_reachability"], "network_reachability"),
    "network_access": ("reachable_from", ["network_reachability"], "network_reachability"),
    "permission_to_act": ("permission_to_act", ["control"], "control"),
    "can_access": ("permission_to_act", ["read"], "read"),
    "has_role": ("permission_to_act", ["control"], "control"),
    "can_modify": ("permission_to_act", ["modify"], "modify"),
    "accesses_data": ("accesses_data", ["read"], "read"),
    "reads_data": ("accesses_data", ["read"], "read"),
    "service_depends_on": ("service_depends_on", [], "none"),
}


class AdapterError(ValueError):
    """Fail-closed adapter validation or import error without leaking raw data."""


def _normalize_timestamp(value: Any) -> str:
    if not isinstance(value, str) or not value.strip() or len(value) > 64:
        raise AdapterError("invalid_timestamp")
    cleaned = value.strip().replace(" ", "T")
    match = _ISO_TZ_RE.fullmatch(cleaned)
    if not match:
        try:
            epoch = float(cleaned)
            dt = datetime.fromtimestamp(epoch, tz=UTC)
            return dt.strftime("%Y-%m-%dT%H:%M:%SZ")
        except (ValueError, OverflowError, OSError):
            raise AdapterError("invalid_timestamp") from None
    base, frac, offset = match.groups()
    try:
        dt = datetime.fromisoformat(base)
    except ValueError:
        raise AdapterError("invalid_timestamp") from None
    if frac:
        dt = dt.replace(microsecond=int((frac + "000000")[:6]))
    if not offset or offset == "Z":
        dt = dt.replace(tzinfo=UTC)
    else:
        norm = offset if ":" in offset else f"{offset[:3]}:{offset[3:]}"
        sign = 1 if norm[0] == "+" else -1
        delta = timezone(sign * timedelta(hours=int(norm[1:3]), minutes=int(norm[4:6])))
        dt = dt.replace(tzinfo=delta).astimezone(UTC)
    formatted = dt.isoformat().replace("+00:00", "Z")
    timestamp(formatted)
    return formatted


def _read_bounded_bytes(path_or_bytes: Path | str | bytes, limits: Limits) -> tuple[bytes, str]:
    if isinstance(path_or_bytes, bytes):
        if len(path_or_bytes) > limits.file_bytes:
            raise AdapterError("file_limit")
        return path_or_bytes, "<memory>"
    path = Path(path_or_bytes).absolute()
    budget = RunBudget(limits)
    try:
        result = read_regular(path.parent, path.name, limits.file_bytes, budget)
    except IngestError as exc:
        raise AdapterError(str(exc)) from None
    return result.data, path.name


def _decode_bounded_json(raw: bytes, limits: Limits) -> Any:
    try:
        return decode_json(raw, max_bytes=limits.file_bytes, max_depth=limits.json_depth)
    except EvidenceError as exc:
        raise AdapterError(exc.code) from None


def _clean_str(value: Any, max_len: int = 512) -> str | None:
    if not isinstance(value, str):
        return None
    text = value.strip()
    if not text or len(text) > max_len or _DISALLOWED_CONTROL.search(text):
        return None
    return text


def _build_import_envelope(
    *,
    product: str,
    api: str,
    tenant: str,
    scope: str,
    identity: str,
    locator: str,
    payload: dict[str, Any],
    observed_at: str | None,
    acquired_at: str,
    fingerprint: str,
    limits: Limits,
) -> dict[str, Any]:
    return build_envelope(
        acquisition_id=f"offline-{fingerprint[:16]}",
        product=product,
        api=api,
        tenant=tenant,
        scope=[scope],
        identity=identity,
        locator=locator,
        payload=payload,
        acquired_at=acquired_at,
        transformed_at=acquired_at,
        request_fingerprint=fingerprint,
        page=1,
        observed_at=observed_at,
        max_bytes=min(limits.line_bytes, 1048576),
        max_depth=limits.json_depth,
    )


def import_wiz_export(
    path_or_data: Path | str | dict[str, Any],
    *,
    scope: str,
    exported_at: str | None = None,
    limits: dict[str, int] | None = None,
) -> dict[str, Any]:
    """Import and normalize a Wiz JSON graph/issue export with strict quarantine."""
    clean_scope = _clean_str(scope, 256)
    if not clean_scope:
        raise AdapterError("invalid_scope")
    policy = Limits.from_values(limits)
    stamp = _normalize_timestamp(exported_at) if exported_at is not None else utc_now()

    if isinstance(path_or_data, dict):
        try:
            canonical(path_or_data, max_bytes=policy.file_bytes, max_depth=policy.json_depth)
        except EvidenceError as exc:
            raise AdapterError(exc.code) from None
        data = path_or_data
        source_label = "<memory>"
    else:
        raw, source_label = _read_bounded_bytes(path_or_data, policy)
        data = _decode_bounded_json(raw, policy)

    if not isinstance(data, dict):
        raise AdapterError("unsupported_wiz_export")

    allowed_containers = {"nodes", "edges", "issues", "findings", "attack_paths", "records"}
    if not (set(data) & allowed_containers):
        raise AdapterError("unsupported_wiz_export")

    nodes_raw = data.get("nodes", [])
    edges_raw = data.get("edges", [])
    issues_raw = data.get("issues", data.get("findings", []))
    paths_raw = data.get("attack_paths", [])
    records_raw = data.get("records", [])
    for seq_name, seq in (
        ("nodes", nodes_raw),
        ("edges", edges_raw),
        ("issues", issues_raw),
        ("attack_paths", paths_raw),
        ("records", records_raw),
    ):
        if not isinstance(seq, list):
            raise AdapterError(f"unsupported_wiz_export:{seq_name}")

    # Expand records list if caller supplied typed Wiz export records.
    if records_raw:
        for rec in records_raw:
            if isinstance(rec, dict):
                kind = str(rec.get("record_type") or rec.get("kind") or "").lower()
                if kind in {"edge", "relationship"}:
                    edges_raw = [*edges_raw, rec]
                elif kind in {"issue", "finding"}:
                    issues_raw = [*issues_raw, rec]
                else:
                    nodes_raw = [*nodes_raw, rec]

    fingerprint = digest({"kind": "wiz_export", "scope": clean_scope, "source": source_label})
    envelopes: list[dict[str, Any]] = []
    quarantine: list[dict[str, Any]] = []
    graph_nodes: dict[str, dict[str, Any]] = {}
    graph_findings: list[dict[str, Any]] = []
    graph_edges: list[dict[str, Any]] = []
    events: list[dict[str, Any]] = []
    total = 0

    def _check_budget() -> None:
        if len(envelopes) >= policy.records:
            raise AdapterError("record_limit")

    for idx, item in enumerate(nodes_raw):
        total += 1
        if not isinstance(item, dict):
            quarantine.append({"section": "nodes", "index": idx, "reason": "invalid_record_shape"})
            continue
        node_id = _clean_str(item.get("id") or item.get("node_id"), 256)
        raw_type = _clean_str(item.get("node_type") or item.get("type") or item.get("entityType"), 128)
        mapped_type = _WIZ_NODE_TYPE_MAP.get(raw_type.lower()) if raw_type else None
        if not node_id or not mapped_type:
            quarantine.append({"section": "nodes", "index": idx, "reason": "unknown_or_missing_node_type"})
            continue
        obs = stamp
        if item.get("observed_at") or item.get("updatedAt"):
            try:
                obs = _normalize_timestamp(item.get("observed_at") or item.get("updatedAt"))
            except AdapterError:
                quarantine.append({"section": "nodes", "index": idx, "reason": "invalid_timestamp"})
                continue
        if node_id in graph_nodes:
            quarantine.append({"section": "nodes", "index": idx, "reason": "duplicate_node_id"})
            continue
        _check_budget()
        support = item.get("support") if item.get("support") in {"observed", "hypothesis"} else "observed"
        node_record = {
            "record_type": "node",
            "id": node_id,
            "node_type": mapped_type,
            "scope": clean_scope,
            "observed_at": obs,
            "support": support,
        }
        payload = {"wiz_type": raw_type, "name": _clean_str(item.get("name"), 256), "normalized": node_record}
        env = _build_import_envelope(
            product="wiz-export",
            api="export/graph-node",
            tenant=clean_scope,
            scope=clean_scope,
            identity=node_id,
            locator=f"wiz:node:{node_id}",
            payload=payload,
            observed_at=obs,
            acquired_at=stamp,
            fingerprint=fingerprint,
            limits=policy,
        )
        envelopes.append(env)
        graph_nodes[node_id] = node_record

    for idx, item in enumerate(issues_raw):
        total += 1
        if not isinstance(item, dict):
            quarantine.append({"section": "issues", "index": idx, "reason": "invalid_record_shape"})
            continue
        issue_id = _clean_str(item.get("id") or item.get("issue_id"), 256)
        asset_ref = _clean_str(item.get("asset_ref") or item.get("entity_id") or item.get("resource_id"), 256)
        if not issue_id or not asset_ref or asset_ref not in graph_nodes:
            quarantine.append({"section": "issues", "index": idx, "reason": "missing_issue_or_target_node"})
            continue
        obs = stamp
        if item.get("observed_at") or item.get("createdAt"):
            try:
                obs = _normalize_timestamp(item.get("observed_at") or item.get("createdAt"))
            except AdapterError:
                quarantine.append({"section": "issues", "index": idx, "reason": "invalid_timestamp"})
                continue
        _check_budget()
        support = item.get("support") if item.get("support") in {"observed", "hypothesis"} else "observed"
        finding_record = {
            "record_type": "finding",
            "id": issue_id,
            "asset_ref": asset_ref,
            "scope": clean_scope,
            "observed_at": obs,
            "support": support,
        }
        env = _build_import_envelope(
            product="wiz-export",
            api="export/issue",
            tenant=clean_scope,
            scope=clean_scope,
            identity=issue_id,
            locator=f"wiz:issue:{issue_id}",
            payload={"title": _clean_str(item.get("title") or item.get("name"), 256), "normalized": finding_record},
            observed_at=obs,
            acquired_at=stamp,
            fingerprint=fingerprint,
            limits=policy,
        )
        envelopes.append(env)
        if graph_nodes[asset_ref]["node_type"] == "asset":
            graph_findings.append(finding_record)
        events.append(
            {
                "record_id": env["record_id"],
                "source_system": "wiz",
                "timestamp_utc": obs,
                "table": "wiz_issues",
                "operation": _clean_str(item.get("rule") or item.get("title") or "wiz_issue", 256),
                "actor": asset_ref,
                "principal_id": asset_ref if graph_nodes[asset_ref]["node_type"] == "identity" else None,
                "resource_id": asset_ref,
                "source_ip": None,
                "correlation_id": issue_id,
                "raw_fields": {"severity": item.get("severity"), "status": item.get("status")},
            }
        )

    for idx, item in enumerate(edges_raw):
        total += 1
        if not isinstance(item, dict):
            quarantine.append({"section": "edges", "index": idx, "reason": "invalid_record_shape"})
            continue
        src = _clean_str(item.get("from") or item.get("source") or item.get("source_id"), 256)
        dst = _clean_str(item.get("to") or item.get("target") or item.get("target_id"), 256)
        raw_rel = _clean_str(item.get("relation") or item.get("type") or item.get("edge_type"), 128)
        if not src or not dst or src == dst or not raw_rel:
            quarantine.append({"section": "edges", "index": idx, "reason": "invalid_edge_endpoints"})
            continue
        if src not in graph_nodes or dst not in graph_nodes:
            quarantine.append({"section": "edges", "index": idx, "reason": "dangling_edge_endpoint"})
            continue
        mapped = _WIZ_RELATION_MAP.get(raw_rel.lower())
        if mapped is None:
            quarantine.append({"section": "edges", "index": idx, "reason": "unsupported_wiz_relation"})
            continue
        rel, default_pre, default_post = mapped
        edge_id = _clean_str(item.get("id"), 256) or f"WE-{digest([src, rel, dst])[:12]}"
        obs = stamp
        if item.get("observed_at"):
            try:
                obs = _normalize_timestamp(item.get("observed_at"))
            except AdapterError:
                quarantine.append({"section": "edges", "index": idx, "reason": "invalid_timestamp"})
                continue
        _check_budget()
        support = item.get("support") if item.get("support") in {"observed", "hypothesis"} else "observed"
        edge_record = {
            "record_type": "edge",
            "id": edge_id,
            "from": src,
            "to": dst,
            "relation": rel,
            "preconditions": list(item.get("preconditions", default_pre)),
            "postcondition": item.get("postcondition", default_post),
            "scope": clean_scope,
            "observed_at": obs,
            "support": support,
        }
        env = _build_import_envelope(
            product="wiz-export",
            api="export/graph-edge",
            tenant=clean_scope,
            scope=clean_scope,
            identity=edge_id,
            locator=f"wiz:edge:{edge_id}",
            payload={"wiz_relation": raw_rel, "normalized": edge_record},
            observed_at=obs,
            acquired_at=stamp,
            fingerprint=fingerprint,
            limits=policy,
        )
        envelopes.append(env)
        graph_edges.append(edge_record)

    for idx, item in enumerate(paths_raw):
        total += 1
        if not isinstance(item, dict) or not _clean_str(item.get("id"), 256):
            quarantine.append({"section": "attack_paths", "index": idx, "reason": "invalid_record_shape"})
            continue
        _check_budget()
        pid = str(item["id"])
        env = _build_import_envelope(
            product="wiz-export",
            api="export/attack-path",
            tenant=clean_scope,
            scope=clean_scope,
            identity=pid,
            locator=f"wiz:path:{pid}",
            payload={"id": pid, "steps": item.get("steps", [])},
            observed_at=stamp,
            acquired_at=stamp,
            fingerprint=fingerprint,
            limits=policy,
        )
        envelopes.append(env)

    all_records = [*graph_nodes.values(), *graph_findings, *graph_edges]
    return {
        "schema_version": "attackpath.imported_evidence/v1",
        "source_kind": "wiz_export",
        "scope": clean_scope,
        "evidence_envelopes": envelopes,
        "events": events,
        "graph_input": {
            "schema_version": "illustrative_canonical/v1",
            "records": all_records,
        },
        "quarantine": quarantine,
        "reconciliation": {
            "raw": total,
            "accepted": len(envelopes),
            "quarantined": len(quarantine),
            "rejected": 0,
        },
        "uncertainty": [
            "Wiz export normalized offline against strict structural rules; live Wiz API schema remains unverified.",
            "Any unmapped Wiz node types or relations were quarantined rather than guessed.",
        ],
    }


def _parse_rows_from_json_or_csv(
    raw: bytes,
    *,
    fmt: str,
    limits: Limits,
    json_list_keys: tuple[str, ...],
) -> list[dict[str, Any]]:
    text = raw.decode("utf-8", errors="replace")
    parsed_json = None
    if fmt in ("auto", "json"):
        try:
            parsed_json = _decode_bounded_json(raw, limits)
        except AdapterError:
            if fmt == "json":
                raise
    if parsed_json is not None:
        if isinstance(parsed_json, list):
            return [row if isinstance(row, dict) else {"_invalid": row} for row in parsed_json]
        if isinstance(parsed_json, dict):
            # Log Analytics table structure
            if isinstance(parsed_json.get("tables"), list):
                rows_out: list[dict[str, Any]] = []
                for table in parsed_json["tables"]:
                    if not isinstance(table, dict):
                        continue
                    cols = [c.get("name") for c in table.get("columns", []) if isinstance(c, dict)]
                    tname = table.get("name", "PrimaryResult")
                    for row in table.get("rows", []):
                        if isinstance(row, list) and len(row) == len(cols) and all(isinstance(c, str) and c for c in cols):
                            item = dict(zip(cols, row, strict=True))
                            item.setdefault("_table", tname)
                            rows_out.append(item)
                        else:
                            rows_out.append({"_invalid": row})
                return rows_out
            for key in json_list_keys:
                if key in parsed_json:
                    val = parsed_json[key]
                    if not isinstance(val, list):
                        raise AdapterError("invalid_export_shape")
                    return [row if isinstance(row, dict) else {"_invalid": row} for row in val]
            return [parsed_json]
        raise AdapterError("invalid_export_shape")

    # CSV fallback
    reader = csv.DictReader(io.StringIO(text))
    if not reader.fieldnames:
        raise AdapterError("invalid_export_shape")
    return [dict(row) for row in reader]


def import_sentinel_results(
    path_or_bytes: Path | str | bytes,
    *,
    scope: str,
    tenant: str | None = None,
    format: str = "auto",
    limits: dict[str, int] | None = None,
) -> dict[str, Any]:
    """Import offline Microsoft Sentinel / Log Analytics JSON or CSV results."""
    clean_scope = _clean_str(scope, 256)
    if not clean_scope:
        raise AdapterError("invalid_scope")
    if format not in {"auto", "json", "csv"}:
        raise AdapterError("invalid_format")
    policy = Limits.from_values(limits)
    raw, source_label = _read_bounded_bytes(path_or_bytes, policy)
    rows = _parse_rows_from_json_or_csv(raw, fmt=format, limits=policy, json_list_keys=("value", "records", "results"))
    if len(rows) > policy.records:
        raise AdapterError("record_limit")

    stamp = utc_now()
    fingerprint = digest({"kind": "sentinel", "scope": clean_scope, "source": source_label})
    envelopes: list[dict[str, Any]] = []
    events: list[dict[str, Any]] = []
    quarantine: list[dict[str, Any]] = []

    for idx, row in enumerate(rows):
        if "_invalid" in row or not isinstance(row, dict):
            quarantine.append({"index": idx, "reason": "invalid_record_shape"})
            continue
        rec_tenant = _clean_str(row.get("TenantId") or row.get("tenant_id") or row.get("AadTenantId"), 256)
        if tenant and rec_tenant and rec_tenant.lower() != tenant.lower():
            quarantine.append({"index": idx, "reason": "tenant_mismatch"})
            continue
        raw_ts = row.get("TimeGenerated") or row.get("CreatedTimeUtc") or row.get("Timestamp") or row.get("event_time")
        try:
            obs = _normalize_timestamp(raw_ts)
        except AdapterError:
            quarantine.append({"index": idx, "reason": "missing_or_invalid_timestamp"})
            continue

        operation = _clean_str(
            row.get("OperationName") or row.get("ActivityDisplayName") or row.get("Activity") or row.get("Title") or row.get("AlertName"),
            512,
        )
        actor = _clean_str(
            row.get("InitiatedBy") or row.get("UserPrincipalName") or row.get("Caller") or row.get("Account") or row.get("AccountName"),
            512,
        )
        principal_id = _clean_str(
            row.get("ServicePrincipalId") or row.get("UserId") or row.get("PrincipalId") or row.get("TargetPrincipalId") or actor,
            512,
        )
        resource_id = _clean_str(row.get("ResourceId") or row.get("Resource") or row.get("TargetResourceId"), 1024)
        source_ip = _clean_str(row.get("IPAddress") or row.get("CallerIpAddress") or row.get("ClientIP"), 128)
        corr_id = _clean_str(row.get("CorrelationId") or row.get("OperationId") or row.get("id") or row.get("_ItemId"), 256)
        table = _clean_str(row.get("_table") or row.get("Type") or row.get("Table"), 128) or "SentinelResult"
        identity = corr_id or f"sentinel-{digest({'index': idx, 'row': row})[:24]}"

        try:
            env = _build_import_envelope(
                product="microsoft-sentinel",
                api="offline-export/kql",
                tenant=tenant or clean_scope,
                scope=clean_scope,
                identity=identity,
                locator=f"sentinel:{table}:{idx}",
                payload=row,
                observed_at=obs,
                acquired_at=stamp,
                fingerprint=fingerprint,
                limits=policy,
            )
        except EvidenceError as exc:
            quarantine.append({"index": idx, "reason": exc.code})
            continue
        envelopes.append(env)
        events.append(
            {
                "record_id": env["record_id"],
                "source_system": "sentinel",
                "timestamp_utc": obs,
                "table": table,
                "operation": operation,
                "actor": actor,
                "principal_id": principal_id,
                "resource_id": resource_id,
                "source_ip": source_ip,
                "correlation_id": corr_id,
                "raw_fields": row,
            }
        )

    return {
        "schema_version": "attackpath.imported_evidence/v1",
        "source_kind": "sentinel",
        "scope": clean_scope,
        "evidence_envelopes": envelopes,
        "events": events,
        "graph_input": None,
        "quarantine": quarantine,
        "reconciliation": {
            "raw": len(rows),
            "accepted": len(envelopes),
            "quarantined": len(quarantine),
            "rejected": 0,
        },
        "uncertainty": ["Sentinel results imported offline; correlation requires analyst verification against benign confounders."],
    }


def import_splunk_results(
    path_or_bytes: Path | str | bytes,
    *,
    scope: str,
    tenant: str | None = None,
    format: str = "auto",
    limits: dict[str, int] | None = None,
) -> dict[str, Any]:
    """Import offline Splunk search JSON or CSV results."""
    clean_scope = _clean_str(scope, 256)
    if not clean_scope:
        raise AdapterError("invalid_scope")
    if format not in {"auto", "json", "csv"}:
        raise AdapterError("invalid_format")
    policy = Limits.from_values(limits)
    raw, source_label = _read_bounded_bytes(path_or_bytes, policy)
    rows = _parse_rows_from_json_or_csv(raw, fmt=format, limits=policy, json_list_keys=("results", "records"))
    if len(rows) > policy.records:
        raise AdapterError("record_limit")

    stamp = utc_now()
    fingerprint = digest({"kind": "splunk", "scope": clean_scope, "source": source_label})
    envelopes: list[dict[str, Any]] = []
    events: list[dict[str, Any]] = []
    quarantine: list[dict[str, Any]] = []

    for idx, row in enumerate(rows):
        if "_invalid" in row or not isinstance(row, dict):
            quarantine.append({"index": idx, "reason": "invalid_record_shape"})
            continue
        rec_tenant = _clean_str(row.get("tenant_id") or row.get("tenant"), 256)
        if tenant and rec_tenant and rec_tenant.lower() != tenant.lower():
            quarantine.append({"index": idx, "reason": "tenant_mismatch"})
            continue
        raw_ts = row.get("_time") or row.get("timestamp") or row.get("time")
        try:
            obs = _normalize_timestamp(raw_ts)
        except AdapterError:
            quarantine.append({"index": idx, "reason": "missing_or_invalid_timestamp"})
            continue

        operation = _clean_str(
            row.get("operation") or row.get("signature") or row.get("event_name") or row.get("action") or row.get("sourcetype"),
            512,
        )
        actor = _clean_str(row.get("user") or row.get("src_user") or row.get("actor"), 512)
        principal_id = _clean_str(row.get("principal_id") or row.get("app_id") or actor, 512)
        resource_id = _clean_str(row.get("object") or row.get("resource_id") or row.get("dest"), 1024)
        source_ip = _clean_str(row.get("src_ip") or row.get("src"), 128)
        corr_id = _clean_str(row.get("_cd") or row.get("event_id") or row.get("correlation_id") or row.get("id"), 256)
        sourcetype = _clean_str(row.get("sourcetype") or row.get("index"), 128) or "splunk"
        identity = corr_id or f"splunk-{digest({'index': idx, 'row': row})[:24]}"

        try:
            env = _build_import_envelope(
                product="splunk",
                api="offline-export/search",
                tenant=tenant or clean_scope,
                scope=clean_scope,
                identity=identity,
                locator=f"splunk:{sourcetype}:{idx}",
                payload=row,
                observed_at=obs,
                acquired_at=stamp,
                fingerprint=fingerprint,
                limits=policy,
            )
        except EvidenceError as exc:
            quarantine.append({"index": idx, "reason": exc.code})
            continue
        envelopes.append(env)
        events.append(
            {
                "record_id": env["record_id"],
                "source_system": "splunk",
                "timestamp_utc": obs,
                "table": sourcetype,
                "operation": operation,
                "actor": actor,
                "principal_id": principal_id,
                "resource_id": resource_id,
                "source_ip": source_ip,
                "correlation_id": corr_id,
                "raw_fields": row,
            }
        )

    return {
        "schema_version": "attackpath.imported_evidence/v1",
        "source_kind": "splunk",
        "scope": clean_scope,
        "evidence_envelopes": envelopes,
        "events": events,
        "graph_input": None,
        "quarantine": quarantine,
        "reconciliation": {
            "raw": len(rows),
            "accepted": len(envelopes),
            "quarantined": len(quarantine),
            "rejected": 0,
        },
        "uncertainty": ["Splunk results imported offline; correlation requires analyst verification against benign confounders."],
    }


def import_azure_bundle(
    path: Path | str,
    *,
    as_of: str,
    limits: dict[str, int] | None = None,
) -> dict[str, Any]:
    """Validate and summarize an offline Azure Graph/ARM/ARG manifest bundle."""
    from ..azure.input import load as load_azure_manifest
    from ..azure.model import AzureError

    try:
        graph = load_azure_manifest(Path(path), as_of, limits)
    except AzureError as exc:
        raise AdapterError(str(exc)) from None

    events: list[dict[str, Any]] = []
    for row in graph.objects:
        events.append(
            {
                "record_id": row.evidence[0] if row.evidence else row.key,
                "source_system": "azure",
                "timestamp_utc": graph.as_of,
                "table": row.family,
                "operation": row.family,
                "actor": row.properties.get("principalId") or row.data.get("id"),
                "principal_id": row.properties.get("principalId") or row.data.get("id"),
                "resource_id": row.properties.get("scope") or row.data.get("id"),
                "source_ip": None,
                "correlation_id": row.key,
                "raw_fields": row.data,
            }
        )
    return {
        "schema_version": "attackpath.imported_evidence/v1",
        "source_kind": "azure",
        "scope": graph.scenario.get("controlled", [{}])[0].get("tenant", "azure"),
        "evidence_envelopes": [],
        "evidence_ledger": list(graph.ledger),
        "events": events,
        "graph_export": graph.export(),
        "quarantine": [],
        "reconciliation": {
            "raw": len(graph.objects),
            "accepted": len(graph.objects),
            "quarantined": 0,
            "rejected": 0,
        },
        "uncertainty": list(graph.partial) or ["Azure bundle loaded offline; requires runtime and Conditional Access validation."],
    }


def import_adapter_export(
    source_kind: str,
    path: Path | str,
    *,
    scope: str,
    tenant: str | None = None,
    as_of: str | None = None,
    limits: dict[str, int] | None = None,
) -> dict[str, Any]:
    """Unified offline importer across wiz, sentinel, splunk, and azure exports."""
    kind = source_kind.strip().lower()
    if kind in {"wiz", "wiz_export", "wiz_mcp"}:
        return import_wiz_export(path, scope=scope, exported_at=as_of, limits=limits)
    if kind == "sentinel":
        return import_sentinel_results(path, scope=scope, tenant=tenant, limits=limits)
    if kind == "splunk":
        return import_splunk_results(path, scope=scope, tenant=tenant, limits=limits)
    if kind == "azure":
        if not as_of:
            raise AdapterError("missing_as_of")
        return import_azure_bundle(path, as_of=as_of, limits=limits)
    raise AdapterError(f"unsupported_adapter_export:{source_kind}")


def _extract_events(events_or_bundle: dict[str, Any] | list[dict[str, Any]]) -> list[dict[str, Any]]:
    if isinstance(events_or_bundle, list):
        return [item for item in events_or_bundle if isinstance(item, dict)]
    if isinstance(events_or_bundle, dict):
        if isinstance(events_or_bundle.get("events"), list):
            return [item for item in events_or_bundle["events"] if isinstance(item, dict)]
        if isinstance(events_or_bundle.get("evidence_envelopes"), list):
            out = []
            for env in events_or_bundle["evidence_envelopes"]:
                if isinstance(env, dict):
                    payload = env.get("payload", {})
                    out.append(
                        {
                            "record_id": env.get("record_id"),
                            "source_system": env.get("source", {}).get("product", "unknown"),
                            "timestamp_utc": env.get("observed", {}).get("at") or env.get("acquired_at"),
                            "table": env.get("source", {}).get("api"),
                            "operation": payload.get("OperationName") or payload.get("operation") or payload.get("action"),
                            "actor": payload.get("UserPrincipalName") or payload.get("user") or env.get("source", {}).get("identity"),
                            "principal_id": env.get("source", {}).get("identity"),
                            "resource_id": payload.get("ResourceId") or payload.get("resource_id"),
                            "source_ip": payload.get("IPAddress") or payload.get("src_ip"),
                            "correlation_id": env.get("source", {}).get("identity"),
                            "raw_fields": payload,
                        }
                    )
            return out
    raise AdapterError("invalid_events_bundle")


def _extract_indicators(indicators_doc: dict[str, Any] | list[dict[str, Any]]) -> list[dict[str, Any]]:
    if isinstance(indicators_doc, list):
        return [item for item in indicators_doc if isinstance(item, dict)]
    if isinstance(indicators_doc, dict):
        if isinstance(indicators_doc.get("indicators"), list):
            return [item for item in indicators_doc["indicators"] if isinstance(item, dict)]
    raise AdapterError("invalid_indicators_document")


def correlate_indicators(
    events_or_bundle: dict[str, Any] | list[dict[str, Any]],
    indicators_doc: dict[str, Any] | list[dict[str, Any]],
    *,
    identity: str | None = None,
) -> dict[str, Any]:
    """Correlate offline Sentinel/Splunk/Azure/Wiz events against modeled defensive indicators."""
    events = _extract_events(events_or_bundle)
    indicators = _extract_indicators(indicators_doc)
    target_identity = identity.strip().lower() if isinstance(identity, str) and identity.strip() else None

    hits: list[dict[str, Any]] = []
    matched_indicator_ids: set[str] = set()

    for ind in indicators:
        ind_id = str(ind.get("indicator_id") or ind.get("id") or "")
        rule = str(ind.get("rule") or "")
        ops = {str(op).lower() for op in ind.get("observable_operations", []) if isinstance(op, str) and op}
        telemetry_sources = {
            str(src).lower() for src in ind.get("telemetry_sources", []) if isinstance(src, str) and src
        }
        corr_keys = {str(k).lower() for k in ind.get("correlation_keys", []) if isinstance(k, str) and k}

        for ev in events:
            ev_op = str(ev.get("operation") or "").lower()
            ev_table = str(ev.get("table") or "").lower()
            ev_identities = {
                str(val).lower()
                for val in (ev.get("actor"), ev.get("principal_id"), ev.get("resource_id"))
                if isinstance(val, str) and val
            }
            if target_identity and ev_identities and not any(target_identity in val for val in ev_identities):
                # Allow events whose raw payload mentions the target identity explicitly.
                raw_text = canonical(ev.get("raw_fields", {})).decode("utf-8", errors="ignore").lower()
                if target_identity not in raw_text:
                    continue

            matched_on: list[str] = []
            if ev_op and any(op in ev_op or ev_op in op for op in ops):
                matched_on.append("observable_operation")
            if ev_table and any(src in ev_table or ev_table in src for src in telemetry_sources):
                matched_on.append("telemetry_source")
            raw_fields = ev.get("raw_fields") if isinstance(ev.get("raw_fields"), dict) else {}
            raw_keys_lower = {str(k).lower() for k in raw_fields}
            if corr_keys & raw_keys_lower:
                matched_on.append("correlation_keys")

            if "observable_operation" in matched_on or (
                "telemetry_source" in matched_on and target_identity is not None and any(target_identity in v for v in ev_identities)
            ):
                matched_indicator_ids.add(ind_id)
                hits.append(
                    {
                        "indicator_id": ind_id,
                        "rule": rule,
                        "event_record_id": ev.get("record_id"),
                        "source_system": ev.get("source_system"),
                        "timestamp_utc": ev.get("timestamp_utc"),
                        "matched_on": sorted(set(matched_on)),
                        "classification": "defensive_correlation_hypothesis",
                        "caveat": "Telemetry match is an investigative lead, not proof of compromise; evaluate benign confounders.",
                    }
                )

    unmatched = [
        str(ind.get("indicator_id") or ind.get("id") or "")
        for ind in indicators
        if str(ind.get("indicator_id") or ind.get("id") or "") not in matched_indicator_ids
    ]

    return {
        "schema_version": "attackpath.indicator_correlation/v1",
        "identity": identity,
        "hits": hits,
        "unmatched_indicators": unmatched,
        "coverage": {
            "events_inspected": len(events),
            "indicators_evaluated": len(indicators),
            "indicators_matched": len(matched_indicator_ids),
            "sources_observed": sorted({str(ev.get("source_system")) for ev in events if ev.get("source_system")}),
        },
        "reconciliation": {
            "hits": len(hits),
            "unmatched": len(unmatched),
        },
        "disclaimer": "Defensive telemetry correlation only; hits require human review against authorized activity and confounders.",
    }
