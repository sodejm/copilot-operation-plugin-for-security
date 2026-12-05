"""Bounded, strictly read-only Microsoft Sentinel / Log Analytics adapter."""

from __future__ import annotations

import re
from datetime import timedelta
from typing import Any

from cops.evidence import EvidenceError
from cops.evidence.canonical import canonical, digest, timestamp

from ..interfaces import Page, Request
from .microsoft import destination, guid

ALLOWED_LOG_ANALYTICS_ORIGINS = frozenset(
    {
        "api.loganalytics.io",
        "api.loganalytics.azure.us",
        "api.loganalytics.azure.cn",
        "api.loganalytics.azure.eaglex.ic.gov",
        "api.loganalytics.microsoft.scloud",
    }
)
MAX_QUERY_LENGTH = 8192
MAX_ROWS_CEILING = 10000
MAX_WINDOW = timedelta(days=90)

_DISALLOWED_CONTROL = re.compile(r"[\x00-\x08\x0b\x0c\x0e-\x1f\x7f]")
_LEADING_COMMENT = re.compile(r"^(?:\s|//[^\n]*(?:\n|$))+")
_SEMICOLON_DOT = re.compile(r";\s*\.")
_EXTERNALDATA = re.compile(r"\bexternaldata\s*\(", re.IGNORECASE)
_EVALUATE_CODE = re.compile(r"\bevaluate\s+(?:python|r)\s*\(", re.IGNORECASE)
_UTC_RE = re.compile(r"^\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}(?:\.\d{1,6})?Z$")


def _validate_read_only_kql(query: str) -> str:
    if not isinstance(query, str) or not query.strip() or len(query) > MAX_QUERY_LENGTH:
        raise EvidenceError("invalid_query")
    if _DISALLOWED_CONTROL.search(query):
        raise EvidenceError("invalid_query")
    stripped = _LEADING_COMMENT.sub("", query)
    if not stripped or stripped.startswith(".") or _SEMICOLON_DOT.search(query):
        raise EvidenceError("read_only_violation")
    if _EXTERNALDATA.search(query) or _EVALUATE_CODE.search(query):
        raise EvidenceError("read_only_violation")
    return query.strip()


def _normalize_utc(value: Any) -> str | None:
    if not isinstance(value, str):
        return None
    text = value.strip()
    if text.endswith("+00:00"):
        text = text[:-6] + "Z"
    if re.fullmatch(r"\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}\.\d{7,}Z", text):
        head, tail = text.split(".", 1)
        text = f"{head}.{tail[:6]}Z"
    if not _UTC_RE.fullmatch(text):
        return None
    try:
        timestamp(text)
    except EvidenceError:
        return None
    return text


class SentinelLogAnalyticsAdapter:
    """Read-only Log Analytics / Sentinel workspace query adapter."""

    version = "1"
    product = "microsoft-sentinel"
    api = "v1/query"
    method = "POST"

    def __init__(
        self,
        tenant: str,
        workspace_id: str,
        query: str,
        *,
        start_time: str,
        end_time: str,
        max_rows: int = 100,
        origin: str = "api.loganalytics.io",
    ) -> None:
        self.tenant = guid(tenant)
        self.workspace_id = guid(workspace_id)
        if not isinstance(origin, str) or origin not in ALLOWED_LOG_ANALYTICS_ORIGINS:
            raise EvidenceError("unsafe_destination")
        self.origin = origin
        self.path = f"/v1/workspaces/{self.workspace_id}/query"
        self.name = "sentinel-log-analytics"
        self.scope = [f"workspace/{self.workspace_id}"]

        if type(max_rows) is not int or not 1 <= max_rows <= MAX_ROWS_CEILING:
            raise EvidenceError("invalid_limit")
        self.max_rows = max_rows

        start_dt = timestamp(start_time)
        end_dt = timestamp(end_time)
        if start_dt > end_dt or (end_dt - start_dt) > MAX_WINDOW:
            raise EvidenceError("invalid_scope")
        self.start_time = start_time
        self.end_time = end_time
        self.query = _validate_read_only_kql(query)

        bounded_query = f"{self.query}\n| take {self.max_rows}"
        self._body = canonical(
            {
                "query": bounded_query,
                "timespan": f"{self.start_time}/{self.end_time}",
            }
        )

    def request(self, cursor: str | None = None) -> Request:
        if cursor is not None:
            raise EvidenceError("unsafe_destination")
        url = f"https://{self.origin}{self.path}"
        req = Request(
            method=self.method,
            url=url,
            body=self._body,
            headers={
                "Content-Type": "application/json",
                "Accept": "application/json",
            },
        )
        self.validate_request(req)
        return req

    def validate_request(self, request: Request) -> None:
        parts = destination(request.url, self.origin, self.path)
        if parts.query or request.method != self.method or request.body != self._body:
            raise EvidenceError("unsafe_destination")

    def parse(self, data: dict, *, retried: bool = False) -> Page:
        del retried
        if not isinstance(data, dict) or not isinstance(data.get("tables"), list) or not data["tables"]:
            raise EvidenceError("schema_drift")

        projected: list[dict[str, Any]] = []
        truncated = False

        for table in data["tables"]:
            if not isinstance(table, dict):
                raise EvidenceError("schema_drift")
            table_name = table.get("name", "PrimaryResult")
            if not isinstance(table_name, str) or not table_name or len(table_name) > 128:
                raise EvidenceError("schema_drift")
            columns = table.get("columns")
            rows = table.get("rows")
            if not isinstance(columns, list) or not columns or not isinstance(rows, list):
                raise EvidenceError("schema_drift")
            col_names: list[str] = []
            for col in columns:
                if not isinstance(col, dict) or not isinstance(col.get("name"), str) or not col["name"]:
                    raise EvidenceError("schema_drift")
                col_names.append(col["name"])
            if len(set(col_names)) != len(col_names):
                raise EvidenceError("schema_drift")

            for idx, row in enumerate(rows):
                if not isinstance(row, list) or len(row) != len(col_names):
                    raise EvidenceError("schema_drift")
                if len(projected) >= self.max_rows:
                    truncated = True
                    break
                row_dict = dict(zip(col_names, row, strict=True))
                observed_at = _normalize_utc(
                    row_dict.get("TimeGenerated")
                    or row_dict.get("Timestamp")
                    or row_dict.get("CreatedTimeUtc")
                )
                raw_id = (
                    row_dict.get("_ItemId")
                    or row_dict.get("CorrelationId")
                    or row_dict.get("OperationId")
                    or row_dict.get("id")
                )
                if isinstance(raw_id, str) and 1 <= len(raw_id) <= 512 and not _DISALLOWED_CONTROL.search(raw_id):
                    identity = raw_id
                else:
                    identity = "row-" + digest({"table": table_name, "row": row_dict})[:32]
                locator = f"{self.workspace_id}:{table_name}:{idx}"
                projected.append(
                    {
                        "identity": identity,
                        "locator": locator,
                        "observed_at": observed_at,
                        "payload": {
                            "table": table_name,
                            "row": row_dict,
                        },
                        "region": None,
                    }
                )
            if truncated:
                break

        reason = "record_limit" if truncated else None
        return Page(records=iter(projected), cursor=None, reason=reason)
