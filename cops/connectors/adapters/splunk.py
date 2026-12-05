"""Bounded, strictly read-only Splunk search/results adapter with SSRF protection."""

from __future__ import annotations

import http.client
import ipaddress
import math
import queue
import re
import socket
import ssl
import threading
import time
from datetime import timedelta
from typing import Any, Callable
from urllib.parse import parse_qsl, urlencode, urlsplit

from cops.evidence import EvidenceError
from cops.evidence.canonical import digest, timestamp

from ..interfaces import Page, Request, Response
from .microsoft import destination

MAX_QUERY_LENGTH = 8192
MAX_COUNT = 1000
MAX_RESULTS_CEILING = 10000
MAX_WINDOW = timedelta(days=90)
DNS_TIMEOUT_SECONDS = 5.0

_SEARCH_ID = re.compile(r"^[A-Za-z0-9][A-Za-z0-9._-]{0,127}$")
_HOST_RE = re.compile(
    r"^(?=.{1,253}$)(?:[A-Za-z0-9](?:[A-Za-z0-9-]{0,61}[A-Za-z0-9])?)(?:\.(?:[A-Za-z0-9](?:[A-Za-z0-9-]{0,61}[A-Za-z0-9])?))+$"
)
_RELATIVE_TIME = re.compile(r"^(?:now|-[1-9][0-9]{0,3}[smhd])$")
_DISALLOWED_CONTROL = re.compile(r"[\x00-\x08\x0b\x0c\x0e-\x1f\x7f]")
_MUTATING_SPL = re.compile(
    r"\|\s*(?:delete|outputlookup|outputcsv|outputtext|collect|summaryindex|sendemail|sendalert|script|run|runshellscript|map|tscollect|mcollect|meventcollect|stash|dump|dbxoutput)\b",
    re.IGNORECASE,
)
_REST_WRITE_SPL = re.compile(r"\|\s*rest\b[^|]*\bmethod\s*=\s*['\"]?(?:post|put|patch|delete)\b", re.IGNORECASE)
_UTC_RE = re.compile(r"^\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}(?:\.\d{1,6})?Z$")

_BLOCKED_HOSTS = frozenset(
    {
        "localhost",
        "localhost.localdomain",
        "metadata",
        "metadata.google.internal",
        "metadata.azure.internal",
        "instance-data",
    }
)
_BLOCKED_SUFFIXES = (".localhost", ".local", ".internal", ".localdomain", ".arpa")
_CGNAT_NET = ipaddress.ip_network("100.64.0.0/10")


def _is_global_unicast_ip(address: ipaddress.IPv4Address | ipaddress.IPv6Address) -> bool:
    if (
        not address.is_global
        or address.is_multicast
        or address.is_reserved
        or address.is_unspecified
        or address.is_loopback
        or address.is_link_local
        or address.is_private
    ):
        return False
    if isinstance(address, ipaddress.IPv4Address) and address in _CGNAT_NET:
        return False
    return True


def _parse_origin(instance_origin: str) -> tuple[str, int, str]:
    if (
        not isinstance(instance_origin, str)
        or not instance_origin
        or len(instance_origin) > 260
        or any(ord(ch) <= 0x20 or ord(ch) >= 0x7F for ch in instance_origin)
        or any(ch in instance_origin for ch in ("/", "?", "#", "@", "\\"))
        or "://" in instance_origin
    ):
        raise EvidenceError("unsafe_destination")
    parsed = urlsplit(f"https://{instance_origin}")
    host = parsed.hostname
    try:
        port = parsed.port
    except ValueError:
        raise EvidenceError("unsafe_destination") from None
    if not host or parsed.username or parsed.password or parsed.path or parsed.query or parsed.fragment:
        raise EvidenceError("unsafe_destination")
    if port is not None and not 1 <= port <= 65535:
        raise EvidenceError("unsafe_destination")
    effective_port = port or 443
    canonical_origin = f"[{host}]:{port}" if ":" in host and port is not None else (
        f"[{host}]" if ":" in host else (f"{host}:{port}" if port is not None else host)
    )
    return host.lower(), effective_port, canonical_origin


def _resolve_and_verify(
    host: str,
    port: int,
    *,
    resolver: Callable[..., list[Any]] | None = None,
    timeout: float = DNS_TIMEOUT_SECONDS,
) -> tuple[int, int, int, tuple[Any, ...]]:
    resolve_fn = resolver or socket.getaddrinfo
    answers: queue.Queue[Any] = queue.Queue(maxsize=1)

    def _lookup() -> None:
        try:
            answers.put(resolve_fn(host, port, type=socket.SOCK_STREAM))
        except Exception:
            answers.put(None)

    threading.Thread(target=_lookup, daemon=True, name="cops-splunk-dns").start()
    try:
        resolved = answers.get(timeout=max(0.01, timeout))
    except queue.Empty:
        raise EvidenceError("unsafe_destination") from None
    if not resolved or not isinstance(resolved, list):
        raise EvidenceError("unsafe_destination")

    first = None
    for family, kind, proto, _, sockaddr in resolved:
        if family not in (socket.AF_INET, socket.AF_INET6) or kind != socket.SOCK_STREAM:
            raise EvidenceError("unsafe_destination")
        try:
            ip_obj = ipaddress.ip_address(sockaddr[0])
        except (ValueError, IndexError, TypeError):
            raise EvidenceError("unsafe_destination") from None
        if int(sockaddr[1]) != port or not _is_global_unicast_ip(ip_obj):
            raise EvidenceError("unsafe_destination")
        if first is None:
            first = (family, kind, proto, sockaddr)
    assert first is not None
    return first


def validate_splunk_origin(
    instance_origin: str,
    *,
    resolve_dns: bool = False,
    resolver: Callable[..., list[Any]] | None = None,
) -> str:
    """Validate a Splunk host[:port] origin against SSRF/private/local targets."""
    host, port, canonical_origin = _parse_origin(instance_origin)
    if host in _BLOCKED_HOSTS or host.endswith(_BLOCKED_SUFFIXES):
        raise EvidenceError("unsafe_destination")
    try:
        ip_obj = ipaddress.ip_address(host)
    except ValueError:
        if not _HOST_RE.fullmatch(host):
            raise EvidenceError("unsafe_destination") from None
        ip_obj = None

    if ip_obj is not None and not _is_global_unicast_ip(ip_obj):
        raise EvidenceError("unsafe_destination")

    if resolve_dns or resolver is not None:
        _resolve_and_verify(host, port, resolver=resolver)

    return canonical_origin


def _validate_time_bound(value: str) -> tuple[str, bool]:
    if not isinstance(value, str) or not value or len(value) > 64:
        raise EvidenceError("invalid_scope")
    if _RELATIVE_TIME.fullmatch(value):
        return value, False
    timestamp(value)
    return value, True


def _validate_read_only_spl(search: str) -> str:
    if not isinstance(search, str) or not search.strip() or len(search) > MAX_QUERY_LENGTH:
        raise EvidenceError("invalid_query")
    if _DISALLOWED_CONTROL.search(search):
        raise EvidenceError("invalid_query")
    stripped = search.strip()
    if _MUTATING_SPL.search(stripped) or _REST_WRITE_SPL.search(stripped):
        raise EvidenceError("read_only_violation")
    lowered = stripped.lstrip("|").strip().lower()
    if not (lowered.startswith("search ") or lowered.startswith("tstats ") or lowered.startswith("from ")):
        raise EvidenceError("read_only_violation")
    return stripped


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


class SplunkHttpsTransport:
    """Direct TLS transport enforcing DNS global-IP checks before sending credentials."""

    def __init__(
        self,
        origin: str,
        path: str,
        method: str,
        *,
        resolver: Callable[..., list[Any]] | None = None,
    ) -> None:
        self.origin = validate_splunk_origin(origin)
        self.path = path
        self.method = method
        self._resolver = resolver

    def send(self, request: Request, headers: dict, *, timeout: float, max_bytes: int) -> Response:
        parts = destination(request.url, self.origin, self.path)
        if request.method != self.method:
            raise EvidenceError("unsafe_destination")
        if (
            type(timeout) not in (int, float)
            or not math.isfinite(timeout)
            or not 0 < timeout <= 120
            or type(max_bytes) is not int
            or not 0 < max_bytes <= 16777216
        ):
            raise EvidenceError("invalid_limit")

        host, port, _ = _parse_origin(self.origin)
        deadline = time.monotonic() + timeout
        family, kind, proto, sockaddr = _resolve_and_verify(
            host,
            port,
            resolver=self._resolver,
            timeout=min(DNS_TIMEOUT_SECONDS, max(0.05, deadline - time.monotonic())),
        )
        context = ssl.create_default_context()
        context.minimum_version = ssl.TLSVersion.TLSv1_2

        raw_sock = None
        tls_sock = None
        connection = None
        try:
            remaining = deadline - time.monotonic()
            if remaining <= 0:
                raise EvidenceError("request_timeout")
            raw_sock = socket.socket(family, kind, proto)
            raw_sock.settimeout(remaining)
            raw_sock.connect(sockaddr)
            peer_ip = ipaddress.ip_address(raw_sock.getpeername()[0])
            if not _is_global_unicast_ip(peer_ip):
                raise EvidenceError("unsafe_destination")
            remaining = deadline - time.monotonic()
            if remaining <= 0:
                raise EvidenceError("request_timeout")
            tls_sock = context.wrap_socket(raw_sock, server_hostname=host, do_handshake_on_connect=False)
            tls_sock.settimeout(remaining)
            tls_sock.do_handshake()

            connection = http.client.HTTPSConnection(host, port=port, timeout=remaining, context=context)
            connection.auto_open = 0
            connection.sock = tls_sock
            outgoing = dict(request.headers)
            outgoing.update(headers)
            outgoing["Accept-Encoding"] = "identity"
            target = parts.path + ("?" + parts.query if parts.query else "")
            connection.request(request.method, target, body=request.body, headers=outgoing)
            response = connection.getresponse()
            if response.status != 200:
                return Response(response.status, b"", response.getheader("Retry-After"))
            if response.getheader("Content-Encoding", "identity").lower() != "identity":
                raise EvidenceError("response_limit")
            length = response.getheader("Content-Length")
            if length is not None and (not length.isdecimal() or int(length) > max_bytes):
                raise EvidenceError("response_limit")
            body = bytearray()
            while True:
                if deadline - time.monotonic() <= 0:
                    raise EvidenceError("request_timeout")
                chunk = response.read1(min(65536, max_bytes - len(body) + 1))
                if not chunk:
                    break
                body.extend(chunk)
                if len(body) > max_bytes:
                    raise EvidenceError("response_limit")
            if length is not None and len(body) != int(length):
                raise EvidenceError("transport")
            return Response(response.status, bytes(body), response.getheader("Retry-After"))
        except EvidenceError:
            raise
        except TimeoutError:
            raise EvidenceError("request_timeout") from None
        except Exception:
            raise EvidenceError("transport") from None
        finally:
            if connection is not None:
                connection.close()
            elif tls_sock is not None:
                tls_sock.close()
            elif raw_sock is not None:
                raw_sock.close()


class SplunkSearchAdapter:
    """Bounded, read-only Splunk job-results / streaming-export adapter."""

    name = "splunk-search"
    version = "1"
    product = "splunk"

    def __init__(
        self,
        tenant: str,
        instance_origin: str,
        *,
        search_id: str | None = None,
        search: str | None = None,
        earliest_time: str = "-24h",
        latest_time: str = "now",
        count: int = 100,
        max_results: int = 1000,
        resolve_dns: bool = False,
        resolver: Callable[..., list[Any]] | None = None,
    ) -> None:
        if (
            not isinstance(tenant, str)
            or not tenant
            or len(tenant) > 256
            or any(ord(c) <= 0x20 or ord(c) >= 0x7F for c in tenant)
        ):
            raise EvidenceError("invalid_scope")
        self.tenant = tenant
        self._resolve_dns = bool(resolve_dns)
        self._resolver = resolver
        self.origin = validate_splunk_origin(
            instance_origin,
            resolve_dns=self._resolve_dns,
            resolver=self._resolver,
        )

        if (search_id is None) == (search is None):
            raise EvidenceError("invalid_scope")
        if type(count) is not int or not 1 <= count <= MAX_COUNT:
            raise EvidenceError("invalid_limit")
        if type(max_results) is not int or not 1 <= max_results <= MAX_RESULTS_CEILING:
            raise EvidenceError("invalid_limit")
        self.count = count
        self.max_results = max_results

        earliest, earliest_is_utc = _validate_time_bound(earliest_time)
        latest, latest_is_utc = _validate_time_bound(latest_time)
        if earliest_is_utc and latest_is_utc:
            start_dt = timestamp(earliest)
            end_dt = timestamp(latest)
            if start_dt > end_dt or (end_dt - start_dt) > MAX_WINDOW:
                raise EvidenceError("invalid_scope")
        self.earliest_time = earliest
        self.latest_time = latest

        if search_id is not None:
            if not isinstance(search_id, str) or not _SEARCH_ID.fullmatch(search_id) or ".." in search_id:
                raise EvidenceError("invalid_scope")
            self.search_id: str | None = search_id
            self.search: str | None = None
            self.method = "GET"
            self.api = "services/search/jobs/results"
            self.path = f"/services/search/jobs/{search_id}/results"
            self.scope = [f"search-job/{search_id}"]
            self._export_body: bytes | None = None
        else:
            assert search is not None
            self.search_id = None
            self.search = _validate_read_only_spl(search)
            self.method = "POST"
            self.api = "services/search/v2/jobs/export"
            self.path = "/services/search/v2/jobs/export"
            self.scope = ["search-export/" + digest(self.search)[:16]]
            self._export_body = urlencode(
                {
                    "search": self.search,
                    "output_mode": "json",
                    "earliest_time": self.earliest_time,
                    "latest_time": self.latest_time,
                    "count": str(self.count),
                }
            ).encode("utf-8")

    def request(self, cursor: str | None = None) -> Request:
        if self.search_id is not None:
            offset = 0
            if cursor is not None:
                if not isinstance(cursor, str) or not cursor.isdecimal():
                    raise EvidenceError("unsafe_destination")
                offset = int(cursor)
                if offset < 0 or offset >= self.max_results:
                    raise EvidenceError("unsafe_destination")
            page_count = min(self.count, self.max_results - offset)
            query = urlencode(
                {
                    "output_mode": "json",
                    "count": str(page_count),
                    "offset": str(offset),
                    "earliest_time": self.earliest_time,
                    "latest_time": self.latest_time,
                }
            )
            req = Request(
                method="GET",
                url=f"https://{self.origin}{self.path}?{query}",
                headers={"Accept": "application/json"},
            )
        else:
            if cursor is not None:
                raise EvidenceError("unsafe_destination")
            req = Request(
                method="POST",
                url=f"https://{self.origin}{self.path}",
                body=self._export_body,
                headers={
                    "Content-Type": "application/x-www-form-urlencoded",
                    "Accept": "application/json",
                },
            )
        self.validate_request(req)
        return req

    def validate_request(self, request: Request) -> None:
        # Re-validate origin (and DNS if configured) before runner resolves credentials.
        validate_splunk_origin(
            self.origin,
            resolve_dns=self._resolve_dns,
            resolver=self._resolver,
        )
        parts = destination(request.url, self.origin, self.path)
        if self.search_id is not None:
            if request.method != "GET" or request.body is not None:
                raise EvidenceError("unsafe_destination")
            try:
                pairs = parse_qsl(parts.query, keep_blank_values=False, strict_parsing=True, max_num_fields=8)
            except ValueError:
                raise EvidenceError("unsafe_destination") from None
            query = dict(pairs)
            if (
                len(query) != len(pairs)
                or set(query) != {"output_mode", "count", "offset", "earliest_time", "latest_time"}
                or query["output_mode"] != "json"
                or query["earliest_time"] != self.earliest_time
                or query["latest_time"] != self.latest_time
                or not query["count"].isdecimal()
                or not query["offset"].isdecimal()
            ):
                raise EvidenceError("unsafe_destination")
            offset = int(query["offset"])
            page_count = int(query["count"])
            if not 0 <= offset < self.max_results or page_count != min(self.count, self.max_results - offset):
                raise EvidenceError("unsafe_destination")
        else:
            if request.method != "POST" or parts.query or request.body != self._export_body:
                raise EvidenceError("unsafe_destination")

    def parse(self, data: dict, *, retried: bool = False) -> Page:
        if not isinstance(data, dict) or not isinstance(data.get("results"), list):
            raise EvidenceError("schema_drift")
        if data.get("post_process_error"):
            raise EvidenceError("schema_drift")

        init_offset = data.get("init_offset", 0)
        if type(init_offset) is not int or init_offset < 0:
            raise EvidenceError("schema_drift")

        raw_results = data["results"]
        remaining = max(0, self.max_results - init_offset)
        capped = raw_results[:remaining]
        truncated_by_cap = len(raw_results) > remaining

        projected: list[dict[str, Any]] = []
        for idx, item in enumerate(capped):
            if not isinstance(item, dict):
                raise EvidenceError("schema_drift")
            observed_at = _normalize_utc(item.get("_time") or item.get("timestamp"))
            raw_id = item.get("_cd") or item.get("event_id") or item.get("id")
            if isinstance(raw_id, str) and 1 <= len(raw_id) <= 512 and not _DISALLOWED_CONTROL.search(raw_id):
                identity = raw_id
            else:
                identity = "splunk-" + digest({"offset": init_offset + idx, "row": item})[:32]
            locator = (
                f"{self.search_id}:{init_offset + idx}"
                if self.search_id is not None
                else f"export:{init_offset + idx}"
            )
            projected.append(
                {
                    "identity": identity,
                    "locator": locator,
                    "observed_at": observed_at,
                    "payload": item,
                    "region": None,
                }
            )

        next_cursor: str | None = None
        reason: str | None = None
        next_offset = init_offset + len(capped)
        if truncated_by_cap:
            reason = "record_limit"
        elif self.search_id is not None and len(raw_results) >= self.count:
            if next_offset < self.max_results:
                next_cursor = str(next_offset)
                if retried:
                    reason = "retry_continuation"
            else:
                reason = "record_limit"

        return Page(records=iter(projected), cursor=next_cursor, reason=reason)
