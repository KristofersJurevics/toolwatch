"""Synthetic HTTP probes. One location, not an SLA."""
import http.client
import json
import socket
import time
import urllib.parse
from datetime import datetime, timezone

from .shape import diff_shape, fingerprint, validate_schema
from .ssrf import UnsafeURL, pinned_address

MAX_BYTES = 1_000_000
MAX_REDIRECTS = 5
USER_AGENT = "toolwatch/0.1 (+freshness probe; single-location; not an SLA)"

LIMITS = [
    "Observations are from one process and one network path, not a multi-region SLA or uptime guarantee.",
    "A passing probe does not prove the service is correct for every caller, region, or input.",
    "Timeouts, rate limits, and this client's DNS view can hide failures seen elsewhere.",
    "Private, loopback, link-local, and metadata addresses are blocked unless allow_private is set.",
    "JSON Schema checks cover a small subset (type, properties, required, items, additionalProperties), not the full specification.",
    "MCP drift compares tools/list names and optional inputSchema structure; tools are not executed.",
    "TLS expiry is the certificate presented to this client, not proof of rotation on every edge.",
    "History is a local SQLite file on this machine.",
]


class _RateLimiter:
    def __init__(self, interval):
        self.interval = max(0.0, float(interval or 0))
        self._next = 0.0

    def wait(self):
        if self.interval <= 0:
            return
        now = time.monotonic()
        if self._next and now < self._next:
            time.sleep(self._next - now)
        self._next = time.monotonic() + self.interval


def check_targets(targets, *, allow_private=False, timeout=5.0, rate_limit_seconds=0.25, max_bytes=MAX_BYTES, db_path=None, cafile=None):
    """Probe each target and return a JSON status report.

    ``db_path`` is accepted now and used once history storage is wired.
    ``allow_private`` is the only switch that permits loopback or private IPs.
    """
    del db_path  # history lands in a later slice; callers may already pass it
    limiter = _RateLimiter(rate_limit_seconds)
    rows = []
    for target in targets:
        rows.append(_probe_one(target, allow_private=allow_private, timeout=timeout, max_bytes=max_bytes, cafile=cafile, limiter=limiter))
    return {
        "observed_at": datetime.now(timezone.utc).isoformat(),
        "observer": "single-location",
        "limits": list(LIMITS),
        "targets": rows,
    }


def _probe_one(target, *, allow_private, timeout, max_bytes, cafile, limiter):
    row = {
        "id": target.get("id"),
        "kind": target.get("kind", "http"),
        "url": target.get("url"),
        "status": "down",
        "http_status": None,
        "latency_ms": None,
        "content_type": None,
        "content_type_ok": None,
        "tls_not_after": None,
        "tls_days_remaining": None,
        "tls_verified": None,
        "drift": False,
        "drift_details": [],
        "schema_errors": [],
        "error": None,
    }
    if row["kind"] != "http":
        row["error"] = f"unsupported kind {row['kind']}"
        return row
    if not row["url"]:
        row["error"] = "url is required"
        return row
    target_timeout = float(target.get("timeout_seconds", timeout))
    started = time.perf_counter()
    try:
        fetched = _fetch(
            row["url"],
            timeout=target_timeout,
            allow_private=allow_private,
            max_bytes=max_bytes,
            cafile=target.get("cafile") or cafile,
            limiter=limiter,
        )
    except UnsafeURL as exc:
        row["status"] = "blocked"
        row["error"] = str(exc)
        return row
    except (TimeoutError, socket.timeout):
        row["status"] = "slow"
        row["error"] = "timeout"
        row["latency_ms"] = round((time.perf_counter() - started) * 1000, 1)
        return row
    except OSError as exc:
        row["status"] = "down"
        row["error"] = str(exc)
        row["latency_ms"] = round((time.perf_counter() - started) * 1000, 1)
        return row
    row["http_status"] = fetched["status"]
    row["latency_ms"] = round(fetched["latency_ms"], 1)
    row["content_type"] = fetched["headers"].get("content-type")
    expected_type = target.get("expected_content_type")
    row["content_type_ok"] = _content_type_ok(row["content_type"], expected_type)
    if fetched["truncated"]:
        row["status"] = "down"
        row["error"] = "response exceeds size cap"
        return row
    expected_status = int(target.get("expected_status", 200))
    if row["http_status"] != expected_status:
        row["status"] = "down"
        row["error"] = f"status {row['http_status']} != {expected_status}"
        return row
    if expected_type and not row["content_type_ok"]:
        row["status"] = "down"
        row["error"] = "content-type mismatch"
        return row
    max_latency = target.get("max_latency_ms")
    if max_latency is not None and row["latency_ms"] > float(max_latency):
        row["status"] = "slow"
        row["error"] = f"latency {row['latency_ms']} ms over budget {max_latency} ms"
        return row
    if target.get("shape") or target.get("schema"):
        parsed, parse_error = _parse_json(fetched["body"])
        if parse_error:
            row["status"] = "down"
            row["error"] = parse_error
            return row
        if target.get("schema"):
            row["schema_errors"] = validate_schema(parsed, target["schema"])
            if row["schema_errors"]:
                row["status"] = "schema_change"
                row["error"] = row["schema_errors"][0]
                return row
        if target.get("shape"):
            row["drift_details"] = diff_shape(target["shape"], fingerprint(parsed))
            row["drift"] = bool(row["drift_details"])
            if row["drift"]:
                row["status"] = "drift"
                row["error"] = row["drift_details"][0]
                return row
    row["status"] = "up"
    return row


def _fetch(url, *, timeout, allow_private, max_bytes, cafile, limiter, method="GET", body=None, headers=None):
    current = url
    method_now = method
    body_now = body
    started = time.perf_counter()
    for _ in range(MAX_REDIRECTS + 1):
        limiter.wait()
        result = _request_once(
            current,
            method=method_now,
            body=body_now,
            headers=headers,
            timeout=timeout,
            allow_private=allow_private,
            max_bytes=max_bytes,
            cafile=cafile,
        )
        status = result["status"]
        if status in (301, 302, 303, 307, 308):
            location = result["headers"].get("location")
            if not location:
                result["latency_ms"] = (time.perf_counter() - started) * 1000
                return result
            nxt = urllib.parse.urljoin(current, location)
            if status in (301, 302, 303):
                method_now = "GET"
                body_now = None
            current = nxt
            continue
        result["latency_ms"] = (time.perf_counter() - started) * 1000
        result["final_url"] = current
        return result
    raise OSError("too many redirects")


def _request_once(url, *, method, body, headers, timeout, allow_private, max_bytes, cafile):
    ip, port, hostname = pinned_address(url, allow_private=allow_private)
    parts = urllib.parse.urlsplit(url)
    path = parts.path or "/"
    if parts.query:
        path = path + "?" + parts.query
    req_headers = {
        "Host": _host_header(hostname, port, parts.scheme),
        "User-Agent": USER_AGENT,
        "Accept": "*/*",
        "Connection": "close",
    }
    if headers:
        req_headers.update(headers)
    conn = None
    try:
        if parts.scheme == "https":
            import ssl
            context = ssl.create_default_context(cafile=cafile)
            conn = _PinnedHTTPSConnection(ip, port, timeout=timeout, context=context, server_hostname=hostname)
        else:
            conn = http.client.HTTPConnection(ip, port, timeout=timeout)
        conn.request(method, path, body=body, headers=req_headers)
        response = conn.getresponse()
        raw = response.read(max_bytes + 1)
        header_map = {key.lower(): value for key, value in response.getheaders()}
        return {
            "status": response.status,
            "headers": header_map,
            "body": raw,
            "truncated": len(raw) > max_bytes,
        }
    finally:
        if conn is not None:
            conn.close()


class _PinnedHTTPSConnection(http.client.HTTPSConnection):
    """Connect to a pinned IP while verifying the certificate for the original hostname."""

    def __init__(self, host, port, timeout, context, server_hostname):
        super().__init__(host, port, timeout=timeout, context=context)
        self._pinned_context = context
        self._sni = server_hostname

    def connect(self):
        sock = socket.create_connection((self.host, self.port), self.timeout)
        if self.timeout is not None:
            sock.settimeout(self.timeout)
        self.sock = self._pinned_context.wrap_socket(sock, server_hostname=self._sni)


def _host_header(hostname, port, scheme):
    default = 443 if scheme == "https" else 80
    if port == default:
        return hostname
    if ":" in hostname:
        return f"[{hostname}]:{port}"
    return f"{hostname}:{port}"


def _parse_json(body):
    try:
        return json.loads(body.decode("utf-8")), None
    except (UnicodeError, json.JSONDecodeError):
        return None, "response is not JSON"


def _content_type_ok(actual, expected):
    if not expected:
        return None
    return _media_type(actual) == _media_type(expected)


def _media_type(value):
    if not value:
        return ""
    return value.split(";", 1)[0].strip().lower()
