"""Synthetic HTTP probes. One location, not an SLA."""
import http.client
import json
import socket
import threading
import time
import urllib.parse
from datetime import datetime, timezone

from .redact import redact_url, scrub_obj, scrub_text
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
    "JSON Schema checks cover a small subset (type, properties, required, items, additionalProperties, enum), not the full specification.",
    "MCP drift compares tools/list names and inputSchema when a saved baseline or an expected tool object includes one. Tools are not executed.",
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


def check_targets(targets, *, allow_private=False, timeout=5.0, rate_limit_seconds=0.25, max_bytes=MAX_BYTES, db_path=None, cafile=None, accept_snapshot=False):
    """Probe each target and return a JSON status report.

    ``allow_private`` is the only switch that permits loopback or private IPs.
    A config file cannot turn it on. ``db_path`` appends each result to SQLite
    and supplies the sticky response-shape baseline when a target has no shape.
    """
    from .store import Store

    store = Store(db_path) if db_path else None
    limiter = _RateLimiter(rate_limit_seconds)
    observed_at = datetime.now(timezone.utc).isoformat()
    rows = []
    for target in targets:
        raw_url = target.get("url") if isinstance(target, dict) else None
        if isinstance(target, dict) and not isinstance(target.get("id"), str):
            row = _blank_row(target)
            row["id"] = None
            row["status"] = "down"
            row["error"] = "target id must be a string"
            row["url"] = redact_url(raw_url) if isinstance(raw_url, str) else None
            rows.append(row)
            continue
        prior = store.snapshot(target.get("id")) if store and isinstance(target, dict) else None
        try:
            row = _probe_one(
                target,
                allow_private=allow_private,
                timeout=timeout,
                max_bytes=max_bytes,
                cafile=cafile,
                limiter=limiter,
            )
        except Exception as exc:
            row = _blank_row(target)
            row["status"] = "blocked" if isinstance(exc, UnsafeURL) else "down"
            row["error"] = str(exc)
        _apply_saved_shape(row, target if isinstance(target, dict) else {}, prior, accept_snapshot)
        _apply_saved_tools(row, target if isinstance(target, dict) else {}, prior, accept_snapshot)
        if store:
            _save_baseline(store, row, target if isinstance(target, dict) else {}, prior, accept_snapshot)
        urls = [raw_url] if isinstance(raw_url, str) else []
        row["url"] = redact_url(raw_url) if isinstance(raw_url, str) else row.get("url")
        if row.get("error"):
            row["error"] = scrub_text(row["error"], urls)
        row = scrub_obj(row, urls)
        row.pop("observed_shape", None)
        row.pop("observed_tools", None)
        if store:
            store.record(observed_at, row)
        rows.append(row)
    return {
        "observed_at": observed_at,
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
        "mcp_tools": [],
        "mcp_tools_added": [],
        "mcp_tools_removed": [],
        "observed_shape": None,
        "observed_tools": None,
        "error": None,
    }
    if row["kind"] in ("mcp-http", "mcp-stdio"):
        return _probe_mcp(target, row, allow_private=allow_private, timeout=timeout, max_bytes=max_bytes, cafile=cafile, limiter=limiter)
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
    _apply_tls(row, fetched.get("tls"))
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
    parsed = None
    parse_error = None
    if fetched.get("body"):
        parsed, parse_error = _parse_json(fetched["body"])
        if parsed is not None:
            row["observed_shape"] = fingerprint(parsed)
        else:
            row["observed_shape"] = {
                "type": "non-json",
                "media_type": _media_type(row.get("content_type")) or "unknown",
            }
    else:
        row["observed_shape"] = {"type": "empty"}
    if parsed is None and (target.get("shape") or target.get("schema")):
        row["status"] = "down"
        row["error"] = parse_error or "response is not JSON"
        return row
    if parsed is not None and target.get("schema"):
        row["schema_errors"] = validate_schema(parsed, target["schema"])
        if row["schema_errors"]:
            row["status"] = "schema_change"
            row["error"] = row["schema_errors"][0]
            return row
    if parsed is not None and target.get("shape"):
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
    deadline = time.monotonic() + timeout
    for _ in range(MAX_REDIRECTS + 1):
        limiter.wait()
        result = _request_once(
            current,
            deadline=deadline,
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


def _request_once(url, *, method, body, headers, timeout, allow_private, max_bytes, cafile, deadline=None):
    """One request. ``deadline`` (monotonic) bounds the whole exchange, not each recv."""
    if deadline is None:
        deadline = time.monotonic() + timeout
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
    watchdog = None
    try:
        if parts.scheme == "https":
            import ssl
            context = ssl.create_default_context(cafile=cafile)
            conn = _PinnedHTTPSConnection(ip, port, timeout=timeout, context=context, server_hostname=hostname)
        else:
            conn = http.client.HTTPConnection(ip, port, timeout=timeout)
        conn.timeout = max(_remaining(deadline), 0.001)
        conn.connect()
        sock = conn.sock
        watchdog = threading.Timer(max(_remaining(deadline), 0.001), _shutdown, args=(sock,))
        watchdog.daemon = True
        watchdog.start()
        try:
            conn.request(method, path, body=body, headers=req_headers)
            response = conn.getresponse()
            tls = _tls_from_socket(_peer_socket(conn, response)) if parts.scheme == "https" else None
            raw = _read_bounded(response, sock, max_bytes + 1, deadline)
        except OSError:
            if time.monotonic() >= deadline:
                raise TimeoutError("timeout") from None
            raise
        header_map = {key.lower(): value for key, value in response.getheaders()}
        return {
            "status": response.status,
            "headers": header_map,
            "body": raw,
            "truncated": len(raw) > max_bytes,
            "tls": tls,
        }
    finally:
        if watchdog is not None:
            watchdog.cancel()
        if conn is not None:
            conn.close()


def _remaining(deadline):
    return deadline - time.monotonic()


def _shutdown(sock):
    try:
        sock.shutdown(socket.SHUT_RDWR)
    except (OSError, AttributeError):
        pass


def _read_bounded(response, sock, limit, deadline):
    chunks = []
    total = 0
    while total < limit:
        left = _remaining(deadline)
        if left <= 0:
            raise TimeoutError("timeout")
        if sock is not None:
            try:
                sock.settimeout(left)
            except OSError:
                pass  # closed by http.client; the watchdog still bounds the read
        chunk = response.read1(min(65536, limit - total))
        if not chunk:
            break
        chunks.append(chunk)
        total += len(chunk)
    return b"".join(chunks)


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


def _blank_row(target):
    source = target if isinstance(target, dict) else {}
    raw_url = source.get("url")
    return {
        "id": source.get("id"),
        "kind": source.get("kind", "http"),
        "url": redact_url(raw_url) if isinstance(raw_url, str) else raw_url,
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
        "mcp_tools": [],
        "mcp_tools_added": [],
        "mcp_tools_removed": [],
        "observed_shape": None,
        "observed_tools": None,
        "error": None,
    }


def _apply_saved_shape(row, target, prior, accept_snapshot):
    if accept_snapshot or not prior or target.get("shape") or row.get("status") != "up":
        return
    observed = row.get("observed_shape")
    saved = prior.get("shape")
    if not observed or not saved:
        return
    details = diff_shape(saved, observed)
    if details:
        row["drift_details"] = details
        row["drift"] = True
        row["status"] = "drift"
        row["error"] = details[0]


def _apply_saved_tools(row, target, prior, accept_snapshot):
    if accept_snapshot or not prior or target.get("expected_tools") or row.get("status") != "up":
        return
    saved = prior.get("tools")
    observed = row.get("observed_tools")
    if not saved or observed is None:
        return
    from .mcp_client import tool_diff

    names, added, removed, details = tool_diff(saved, observed)
    row["mcp_tools"] = names
    row["mcp_tools_added"] = added
    row["mcp_tools_removed"] = removed
    if details:
        row["drift_details"] = details
        row["drift"] = True
        row["status"] = "drift"
        row["error"] = details[0]


def _save_baseline(store, row, target, prior, accept_snapshot):
    if target.get("shape") or target.get("expected_tools") or target.get("schema"):
        return
    observed = row.get("observed_shape")
    tools = _tool_snapshot(row.get("observed_tools"))
    if observed is None and tools is None:
        return
    if accept_snapshot or prior is None:
        store.save_snapshot(row.get("id"), observed, tools)


def _tool_snapshot(tools):
    if tools is None:
        return None
    saved = []
    for tool in tools:
        if not isinstance(tool, dict) or not isinstance(tool.get("name"), str):
            continue
        item = {"name": tool["name"]}
        if "inputSchema" in tool:
            item["inputSchema"] = tool["inputSchema"]
        saved.append(item)
    return saved


def _probe_mcp(target, row, *, allow_private, timeout, max_bytes, cafile, limiter):
    from .mcp_client import collect_tools, tool_diff

    target_timeout = float(target.get("timeout_seconds", timeout))
    try:
        found = collect_tools(
            target,
            timeout=target_timeout,
            allow_private=allow_private,
            cafile=target.get("cafile") or cafile,
            limiter=limiter,
            max_bytes=max_bytes,
        )
    except UnsafeURL as exc:
        row["status"] = "blocked"
        row["error"] = str(exc)
        return row
    except (TimeoutError, socket.timeout):
        row["status"] = "slow"
        row["error"] = "timeout"
        return row
    except (OSError, ValueError, json.JSONDecodeError) as exc:
        row["status"] = "down"
        row["error"] = str(exc)
        return row
    expected = target.get("expected_tools")
    names, added, removed, details = tool_diff(expected, found["tools"])
    row["mcp_tools"] = names
    row["mcp_tools_added"] = added
    row["mcp_tools_removed"] = removed
    row["observed_tools"] = found["tools"]
    row["latency_ms"] = round(found["latency_ms"], 1)
    if expected is None:
        row["status"] = "up"
        return row
    if details:
        row["drift"] = True
        row["drift_details"] = details
        row["status"] = "drift"
        row["error"] = details[0]
        return row
    row["status"] = "up"
    return row


def _apply_tls(row, tls):
    if not tls:
        return
    row["tls_verified"] = tls.get("verified")
    row["tls_not_after"] = tls.get("not_after")
    row["tls_days_remaining"] = tls.get("days_remaining")


def _peer_socket(conn, response):
    """http.client moves the socket onto the response during getresponse()."""
    sock = getattr(conn, "sock", None)
    if sock is not None:
        return sock
    fp = getattr(response, "fp", None)
    raw = getattr(fp, "raw", None)
    return getattr(raw, "_sock", None)


def _tls_from_socket(sock):
    if sock is None:
        return {"verified": False, "not_after": None, "days_remaining": None}
    cert = sock.getpeercert()
    if not cert or "notAfter" not in cert:
        return {"verified": True, "not_after": None, "days_remaining": None}
    normalized = " ".join(cert["notAfter"].split())
    parsed = datetime.strptime(normalized, "%b %d %H:%M:%S %Y GMT").replace(tzinfo=timezone.utc)
    days = (parsed - datetime.now(timezone.utc)).days
    return {"verified": True, "not_after": parsed.isoformat(), "days_remaining": days}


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
