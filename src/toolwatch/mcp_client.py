"""MCP tools/list client for HTTP JSON-RPC and local stdio. Tools are not executed."""
import json
import queue
import subprocess
import threading
import time

from .ssrf import UnsafeURL


def collect_tools(target, *, timeout, allow_private, cafile, limiter, max_bytes):
    started = time.perf_counter()
    kind = target.get("kind")
    if kind == "mcp-http":
        tools = _http_tools(target, timeout=timeout, allow_private=allow_private, cafile=cafile, limiter=limiter, max_bytes=max_bytes)
    elif kind == "mcp-stdio":
        tools = _stdio_tools(target.get("command"), timeout=timeout)
    else:
        raise ValueError(f"unsupported MCP kind {kind}")
    return {"tools": tools, "latency_ms": (time.perf_counter() - started) * 1000}


def tool_diff(expected, observed):
    names = []
    observed_by_name = {}
    for tool in observed or []:
        if isinstance(tool, dict) and isinstance(tool.get("name"), str):
            names.append(tool["name"])
            observed_by_name[tool["name"]] = tool
    expected_entries = []
    for item in expected or []:
        if isinstance(item, str):
            expected_entries.append({"name": item})
        elif isinstance(item, dict) and isinstance(item.get("name"), str):
            expected_entries.append(item)
    expected_names = [item["name"] for item in expected_entries]
    added = sorted(set(names) - set(expected_names))
    removed = sorted(set(expected_names) - set(names))
    details = []
    if added:
        details.append("added tools: " + ", ".join(added))
    if removed:
        details.append("removed tools: " + ", ".join(removed))
    for item in expected_entries:
        if "inputSchema" not in item or item["name"] not in observed_by_name:
            continue
        actual = observed_by_name[item["name"]].get("inputSchema")
        if not _schema_equal(item.get("inputSchema"), actual):
            details.append(f"{item['name']}: inputSchema changed")
    return names, added, removed, details


def _schema_equal(left, right):
    return _canon(left) == _canon(right)


def _canon(value):
    if isinstance(value, dict):
        return {key: _canon(value[key]) for key in sorted(value)}
    if isinstance(value, list):
        return [_canon(item) for item in value]
    return value


def _http_tools(target, *, timeout, allow_private, cafile, limiter, max_bytes):
    from .probe import _fetch

    url = target.get("url")
    if not url:
        raise ValueError("url is required")
    session = {}

    def post(method, params=None, notify=False):
        message = {"jsonrpc": "2.0", "method": method}
        if not notify:
            message["id"] = 1 if method == "initialize" else 2
        if params is not None:
            message["params"] = params
        headers = {
            "Content-Type": "application/json",
            "Accept": "application/json, text/event-stream",
            "MCP-Protocol-Version": "2024-11-05",
        }
        if session.get("id"):
            headers["Mcp-Session-Id"] = session["id"]
        fetched = _fetch(
            url,
            method="POST",
            body=json.dumps(message).encode("utf-8"),
            headers=headers,
            timeout=timeout,
            allow_private=allow_private,
            max_bytes=max_bytes,
            cafile=cafile,
            limiter=limiter,
        )
        session_id = fetched["headers"].get("mcp-session-id")
        if session_id:
            session["id"] = session_id
        if notify:
            return None
        if fetched["status"] >= 400:
            raise OSError(f"MCP HTTP {fetched['status']}")
        parsed = _rpc_payload(fetched["headers"], fetched["body"])
        if not isinstance(parsed, dict) or "result" not in parsed:
            raise OSError("MCP response missing result")
        return parsed["result"]

    post("initialize", {
        "protocolVersion": "2024-11-05",
        "capabilities": {},
        "clientInfo": {"name": "toolwatch", "version": "0.1.0"},
    })
    post("notifications/initialized", notify=True)
    result = post("tools/list")
    tools = result.get("tools") if isinstance(result, dict) else None
    if not isinstance(tools, list):
        raise OSError("MCP tools/list missing tools")
    return tools


def _rpc_payload(headers, body):
    text = body.decode("utf-8", errors="replace").strip()
    content_type = (headers.get("content-type") or "").lower()
    if "text/event-stream" in content_type:
        for line in text.splitlines():
            if line.startswith("data:"):
                payload = line[5:].strip()
                if payload and payload != "[DONE]":
                    return json.loads(payload)
        raise OSError("SSE response had no JSON-RPC data")
    if not text:
        raise OSError("empty MCP response")
    return json.loads(text)


MAX_STDIO_LINE = 1_048_576
MAX_STDIO_TOTAL = 8_388_608


def _stdio_tools(command, *, timeout):
    if not isinstance(command, list) or not command or not all(isinstance(part, str) and part for part in command):
        raise ValueError("command must be a list of strings")
    deadline = time.monotonic() + timeout
    proc = subprocess.Popen(
        command,
        stdin=subprocess.PIPE,
        stdout=subprocess.PIPE,
        stderr=subprocess.PIPE,
        shell=False,
    )
    lines = queue.Queue()
    threading.Thread(target=_read_stdout, args=(proc.stdout, lines), daemon=True).start()
    threading.Thread(target=_drain, args=(proc.stderr,), daemon=True).start()
    try:
        _send(proc, {"jsonrpc": "2.0", "id": 1, "method": "initialize", "params": {
            "protocolVersion": "2024-11-05",
            "capabilities": {},
            "clientInfo": {"name": "toolwatch", "version": "0.1.0"},
        }})
        _read_message(lines, deadline)
        _send(proc, {"jsonrpc": "2.0", "method": "notifications/initialized"})
        _send(proc, {"jsonrpc": "2.0", "id": 2, "method": "tools/list"})
        message = _read_message(lines, deadline)
        result = message.get("result") if isinstance(message, dict) else None
        tools = result.get("tools") if isinstance(result, dict) else None
        if not isinstance(tools, list):
            raise OSError("MCP tools/list missing tools")
        return tools
    finally:
        # Kill first: closing a pipe that a reader thread is blocked on waits for the child.
        if proc.poll() is None:
            proc.kill()
        for stream in (proc.stdin, proc.stdout, proc.stderr):
            if stream is not None:
                try:
                    stream.close()
                except OSError:
                    pass
        try:
            proc.wait(timeout=1)
        except subprocess.TimeoutExpired:
            pass


def _read_stdout(stream, lines):
    """Split child stdout into lines with hard size caps. Puts bytes, an OSError, or None."""
    buffer = bytearray()
    total = 0
    try:
        while True:
            chunk = stream.read1(65536)
            if not chunk:
                break
            total += len(chunk)
            buffer.extend(chunk)
            while True:
                newline = buffer.find(10)
                if newline < 0:
                    break
                lines.put(bytes(buffer[:newline]))
                del buffer[:newline + 1]
            if len(buffer) > MAX_STDIO_LINE or total > MAX_STDIO_TOTAL:
                lines.put(OSError("MCP stdio output too large"))
                return
    except (OSError, ValueError):
        pass
    finally:
        lines.put(None)


def _drain(stream):
    try:
        while stream.read1(65536):
            pass
    except (OSError, ValueError):
        pass


def _send(proc, message):
    proc.stdin.write((json.dumps(message) + "\n").encode("utf-8"))
    proc.stdin.flush()


def _read_message(lines, deadline):
    try:
        line = lines.get(timeout=max(deadline - time.monotonic(), 0))
    except queue.Empty as exc:
        raise TimeoutError("MCP stdio timed out") from exc
    if line is None:
        raise OSError("MCP stdio closed")
    if isinstance(line, OSError):
        raise line
    return json.loads(line.decode("utf-8"))
