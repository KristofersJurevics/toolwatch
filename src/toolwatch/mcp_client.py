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
    for tool in observed or []:
        if isinstance(tool, dict) and isinstance(tool.get("name"), str):
            names.append(tool["name"])
    expected_names = list(expected or [])
    added = sorted(set(names) - set(expected_names))
    removed = sorted(set(expected_names) - set(names))
    details = []
    if added:
        details.append("added tools: " + ", ".join(added))
    if removed:
        details.append("removed tools: " + ", ".join(removed))
    return names, added, removed, details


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


def _stdio_tools(command, *, timeout):
    if not isinstance(command, list) or not command or not all(isinstance(part, str) and part for part in command):
        raise ValueError("command must be a list of strings")
    proc = subprocess.Popen(
        command,
        stdin=subprocess.PIPE,
        stdout=subprocess.PIPE,
        stderr=subprocess.PIPE,
        shell=False,
    )
    lines = queue.Queue()

    def _read_stdout():
        try:
            for line in proc.stdout:
                lines.put(line)
        finally:
            lines.put(None)

    threading.Thread(target=_read_stdout, daemon=True).start()
    threading.Thread(target=proc.stderr.read, daemon=True).start()
    try:
        _send(proc, {"jsonrpc": "2.0", "id": 1, "method": "initialize", "params": {
            "protocolVersion": "2024-11-05",
            "capabilities": {},
            "clientInfo": {"name": "toolwatch", "version": "0.1.0"},
        }})
        _read_message(lines, timeout)
        _send(proc, {"jsonrpc": "2.0", "method": "notifications/initialized"})
        _send(proc, {"jsonrpc": "2.0", "id": 2, "method": "tools/list"})
        message = _read_message(lines, timeout)
        result = message.get("result") if isinstance(message, dict) else None
        tools = result.get("tools") if isinstance(result, dict) else None
        if not isinstance(tools, list):
            raise OSError("MCP tools/list missing tools")
        return tools
    finally:
        for stream in (proc.stdin, proc.stdout, proc.stderr):
            if stream is not None:
                try:
                    stream.close()
                except OSError:
                    pass
        if proc.poll() is None:
            proc.kill()
        try:
            proc.wait(timeout=1)
        except subprocess.TimeoutExpired:
            pass


def _send(proc, message):
    proc.stdin.write((json.dumps(message) + "\n").encode("utf-8"))
    proc.stdin.flush()


def _read_message(lines, timeout):
    try:
        line = lines.get(timeout=timeout)
    except queue.Empty as exc:
        raise TimeoutError("MCP stdio timed out") from exc
    if line is None:
        raise OSError("MCP stdio closed")
    return json.loads(line.decode("utf-8"))
