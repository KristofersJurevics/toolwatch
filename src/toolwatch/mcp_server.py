"""Minimal MCP stdio server. Not an SLA, and not a remote proxy."""
import json
import sys

from .config import load_config
from .probe import LIMITS, check_targets
from .store import latest_status, list_drift

TOOLS = [
    {
        "name": "check_now",
        "description": "Probe configured HTTP or MCP targets from this process. One location, not an SLA. allow_private defaults to false.",
        "inputSchema": {
            "type": "object",
            "properties": {
                "config_path": {"type": "string"},
                "targets": {"type": "array", "items": {"type": "object"}},
                "db_path": {"type": "string"},
                "allow_private": {"type": "boolean"},
                "rate_limit_seconds": {"type": "number"},
            },
        },
    },
    {
        "name": "get_status",
        "description": "Return the latest stored status for each target. This is local history, not an SLA.",
        "inputSchema": {
            "type": "object",
            "properties": {"db_path": {"type": "string"}},
            "required": ["db_path"],
        },
    },
    {
        "name": "list_drift",
        "description": "Return targets whose latest stored check is drift or schema_change.",
        "inputSchema": {
            "type": "object",
            "properties": {"db_path": {"type": "string"}},
            "required": ["db_path"],
        },
    },
]


class InvalidParams(ValueError):
    """Invalid tool arguments supplied by the JSON-RPC caller."""


def dispatch(message):
    method = message.get("method")
    if method == "initialize":
        return {
            "protocolVersion": "2024-11-05",
            "capabilities": {"tools": {}},
            "serverInfo": {"name": "toolwatch", "version": "0.1.0"},
        }
    if method == "tools/list":
        return {"tools": TOOLS}
    if method == "notifications/initialized":
        return None
    if method == "tools/call":
        params = message.get("params") or {}
        if not isinstance(params, dict):
            raise InvalidParams("params must be an object")
        arguments = params.get("arguments") or {}
        if not isinstance(arguments, dict):
            raise InvalidParams("arguments must be an object")
        result = call_tool(params.get("name"), arguments)
        return {"content": [{"type": "text", "text": json.dumps(result)}], "structuredContent": result}
    raise ValueError("method not supported")


def call_tool(name, arguments):
    if name == "check_now":
        return _check_now(arguments)
    if name == "get_status":
        return latest_status(_db_path(arguments))
    if name == "list_drift":
        return {"drifts": list_drift(_db_path(arguments)), "limits": list(LIMITS)}
    raise InvalidParams("unknown tool")


def _check_now(arguments):
    has_config = "config_path" in arguments
    has_targets = "targets" in arguments
    if has_config == has_targets:
        raise InvalidParams("provide exactly one of config_path or targets")
    if has_config:
        if not isinstance(arguments["config_path"], str) or not arguments["config_path"]:
            raise InvalidParams("config_path must be a string")
        targets = load_config(arguments["config_path"])["targets"]
    else:
        targets = arguments["targets"]
        if not isinstance(targets, list) or any(not isinstance(item, dict) for item in targets):
            raise InvalidParams("targets must be an array of objects")
    allow_private = arguments.get("allow_private", False)
    if not isinstance(allow_private, bool):
        raise InvalidParams("allow_private must be a boolean")
    rate = arguments.get("rate_limit_seconds", 0.25)
    if not isinstance(rate, (int, float)) or isinstance(rate, bool):
        raise InvalidParams("rate_limit_seconds must be a number")
    db_path = arguments.get("db_path")
    if db_path is not None and not isinstance(db_path, str):
        raise InvalidParams("db_path must be a string")
    return check_targets(
        targets,
        allow_private=allow_private,
        rate_limit_seconds=rate,
        db_path=db_path,
    )


def _db_path(arguments):
    db_path = arguments.get("db_path")
    if not isinstance(db_path, str) or not db_path:
        raise InvalidParams("db_path must be a string")
    return db_path


def main():
    for line in sys.stdin:
        if not line.strip():
            continue
        msg = {}
        try:
            msg = json.loads(line)
            result = dispatch(msg)
            if "id" in msg and result is not None:
                print(json.dumps({"jsonrpc": "2.0", "id": msg["id"], "result": result}), flush=True)
        except Exception as exc:
            if "id" in msg:
                code = -32602 if isinstance(exc, InvalidParams) else -32603
                print(json.dumps({"jsonrpc": "2.0", "id": msg["id"], "error": {"code": code, "message": str(exc)}}), flush=True)


if __name__ == "__main__":
    main()
