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
        try:
            targets = load_config(arguments["config_path"])["targets"]
        except InvalidParams:
            raise
        except Exception:
            raise InvalidParams("config must be a JSON object with a targets array of objects") from None
    else:
        targets = arguments["targets"]
        if not isinstance(targets, list) or any(not isinstance(item, dict) for item in targets):
            raise InvalidParams("targets must be an array of objects")
    _validate_targets(targets)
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


def _validate_targets(targets):
    for target in targets:
        if not isinstance(target, dict):
            raise InvalidParams("each target must be an object")
        if "timeout_seconds" in target and not _is_number(target["timeout_seconds"]):
            raise InvalidParams("timeout_seconds must be a number")
        if "expected_status" in target and not _is_int(target["expected_status"]):
            raise InvalidParams("expected_status must be an integer")
        if "max_latency_ms" in target and not _is_number(target["max_latency_ms"]):
            raise InvalidParams("max_latency_ms must be a number")
        url = target.get("url")
        if isinstance(url, str) and any(ord(ch) < 32 or ord(ch) == 127 for ch in url):
            raise InvalidParams("url contains illegal characters")
        command = target.get("command")
        if command is not None and not (
            isinstance(command, list) and command and all(isinstance(part, str) and part for part in command)
        ):
            raise InvalidParams("command must be a list of strings")


def _is_number(value):
    return isinstance(value, (int, float)) and not isinstance(value, bool)


def _is_int(value):
    return isinstance(value, int) and not isinstance(value, bool)


def _db_path(arguments):
    db_path = arguments.get("db_path")
    if not isinstance(db_path, str) or not db_path:
        raise InvalidParams("db_path must be a string")
    return db_path


def main():
    for line in sys.stdin:
        if not line.strip():
            continue
        msg = None
        try:
            try:
                msg = json.loads(line)
            except json.JSONDecodeError:
                print(_rpc_error(None, -32700, "parse error"), flush=True)
                continue
            if not isinstance(msg, dict):
                print(_rpc_error(None, -32600, "invalid request"), flush=True)
                continue
            result = dispatch(msg)
            if "id" in msg and result is not None:
                print(json.dumps({"jsonrpc": "2.0", "id": msg["id"], "result": result}), flush=True)
        except Exception as exc:
            if isinstance(msg, dict) and "id" in msg:
                if isinstance(exc, InvalidParams):
                    print(_rpc_error(msg["id"], -32602, str(exc)), flush=True)
                else:
                    print(_rpc_error(msg["id"], -32603, "internal error"), flush=True)


def _rpc_error(msg_id, code, message):
    return json.dumps({"jsonrpc": "2.0", "id": msg_id, "error": {"code": code, "message": message}})


if __name__ == "__main__":
    main()
