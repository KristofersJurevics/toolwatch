"""Minimal MCP stdio server. Not an SLA, and not a remote proxy.

Operator controls are process flags or environment variables. A tools/call
client cannot set the config path, the database path, or private-address
access. Those arguments used to let an untrusted client read or create
files and probe loopback.
"""
import argparse
import json
import os
import re
import sys

from .config import load_config
from .probe import LIMITS, check_targets
from .store import default_db_path, latest_status, list_drift

_ID_PATTERN = r"^[A-Za-z0-9][A-Za-z0-9._-]{0,63}$"
_ID_RE = re.compile(_ID_PATTERN)
_CHECK_NOW_KEYS = frozenset({"targets"})
_CONFIG_ERROR = "config must be a JSON object with a targets array of objects"

TOOLS = [
    {
        "name": "check_now",
        "description": (
            "Probe HTTP or MCP targets from this process. One location, not an SLA. "
            "Private addresses stay blocked unless the operator started toolwatch-mcp "
            "with --allow-private. Clients cannot set the database, config file, or that flag."
        ),
        "inputSchema": {
            "type": "object",
            "additionalProperties": False,
            "properties": {
                "targets": {
                    "type": "array",
                    "items": {
                        "type": "object",
                        "required": ["id"],
                        "properties": {
                            "id": {"type": "string", "pattern": _ID_PATTERN},
                        },
                        "additionalProperties": True,
                    },
                },
            },
        },
    },
    {
        "name": "get_status",
        "description": "Return the latest stored status from the operator database. This is local history, not an SLA.",
        "inputSchema": {"type": "object", "additionalProperties": False, "properties": {}},
    },
    {
        "name": "list_drift",
        "description": "Return targets whose latest stored check is drift or schema_change, from the operator database.",
        "inputSchema": {"type": "object", "additionalProperties": False, "properties": {}},
    },
]


class InvalidParams(ValueError):
    """Invalid tool arguments supplied by the JSON-RPC caller."""


class ServerSettings:
    def __init__(self, config_path, db_path, allow_private, rate_limit_seconds):
        self.config_path = config_path
        self.db_path = db_path
        self.allow_private = allow_private
        self.rate_limit_seconds = rate_limit_seconds


def parse_server_args(argv):
    """Read operator flags. Explicit flags win over TOOLWATCH_* environment variables."""
    parser = argparse.ArgumentParser(
        prog="toolwatch-mcp",
        description="Stdio MCP server. Tool clients cannot set --config, --db, or --allow-private.",
    )
    parser.add_argument("--config", default=os.environ.get("TOOLWATCH_CONFIG") or None)
    parser.add_argument("--db", default=os.environ.get("TOOLWATCH_DB") or None)
    parser.add_argument(
        "--allow-private",
        action="store_true",
        help="Permit loopback and private IPs. Also enabled by TOOLWATCH_ALLOW_PRIVATE=1. Not a tool argument.",
    )
    parser.add_argument("--rate-limit", type=float, default=None, help="Seconds between outbound connections.")
    args = parser.parse_args(argv)
    if args.rate_limit is not None:
        rate = args.rate_limit
    else:
        raw = os.environ.get("TOOLWATCH_RATE_LIMIT")
        if raw is None or raw == "":
            rate = 0.25
        else:
            try:
                rate = float(raw)
            except ValueError:
                parser.error("TOOLWATCH_RATE_LIMIT must be a number")
    if isinstance(rate, bool) or rate < 0:
        parser.error("--rate-limit must be a non-negative number")
    config = args.config or None
    if config is not None and not str(config).strip():
        parser.error("--config must be a path")
    return ServerSettings(
        config_path=config,
        db_path=args.db or str(default_db_path()),
        allow_private=bool(args.allow_private or _env_flag("TOOLWATCH_ALLOW_PRIVATE")),
        rate_limit_seconds=rate,
    )


def _env_flag(name):
    return os.environ.get(name, "").strip().lower() in {"1", "true", "yes", "on"}


def dispatch(message, settings):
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
        result = call_tool(params.get("name"), arguments, settings)
        return {"content": [{"type": "text", "text": json.dumps(result)}], "structuredContent": result}
    raise ValueError("method not supported")


def call_tool(name, arguments, settings):
    if name == "check_now":
        _reject_unknown(arguments, _CHECK_NOW_KEYS)
        return _check_now(arguments, settings)
    if name == "get_status":
        _reject_unknown(arguments, frozenset())
        return latest_status(settings.db_path)
    if name == "list_drift":
        _reject_unknown(arguments, frozenset())
        return {"drifts": list_drift(settings.db_path), "limits": list(LIMITS)}
    raise InvalidParams("unknown tool")


def _reject_unknown(arguments, allowed):
    if set(arguments) - allowed:
        raise InvalidParams("unknown arguments")


def _check_now(arguments, settings):
    if "targets" in arguments:
        targets = arguments["targets"]
        if not isinstance(targets, list) or any(not isinstance(item, dict) for item in targets):
            raise InvalidParams("targets must be an array of objects")
        for item in targets:
            if "cafile" in item:
                raise InvalidParams("cafile can only come from the operator config")
            if item.get("kind") == "mcp-stdio" or "command" in item:
                raise InvalidParams("mcp-stdio targets and commands can only come from the operator config")
    else:
        targets = _operator_targets(settings)
    _validate_targets(targets)
    return check_targets(
        targets,
        allow_private=settings.allow_private,
        rate_limit_seconds=settings.rate_limit_seconds,
        db_path=settings.db_path,
    )


def _operator_targets(settings):
    if not settings.config_path:
        raise InvalidParams("provide targets, or start toolwatch-mcp with --config")
    try:
        targets = load_config(settings.config_path)["targets"]
    except InvalidParams:
        raise
    except Exception:
        raise InvalidParams(_CONFIG_ERROR) from None
    return targets


def _validate_targets(targets):
    for target in targets:
        if not isinstance(target, dict):
            raise InvalidParams("each target must be an object")
        ident = target.get("id")
        if not isinstance(ident, str) or _ID_RE.fullmatch(ident) is None:
            raise InvalidParams("target id is required and must match [A-Za-z0-9][A-Za-z0-9._-]{0,63}")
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


def main(argv=None):
    if argv is None:
        argv = sys.argv[1:]
    try:
        settings = parse_server_args(argv)
    except SystemExit as exc:
        code = exc.code
        if code in (None, 0):
            return 0
        return code if isinstance(code, int) else 2
    try:
        sys.stdin.reconfigure(errors="replace")
    except (AttributeError, ValueError):
        pass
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
            result = dispatch(msg, settings)
            if "id" in msg and result is not None:
                print(json.dumps({"jsonrpc": "2.0", "id": msg["id"], "result": result}), flush=True)
        except Exception as exc:
            if isinstance(msg, dict) and "id" in msg:
                if isinstance(exc, InvalidParams):
                    print(_rpc_error(msg["id"], -32602, str(exc)), flush=True)
                else:
                    print(_rpc_error(msg["id"], -32603, "internal error"), flush=True)
    return 0


def _rpc_error(msg_id, code, message):
    return json.dumps({"jsonrpc": "2.0", "id": msg_id, "error": {"code": code, "message": message}})


if __name__ == "__main__":
    raise SystemExit(main())

