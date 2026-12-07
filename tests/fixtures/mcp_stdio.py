"""Minimal stdio MCP fixture. Tool list is the first argument, JSON."""
import json
import sys


def main():
    tools = json.loads(sys.argv[1]) if len(sys.argv) > 1 else [{"name": "alpha"}]
    for line in sys.stdin:
        if not line.strip():
            continue
        message = json.loads(line)
        method = message.get("method")
        if method == "notifications/initialized":
            continue
        if method == "initialize":
            result = {
                "protocolVersion": "2024-11-05",
                "capabilities": {"tools": {}},
                "serverInfo": {"name": "fixture", "version": "0"},
            }
        elif method == "tools/list":
            result = {"tools": tools}
        else:
            continue
        if "id" in message:
            sys.stdout.write(json.dumps({"jsonrpc": "2.0", "id": message["id"], "result": result}) + "\n")
            sys.stdout.flush()


if __name__ == "__main__":
    main()
