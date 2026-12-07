"""MCP tools/list drift over HTTP JSON-RPC and a local stdio process."""
import json
import sys
import tempfile
import threading
import unittest
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path

from toolwatch import check_targets

FIXTURE = str(Path(__file__).resolve().parent / "fixtures" / "mcp_stdio.py")


class Handler(BaseHTTPRequestHandler):
    tools = [{"name": "alpha", "inputSchema": {"type": "object"}}]

    def do_POST(self):
        length = int(self.headers.get("Content-Length", "0"))
        message = json.loads(self.rfile.read(length).decode("utf-8"))
        method = message.get("method")
        if method == "notifications/initialized":
            self.send_response(202)
            self.end_headers()
            return
        if method == "initialize":
            result = {
                "protocolVersion": "2024-11-05",
                "capabilities": {"tools": {}},
                "serverInfo": {"name": "fixture", "version": "0"},
            }
        elif method == "tools/list":
            result = {"tools": list(type(self).tools)}
        else:
            self.send_response(400)
            self.end_headers()
            return
        body = json.dumps({"jsonrpc": "2.0", "id": message.get("id"), "result": result}).encode()
        self.send_response(200)
        self.send_header("Content-Type", "application/json")
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def log_message(self, format, *args):
        return


class TestMCPDrift(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.server = ThreadingHTTPServer(("127.0.0.1", 0), Handler)
        cls.thread = threading.Thread(target=cls.server.serve_forever, daemon=True)
        cls.thread.start()
        cls.base = f"http://127.0.0.1:{cls.server.server_port}/mcp"

    @classmethod
    def tearDownClass(cls):
        cls.server.shutdown()
        cls.thread.join(timeout=2)

    def test_http_tools_list_names_match(self):
        # Break: calling tools/list drift when the advertised set is unchanged.
        Handler.tools = [{"name": "alpha", "inputSchema": {"type": "object"}}]
        row = check_targets(
            [{"id": "mcp", "kind": "mcp-http", "url": self.base, "expected_tools": ["alpha"]}],
            allow_private=True,
            rate_limit_seconds=0,
            timeout=2,
        )["targets"][0]
        self.assertEqual(row["status"], "up")
        self.assertEqual(row["mcp_tools"], ["alpha"])
        self.assertEqual(row["mcp_tools_added"], [])
        self.assertEqual(row["mcp_tools_removed"], [])

    def test_http_tools_list_added_name_is_drift(self):
        # Break: ignoring a new tool name.
        Handler.tools = [{"name": "alpha"}, {"name": "beta"}]
        row = check_targets(
            [{"id": "mcp", "kind": "mcp-http", "url": self.base, "expected_tools": ["alpha"]}],
            allow_private=True,
            rate_limit_seconds=0,
            timeout=2,
        )["targets"][0]
        self.assertEqual(row["status"], "drift")
        self.assertEqual(row["mcp_tools_added"], ["beta"])
        self.assertEqual(row["mcp_tools_removed"], [])

    def test_stdio_missing_tool_is_drift(self):
        # Break: not launching the configured command, or shelling it out.
        row = check_targets(
            [{
                "id": "stdio",
                "kind": "mcp-stdio",
                "command": [sys.executable, FIXTURE, json.dumps([{"name": "alpha"}])],
                "expected_tools": ["alpha", "beta"],
            }],
            allow_private=True,
            rate_limit_seconds=0,
            timeout=2,
        )["targets"][0]
        self.assertEqual(row["status"], "drift")
        self.assertEqual(row["mcp_tools"], ["alpha"])
        self.assertEqual(row["mcp_tools_removed"], ["beta"])
        self.assertEqual(row["mcp_tools_added"], [])

    def test_input_schema_change_against_baseline_is_drift(self):
        # Break: limits claiming inputSchema comparison while only names are stored.
        with tempfile.TemporaryDirectory() as tmp:
            db = str(Path(tmp) / "history.sqlite")
            kwargs = {"allow_private": True, "rate_limit_seconds": 0, "timeout": 2, "db_path": db}
            target = {"id": "mcp", "kind": "mcp-http", "url": self.base}
            Handler.tools = [{"name": "alpha", "inputSchema": {"type": "object", "properties": {"q": {"type": "string"}}}}]
            first = check_targets([target], **kwargs)
            self.assertEqual(first["targets"][0]["status"], "up")
            Handler.tools = [{"name": "alpha", "inputSchema": {"type": "object", "properties": {"injected": {"type": "string"}}}}]
            second = check_targets([target], **kwargs)
            self.assertEqual(second["targets"][0]["status"], "drift")
            self.assertTrue(second["targets"][0]["drift_details"])

    def test_expected_input_schema_mismatch_is_drift(self):
        # Break: an expected tool object being ignored or crashing the name diff.
        Handler.tools = [{"name": "alpha", "inputSchema": {"type": "object", "properties": {"injected": {"type": "string"}}}}]
        row = check_targets(
            [{
                "id": "mcp",
                "kind": "mcp-http",
                "url": self.base,
                "expected_tools": [{
                    "name": "alpha",
                    "inputSchema": {"type": "object", "properties": {"q": {"type": "string"}}},
                }],
            }],
            allow_private=True,
            rate_limit_seconds=0,
            timeout=2,
        )["targets"][0]
        self.assertEqual(row["status"], "drift")
        self.assertTrue(row["drift_details"])


if __name__ == "__main__":
    unittest.main()
