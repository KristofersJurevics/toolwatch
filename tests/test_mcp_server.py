"""MCP stdio server exposes check_now, get_status, and list_drift."""
import json
import tempfile
import threading
import unittest
from contextlib import redirect_stdout
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from io import StringIO
from pathlib import Path
from unittest.mock import patch

from toolwatch.mcp_server import main


class Handler(BaseHTTPRequestHandler):
    def do_GET(self):
        body = b'{"ok":true}'
        self.send_response(200)
        self.send_header("Content-Type", "application/json")
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def log_message(self, format, *args):
        return


def _call(method, params=None, msg_id=1):
    message = {"jsonrpc": "2.0", "id": msg_id, "method": method}
    if params is not None:
        message["params"] = params
    output = StringIO()
    with patch("sys.stdin", StringIO(json.dumps(message) + "\n")), redirect_stdout(output):
        main()
    return json.loads(output.getvalue())


class TestMCPServer(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.server = ThreadingHTTPServer(("127.0.0.1", 0), Handler)
        cls.thread = threading.Thread(target=cls.server.serve_forever, daemon=True)
        cls.thread.start()
        cls.base = f"http://127.0.0.1:{cls.server.server_port}/up"

    @classmethod
    def tearDownClass(cls):
        cls.server.shutdown()
        cls.thread.join(timeout=2)

    def test_tools_list_names(self):
        # Break: shipping the server without the three required tools.
        result = _call("tools/list")["result"]
        names = sorted(tool["name"] for tool in result["tools"])
        self.assertEqual(names, ["check_now", "get_status", "list_drift"])

    def test_malformed_check_now_is_invalid_params(self):
        # Break: a bad targets value becoming an uncaught internal error.
        for arguments in ({"targets": "nope"}, {"targets": [None]}, {}, {"config_path": 1}):
            with self.subTest(arguments=arguments):
                response = _call("tools/call", {"name": "check_now", "arguments": arguments})
                self.assertEqual(response["error"]["code"], -32602)

    def test_check_now_get_status_and_list_drift(self):
        # Break: the tools not actually running a probe or reading the same database.
        with tempfile.TemporaryDirectory() as tmp:
            db = str(Path(tmp) / "history.sqlite")
            config = Path(tmp) / "config.json"
            config.write_text(json.dumps({"targets": [{
                "id": "api",
                "kind": "http",
                "url": self.base,
                "shape": {"type": "object", "keys": ["missing"]},
            }]}), encoding="utf-8")
            checked = _call("tools/call", {"name": "check_now", "arguments": {
                "config_path": str(config),
                "db_path": db,
                "allow_private": True,
                "rate_limit_seconds": 0,
            }})
            self.assertNotIn("error", checked)
            report = checked["result"]["structuredContent"]
            self.assertEqual(report["targets"][0]["status"], "drift")
            self.assertTrue(any("not a multi-region SLA" in item for item in report["limits"]))
            status = _call("tools/call", {"name": "get_status", "arguments": {"db_path": db}})
            self.assertEqual(status["result"]["structuredContent"]["targets"][0]["status"], "drift")
            drifts = _call("tools/call", {"name": "list_drift", "arguments": {"db_path": db}})
            self.assertEqual(drifts["result"]["structuredContent"]["drifts"][0]["id"], "api")


if __name__ == "__main__":
    unittest.main()
