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


def _call(method, params=None, msg_id=1, argv=None):
    message = {"jsonrpc": "2.0", "id": msg_id, "method": method}
    if params is not None:
        message["params"] = params
    if argv is None:
        argv = []
    output = StringIO()
    with patch("sys.stdin", StringIO(json.dumps(message) + "\n")), redirect_stdout(output):
        main(argv)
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
            checked = _call("tools/call", {"name": "check_now", "arguments": {}}, argv=[
                "--config", str(config),
                "--db", db,
                "--allow-private",
                "--rate-limit", "0",
            ])
            self.assertNotIn("error", checked)
            report = checked["result"]["structuredContent"]
            self.assertEqual(report["targets"][0]["status"], "drift")
            self.assertTrue(any("not a multi-region SLA" in item for item in report["limits"]))
            status = _call("tools/call", {"name": "get_status", "arguments": {}}, argv=["--db", db])
            self.assertEqual(status["result"]["structuredContent"]["targets"][0]["status"], "drift")
            drifts = _call("tools/call", {"name": "list_drift", "arguments": {}}, argv=["--db", db])
            self.assertEqual(drifts["result"]["structuredContent"]["drifts"][0]["id"], "api")

    def test_invalid_config_and_fields_are_invalid_params(self):
        # Break: load_config ValueError, bad JSON, or a bad cast becoming -32603.
        with tempfile.TemporaryDirectory() as tmp:
            tmp_path = Path(tmp)
            bad_targets = tmp_path / "bad.json"
            bad_targets.write_text(json.dumps({"targets": [None, "x", 1]}), encoding="utf-8")
            invalid_json = tmp_path / "invalid.json"
            invalid_json.write_text("TWSECRET-not-json {", encoding="utf-8")
            cases = [
                ("s2", {}, ["--config", str(bad_targets), "--db", str(tmp_path / "s2.sqlite")]),
                ("s3", {}, ["--config", str(invalid_json), "--db", str(tmp_path / "s3.sqlite")]),
                ("s4", {"targets": [{"id": "t", "kind": "http", "url": "http://127.0.0.1:9/", "timeout_seconds": "nope"}]}, ["--db", str(tmp_path / "s4.sqlite")]),
                ("s5", {"targets": [{"id": "t", "kind": "http", "url": "http://127.0.0.1:9/", "expected_status": {"bad": True}}]}, ["--db", str(tmp_path / "s5.sqlite")]),
                ("crlf", {"targets": [{"id": "crlf", "kind": "http", "url": "http://127.0.0.1:9/health?x=1\r\nX-Injected: yes"}]}, ["--allow-private", "--db", str(tmp_path / "crlf.sqlite")]),
            ]
            for msg_id, arguments, argv in cases:
                with self.subTest(msg_id=msg_id):
                    response = _call("tools/call", {"name": "check_now", "arguments": arguments}, msg_id=msg_id, argv=argv)
                    self.assertEqual(response["jsonrpc"], "2.0")
                    self.assertEqual(response["id"], msg_id)
                    self.assertNotIn("result", response)
                    self.assertEqual(response["error"]["code"], -32602)
                    self.assertIsInstance(response["error"]["message"], str)
                    self.assertNotIn("TWSECRET-not-json", json.dumps(response))

    def test_stdio_loop_survives_non_object_and_parse_error(self):
        # Break: `"id" in msg` raising when the line is not an object, or a
        # parse error producing no JSON-RPC error and stopping the loop.
        raw = "1\n{\n" + json.dumps({"jsonrpc": "2.0", "id": "ok", "method": "tools/list"}) + "\n"
        output = StringIO()
        try:
            with patch("sys.stdin", StringIO(raw)), redirect_stdout(output):
                main([])
        except Exception as exc:
            self.fail(f"stdio loop died: {type(exc).__name__}: {exc}")
        responses = [json.loads(line) for line in output.getvalue().splitlines() if line.strip()]
        self.assertEqual(len(responses), 3)
        self.assertIn("error", responses[0])
        self.assertNotIn("result", responses[0])
        self.assertIn("error", responses[1])
        self.assertNotIn("result", responses[1])
        self.assertEqual(responses[2]["id"], "ok")
        self.assertIn("result", responses[2])

    def test_illegal_url_does_not_abort_other_targets(self):
        # Break: http.client.InvalidURL escaping the target loop.
        from toolwatch import check_targets

        report = check_targets(
            [
                {"id": "bad", "kind": "http", "url": f"http://127.0.0.1:{self.server.server_port}/health?x=1\r\nX-Injected: yes"},
                {"id": "good", "kind": "http", "url": self.base},
            ],
            allow_private=True,
            rate_limit_seconds=0,
            timeout=2,
        )
        self.assertEqual([row["id"] for row in report["targets"]], ["bad", "good"])
        self.assertEqual(report["targets"][0]["status"], "blocked")
        self.assertEqual(report["targets"][1]["status"], "up")
        self.assertNotIn("X-Injected", json.dumps(report))


if __name__ == "__main__":
    unittest.main()
