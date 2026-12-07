"""MCP clients cannot set operator controls or crash on a missing target id."""
import json
import os
import tempfile
import threading
import unittest
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from io import StringIO
from pathlib import Path
from unittest.mock import patch
from contextlib import redirect_stdout

from toolwatch.mcp_server import main


_OPERATOR_ENV = (
    "TOOLWATCH_CONFIG",
    "TOOLWATCH_DB",
    "TOOLWATCH_ALLOW_PRIVATE",
    "TOOLWATCH_RATE_LIMIT",
)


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


def _call(method, params=None, msg_id=1, argv=None, extra_env=None):
    message = {"jsonrpc": "2.0", "id": msg_id, "method": method}
    if params is not None:
        message["params"] = params
    if argv is None:
        argv = []
    output = StringIO()
    clean = {key: value for key, value in os.environ.items() if key not in _OPERATOR_ENV}
    if extra_env:
        clean.update(extra_env)
    with patch.dict(os.environ, clean, clear=True), patch("sys.stdin", StringIO(json.dumps(message) + "\n")), redirect_stdout(output):
        main(argv)
    raw = output.getvalue().strip()
    if not raw:
        raise AssertionError("MCP server wrote no JSON-RPC response")
    return json.loads(raw.splitlines()[-1])


class TestMCPTrustBoundary(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.server = ThreadingHTTPServer(("127.0.0.1", 0), Handler)
        cls.thread = threading.Thread(target=cls.server.serve_forever, daemon=True)
        cls.thread.start()
        cls.base = f"http://127.0.0.1:{cls.server.server_port}/"

    @classmethod
    def tearDownClass(cls):
        cls.server.shutdown()
        cls.thread.join(timeout=2)

    def test_tools_do_not_advertise_operator_controls(self):
        # Break: tools/list still offering allow_private, db_path, or config_path.
        tools = {tool["name"]: tool for tool in _call("tools/list")["result"]["tools"]}
        for name, tool in tools.items():
            props = tool["inputSchema"].get("properties") or {}
            self.assertNotIn("allow_private", props, name)
            self.assertNotIn("db_path", props, name)
            self.assertNotIn("config_path", props, name)
        self.assertEqual(set(tools["check_now"]["inputSchema"]["properties"]), {"targets"})
        self.assertEqual(tools["get_status"]["inputSchema"].get("properties") or {}, {})
        self.assertEqual(tools["list_drift"]["inputSchema"].get("properties") or {}, {})

    def test_client_allow_private_cannot_probe_loopback(self):
        # Break: honoring arguments.allow_private and returning status up for 127.0.0.1.
        response = _call("tools/call", {
            "name": "check_now",
            "arguments": {
                "allow_private": True,
                "targets": [{
                    "id": "loop",
                    "name": "loop",
                    "url": self.base,
                    "kind": "http",
                }],
            },
        })
        self.assertEqual(response["error"]["code"], -32602)
        self.assertNotIn("up", json.dumps(response.get("result", {})))
        blob = json.dumps(response)
        self.assertNotIn('"status": "up"', blob)
        self.assertNotIn('"http_status": 200', blob)

    def test_client_db_path_does_not_create_or_read_a_file(self):
        # Break: arguments.db_path creating a SQLite file, or get_status reading it.
        with tempfile.TemporaryDirectory() as tmp:
            outside = Path(tmp) / "tw_should_not_exist.db"
            planted = Path(tmp) / "planted.sqlite"
            planted.write_bytes(b"")
            created = _call("tools/call", {
                "name": "check_now",
                "arguments": {
                    "db_path": str(outside),
                    "targets": [{"id": "t", "name": "t", "url": "http://127.0.0.1:9/", "kind": "http"}],
                },
            })
            self.assertEqual(created["error"]["code"], -32602)
            self.assertFalse(outside.exists())
            self.assertFalse(outside.with_name("tw_should_not_exist.db-journal").exists())
            for tool in ("get_status", "list_drift"):
                with self.subTest(tool=tool):
                    response = _call("tools/call", {
                        "name": tool,
                        "arguments": {"db_path": str(planted)},
                    })
                    self.assertEqual(response["error"]["code"], -32602)
                    self.assertNotIn(str(planted), json.dumps(response))

    def test_client_config_path_is_not_read(self):
        # Break: arguments.config_path loading an operator file the client chose.
        with tempfile.TemporaryDirectory() as tmp:
            config = Path(tmp) / "secret-config.json"
            config.write_text(json.dumps({
                "targets": [{"id": "fromfile", "kind": "http", "url": self.base}],
            }), encoding="utf-8")
            response = _call("tools/call", {
                "name": "check_now",
                "arguments": {"config_path": str(config)},
            })
            self.assertEqual(response["error"]["code"], -32602)
            self.assertNotIn("fromfile", json.dumps(response))
            self.assertNotIn("secret-config", json.dumps(response))

    def test_missing_id_is_invalid_params_not_integrity_error(self):
        # Break: a target without id, or with target_id only, raising IntegrityError.
        with tempfile.TemporaryDirectory() as tmp:
            db = str(Path(tmp) / "history.sqlite")
            cases = (
                [{"name": "x", "url": "http://127.0.0.1:9/", "kind": "http"}],
                [{"target_id": "x", "url": "http://127.0.0.1:9/", "kind": "http"}],
                [{"id": "bad id", "url": "http://127.0.0.1:9/", "kind": "http"}],
                [{"id": "../x", "url": "http://127.0.0.1:9/", "kind": "http"}],
                [{"id": "", "url": "http://127.0.0.1:9/", "kind": "http"}],
                [{"id": 1, "url": "http://127.0.0.1:9/", "kind": "http"}],
            )
            for targets in cases:
                with self.subTest(targets=targets):
                    response = _call("tools/call", {
                        "name": "check_now",
                        "arguments": {"targets": targets, "db_path": db},
                    })
                    self.assertEqual(response["error"]["code"], -32602)
                    bare = _call("tools/call", {
                        "name": "check_now",
                        "arguments": {"targets": targets},
                    })
                    self.assertEqual(bare["error"]["code"], -32602)
                    blob = json.dumps(response)
                    self.assertNotIn("IntegrityError", blob)
                    self.assertNotIn("NOT NULL", blob)
                    self.assertFalse(Path(db).exists())

    def test_operator_flag_and_env_own_private_access_and_the_db(self):
        # Break: client allow_private or db_path still controlling the probe.
        with tempfile.TemporaryDirectory() as tmp:
            db = str(Path(tmp) / "history.sqlite")
            other = Path(tmp) / "tw_should_not_exist.db"
            arguments = {"targets": [{"id": "loop", "kind": "http", "url": self.base}]}
            checked = _call("tools/call", {"name": "check_now", "arguments": arguments}, argv=[
                "--db", db, "--allow-private", "--rate-limit", "0",
            ])
            self.assertNotIn("error", checked)
            self.assertEqual(checked["result"]["structuredContent"]["targets"][0]["status"], "up")
            self.assertEqual(checked["result"]["structuredContent"]["targets"][0]["http_status"], 200)
            rejected = _call("tools/call", {
                "name": "get_status",
                "arguments": {"db_path": str(other)},
            }, argv=["--db", db])
            self.assertEqual(rejected["error"]["code"], -32602)
            self.assertFalse(other.exists())
            status = _call("tools/call", {"name": "get_status", "arguments": {}}, argv=["--db", db])
            self.assertEqual(status["result"]["structuredContent"]["targets"][0]["id"], "loop")
            db_env = str(Path(tmp) / "env.sqlite")
            via_env = _call("tools/call", {"name": "check_now", "arguments": arguments}, extra_env={
                "TOOLWATCH_DB": db_env,
                "TOOLWATCH_ALLOW_PRIVATE": "1",
                "TOOLWATCH_RATE_LIMIT": "0",
            })
            self.assertEqual(via_env["result"]["structuredContent"]["targets"][0]["status"], "up")
            self.assertTrue(Path(db_env).is_file())

    def test_loopback_stays_blocked_without_operator_flag(self):
        # Break: a client target URL opening a loopback connection by default.
        with tempfile.TemporaryDirectory() as tmp:
            db = str(Path(tmp) / "history.sqlite")
            response = _call("tools/call", {
                "name": "check_now",
                "arguments": {"targets": [{"id": "loop", "kind": "http", "url": self.base}]},
            }, argv=["--db", db, "--rate-limit", "0"])
            self.assertNotIn("error", response)
            row = response["result"]["structuredContent"]["targets"][0]
            self.assertEqual(row["status"], "blocked")
            self.assertIsNone(row["http_status"])

    def test_operator_config_allow_private_is_ignored(self):
        # Break: allow_private inside the operator config file enabling loopback.
        with tempfile.TemporaryDirectory() as tmp:
            db = str(Path(tmp) / "history.sqlite")
            config = Path(tmp) / "config.json"
            config.write_text(json.dumps({
                "allow_private": True,
                "targets": [{"id": "api", "kind": "http", "url": self.base}],
            }), encoding="utf-8")
            blocked = _call("tools/call", {"name": "check_now", "arguments": {}}, argv=[
                "--config", str(config), "--db", db, "--rate-limit", "0",
            ])
            self.assertEqual(blocked["result"]["structuredContent"]["targets"][0]["status"], "blocked")
            opened = _call("tools/call", {"name": "check_now", "arguments": {}}, argv=[
                "--config", str(config), "--db", db, "--allow-private", "--rate-limit", "0",
            ])
            self.assertEqual(opened["result"]["structuredContent"]["targets"][0]["status"], "up")

    def test_bad_operator_config_does_not_echo_the_file(self):
        # Break: a config parse error including the file body in the JSON-RPC message.
        with tempfile.TemporaryDirectory() as tmp:
            config = Path(tmp) / "bad.json"
            config.write_text("TWSECRET-not-json {", encoding="utf-8")
            response = _call("tools/call", {"name": "check_now", "arguments": {}}, argv=[
                "--config", str(config), "--db", str(Path(tmp) / "history.sqlite"),
            ])
            self.assertEqual(response["error"]["code"], -32602)
            self.assertNotIn("TWSECRET-not-json", json.dumps(response))

    def test_omitted_db_flag_defaults_to_the_user_data_dir(self):
        # Break: parsing a missing --db by creating a database in the repo.
        from toolwatch.mcp_server import parse_server_args
        from toolwatch.store import default_db_path

        clean = {key: value for key, value in os.environ.items() if key not in _OPERATOR_ENV}
        with patch.dict(os.environ, clean, clear=True):
            settings = parse_server_args([])
            self.assertEqual(Path(settings.db_path), default_db_path())
            explicit = parse_server_args(["--db", str(Path(tempfile.gettempdir()) / "explicit.sqlite")])
        self.assertFalse(settings.allow_private)
        self.assertNotEqual(explicit.db_path, settings.db_path)


if __name__ == "__main__":
    unittest.main()

