"""Response-shape drift and JSON Schema subset failures."""
import threading
import unittest
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

from toolwatch import check_targets


class Handler(BaseHTTPRequestHandler):
    def do_GET(self):
        if self.path == "/stable":
            body = b'{"ok":true,"n":1}'
        elif self.path == "/drift":
            body = b'{"status":"changed","extra":1}'
        elif self.path == "/schema":
            body = b'{"count":"nope"}'
        elif self.path == "/not-json":
            body = b"not-json"
        else:
            self.send_response(404)
            self.end_headers()
            return
        self.send_response(200)
        self.send_header("Content-Type", "application/json")
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def log_message(self, format, *args):
        return


class TestShape(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.server = ThreadingHTTPServer(("127.0.0.1", 0), Handler)
        cls.thread = threading.Thread(target=cls.server.serve_forever, daemon=True)
        cls.thread.start()
        cls.base = f"http://127.0.0.1:{cls.server.server_port}"

    @classmethod
    def tearDownClass(cls):
        cls.server.shutdown()
        cls.thread.join(timeout=2)

    def _check(self, target):
        return check_targets([target], allow_private=True, rate_limit_seconds=0, timeout=2)["targets"][0]

    def test_matching_shape_stays_up(self):
        # Break: any JSON body flagged as drift.
        row = self._check({
            "id": "stable",
            "kind": "http",
            "url": self.base + "/stable",
            "shape": {
                "type": "object",
                "keys": ["n", "ok"],
                "properties": {"n": {"type": "integer"}, "ok": {"type": "boolean"}},
            },
        })
        self.assertEqual(row["status"], "up")
        self.assertFalse(row["drift"])
        self.assertEqual(row["drift_details"], [])

    def test_shape_key_change_is_drift(self):
        # Break: ignoring the saved shape and calling a different object up.
        row = self._check({
            "id": "drift",
            "kind": "http",
            "url": self.base + "/drift",
            "shape": {
                "type": "object",
                "keys": ["n", "ok"],
                "properties": {"n": {"type": "integer"}, "ok": {"type": "boolean"}},
            },
        })
        self.assertEqual(row["status"], "drift")
        self.assertTrue(row["drift"])
        self.assertTrue(row["drift_details"])

    def test_schema_type_change_is_schema_change(self):
        # Break: accepting a string where the schema requires an integer.
        row = self._check({
            "id": "schema",
            "kind": "http",
            "url": self.base + "/schema",
            "schema": {
                "type": "object",
                "required": ["count"],
                "properties": {"count": {"type": "integer"}},
                "additionalProperties": False,
            },
        })
        self.assertEqual(row["status"], "schema_change")
        self.assertTrue(row["schema_errors"])
        self.assertFalse(row["drift"])

    def test_non_json_with_shape_is_down(self):
        # Break: treating an unparseable body as a shape match.
        row = self._check({
            "id": "text",
            "kind": "http",
            "url": self.base + "/not-json",
            "shape": {"type": "object", "keys": ["ok"]},
        })
        self.assertEqual(row["status"], "down")
        self.assertIn("JSON", row["error"])


if __name__ == "__main__":
    unittest.main()
