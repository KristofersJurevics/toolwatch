"""HTTP probes against a local fixture: up, down, slow, block, redirect, rate limit."""
import socket
import threading
import time
import unittest
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

from toolwatch import check_targets


class Handler(BaseHTTPRequestHandler):
    hits = []

    def do_GET(self):
        try:
            self._do_get()
        except (ConnectionAbortedError, ConnectionResetError, BrokenPipeError):
            return

    def _do_get(self):
        Handler.hits.append((self.path, time.monotonic()))
        if self.path == "/slow":
            time.sleep(0.6)
            self._send(200, b'{"ok":true}', "application/json")
        elif self.path == "/latency":
            time.sleep(0.25)
            self._send(200, b'{"ok":true}', "application/json")
        elif self.path == "/up":
            self._send(200, b'{"ok":true}', "application/json")
        elif self.path == "/down":
            self._send(500, b"nope", "text/plain")
        elif self.path == "/text":
            self._send(200, b"hello", "text/plain")
        elif self.path == "/redirect-file":
            self.send_response(302)
            self.send_header("Location", "file:///etc/passwd")
            self.end_headers()
        elif self.path == "/redirect-ok":
            self.send_response(302)
            self.send_header("Location", "/up")
            self.end_headers()
        else:
            self._send(404, b"missing", "text/plain")

    def _send(self, code, body, content_type):
        self.send_response(code)
        self.send_header("Content-Type", content_type)
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def log_message(self, format, *args):
        return


class TestHttpProbes(unittest.TestCase):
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

    def setUp(self):
        Handler.hits.clear()

    def _check(self, targets, **kwargs):
        kwargs.setdefault("allow_private", True)
        kwargs.setdefault("rate_limit_seconds", 0)
        kwargs.setdefault("timeout", 2)
        return check_targets(targets, **kwargs)

    def test_up_probe_records_status_and_limits(self):
        # Break: a 200 JSON response classified as down, or a report that claims an SLA.
        report = self._check([{
            "id": "health",
            "kind": "http",
            "url": self.base + "/up",
            "expected_status": 200,
            "expected_content_type": "application/json",
        }])
        row = report["targets"][0]
        self.assertEqual(row["id"], "health")
        self.assertEqual(row["status"], "up")
        self.assertEqual(row["http_status"], 200)
        self.assertTrue(row["content_type_ok"])
        self.assertIsInstance(row["latency_ms"], (int, float))
        self.assertGreaterEqual(row["latency_ms"], 0)
        self.assertTrue(any("not a multi-region SLA" in item for item in report["limits"]))

    def test_unexpected_status_is_down(self):
        # Break: treating any completed response as up.
        row = self._check([{"id": "down", "kind": "http", "url": self.base + "/down", "expected_status": 200}])["targets"][0]
        self.assertEqual(row["status"], "down")
        self.assertEqual(row["http_status"], 500)

    def test_connection_reset_is_down(self):
        # Break: a peer that accepts and drops the socket classified as up or slow.
        sock = socket.socket()
        sock.bind(("127.0.0.1", 0))
        sock.listen(1)
        port = sock.getsockname()[1]

        def _drop():
            try:
                conn, _addr = sock.accept()
                conn.close()
            except OSError:
                return

        threading.Thread(target=_drop, daemon=True).start()
        try:
            row = self._check([{"id": "reset", "kind": "http", "url": f"http://127.0.0.1:{port}/"}])["targets"][0]
        finally:
            sock.close()
        self.assertEqual(row["status"], "down")
        self.assertIsNone(row["http_status"])

    def test_timeout_is_slow(self):
        # Break: a hung server classified as down or left to run past the timeout.
        started = time.monotonic()
        row = self._check(
            [{"id": "slow", "kind": "http", "url": self.base + "/slow"}],
            timeout=0.2,
        )["targets"][0]
        elapsed = time.monotonic() - started
        self.assertEqual(row["status"], "slow")
        self.assertLess(elapsed, 1.5)

    def test_over_latency_budget_is_slow_with_http_status(self):
        # Break: ignoring max_latency_ms and calling a late 200 up.
        row = self._check([{
            "id": "late",
            "kind": "http",
            "url": self.base + "/latency",
            "expected_status": 200,
            "max_latency_ms": 50,
        }])["targets"][0]
        self.assertEqual(row["status"], "slow")
        self.assertEqual(row["http_status"], 200)
        self.assertGreater(row["latency_ms"], 50)

    def test_content_type_mismatch_is_down(self):
        # Break: accepting text/plain when JSON was required.
        row = self._check([{
            "id": "ctype",
            "kind": "http",
            "url": self.base + "/text",
            "expected_status": 200,
            "expected_content_type": "application/json",
        }])["targets"][0]
        self.assertEqual(row["status"], "down")
        self.assertFalse(row["content_type_ok"])
        self.assertEqual(row["http_status"], 200)

    def test_private_url_is_blocked_without_connecting(self):
        # Break: the SSRF flag defaulting to allow, or blocking only after the request.
        report = check_targets(
            [{"id": "priv", "kind": "http", "url": self.base + "/up"}],
            allow_private=False,
            rate_limit_seconds=0,
            timeout=2,
        )
        self.assertEqual(report["targets"][0]["status"], "blocked")
        self.assertEqual(Handler.hits, [])

    def test_redirect_to_non_http_is_blocked(self):
        # Break: following Location into file: even when private HTTP is allowed.
        row = self._check([{"id": "redir", "kind": "http", "url": self.base + "/redirect-file"}])["targets"][0]
        self.assertEqual(row["status"], "blocked")

    def test_redirect_to_ok_is_up(self):
        # Break: treating the redirect response itself as the final status.
        row = self._check([{"id": "hop", "kind": "http", "url": self.base + "/redirect-ok", "expected_status": 200}])["targets"][0]
        self.assertEqual(row["status"], "up")
        self.assertEqual(row["http_status"], 200)

    def test_rate_limit_spaces_fixture_hits(self):
        # Break: firing every target immediately.
        self._check(
            [
                {"id": "a", "kind": "http", "url": self.base + "/up"},
                {"id": "b", "kind": "http", "url": self.base + "/up"},
            ],
            rate_limit_seconds=0.2,
        )
        times = [stamp for path, stamp in Handler.hits if path == "/up"]
        self.assertGreaterEqual(len(times), 2)
        self.assertGreaterEqual(times[1] - times[0], 0.15)


if __name__ == "__main__":
    unittest.main()
