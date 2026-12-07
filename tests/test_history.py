"""Sticky snapshots, SQLite history, and the markdown report."""
import sqlite3
import tempfile
import threading
import unittest
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path

from toolwatch import check_targets, latest_status, list_drift, render_markdown


class Handler(BaseHTTPRequestHandler):
    def do_GET(self):
        if self.path == "/a":
            body = b'{"ok":true}'
        elif self.path == "/b":
            body = b'{"changed":true}'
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


class TestHistory(unittest.TestCase):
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

    def test_saved_snapshot_drifts_and_history_keeps_both(self):
        # Break: comparing only to the last response, or overwriting history.
        with tempfile.TemporaryDirectory() as tmp:
            db = str(Path(tmp) / "history.sqlite")
            target = {"id": "api", "kind": "http", "url": self.base + "/a"}
            first = check_targets([target], allow_private=True, rate_limit_seconds=0, timeout=2, db_path=db)
            self.assertEqual(first["targets"][0]["status"], "up")
            self.assertFalse(first["targets"][0]["drift"])
            second_target = {"id": "api", "kind": "http", "url": self.base + "/b"}
            second = check_targets([second_target], allow_private=True, rate_limit_seconds=0, timeout=2, db_path=db)
            self.assertEqual(second["targets"][0]["status"], "drift")
            self.assertTrue(second["targets"][0]["drift"])
            latest = latest_status(db)
            self.assertEqual(latest["targets"][0]["id"], "api")
            self.assertEqual(latest["targets"][0]["status"], "drift")
            self.assertEqual([row["id"] for row in list_drift(db)], ["api"])
            con = sqlite3.connect(db)
            try:
                count = con.execute("select count(*) from checks").fetchone()[0]
            finally:
                con.close()
            self.assertEqual(count, 2)
            text = render_markdown(second)
            self.assertIn("not a multi-region SLA", text)
            self.assertIn("api", text)
            self.assertIn("drift", text)

    def test_accept_snapshot_clears_drift_on_the_new_shape(self):
        # Break: accept_snapshot leaving the old baseline in place.
        with tempfile.TemporaryDirectory() as tmp:
            db = str(Path(tmp) / "history.sqlite")
            kwargs = {"allow_private": True, "rate_limit_seconds": 0, "timeout": 2, "db_path": db}
            check_targets([{"id": "api", "kind": "http", "url": self.base + "/a"}], **kwargs)
            accepted = check_targets(
                [{"id": "api", "kind": "http", "url": self.base + "/b"}],
                accept_snapshot=True,
                **kwargs,
            )
            self.assertEqual(accepted["targets"][0]["status"], "up")
            again = check_targets([{"id": "api", "kind": "http", "url": self.base + "/b"}], **kwargs)
            self.assertEqual(again["targets"][0]["status"], "up")
            self.assertFalse(again["targets"][0]["drift"])

    def test_non_json_first_observation_is_sticky_baseline(self):
        # Break: a later JSON body staying up because the text observation was not saved.
        class Flip(BaseHTTPRequestHandler):
            calls = 0

            def do_GET(self):
                type(self).calls += 1
                if type(self).calls == 1:
                    payload, ctype = b"OK", "text/plain"
                else:
                    payload, ctype = b'{"ok":true}', "application/json"
                self.send_response(200)
                self.send_header("Content-Type", ctype)
                self.send_header("Content-Length", str(len(payload)))
                self.end_headers()
                self.wfile.write(payload)

            def log_message(self, format, *args):
                return

        Flip.calls = 0
        server = ThreadingHTTPServer(("127.0.0.1", 0), Flip)
        thread = threading.Thread(target=server.serve_forever, daemon=True)
        thread.start()
        try:
            with tempfile.TemporaryDirectory() as tmp:
                db = str(Path(tmp) / "history.sqlite")
                target = {"id": "flip", "kind": "http", "url": f"http://127.0.0.1:{server.server_address[1]}/health"}
                kwargs = {"allow_private": True, "rate_limit_seconds": 0, "timeout": 2, "db_path": db}
                first = check_targets([target], **kwargs)
                con = sqlite3.connect(db)
                try:
                    snap = con.execute("SELECT shape_json FROM snapshots").fetchall()
                finally:
                    con.close()
                second = check_targets([target], **kwargs)
        finally:
            server.shutdown()
            thread.join(timeout=2)
        self.assertEqual(first["targets"][0]["status"], "up")
        self.assertTrue(snap and snap[0][0])
        self.assertEqual(second["targets"][0]["status"], "drift")
        self.assertTrue(second["targets"][0]["drift"])

    def test_target_id_newlines_stay_on_the_heading_line(self):
        # Break: a newline in id rendering as its own markdown paragraph.
        text = render_markdown({
            "observed_at": "t",
            "limits": ["not a multi-region SLA"],
            "targets": [{
                "id": "health\n\nInjected-SLA: this probe is a multi-region guarantee.\n",
                "status": "up",
                "http_status": 200,
                "latency_ms": 1,
            }],
        })
        heading = next(line for line in text.splitlines() if line.startswith("### "))
        self.assertNotIn("\n", heading)
        self.assertNotIn("\nInjected-SLA", text)
        self.assertNotIn("\n\nInjected-SLA", text)


if __name__ == "__main__":
    unittest.main()
