"""CLI writes JSON and markdown and does not honor allow_private from a config file."""
import json
import sqlite3
import subprocess
import sys
import tempfile
import threading
import unittest
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
SRC = ROOT / "src"


class Handler(BaseHTTPRequestHandler):
    body = b'{"ok":true}'

    def do_GET(self):
        body = type(self).body
        self.send_response(200)
        self.send_header("Content-Type", "application/json")
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def log_message(self, format, *args):
        return


class TestCLI(unittest.TestCase):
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

    def _run(self, args):
        return subprocess.run(
            [sys.executable, "-m", "toolwatch", *args],
            cwd=ROOT,
            env={**dict(**{k: v for k, v in __import__("os").environ.items()}), "PYTHONPATH": str(SRC)},
            capture_output=True,
            text=True,
        )

    def test_check_writes_json_and_markdown(self):
        # Break: the CLI printing a claim without writing the two reports.
        with tempfile.TemporaryDirectory() as tmp:
            tmp_path = Path(tmp)
            config = tmp_path / "config.json"
            config.write_text(json.dumps({"targets": [{"id": "api", "kind": "http", "url": self.base}]}), encoding="utf-8")
            json_path = tmp_path / "report.json"
            md_path = tmp_path / "report.md"
            proc = self._run([
                "check", "--config", str(config), "--allow-private", "--rate-limit", "0",
                "--json", str(json_path), "--markdown", str(md_path), "--db", str(tmp_path / "h.sqlite"),
            ])
            self.assertEqual(proc.returncode, 0, proc.stderr)
            report = json.loads(json_path.read_text(encoding="utf-8"))
            self.assertEqual(report["targets"][0]["status"], "up")
            self.assertIn("not a multi-region SLA", md_path.read_text(encoding="utf-8"))

    def test_sticky_baseline_check_drift_accept_and_clean_across_cli_runs(self):
        # Break: advancing the baseline automatically, or dropping the CLI accept flag.
        original = Handler.body
        self.addCleanup(setattr, Handler, "body", original)
        Handler.body = b'{"ok":true}'
        with tempfile.TemporaryDirectory() as tmp:
            config = Path(tmp) / "config.json"
            config.write_text(json.dumps({"targets": [{
                "id": "api", "kind": "http", "url": self.base,
            }]}), encoding="utf-8")
            db = Path(tmp) / "history.sqlite"
            args = ["check", "--config", str(config), "--allow-private", "--rate-limit", "0",
                    "--timeout", "2", "--db", str(db)]

            def check(expected_code, expected_status, *extra):
                proc = self._run([*args, *extra])
                self.assertEqual(proc.returncode, expected_code, proc.stdout + proc.stderr)
                target = json.loads(proc.stdout)["targets"][0]
                self.assertEqual(target["status"], expected_status)
                self.assertEqual(target["drift"], expected_status == "drift")

            check(0, "up")
            Handler.body = b'{"ok":true,"version":2}'
            check(1, "drift")
            check(1, "drift")
            check(0, "up", "--accept-snapshot")
            check(0, "up")

            status = self._run(["status", "--db", str(db)])
            self.assertEqual(status.returncode, 0, status.stderr)
            self.assertEqual(json.loads(status.stdout)["targets"][0]["status"], "up")
            drift = self._run(["drift", "--db", str(db)])
            self.assertEqual(drift.returncode, 0, drift.stderr)
            self.assertEqual(json.loads(drift.stdout)["drifts"], [])
            con = sqlite3.connect(db)
            try:
                self.assertEqual(con.execute("SELECT count(*) FROM checks").fetchone()[0], 5)
            finally:
                con.close()

    def test_config_allow_private_is_ignored(self):
        # Break: a shared config file turning off the SSRF guard.
        with tempfile.TemporaryDirectory() as tmp:
            config = Path(tmp) / "config.json"
            config.write_text(json.dumps({
                "allow_private": True,
                "targets": [{"id": "api", "kind": "http", "url": self.base}],
            }), encoding="utf-8")
            proc = self._run(["check", "--config", str(config), "--rate-limit", "0"])
            self.assertEqual(proc.returncode, 1, proc.stdout + proc.stderr)
            report = json.loads(proc.stdout)
            self.assertEqual(report["targets"][0]["status"], "blocked")

    def test_drift_exits_nonzero(self):
        # Break: exit 0 when the probe found drift.
        with tempfile.TemporaryDirectory() as tmp:
            config = Path(tmp) / "config.json"
            config.write_text(json.dumps({"targets": [{
                "id": "api",
                "kind": "http",
                "url": self.base,
                "shape": {"type": "object", "keys": ["missing"]},
            }]}), encoding="utf-8")
            proc = self._run(["check", "--config", str(config), "--allow-private", "--rate-limit", "0"])
            self.assertEqual(proc.returncode, 1)
            self.assertEqual(json.loads(proc.stdout)["targets"][0]["status"], "drift")


if __name__ == "__main__":
    unittest.main()
