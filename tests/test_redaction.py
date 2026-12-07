"""URL passwords and query tokens must not land in reports or history."""
import json
import sqlite3
import subprocess
import sys
import threading
import unittest
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
SRC = ROOT / "src"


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


class TestSecretRedaction(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.server = ThreadingHTTPServer(("127.0.0.1", 0), Handler)
        cls.thread = threading.Thread(target=cls.server.serve_forever, daemon=True)
        cls.thread.start()
        cls.port = cls.server.server_address[1]

    @classmethod
    def tearDownClass(cls):
        cls.server.shutdown()
        cls.thread.join(timeout=2)

    def test_planted_url_secrets_absent_from_markdown_json_sqlite_and_errors(self):
        # Break: storing the probe URL before the credential check, or keeping
        # access_token on a successful row.
        password = "TWSECRET-pw"
        query = "TWSECRET-query"
        token = "TWSECRET-token"
        key = "TWSECRET-key"
        api_key = "TWSECRET-api-key"
        secret = "TWSECRET-secret"
        auth = "TWSECRET-auth"
        signature = "TWSECRET-signature"
        import tempfile

        with tempfile.TemporaryDirectory() as tmp:
            tmp_path = Path(tmp)
            token_url = (
                f"http://127.0.0.1:{self.port}/health"
                f"?access_token={query}&token={token}&key={key}&api_key={api_key}"
                f"&secret={secret}&password={password}&auth={auth}&signature={signature}&ok=1"
            )
            cred_url = f"http://operator:{password}@127.0.0.1:{self.port}/health"
            config = tmp_path / "config.json"
            config.write_text(json.dumps({"targets": [
                {"id": "token", "kind": "http", "url": token_url},
                {"id": "creds", "kind": "http", "url": cred_url},
            ]}), encoding="utf-8")
            db = tmp_path / "history.sqlite"
            json_path = tmp_path / "report.json"
            md_path = tmp_path / "report.md"
            proc = subprocess.run(
                [
                    sys.executable, "-m", "toolwatch", "check",
                    "--config", str(config), "--allow-private", "--rate-limit", "0",
                    "--db", str(db), "--json", str(json_path), "--markdown", str(md_path),
                ],
                cwd=ROOT,
                env={**dict(__import__("os").environ), "PYTHONPATH": str(SRC)},
                capture_output=True,
                text=True,
            )
            self.assertIn(proc.returncode, (0, 1), proc.stderr)
            blob = b"".join([
                json_path.read_bytes(),
                md_path.read_bytes(),
                db.read_bytes(),
                proc.stdout.encode(),
                proc.stderr.encode(),
            ])
            for extra in tmp_path.glob("history.sqlite*"):
                blob += extra.read_bytes()
            for planted in (password, query, token, key, api_key, secret, auth, signature):
                self.assertNotIn(planted.encode(), blob, planted)
            report = json.loads(json_path.read_text(encoding="utf-8"))
            token_row = next(row for row in report["targets"] if row["id"] == "token")
            self.assertEqual(token_row["status"], "up")
            self.assertIn("ok=1", token_row["url"])
            self.assertIn("127.0.0.1", token_row["url"])
            cred_row = next(row for row in report["targets"] if row["id"] == "creds")
            self.assertEqual(cred_row["status"], "blocked")
            self.assertNotIn(password, cred_row.get("error") or "")
            con = sqlite3.connect(db)
            try:
                stored = "\n".join(row[0] for row in con.execute("SELECT detail_json FROM checks"))
            finally:
                con.close()
            self.assertNotIn(password, stored)
            self.assertNotIn(query, stored)

    def test_schemeless_url_secrets_absent_from_json_markdown_mcp_and_sqlite(self):
        # Break: redact_url returning the input when '://' is absent, so a
        # path, one-slash, scheme-relative, or userinfo URL is stored raw.
        shapes = (
            ("path", "/health?token=TWREL-schemeless&ok=1", "TWREL-schemeless", "token=***"),
            ("oneslash", "http:/127.0.0.1/health?token=TWONE-SLASH", "TWONE-SLASH", "token=***"),
            ("schemerel", "//operator:TWREL-scheme@127.0.0.1/health", "TWREL-scheme", "***"),
            ("userinfo", "user:TWREL-userinfo@host/x", "TWREL-userinfo", "***"),
        )
        import os
        import tempfile

        with tempfile.TemporaryDirectory() as tmp:
            tmp_path = Path(tmp)
            config = tmp_path / "config.json"
            config.write_text(json.dumps({"targets": [
                {"id": name, "kind": "http", "url": url}
                for name, url, _canary, _marker in shapes
            ]}), encoding="utf-8")
            db = tmp_path / "history.sqlite"
            json_path = tmp_path / "report.json"
            md_path = tmp_path / "report.md"
            env = {**os.environ, "PYTHONPATH": str(SRC)}
            cli = subprocess.run(
                [
                    sys.executable, "-m", "toolwatch", "check",
                    "--config", str(config), "--allow-private", "--rate-limit", "0",
                    "--db", str(db), "--json", str(json_path), "--markdown", str(md_path),
                ],
                cwd=ROOT,
                env=env,
                capture_output=True,
                text=True,
            )
            self.assertIn(cli.returncode, (0, 1), cli.stderr)
            mcp_db = tmp_path / "mcp.sqlite"
            mcp_line = json.dumps({
                "jsonrpc": "2.0",
                "id": 1,
                "method": "tools/call",
                "params": {
                    "name": "check_now",
                    "arguments": {"targets": [
                        {"id": name, "kind": "http", "url": url}
                        for name, url, _canary, _marker in shapes
                    ]},
                },
            })
            mcp = subprocess.run(
                [
                    sys.executable, "-m", "toolwatch.mcp_server",
                    "--db", str(mcp_db), "--allow-private", "--rate-limit", "0",
                ],
                cwd=ROOT,
                env=env,
                input=mcp_line + "\n",
                capture_output=True,
                text=True,
            )
            self.assertEqual(mcp.returncode, 0, mcp.stderr)
            report = json.loads(json_path.read_text(encoding="utf-8"))
            for name, _url, canary, marker in shapes:
                with self.subTest(shape=name, sink="json"):
                    self.assertNotIn(canary, json_path.read_text(encoding="utf-8"))
                with self.subTest(shape=name, sink="markdown"):
                    self.assertNotIn(canary, md_path.read_text(encoding="utf-8"))
                with self.subTest(shape=name, sink="mcp"):
                    self.assertNotIn(canary, mcp.stdout)
                    self.assertNotIn(canary, mcp.stderr)
                with self.subTest(shape=name, sink="sqlite"):
                    sqlite_blob = b"".join(path.read_bytes() for path in tmp_path.glob("*.sqlite*"))
                    self.assertNotIn(canary.encode(), sqlite_blob)
                with self.subTest(shape=name, sink="cli-stdout"):
                    self.assertNotIn(canary, cli.stdout)
                    self.assertNotIn(canary, cli.stderr)
                row = next(item for item in report["targets"] if item["id"] == name)
                self.assertIn(marker, row["url"])
                self.assertNotIn(canary, row["url"])
            self.assertIn("ok=1", next(item for item in report["targets"] if item["id"] == "path")["url"])
            self.assertIn("127.0.0.1", next(item for item in report["targets"] if item["id"] == "oneslash")["url"])
            self.assertIn("127.0.0.1", next(item for item in report["targets"] if item["id"] == "schemerel")["url"])
            self.assertIn("host/x", next(item for item in report["targets"] if item["id"] == "userinfo")["url"])


if __name__ == "__main__":
    unittest.main()
