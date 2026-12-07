"""TLS expiry is read from the certificate presented to this client."""
import subprocess
import tempfile
import threading
import unittest
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path

from toolwatch import check_targets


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


class TestTLS(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.tmp = tempfile.TemporaryDirectory()
        cert = Path(cls.tmp.name) / "cert.pem"
        key = Path(cls.tmp.name) / "key.pem"
        subprocess.run(
            [
                "openssl", "req", "-x509", "-newkey", "rsa:2048",
                "-keyout", str(key), "-out", str(cert),
                "-days", "30", "-nodes",
                "-subj", "/CN=127.0.0.1",
                "-addext", "subjectAltName=IP:127.0.0.1",
            ],
            check=True,
            capture_output=True,
        )
        cls.cert = str(cert)
        cls.server = ThreadingHTTPServer(("127.0.0.1", 0), Handler)
        import ssl
        context = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
        context.load_cert_chain(cls.cert, str(key))
        cls.server.socket = context.wrap_socket(cls.server.socket, server_side=True)
        cls.thread = threading.Thread(target=cls.server.serve_forever, daemon=True)
        cls.thread.start()
        cls.base = f"https://127.0.0.1:{cls.server.server_port}"

    @classmethod
    def tearDownClass(cls):
        cls.server.shutdown()
        cls.thread.join(timeout=2)
        cls.tmp.cleanup()

    def test_verified_local_cert_reports_expiry(self):
        # Break: skipping the peer certificate, or treating a 30-day cert as expired.
        row = check_targets(
            [{"id": "tls", "kind": "http", "url": self.base + "/up", "cafile": self.cert}],
            allow_private=True,
            rate_limit_seconds=0,
            timeout=2,
        )["targets"][0]
        self.assertEqual(row["status"], "up")
        self.assertTrue(row["tls_verified"])
        self.assertIsInstance(row["tls_not_after"], str)
        self.assertGreaterEqual(row["tls_days_remaining"], 28)
        self.assertLessEqual(row["tls_days_remaining"], 31)


if __name__ == "__main__":
    unittest.main()
