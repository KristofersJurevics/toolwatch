"""Round 3 interrogation regressions: timeouts, output bounds, SSRF embeds, input hygiene."""
import json
import subprocess
import sys
import threading
import time
import unittest
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

from toolwatch import check_targets
from toolwatch.ssrf import UnsafeURL, assert_safe_url


def _stdio(code, timeout=1):
    started = time.monotonic()
    report = check_targets(
        [{"id": "s", "kind": "mcp-stdio", "command": [sys.executable, "-c", code]}],
        rate_limit_seconds=0,
        timeout=timeout,
    )
    return report["targets"][0], time.monotonic() - started


class TestStdioBounds(unittest.TestCase):
    def test_silent_child_times_out_on_schedule(self):
        # Break: closing the pipe while the reader thread is blocked in it waits for the child (60s here).
        row, elapsed = _stdio("import time; time.sleep(60)")
        self.assertEqual(row["status"], "slow")
        self.assertLess(elapsed, 6)

    def test_partial_line_without_newline_times_out_on_schedule(self):
        code = "import sys,time; sys.stdout.buffer.write(b'A'*100); sys.stdout.buffer.flush(); time.sleep(60)"
        row, elapsed = _stdio(code)
        self.assertEqual(row["status"], "slow")
        self.assertLess(elapsed, 6)

    def test_output_flood_is_cut_off_with_an_error(self):
        # Break: an unbounded line buffer grows until the child is killed or memory runs out.
        code = "import sys\nb=b'A'*1048576\nwhile True:\n    sys.stdout.buffer.write(b); sys.stdout.buffer.flush()"
        row, elapsed = _stdio(code, timeout=5)
        self.assertEqual(row["status"], "down")
        self.assertIn("too large", row["error"])
        self.assertLess(elapsed, 8)


class _Drip(BaseHTTPRequestHandler):
    def do_GET(self):
        try:
            self.send_response(200)
            self.send_header("Content-Type", "text/plain")
            self.end_headers()
            for _ in range(60):
                self.wfile.write(b"x")
                self.wfile.flush()
                time.sleep(0.2)
        except OSError:
            return

    def log_message(self, *args):
        return


class TestSlowDrip(unittest.TestCase):
    def test_body_drip_is_cut_at_the_total_timeout(self):
        # Break: a per-recv socket timeout never fires when a byte arrives every 0.2s.
        server = ThreadingHTTPServer(("127.0.0.1", 0), _Drip)
        threading.Thread(target=server.serve_forever, daemon=True).start()
        self.addCleanup(server.shutdown)
        started = time.monotonic()
        row = check_targets(
            [{"id": "d", "url": f"http://127.0.0.1:{server.server_port}/", "timeout_seconds": 1}],
            allow_private=True,
            rate_limit_seconds=0,
        )["targets"][0]
        self.assertEqual(row["status"], "slow")
        self.assertLess(time.monotonic() - started, 4)


class TestEmbeddedIPv4(unittest.TestCase):
    def test_nat64_and_compat_embeds_of_private_ipv4_are_blocked(self):
        # Break: ::/96 and 64:ff9b::/96 pass is_global, so the embedded IPv4 must be checked.
        for host in ("[64:ff9b::7f00:1]", "[::127.0.0.1]", "[::7f00:1]", "[64:ff9b::a9fe:a9fe]", "[::ffff:7f00:1]", "[2002:7f00:1::]"):
            with self.subTest(host=host):
                with self.assertRaises(UnsafeURL):
                    assert_safe_url(f"http://{host}/")

    def test_nat64_embed_of_public_ipv4_is_not_over_blocked(self):
        self.assertEqual(assert_safe_url("http://[64:ff9b::808:808]/"), "http://[64:ff9b::808:808]/")


class TestInputHygiene(unittest.TestCase):
    def test_non_string_ids_become_rows_not_crashes(self):
        # Break: sqlite binding errors escaping check_targets and aborting the whole run.
        report = check_targets(
            [{"id": None, "url": "http://127.0.0.1:9/"}, {"id": ["a"], "url": "http://127.0.0.1:9/"}, {"id": "ok", "url": "http://127.0.0.1:9/"}],
            allow_private=True,
            rate_limit_seconds=0,
            timeout=1,
            db_path=None,
        )
        self.assertEqual(len(report["targets"]), 3)
        self.assertEqual(report["targets"][0]["status"], "down")
        self.assertIn("id", report["targets"][0]["error"])

    def test_non_string_ids_with_a_database(self):
        import tempfile, os
        with tempfile.TemporaryDirectory() as tmp:
            report = check_targets(
                [{"id": None, "url": "http://127.0.0.1:9/"}, {"id": {"x": 1}, "url": "http://127.0.0.1:9/"}],
                allow_private=True, rate_limit_seconds=0, timeout=1, db_path=os.path.join(tmp, "h.db"),
            )
        self.assertEqual([r["status"] for r in report["targets"]], ["down", "down"])

    def test_mcp_server_survives_invalid_utf8_line(self):
        good = json.dumps({"jsonrpc": "2.0", "id": 1, "method": "tools/list"}).encode() + b"\n"
        import os
        from pathlib import Path
        env = dict(os.environ, PYTHONPATH=str(Path(__file__).resolve().parents[1] / "src"))
        proc = subprocess.run(
            [sys.executable, "-m", "toolwatch.mcp_server"],
            input=b"\xff\xfe{bad\n" + good, capture_output=True, timeout=30, env=env,
        )
        self.assertEqual(proc.returncode, 0, proc.stderr.decode(errors="replace")[-300:])
        lines = [json.loads(line) for line in proc.stdout.decode().splitlines() if line.strip()]
        self.assertEqual(lines[0]["error"]["code"], -32700)
        self.assertIn("result", lines[-1])

    def test_mcp_client_cannot_set_cafile(self):
        # Break: a client-chosen cafile is a file-existence oracle through the error text.
        from toolwatch.mcp_server import InvalidParams, _check_now, parse_server_args
        settings = parse_server_args([])
        with self.assertRaises(InvalidParams):
            _check_now({"targets": [{"id": "o", "url": "https://example.com/", "cafile": "C:/Windows/win.ini"}]}, settings)


if __name__ == "__main__":
    unittest.main()


class TestStdioProcessTree(unittest.TestCase):
    """Round 4: the timeout must cover grandchildren, and none may survive the deadline."""

    def _run(self, grandchild_inherits_stdout):
        import os
        import tempfile
        with tempfile.TemporaryDirectory() as tmp:
            marker = os.path.join(tmp, "marker.txt")
            grand = f"import time; time.sleep(4); open({marker!r}, 'w').write('escaped')"
            kwargs = "" if grandchild_inherits_stdout else ", stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL, stdin=subprocess.DEVNULL"
            code = (
                "import subprocess, sys, time\n"
                f"subprocess.Popen([sys.executable, '-c', {grand!r}]{kwargs})\n"
                "time.sleep(60)\n"
            )
            row, elapsed = _stdio(code, timeout=1)
            time.sleep(6)  # well past the grandchild's 4s write
            return row, elapsed, os.path.exists(marker)

    def test_grandchild_holding_pipes_cannot_outlive_deadline(self):
        # Break: killing only the direct child leaves the pipe open and the grandchild running.
        row, elapsed, escaped = self._run(True)
        self.assertEqual(row["status"], "slow")
        self.assertLess(elapsed, 4)
        self.assertFalse(escaped, "grandchild survived the timeout and wrote the marker")

    def test_detached_grandchild_is_killed_too(self):
        row, elapsed, escaped = self._run(False)
        self.assertEqual(row["status"], "slow")
        self.assertLess(elapsed, 4)
        self.assertFalse(escaped, "grandchild survived the timeout and wrote the marker")


class TestStdioJobAssignmentRace(unittest.TestCase):
    """Round 5: a child that spawns a grandchild and exits at once must not leave it outside the job."""

    def test_fast_exit_after_spawn_leaves_no_orphan(self):
        import os
        import tempfile
        loops = 20
        with tempfile.TemporaryDirectory() as tmp:
            markers = []
            for i in range(loops):
                marker = os.path.join(tmp, f"m{i}.txt")
                markers.append(marker)
                grand = f"import time; time.sleep(2.5); open({marker!r}, 'w').write('escaped')"
                code = (
                    "import subprocess, sys\n"
                    f"subprocess.Popen([sys.executable, '-c', {grand!r}], "
                    "stdin=subprocess.DEVNULL, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)\n"
                )
                row, _ = _stdio(code, timeout=3)
                self.assertNotEqual(row["status"], "up")
            time.sleep(4)  # past every grandchild's write time
            escaped = [m for m in markers if os.path.exists(m)]
            self.assertEqual(escaped, [], f"{len(escaped)}/{loops} grandchildren outlived the check")

    def test_healthy_server_still_works(self):
        server = (
            "import sys, json\n"
            "for line in sys.stdin:\n"
            "    m = json.loads(line)\n"
            "    if m.get('id') == 1:\n"
            "        print(json.dumps({'jsonrpc':'2.0','id':1,'result':{}}), flush=True)\n"
            "    elif m.get('id') == 2:\n"
            "        print(json.dumps({'jsonrpc':'2.0','id':2,'result':{'tools':[{'name':'a'}]}}), flush=True)\n"
            "        break\n"
        )
        row, _ = _stdio(server, timeout=5)
        self.assertEqual(row["status"], "up", row)
