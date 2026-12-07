import unittest, os, tempfile
from toolwatch import mcp_server as m


class ExecBoundary(unittest.TestCase):
    def setUp(self):
        self.s = m.parse_server_args(["--db", os.path.join(tempfile.mkdtemp(), "t.db")])

    def call(self, target):
        return m.dispatch({"method": "tools/call", "params": {"name": "check_now", "arguments": {"targets": [target]}}}, self.s)

    def test_client_cannot_run_commands(self):
        marker = os.path.join(tempfile.mkdtemp(), "pwned")
        cmd = ["python", "-c", "open(r'%s','w').write('x')" % marker]
        for target in ({"id": "a", "kind": "mcp-stdio", "command": cmd}, {"id": "b", "kind": "http", "url": "http://example.com/", "command": cmd}):
            with self.assertRaises(m.InvalidParams):
                self.call(target)
        self.assertFalse(os.path.exists(marker))


if __name__ == "__main__":
    unittest.main()
