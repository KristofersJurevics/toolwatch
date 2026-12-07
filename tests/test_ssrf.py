"""SSRF guard: a private or ambiguous destination must be rejected before connect."""
import unittest

from toolwatch.ssrf import UnsafeURL, assert_safe_url


class TestAssertSafeUrl(unittest.TestCase):
    def test_non_public_and_ambiguous_literals_are_blocked(self):
        # Break: dropping an address class, or accepting a rewritten loopback literal, would let a probe hit the local network.
        blocked = (
            "http://127.0.0.1/",
            "http://127.0.0.1:9/secret",
            "http://[::1]/",
            "http://10.1.2.3/",
            "http://192.168.1.1/",
            "http://172.16.0.1/",
            "http://169.254.169.254/latest/meta-data",
            "http://0.0.0.0/",
            "http://100.64.0.1/",
            "http://2130706433/",
            "http://0x7f000001/",
            "http://0177.0.0.1/",
            "http://localhost/",
            "http://localhost.localdomain/",
            "http://printer.local/",
            "http://db.internal/",
            "http://metadata.google.internal/",
            "http://user:pass@1.1.1.1/",
            "file:///etc/passwd",
            "ftp://1.1.1.1/",
            "http:///missing-host",
        )
        for url in blocked:
            with self.subTest(url=url):
                with self.assertRaises(UnsafeURL):
                    assert_safe_url(url)

    def test_public_literal_is_allowed_without_connecting(self):
        # Break: treating every literal as private would reject a normal public endpoint.
        self.assertEqual(assert_safe_url("https://1.1.1.1/health"), "https://1.1.1.1/health")

    def test_allow_private_permits_loopback_but_not_other_schemes(self):
        # Break: the flag either does nothing, or it disables scheme checks.
        self.assertEqual(
            assert_safe_url("http://127.0.0.1:8765/up", allow_private=True),
            "http://127.0.0.1:8765/up",
        )
        with self.assertRaises(UnsafeURL):
            assert_safe_url("file:///C:/Windows/win.ini", allow_private=True)
        with self.assertRaises(UnsafeURL):
            assert_safe_url("http://user:secret@127.0.0.1/", allow_private=True)


if __name__ == "__main__":
    unittest.main()
