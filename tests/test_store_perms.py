"""History files are owner-only and the default path is outside the repo."""
import os
import subprocess
import tempfile
import unittest
from pathlib import Path

from toolwatch.store import Store, default_db_path


class TestStorePermissions(unittest.TestCase):
    def test_default_db_path_is_user_data_not_the_repo(self):
        # Break: documenting or defaulting history to toolwatch.sqlite in the checkout.
        path = default_db_path()
        repo = Path(__file__).resolve().parents[1]
        self.assertEqual(path.name, "history.sqlite")
        self.assertEqual(path.parent.name, "toolwatch")
        self.assertFalse(path.is_relative_to(repo))
        if os.name == "nt":
            base = os.environ.get("LOCALAPPDATA")
            self.assertTrue(base)
            self.assertTrue(path.is_relative_to(Path(base)))
        else:
            home = Path.home()
            self.assertTrue(path.is_relative_to(home))

    def test_created_db_is_owner_only(self):
        # Break: inheriting a parent ACE such as CodexSandboxUsers:(RX).
        with tempfile.TemporaryDirectory() as tmp:
            db = Path(tmp) / "history.sqlite"
            Store(str(db))
            self.assertTrue(db.is_file())
            if os.name == "nt":
                acl = subprocess.run(
                    ["icacls", str(db)],
                    capture_output=True,
                    text=True,
                    errors="replace",
                    check=True,
                ).stdout
                self.assertNotIn("(I)", acl)
                self.assertNotIn("CodexSandboxUsers", acl)
                self.assertNotIn("Everyone", acl)
                self.assertNotIn("BUILTIN\\Users", acl)
                self.assertNotIn("NT AUTHORITY\\SYSTEM", acl)
                self.assertIn(os.environ["USERNAME"], acl)
                self.assertIn("(F)", acl)
            else:
                mode = os.stat(db).st_mode & 0o777
                self.assertEqual(mode, 0o600)


if __name__ == "__main__":
    unittest.main()
