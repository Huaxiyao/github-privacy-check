"""Synthetic cases only. No network access or third-party packages required."""
from pathlib import Path
import io
import json
import os
import subprocess
import sys
import tempfile
import unittest
import zipfile

SCRIPT = Path(__file__).resolve().parents[1] / "scripts" / "check.py"


class Cases(unittest.TestCase):
    def setUp(self):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.root = Path(tmp.name)
        self.p = self.root / "demo"
        self.p.mkdir()
        self.mail = "fictional" + "@" + "example.invalid"

    def scan(self, target, code, *extra):
        p = subprocess.run([sys.executable, str(SCRIPT), str(target), *extra],
                           capture_output=True, text=True)
        self.assertEqual(p.returncode, code, p.stderr)
        data = json.loads(p.stdout)
        self.assertEqual(data["exit_code"], code)
        self.assertNotIn(self.mail, p.stdout + p.stderr)
        self.assertNotIn("hidden-demo", p.stdout + p.stderr)
        self.assertNotIn(str(self.root), p.stdout + p.stderr)
        return {row["rule"] for row in data["findings"]}

    def test_clean(self):
        (self.p / "note").write_text("A public demo", encoding="utf-8")
        self.assertFalse(self.scan(self.p, 0))

    def test_private_markers(self):
        private = self.p / ".env"
        content = [self.mail, "C:" + "\\Users\\hidden-demo", "ghp_" + "x"*24,
                   "api_key=" + "x"*12, "https://example.invalid/" + "?token=" + "x"*12,
                   "-----BEGIN " + "PRIVATE KEY-----", "13" + "0"*9]
        private.write_text("\n".join(content), encoding="utf-8")
        self.assertTrue({"email", "user_home", "token", "secret_assignment",
                         "sensitive_url", "private_key", "possible_phone_cn",
                         "sensitive_filename"} <= self.scan(self.p, 1))

    def test_custom_terms(self):
        (self.p / "note").write_text("hidden-demo", encoding="utf-16")
        terms = self.root / "terms"
        terms.write_text("Hidden-Demo", encoding="utf-8")
        self.assertIn("custom_term", self.scan(self.p, 1, "--terms-file", str(terms)))
        self.scan(self.root, 2, "--terms-file", str(terms))

    def test_nested_zip(self):
        inner = io.BytesIO()
        with zipfile.ZipFile(inner, "w") as z:
            z.writestr("note", self.mail)
        with zipfile.ZipFile(self.p / "demo.zip", "w") as z:
            z.writestr("inner.zip", inner.getvalue())
        self.assertIn("email", self.scan(self.p, 1))

    def test_gaps(self):
        (self.p / "big").write_bytes(b"X" * (4 * 1024 * 1024 + 1))
        (self.p / "binary").write_bytes(b"\0")
        (self.p / "note").write_text(self.mail)
        self.assertEqual(self.scan(self.p, 2), {"binary", "large_item", "email"})

    def test_bad_zip(self):
        (self.p / "bad.zip").write_bytes(b"broken")
        self.scan(self.p, 2)

    def test_deleted_history(self):
        env = {k:v for k,v in os.environ.items() if not k.startswith("GIT_")}
        env.update(GIT_CONFIG_GLOBAL=os.devnull, GIT_CONFIG_NOSYSTEM="1")
        def git(*args):
            subprocess.run(["git", "-c", "user.name=Example", "-c",
                            "user.email=example@users.noreply.github.com", *args],
                           env=env, cwd=self.p, check=True, capture_output=True)
        git("init")
        (self.p / "note").write_text(self.mail)
        git("add", "note")
        git("commit", "-m", "first")
        (self.p / "note").write_text("safe")
        git("commit", "-am", "second")
        self.scan(self.p / "note", 0)
        self.assertIn("email", self.scan(self.p, 1, "--history"))


if __name__ == "__main__":
    unittest.main(verbosity=2)
