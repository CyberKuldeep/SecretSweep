import io
import json
import subprocess
import sys
import tempfile
import unittest
from contextlib import redirect_stdout
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
from secretsweep.cli import main, scan_history, scan_text, scan_tree  # noqa: E402

EXAMPLES = Path(__file__).resolve().parents[1] / "examples"


def fake(*parts):
    """Assemble fake secrets at runtime so this test file stays scanner-clean."""
    return "".join(parts)


class SecretSweepTests(unittest.TestCase):
    def test_provider_patterns_and_redaction(self):
        aws = fake("AKIA", "EXAMPLE123456789")
        stripe = fake("sk_", "live_", "EXAMPLEFAKE0000000000")
        findings = scan_text(f'a="{aws}"\nb="{stripe}"\n', "x.py", ".py")
        rules = {f.rule for f in findings}
        self.assertIn("aws-access-key", rules)
        self.assertIn("stripe-secret-key", rules)
        for f in findings:
            self.assertNotIn("EXAMPLE", f.preview)
            self.assertIn("redacted", f.preview)

    def test_publishable_and_key_id_are_info_only(self):
        text = fake('a="pk_', 'live_', 'EXAMPLEFAKE0000000000"\n',
                    'b="rzp_', 'live_', 'EXAMPLEFAKE00"\n')
        findings = scan_text(text, "x.js", ".js")
        self.assertTrue(findings)
        self.assertTrue(all(f.severity == "info" for f in findings))

    def test_frontend_exposure_bumps_severity(self):
        stripe = fake("sk_", "live_", "EXAMPLEFAKE0000000000")
        server = scan_text(stripe, "server.py", ".py")[0]
        client = scan_text(stripe, "app.tsx", ".tsx")[0]
        self.assertEqual(server.severity, "critical")
        self.assertIn("FRONTEND-EXPOSED", client.note)

    def test_generic_assignment_and_placeholders(self):
        real = scan_text('api_key = "hardcodedValue12345"\n', "x.py", ".py")
        self.assertIn("generic-assignment", {f.rule for f in real})
        placeholder = scan_text('api_key = "your_api_key_here"\n', "x.py", ".py")
        self.assertEqual(placeholder, [])
        env_ref = scan_text('api_key = os.environ["API_KEY"]\n', "x.py", ".py")
        self.assertEqual(env_ref, [])

    def test_private_key_and_jwt(self):
        text = fake("-----BEGIN ", "PRIVATE KEY-----\n",
                    "eyJhbGciOiJIUzI1NiJ9.eyJzdWIiOiIxMjM0NTY3ODkwIn0.",
                    "signaturePart1234567890\n")
        rules = {f.rule for f in scan_text(text, "x.txt", ".txt")}
        self.assertIn("private-key", rules)
        self.assertIn("jwt", rules)

    def test_demo_app_scan(self):
        findings, scanned = scan_tree(EXAMPLES / "demo-app")
        self.assertGreaterEqual(scanned, 3)
        rules = {f.rule for f in findings}
        for expected in ("aws-access-key", "stripe-secret-key",
                         "stripe-publishable-key", "razorpay-key-id",
                         "env-not-ignored"):
            self.assertIn(expected, rules)
        mcp = [f for f in findings if "MCP config" in f.note]
        self.assertTrue(mcp, "expected an MCP env secret finding")

    def test_env_file_and_gitignore(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            (root / ".env").write_text("TOKEN=abc\n")
            rules = {f.rule for f in scan_tree(root)[0]}
            self.assertIn("env-committed", rules)
            self.assertIn("env-not-ignored", rules)
            (root / ".gitignore").write_text(".env\n")
            rules = {f.rule for f in scan_tree(root)[0]}
            self.assertNotIn("env-not-ignored", rules)

    def test_allowlist_and_sarif_and_exit_codes(self):
        buf = io.StringIO()
        with redirect_stdout(buf):
            code = main([str(EXAMPLES / "demo-app"), "--format", "sarif"])
        self.assertEqual(code, 1)
        self.assertEqual(json.loads(buf.getvalue())["version"], "2.1.0")
        self.assertEqual(main(["/nonexistent-xyz"]), 2)
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            (root / ".gitignore").write_text(".env\n")
            (root / "clean.py").write_text("x = 1\n")
            with redirect_stdout(io.StringIO()):
                self.assertEqual(main([str(root)]), 0)

    def test_hook_install_only_when_asked(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            self.assertEqual(main([str(root), "--hook"]), 2)  # no .git yet
            (root / ".git" / "hooks").mkdir(parents=True)
            with redirect_stdout(io.StringIO()):
                self.assertEqual(main([str(root), "--hook"]), 0)
            hook = root / ".git" / "hooks" / "pre-commit"
            self.assertTrue(hook.is_file())
            self.assertIn("secretsweep", hook.read_text())

    def test_history_scan(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            subprocess.run(["git", "init", "-q", str(root)], check=True)
            subprocess.run(["git", "-C", str(root), "config", "user.email", "t@t.invalid"], check=True)
            subprocess.run(["git", "-C", str(root), "config", "user.name", "Test"], check=True)
            (root / "app.py").write_text('k = "' + fake("AKIA", "EXAMPLE123456789") + '"\n')
            subprocess.run(["git", "-C", str(root), "add", "."], check=True)
            subprocess.run(["git", "-C", str(root), "commit", "-qm", "init"], check=True)
            findings = scan_history(root)
            self.assertIn("aws-access-key", {f.rule for f in findings})
            self.assertTrue(all("EXAMPLE" not in f.preview for f in findings))


if __name__ == "__main__":
    unittest.main()
