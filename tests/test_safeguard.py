import os
import shutil
import sys
import tempfile
import unittest
from pathlib import Path

# Ensure repo root is on sys.path
sys.path.insert(0, str(Path(__file__).resolve().parent.parent))

from safeguard import SECRET_PATTERNS, scan_file, scan_text


class TestClaudeCodeSafeguard(unittest.TestCase):
    def setUp(self):
        self.test_dir = tempfile.mkdtemp()

    def tearDown(self):
        shutil.rmtree(self.test_dir, ignore_errors=True)

    def test_scan_text_detects_openai_key(self):
        fake_key = "sk-" + "a" * 48
        text = f"My key is {fake_key} please don't leak it"
        findings, redacted = scan_text(text, redact=True)
        self.assertEqual(len(findings), 1)
        self.assertEqual(findings[0][0], "OpenAI API Key")
        self.assertNotIn(fake_key, redacted)
        self.assertIn("[REDACTED_OPENAI_API_KEY]", redacted)

    def test_scan_text_detects_npm_and_gitlab(self):
        fake_npm = "npm_" + "1" * 36
        fake_gl = "glpat-" + "a" * 20
        text = f"NPM={fake_npm} GITLAB={fake_gl}"
        findings, redacted = scan_text(text, redact=True)
        self.assertEqual(len(findings), 2)
        types = [f[0] for f in findings]
        self.assertIn("NPM Access Token", types)
        self.assertIn("GitLab Personal Access Token", types)

    def test_scan_text_with_allowlist(self):
        dummy_token = "ghp_" + "0" * 36
        text = f"Sample dummy token is {dummy_token}"
        # Without allowlist
        findings, _ = scan_text(text, redact=True)
        self.assertEqual(len(findings), 1)

        # With allowlist
        findings_allowed, redacted = scan_text(text, redact=True, allowlist={dummy_token})
        self.assertEqual(len(findings_allowed), 0)
        self.assertEqual(redacted, text)

    def test_scan_text_clean_content(self):
        text = "Hello world! This is safe non-secret markdown documentation."
        findings, redacted = scan_text(text, redact=True)
        self.assertEqual(len(findings), 0)
        self.assertEqual(text, redacted)

    def test_scan_file_detects_and_redacts(self):
        file_path = Path(self.test_dir) / "config.py"
        fake_gh_pat = "ghp_" + "1" * 36
        file_path.write_text(f"GITHUB_TOKEN = '{fake_gh_pat}'\n", encoding="utf-8")

        clean, findings = scan_file(str(file_path), redact=True, quiet=True)
        self.assertFalse(clean)
        self.assertEqual(len(findings), 1)
        self.assertEqual(findings[0]["type"], "GitHub Personal Access Token (Classic)")

        new_content = file_path.read_text(encoding="utf-8")
        self.assertNotIn(fake_gh_pat, new_content)
        self.assertIn("[REDACTED_GITHUB_PERSONAL_ACCESS_TOKEN_CLASSIC]", new_content)

    def test_scan_env_file_detected(self):
        env_file = Path(self.test_dir) / ".env"
        fake_aws = "AKIA" + "1234567890ABCDEF"
        env_file.write_text(f"AWS_ACCESS_KEY_ID={fake_aws}\n", encoding="utf-8")

        clean, findings = scan_file(str(env_file), redact=False, quiet=True)
        self.assertFalse(clean)
        self.assertEqual(len(findings), 1)
        self.assertEqual(findings[0]["type"], "AWS Access Key ID")



    def test_scan_text_detects_github_app_and_twilio(self):
        fake_ghs = "ghs_" + "x" * 36
        fake_twilio = "AC" + "1" * 32
        text = f"INSTALL_TOKEN={fake_ghs} TWILIO_SID={fake_twilio}"
        findings, redacted = scan_text(text, redact=True)
        self.assertEqual(len(findings), 2)
        types = [f[0] for f in findings]
        self.assertIn("GitHub App Installation Token", types)
        self.assertIn("Twilio Account SID", types)
        self.assertNotIn(fake_ghs, redacted)
        self.assertNotIn(fake_twilio, redacted)

    def test_scan_text_detects_gho_pypi_postman(self):
        fake_gho = "gho_" + "y" * 36
        fake_pypi = "pypi-AgEIcHlwaS5vcmcCJ" + "z" * 50
        fake_pmak = "PMAK-" + "a" * 24 + "-" + "b" * 34
        text = f"GHO={fake_gho} PYPI={fake_pypi} POSTMAN={fake_pmak}"
        findings, redacted = scan_text(text, redact=True)
        self.assertEqual(len(findings), 3)
        types = [f[0] for f in findings]
        self.assertIn("GitHub OAuth Access Token", types)
        self.assertIn("PyPI Upload Token", types)
        self.assertIn("Postman API Key", types)
        self.assertNotIn(fake_gho, redacted)
        self.assertNotIn(fake_pypi, redacted)
        self.assertNotIn(fake_pmak, redacted)

    def test_get_staged_files_callable(self):
        from safeguard import get_staged_files
        res = get_staged_files()
        self.assertIsInstance(res, list)

class TestPrivateKeyAndCliModes(unittest.TestCase):
    PEM = ("-----BEGIN RSA PRIVATE KEY-----" + chr(10)
           + "MIIEowIBAAKCAQEAsecretbody1234567890abcdef" + chr(10)
           + "-----END RSA PRIVATE KEY-----")

    def test_full_pem_block_is_redacted(self):
        findings, redacted = scan_text(self.PEM, redact=True)
        self.assertEqual(len(findings), 1)
        self.assertEqual(findings[0][0], "Private Cryptographic Key")
        self.assertNotIn("MIIEowIBAAKCAQEAsecretbody", redacted)
        self.assertIn("[REDACTED_PRIVATE_CRYPTOGRAPHIC_KEY]", redacted)

    def test_truncated_pem_header_still_flagged(self):
        findings, _ = scan_text("-----BEGIN OPENSSH PRIVATE KEY-----", redact=True)
        self.assertEqual(len(findings), 1)

    def _run(self, *args):
        import subprocess
        script = str(Path(__file__).resolve().parent.parent / "safeguard.py")
        return subprocess.run([sys.executable, script, *args], capture_output=True, text=True)

    def test_check_mode_is_read_only(self):
        target = Path(tempfile.mkdtemp()) / "leak.env"
        target.write_text("OPENAI_KEY=sk-" + "a" * 48 + chr(10), encoding="utf-8")
        before = target.read_text()
        proc = self._run("--check", str(target))
        self.assertEqual(proc.returncode, 1)
        self.assertEqual(target.read_text(), before)

    def test_redact_rejected_with_check(self):
        proc = self._run("--check", "--redact", ".")
        self.assertEqual(proc.returncode, 2)
        self.assertIn("--check is read-only", proc.stderr)

    def test_version_flag(self):
        proc = self._run("--version")
        self.assertEqual(proc.returncode, 0)
        self.assertIn("claude-code-safeguard", proc.stdout)


if __name__ == "__main__":
    unittest.main()
