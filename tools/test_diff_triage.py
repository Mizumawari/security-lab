import json
import subprocess
import tempfile
import unittest
from pathlib import Path

from tools import diff_triage


def _git(repo: Path, *args: str) -> None:
    subprocess.run(
        ["git", "-C", str(repo), *args],
        check=True,
        capture_output=True,
        timeout=15,
    )


class DiffTriageTest(unittest.TestCase):
    def _make_synthetic_repo(self, root: Path) -> Path:
        _git(root, "init", "-q")
        _git(root, "config", "user.name", "Test")
        _git(root, "config", "user.email", "test@example.invalid")

        (root / "auth").mkdir()
        (root / "ui").mkdir()
        (root / "docs").mkdir()
        (root / "tests").mkdir()

        (root / "auth" / "permissions.py").write_text(
            "def can_transfer(role):\n    return role == 'admin'\n", encoding="utf-8"
        )
        (root / "ui" / "banner.py").write_text("TITLE = 'hello'\n", encoding="utf-8")
        (root / "docs" / "guide.md").write_text("# Guide\n", encoding="utf-8")
        (root / "tests" / "test_ui.py").write_text("assert True\n", encoding="utf-8")
        _git(root, "add", ".")
        _git(root, "commit", "-q", "-m", "initial")

        (root / "auth" / "permissions.py").write_text(
            "def can_transfer(role, token, nonce):\n"
            "    if not verify_signature(token, nonce):\n"
            "        return False\n"
            "    if role == 'read_only':\n"
            "        return bypass_check(token)\n"
            "    return True\n",
            encoding="utf-8",
        )
        (root / "ui" / "banner.py").write_text("TITLE = 'welcome'\n", encoding="utf-8")
        (root / "docs" / "guide.md").write_text("# Guide\nUpdated.\n", encoding="utf-8")
        (root / "tests" / "test_ui.py").write_text("assert 1 == 1\n", encoding="utf-8")
        _git(root, "add", ".")
        _git(root, "commit", "-q", "-m", "update permissions and docs")
        return root

    def test_ranks_security_file_first_and_skips_noise(self):
        with tempfile.TemporaryDirectory() as tmp:
            repo = self._make_synthetic_repo(Path(tmp))
            report = diff_triage.triage_repo(repo, "HEAD~1", "HEAD", top_n=5)
            self.assertEqual(report["total_changed_files"], 4)
            self.assertEqual(report["skipped_noise_files"], 2)
            self.assertFalse(report["diff_truncated"])
            cands = report["candidates"]
            self.assertEqual(len(cands), 2)
            self.assertEqual(cands[0]["path"], "auth/permissions.py")
            self.assertGreater(cands[0]["score"], cands[1]["score"])
            self.assertTrue(any(s.startswith("path:auth_perm") for s in cands[0]["signals"]))
            self.assertTrue(any(s.startswith("code:sig_nonce") for s in cands[0]["signals"]))

    def test_rejects_flag_and_range_injection_refs(self):
        with tempfile.TemporaryDirectory() as tmp:
            repo = self._make_synthetic_repo(Path(tmp))
            for bad in ("--upload-pack=evil", "-n", "", "HEAD;rm", "HEAD~2..HEAD"):
                with self.assertRaises(ValueError):
                    diff_triage.triage_repo(repo, bad, "HEAD")

    def test_redacts_json_api_key_bearer_pem_and_known_tokens(self):
        dashes = "-" * 5
        synthetic_pem = (
            f"{dashes}BEGIN RSA " + f"PRIVATE KEY{dashes}\n"
            "MIIBOgIBAAJBALeFakeSyntheticKeyBodyLine1234567890\n"
            f"{dashes}END RSA " + f"PRIVATE KEY{dashes}\n"
        )
        synthetic_gh = "ghp_" + "A" * 28
        raw = (
            '{"api_key": "SYNTH_JSON_KEY_999999"}\n'
            "Authorization: Bearer SYNTH_BEARER_TOKEN_888888\n"
            f"token = {synthetic_gh}\n"
            + synthetic_pem
        )
        redacted = diff_triage.redact_secrets(raw)
        self.assertNotIn("SYNTH_JSON_KEY_999999", redacted)
        self.assertNotIn("SYNTH_BEARER_TOKEN_888888", redacted)
        self.assertNotIn(synthetic_gh, redacted)
        self.assertNotIn("MIIBOgIBAAJBALeFakeSyntheticKeyBodyLine1234567890", redacted)
        self.assertIn("[REDACTED_PRIVATE_KEY]", redacted)

    def test_with_static_audit_preserves_high_on_noise_path_and_multi_repo(self):
        with tempfile.TemporaryDirectory() as tmp:
            r1 = Path(tmp) / "repo_a"
            r2 = Path(tmp) / "repo_b"
            r1.mkdir()
            r2.mkdir()
            self._make_synthetic_repo(r1)
            self._make_synthetic_repo(r2)
            # Put a high-severity finding inside tests/ (normally noise) to prove it is NOT dropped.
            (r2 / "tests" / "test_ui.py").write_text(
                "import pickle\ndef load_it(b):\n    return pickle.loads(b)\n",
                encoding="utf-8",
            )
            _git(r2, "add", ".")
            _git(r2, "commit", "-q", "-m", "add synthetic unsafe deserialization in tests")

            rep = diff_triage.triage_repos(
                [r1, r2], "HEAD~1", "HEAD", top_n=5, with_static_audit=True
            )
            self.assertEqual(rep["repos"], ["repo_a", "repo_b"])
            self.assertGreaterEqual(rep["static_audit_high_findings"], 1)
            b_items = [
                c for c in rep["candidates"]
                if c["repo"] == "repo_b" and c["path"] == "tests/test_ui.py"
            ]
            self.assertEqual(len(b_items), 1)
            self.assertTrue(any(f["severity"] == "high" for f in b_items[0]["static_findings"]))

    def test_skips_generated_files_and_downgrades_comment_only_changes(self):
        with tempfile.TemporaryDirectory() as tmp:
            repo = self._make_synthetic_repo(Path(tmp))
            (repo / "openapi").mkdir()
            (repo / "openapi" / "client.gen.go").write_text("package api\n", encoding="utf-8")
            (repo / "auth" / "oracle.sol").write_text("contract O {}\n", encoding="utf-8")
            _git(repo, "add", ".")
            _git(repo, "commit", "-q", "-m", "add generated and oracle")

            (repo / "openapi" / "client.gen.go").write_text(
                "package api\n// transferFrom withdraw hmac\nfunc A() {}\n", encoding="utf-8"
            )
            (repo / "auth" / "oracle.sol").write_text(
                "contract O {}\n// onlyOwner delegatecall\n", encoding="utf-8"
            )
            _git(repo, "add", ".")
            _git(repo, "commit", "-q", "-m", "generated and comment only")

            rep = diff_triage.triage_repo(repo, "HEAD~1", "HEAD", top_n=5)
            paths = [c["path"] for c in rep["candidates"]]
            self.assertNotIn("openapi/client.gen.go", paths)
            self.assertIn("auth/oracle.sol", paths)
            oracle = next(c for c in rep["candidates"] if c["path"] == "auth/oracle.sol")
            self.assertEqual(oracle["score"], 0)
            self.assertEqual(oracle["signals"], ["comment_only"])

    def test_diff_truncated_flag_set_when_exceeding_byte_cap(self):
        with tempfile.TemporaryDirectory() as tmp:
            repo = self._make_synthetic_repo(Path(tmp))
            rep = diff_triage.triage_repo(repo, "HEAD~1", "HEAD", max_diff_bytes=64)
            self.assertTrue(rep["diff_truncated"])


if __name__ == "__main__":
    unittest.main()
