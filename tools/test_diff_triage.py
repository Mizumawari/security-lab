import json
import subprocess
import sys
import tempfile
import time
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

    def test_redacts_secret_key_stripe_pgp_url_creds_bearer_and_pem(self):
        dashes = "-" * 5
        synthetic_pem = (
            f"{dashes}BEGIN RSA " + f"PRIVATE KEY{dashes}\n"
            "MIIBOgIBAAJBALeFakeSyntheticKeyBodyLine1234567890\n"
            f"{dashes}END RSA " + f"PRIVATE KEY{dashes}\n"
        )
        synthetic_pgp = (
            f"{dashes}BEGIN PGP " + f"PRIVATE KEY BLOCK{dashes}\n"
            "lQOYBGFakeSyntheticPgpBodyLine9876543210\n"
            f"{dashes}END PGP " + f"PRIVATE KEY BLOCK{dashes}\n"
        )
        synthetic_gh = "ghp_" + "A" * 28
        synthetic_sk = "sk_" + "live_" + "FakeStripeKey999999"
        raw = (
            '{"api_key": "SYNTH_JSON_KEY_999999"}\n'
            'SECRET_KEY = "SYNTH_SECRET_KEY_777777"\n'
            'password = "my spaced synthetic pass 42"\n'
            "db_password: 'another spaced fake secret'\n"
            "Authorization: Bearer SYNTH_BEARER_TOKEN_888888\n"
            "dsn = https://alice:SuperFakePass123@db.example.invalid/app\n"
            f"token = {synthetic_gh}\n"
            f"stripe = {synthetic_sk}\n"
            + synthetic_pem
            + synthetic_pgp
        )
        redacted = diff_triage.redact_secrets(raw)
        for leak in (
            "SYNTH_JSON_KEY_999999",
            "SYNTH_SECRET_KEY_777777",
            "my spaced synthetic pass 42",
            "spaced",
            "another spaced fake secret",
            "SYNTH_BEARER_TOKEN_888888",
            "SuperFakePass123",
            synthetic_gh,
            synthetic_sk,
            "MIIBOgIBAAJBALeFakeSyntheticKeyBodyLine1234567890",
            "lQOYBGFakeSyntheticPgpBodyLine9876543210",
        ):
            self.assertNotIn(leak, redacted)
        self.assertEqual(redacted.count("[REDACTED_PRIVATE_KEY]"), 2)

    def test_redaction_linear_time_on_50k_minified_line(self):
        long_line = "const x = '" + ("a" * 50000) + "';"
        started = time.monotonic()
        out = diff_triage.redact_secrets(long_line)
        elapsed = time.monotonic() - started
        self.assertEqual(len(out), len(long_line))
        self.assertLess(elapsed, 1.0, f"redaction took {elapsed:.2f}s on 50k line")

    def test_deleted_security_file_is_preserved_in_diff(self):
        with tempfile.TemporaryDirectory() as tmp:
            repo = self._make_synthetic_repo(Path(tmp))
            (repo / "auth" / "permissions.py").unlink()
            _git(repo, "add", "-A")
            _git(repo, "commit", "-q", "-m", "delete auth middleware")

            rep = diff_triage.triage_repo(repo, "HEAD~1", "HEAD", top_n=5)
            paths = [c["path"] for c in rep["candidates"]]
            self.assertIn("auth/permissions.py", paths)
            item = next(c for c in rep["candidates"] if c["path"] == "auth/permissions.py")
            self.assertTrue(item["deleted_file"])
            self.assertIn("deleted_file", item["signals"])

    def test_cli_runs_with_static_audit_from_external_cwd(self):
        script = Path(diff_triage.__file__).resolve()
        with tempfile.TemporaryDirectory() as tmp_repo, tempfile.TemporaryDirectory() as other_cwd:
            repo = self._make_synthetic_repo(Path(tmp_repo))
            (repo / "tests" / "test_ui.py").write_text(
                "import pickle\ndef load_it(b):\n    return pickle.loads(b)\n",
                encoding="utf-8",
            )
            _git(repo, "add", ".")
            _git(repo, "commit", "-q", "-m", "add synthetic unsafe deserialization in tests")

            proc = subprocess.run(
                [sys.executable, "-B", str(script), str(repo), "--base", "HEAD~1", "--with-static-audit", "--json"],
                cwd=other_cwd,
                capture_output=True,
                text=True,
                timeout=20,
                check=False,
            )
            self.assertEqual(proc.returncode, 0, proc.stderr)
            out = json.loads(proc.stdout)
            self.assertGreaterEqual(out["static_audit_high_findings"], 1)
            self.assertIn("static_audit_gaps_total", out)
            self.assertIn("static_audit_gaps_truncated", out)
            test_items = [c for c in out["candidates"] if c["path"] == "tests/test_ui.py"]
            self.assertEqual(len(test_items), 1)
            self.assertTrue(any(f["severity"] == "high" for f in test_items[0]["static_findings"]))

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

    def test_binary_and_mode_change_files_preserved_and_scope_reported(self):
        with tempfile.TemporaryDirectory() as tmp:
            repo = self._make_synthetic_repo(Path(tmp))
            (repo / "auth" / "blob.bin").write_bytes(b"\x00\x01\x02\x03\xff\xfe")
            _git(repo, "add", ".")
            _git(repo, "commit", "-q", "-m", "add binary")

            # Modify binary + mode-only change on ui/banner.py
            (repo / "auth" / "blob.bin").write_bytes(b"\x00\x01\x02\x04\xaa\xbb")
            _git(repo, "update-index", "--chmod=+x", "ui/banner.py")
            _git(repo, "add", "auth/blob.bin")
            _git(repo, "commit", "-q", "-m", "binary and mode change")

            rep = diff_triage.triage_repo(
                repo, "HEAD~1", "HEAD", top_n=10, with_static_audit=True
            )
            self.assertEqual(rep["total_changed_files"], 2)
            self.assertIn(rep["static_audit_scope"], ("full_repo", "changed_files_only"))
            by_path = {c["path"]: c for c in rep["candidates"]}
            self.assertIn("auth/blob.bin", by_path)
            self.assertTrue(by_path["auth/blob.bin"]["binary"])
            self.assertIn("ui/banner.py", by_path)
            self.assertTrue(by_path["ui/banner.py"]["mode_change"])

    def test_added_code_outranks_deletion_heavy_cleanup(self):
        added_item = diff_triage.score_file(
            "crypto/signer.py",
            [
                "def sign_v2(msg, nonce):",
                "    return verify_signature(msg, nonce)",
            ],
            [],
            [],
        )
        deleted_item = diff_triage.score_file(
            "crypto/legacy_signer.py",
            ["# cleaned up"],
            [
                "def old_sign(msg, nonce):",
                "    hmac_check(nonce)",
                "    verify_signature(msg, nonce)",
                "    deadline_check(nonce)",
                "    chainId_check(nonce)",
                "    return True",
            ],
            [],
        )
        self.assertGreater(added_item["score"], deleted_item["score"])
        self.assertTrue(any(s.startswith("code:sig_nonce(+") for s in added_item["signals"]))
        self.assertTrue(any(s.startswith("del:sig_nonce(-") for s in deleted_item["signals"]))
        self.assertIn("deletion_heavy", deleted_item["signals"])

    def test_skips_e2e_maestro_and_test_app_noise_paths(self):
        with tempfile.TemporaryDirectory() as tmp:
            repo = self._make_synthetic_repo(Path(tmp))
            for rel in (
                "apps/mobile/maestro/e2e/transfer.yaml",
                "apps/test-app/src/signing.ts",
                "packages/core/__mocks__/wallet.ts",
                "pkg/testdata/withdraw.json",
            ):
                p = repo / rel
                p.parent.mkdir(parents=True, exist_ok=True)
                p.write_text("transferFrom withdraw nonce\n", encoding="utf-8")
            _git(repo, "add", ".")
            _git(repo, "commit", "-q", "-m", "feat: add e2e and mock files")

            rep = diff_triage.triage_repo(repo, "HEAD~1", "HEAD", top_n=10)
            self.assertEqual(rep["total_changed_files"], 4)
            self.assertEqual(rep["skipped_noise_files"], 4)
            self.assertEqual(rep["candidates"], [])
            self.assertEqual(rep["commit_intent"]["label"], "feature_active")

    def test_commit_intent_detects_hardening_heavy_range(self):
        with tempfile.TemporaryDirectory() as tmp:
            repo = self._make_synthetic_repo(Path(tmp))
            for i, msg in enumerate(
                (
                    "fix: reject non-canonical encoding",
                    "chore: harden protocol validation",
                    "fix: bound zk response range",
                )
            ):
                (repo / "ui" / "banner.py").write_text(f"TITLE = 'v{i}'\n", encoding="utf-8")
                _git(repo, "add", ".")
                _git(repo, "commit", "-q", "-m", msg)

            rep = diff_triage.triage_repo(repo, "HEAD~3", "HEAD", top_n=5)
            self.assertEqual(rep["commit_intent"]["label"], "hardening_heavy")
            self.assertEqual(rep["commit_intent"]["fix_harden"], 3)
            self.assertEqual(rep["commit_intent"]["feat"], 0)
            md = diff_triage.format_markdown(rep)
            self.assertIn("hardening_heavy", md)


if __name__ == "__main__":
    unittest.main()
