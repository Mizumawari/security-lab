"""Regression tests for tools/static_audit.py."""

from pathlib import Path
import os
import tempfile
import unittest

from tools.static_audit import (
    MAX_FILE_BYTES,
    audit_directory,
    audit_python_source,
    audit_secrets_source,
    audit_systemd_source,
    audit_workflow_source,
)


class TestStaticAudit(unittest.TestCase):
    def test_python_ast_detects_unsafe_calls_and_ignores_comments(self):
        code = (
            "# eval('not code') subprocess.run('x', shell=True)\n"
            "import subprocess, yaml\n"
            "subprocess.run(['ls'], shell=False)\n"
            "yaml.load('a: 1', Loader=yaml.SafeLoader)\n"
            "subprocess.run('ls', shell=True)\n"
            "eval('1+1')\n"
            "yaml.load('a: 1')\n"
        )
        rules = [f.rule for f in audit_python_source("demo.py", code)]
        self.assertEqual(rules, ["py.subprocess_shell_true", "py.dynamic_exec", "py.unsafe_yaml_load"])

    def test_workflow_checks_pinning_and_permissions(self):
        bad = (
            "on: [pull_request_target]\n"
            "jobs:\n"
            "  t:\n"
            "    steps:\n"
            "      - uses: actions/checkout@v4\n"
        )
        rules = {f.rule for f in audit_workflow_source(".github/workflows/t.yml", bad)}
        self.assertEqual(rules, {"ci.pull_request_target", "ci.unpinned_action", "ci.missing_permissions"})

        good = (
            "permissions:\n"
            "  contents: read\n"
            "jobs:\n"
            "  t:\n"
            "    steps:\n"
            "      - uses: actions/checkout@d23441a48e516b6c34aea4fa41551a30e30af803 # v6\n"
        )
        self.assertEqual(audit_workflow_source(".github/workflows/t.yml", good), [])

    def test_systemd_checks(self):
        weak = "[Service]\nExecStart=/usr/bin/python3 app.py\n"
        rules = {f.rule for f in audit_systemd_source("demo.service", weak)}
        self.assertEqual(rules, {"systemd.missing_no_new_privileges", "systemd.weak_or_missing_umask"})

        strong = "[Service]\nNoNewPrivileges=true\nUMask=0077\nExecStart=/usr/bin/python3 app.py\n"
        self.assertEqual(audit_systemd_source("demo.service", strong), [])

    def test_secret_detection_redacts_value(self):
        fake = "tok = 'ghp_" + "A" * 24 + "'\n"
        findings = audit_secrets_source("sample.txt", fake)
        self.assertEqual(len(findings), 1)
        self.assertEqual(findings[0].rule, "secret.github_token")
        self.assertNotIn("ghp_", findings[0].message)

    def test_audit_directory_clean_on_temp_safe_repo(self):
        with tempfile.TemporaryDirectory() as d:
            p = Path(d)
            (p / "ok.py").write_text("x = 1 + 2\n", encoding="utf-8")
            self.assertEqual(audit_directory(p), [])

    # --- Boundary regressions (symlink escape / size cap). Synthetic data only. ---

    @staticmethod
    def _fake_key_text() -> str:
        # Synthetic key-header-like string, assembled so this file itself is not flagged.
        return "-----BEGIN " + "PRIVATE KEY-----\nSYNTHETIC-DEMO-NOT-A-KEY\n"

    def _symlink_or_skip(self, target: Path, link: Path, *, is_dir: bool = False) -> None:
        try:
            os.symlink(target, link, target_is_directory=is_dir)
        except (OSError, NotImplementedError):
            self.skipTest("symlinks unavailable in this environment")

    def test_audit_directory_skips_file_symlink_pointing_outside(self):
        with tempfile.TemporaryDirectory() as outer, tempfile.TemporaryDirectory() as repo:
            outside = Path(outer) / "fake_key.pem"
            outside.write_text(self._fake_key_text(), encoding="utf-8")
            self._symlink_or_skip(outside, Path(repo) / "innocent.txt")
            self.assertEqual(audit_directory(repo), [])

    def test_audit_directory_does_not_descend_into_directory_symlink(self):
        with tempfile.TemporaryDirectory() as outer, tempfile.TemporaryDirectory() as repo:
            (Path(outer) / "secrets").mkdir()
            (Path(outer) / "secrets" / "k.pem").write_text(self._fake_key_text(), encoding="utf-8")
            (Path(outer) / "secrets" / "x.py").write_text("eval('1')\n", encoding="utf-8")
            self._symlink_or_skip(Path(outer) / "secrets", Path(repo) / "vendor", is_dir=True)
            self.assertEqual(audit_directory(repo), [])

    def test_audit_directory_skips_symlink_even_when_target_is_inside(self):
        # Real file is reported once under its own path; the alias is not read again.
        with tempfile.TemporaryDirectory() as repo:
            real = Path(repo) / "real.txt"
            real.write_text(self._fake_key_text(), encoding="utf-8")
            self._symlink_or_skip(real, Path(repo) / "alias.txt")
            findings = audit_directory(repo)
            self.assertEqual([(f.rule, f.path) for f in findings],
                             [("secret.private_key_header", "real.txt")])

    def test_audit_directory_symlinked_root_is_resolved_and_scanned(self):
        # Passing a symlink as the root itself is allowed (resolved once to the base).
        with tempfile.TemporaryDirectory() as outer:
            repo = Path(outer) / "repo"
            repo.mkdir()
            (repo / "a.py").write_text("eval('1')\n", encoding="utf-8")
            root_link = Path(outer) / "root_link"
            self._symlink_or_skip(repo, root_link, is_dir=True)
            self.assertEqual([f.rule for f in audit_directory(root_link)], ["py.dynamic_exec"])

    def test_audit_directory_reports_files_over_size_cap_instead_of_reading(self):
        with tempfile.TemporaryDirectory() as repo:
            big = Path(repo) / "big.py"
            # Secret-like content placed after padding: must NOT be read under a small cap.
            big.write_text("# " + ("x" * 2048) + "\neval('1+1')\n# " + self._fake_key_text(), encoding="utf-8")
            small = audit_directory(repo, max_file_bytes=512)
            self.assertEqual([(f.rule, f.severity, f.path) for f in small],
                             [("audit.file_too_large", "low", "big.py")])
            # Under the default cap the file is read normally.
            self.assertEqual(sorted(f.rule for f in audit_directory(repo)),
                             ["py.dynamic_exec", "secret.private_key_header"])

    def test_size_cap_boundary_is_inclusive(self):
        with tempfile.TemporaryDirectory() as repo:
            f = Path(repo) / "edge.py"
            f.write_bytes(b"eval('1')\n")  # 10 bytes
            self.assertEqual([x.rule for x in audit_directory(repo, max_file_bytes=10)], ["py.dynamic_exec"])
            self.assertEqual([x.rule for x in audit_directory(repo, max_file_bytes=9)], ["audit.file_too_large"])

    def test_default_size_cap_is_2_mib(self):
        self.assertEqual(MAX_FILE_BYTES, 2 * 1024 * 1024)

    def test_skip_dirs_are_pruned(self):
        with tempfile.TemporaryDirectory() as repo:
            nm = Path(repo) / "node_modules" / "pkg"
            nm.mkdir(parents=True)
            (nm / "x.py").write_text("eval('1')\n", encoding="utf-8")
            self.assertEqual(audit_directory(repo), [])

if __name__ == "__main__":
    unittest.main()
