"""Regression tests for tools/static_audit.py."""

from pathlib import Path
import tempfile
import unittest

from tools.static_audit import (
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

    def test_audit_directory_skips_symlinks_pointing_outside(self):
        import os
        with tempfile.TemporaryDirectory() as outer, tempfile.TemporaryDirectory() as repo:
            outside = Path(outer) / "fake_key.pem"
            outside.write_text("-----BEGIN " + "PRIVATE KEY-----\nDEMO\n", encoding="utf-8")
            link = Path(repo) / "innocent.txt"
            try:
                os.symlink(outside, link)
            except (OSError, NotImplementedError):
                self.skipTest("symlinks unavailable in this environment")
            self.assertEqual(audit_directory(repo), [])

    def test_audit_directory_skips_files_over_size_cap(self):
        with tempfile.TemporaryDirectory() as repo:
            big = Path(repo) / "big.py"
            big.write_text("# " + ("x" * 2048) + "\neval('1+1')\n", encoding="utf-8")
            # Under small cap, file is skipped; under default cap, eval() is detected.
            self.assertEqual(audit_directory(repo, max_file_bytes=512), [])
            self.assertEqual([f.rule for f in audit_directory(repo)], ["py.dynamic_exec"])


if __name__ == "__main__":
    unittest.main()
