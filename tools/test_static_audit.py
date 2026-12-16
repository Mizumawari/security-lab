"""Regression tests for tools/static_audit.py."""

from contextlib import ExitStack, redirect_stdout
from pathlib import Path
from unittest import mock
import io
import os
import stat
import tempfile
import unittest

from tools import static_audit as sa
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


# Synthetic marker only (split so this file itself never matches the pattern).
FAKE_KEY = "-----BEGIN " + "PRIVATE KEY-----\nSYNTHETIC-DEMO-ONLY\n"


class Spy:
    """Records every name the walker stats/opens and every inode it reads from."""

    def __init__(self, stack: ExitStack):
        self.lstat_names: list[str] = []
        self.open_names: list[str] = []
        self.read_inodes: set[int] = set()
        self.bytes_read = 0
        real_open, real_lstat, real_read = sa._open_at, sa._lstat_at, sa._read_chunk

        def _open(name, flags, dir_fd):
            self.open_names.append(name)
            return real_open(name, flags, dir_fd)

        def _lstat(name, dir_fd):
            self.lstat_names.append(name)
            return real_lstat(name, dir_fd)

        def _read(fd, n):
            self.read_inodes.add(os.fstat(fd).st_ino)
            data = real_read(fd, n)
            self.bytes_read += len(data)
            return data

        stack.enter_context(mock.patch.object(sa, "_open_at", _open))
        stack.enter_context(mock.patch.object(sa, "_lstat_at", _lstat))
        stack.enter_context(mock.patch.object(sa, "_read_chunk", _read))


def _rules(findings):
    return [(f.rule, f.path) for f in findings]


def _with_size(st: os.stat_result, size: int) -> os.stat_result:
    t = list(st[:10])
    t[stat.ST_SIZE] = size
    return os.stat_result(t)


def _with_mode(st: os.stat_result, mode: int) -> os.stat_result:
    t = list(st[:10])
    t[stat.ST_MODE] = mode
    return os.stat_result(t)


class TestAuditTreeBoundary(unittest.TestCase):
    def setUp(self):
        self._tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self._tmp.cleanup)
        root = Path(self._tmp.name)
        self.repo = root / "repo"
        self.outside = root / "outside"
        self.repo.mkdir()
        self.outside.mkdir()
        self.secret = self.outside / "fake_key.pem"
        self.secret.write_text(FAKE_KEY, encoding="utf-8")
        self.secret_ino = self.secret.stat().st_ino

    def _symlink(self, target, link):
        try:
            os.symlink(target, link)
        except (OSError, NotImplementedError):
            self.skipTest("symlinks unavailable")

    def assertSecretNotRead(self, result, spy):
        self.assertNotIn("secret.private_key_header", [f.rule for f in result.findings])
        self.assertNotIn(self.secret_ino, spy.read_inodes)

    # --- positive control: the spy really sees reads ---------------------------
    def test_positive_control_regular_file_is_read_and_detected(self):
        (self.repo / "key.pem").write_text(FAKE_KEY, encoding="utf-8")
        with ExitStack() as st:
            spy = Spy(st)
            result = sa.audit_tree(self.repo)
        self.assertEqual(_rules(result.findings), [("secret.private_key_header", "key.pem")])
        self.assertIn((self.repo / "key.pem").stat().st_ino, spy.read_inodes)
        self.assertEqual(result.gaps, [])

    def test_clean_repo_has_no_findings_and_full_coverage(self):
        (self.repo / "ok.py").write_text("x = 1 + 2\n", encoding="utf-8")
        self.assertEqual(audit_directory(self.repo), [])

    # --- symlinks: never opened, target never read ----------------------------
    def test_symlink_targets_are_never_opened_or_read(self):
        self._symlink(self.secret, self.repo / "innocent.txt")
        self._symlink(self.outside, self.repo / "linkdir")
        with ExitStack() as st:
            spy = Spy(st)
            result = sa.audit_tree(self.repo)
        self.assertSecretNotRead(result, spy)
        self.assertNotIn("innocent.txt", spy.open_names)
        self.assertNotIn("linkdir", spy.open_names)
        self.assertNotIn("fake_key.pem", spy.lstat_names)  # never listed via linkdir
        self.assertEqual(result.skipped_symlinks, ["innocent.txt", "linkdir"])
        self.assertEqual(result.findings, [])

    def test_o_nofollow_blocks_file_symlink_swapped_in_after_lstat(self):
        # lstat is made to lie (as if the entry was a regular file when classified);
        # only O_NOFOLLOW on the open itself keeps the target from being read.
        self._symlink(self.secret, self.repo / "innocent.txt")
        real_lstat, target_st = sa._lstat_at, os.stat(self.secret)
        with ExitStack() as st:
            spy = Spy(st)
            inner = sa._lstat_at
            st.enter_context(mock.patch.object(
                sa, "_lstat_at", lambda n, d: target_st if n == "innocent.txt" else inner(n, d)))
            result = sa.audit_tree(self.repo)
        self.assertSecretNotRead(result, spy)
        self.assertEqual(_rules(result.findings), [("audit.unreadable", "innocent.txt")])
        self.assertIn("ELOOP", result.findings[0].message)

    def test_o_nofollow_blocks_dir_symlink_swapped_in_after_lstat(self):
        self._symlink(self.outside, self.repo / "sub")
        outside_st = os.stat(self.outside)
        with ExitStack() as st:
            spy = Spy(st)
            inner = sa._lstat_at
            st.enter_context(mock.patch.object(
                sa, "_lstat_at", lambda n, d: outside_st if n == "sub" else inner(n, d)))
            result = sa.audit_tree(self.repo)
        self.assertSecretNotRead(result, spy)
        self.assertNotIn("fake_key.pem", spy.lstat_names)
        self.assertEqual(_rules(result.findings), [("audit.unreadable", "sub")])

    def test_file_replaced_between_lstat_and_open_is_not_read(self):
        (self.repo / "a.txt").write_text(FAKE_KEY, encoding="utf-8")
        with ExitStack() as st:
            spy = Spy(st)
            inner = sa._lstat_at

            def stale(n, d):
                real = inner(n, d)
                if n != "a.txt":
                    return real
                t = list(real[:10])
                t[stat.ST_INO] = real.st_ino + 1  # a different inode was classified
                return os.stat_result(t)

            st.enter_context(mock.patch.object(sa, "_lstat_at", stale))
            result = sa.audit_tree(self.repo)
        self.assertEqual(_rules(result.findings), [("audit.changed_during_scan", "a.txt")])
        self.assertEqual(spy.read_inodes, set())

    # --- pruning happens before traversal, not after --------------------------
    def test_skip_dirs_are_never_entered(self):
        for d in ("node_modules", ".git", ".venv"):
            (self.repo / d).mkdir()
            (self.repo / d / "planted.py").write_text("eval('1')\n" + FAKE_KEY, encoding="utf-8")
        (self.repo / "app.py").write_text("x = 1\n", encoding="utf-8")
        with ExitStack() as st:
            spy = Spy(st)
            result = sa.audit_tree(self.repo)
        self.assertEqual(result.findings, [])
        touched = set(spy.lstat_names) | set(spy.open_names)
        self.assertEqual(touched & {"node_modules", ".git", ".venv", "planted.py"}, set())
        self.assertEqual(spy.open_names, ["app.py"])

    # --- special files and hard links: reported as unaudited -------------------
    def test_fifo_is_reported_unaudited_and_never_opened(self):
        if not hasattr(os, "mkfifo"):
            self.skipTest("mkfifo unavailable")
        os.mkfifo(self.repo / "pipe")
        with ExitStack() as st:
            spy = Spy(st)
            result = sa.audit_tree(self.repo)
        self.assertEqual(_rules(result.gaps), [("audit.special_file", "pipe")])
        self.assertNotIn("pipe", spy.open_names)

    def test_regular_file_check_after_open_catches_non_regular(self):
        # lstat claims "regular file" for what is really a FIFO (same inode), so only
        # the fstat S_ISREG check on the opened fd can notice.
        if not hasattr(os, "mkfifo"):
            self.skipTest("mkfifo unavailable")
        os.mkfifo(self.repo / "pipe")
        with ExitStack() as st:
            inner = sa._lstat_at

            def lying(n, d):
                real = inner(n, d)
                return _with_mode(real, stat.S_IFREG | 0o644) if n == "pipe" else real

            st.enter_context(mock.patch.object(sa, "_lstat_at", lying))
            result = sa.audit_tree(self.repo)
        self.assertEqual(_rules(result.findings), [("audit.special_file", "pipe")])
        self.assertIn("when opened", result.findings[0].message)

    def test_hardlinked_file_is_reported_unaudited_and_not_read(self):
        try:
            os.link(self.secret, self.repo / "notes.txt")
        except OSError:
            self.skipTest("hard links unavailable")
        with ExitStack() as st:
            spy = Spy(st)
            result = sa.audit_tree(self.repo)
        self.assertSecretNotRead(result, spy)
        self.assertEqual(_rules(result.findings), [("audit.hardlink", "notes.txt")])

    # --- size cap, bounded read, fstat/read mismatch ---------------------------
    def test_oversize_is_reported_not_scanned(self):
        big = self.repo / "big.py"
        big.write_text("# " + ("x" * 2048) + "\neval('1+1')\n# " + FAKE_KEY.replace("\n", "\n# "), encoding="utf-8")
        self.assertEqual(_rules(audit_directory(self.repo, max_file_bytes=512)),
                         [("audit.file_too_large", "big.py")])
        self.assertEqual(sorted(f.rule for f in audit_directory(self.repo)),
                         ["py.dynamic_exec", "secret.private_key_header"])

    def test_read_is_bounded_even_if_fstat_size_is_stale(self):
        cap = 1024
        (self.repo / "grow.txt").write_bytes(b"A" * (cap * 16) + FAKE_KEY.encode())
        with ExitStack() as st:
            spy = Spy(st)
            real_fstat = sa._fstat
            st.enter_context(mock.patch.object(
                sa, "_fstat",
                lambda fd: (lambda s: _with_size(s, 10) if stat.S_ISREG(s.st_mode) else s)(real_fstat(fd))))
            result = sa.audit_tree(self.repo, max_file_bytes=cap)
        self.assertEqual(_rules(result.findings), [("audit.file_too_large", "grow.txt")])
        self.assertLessEqual(spy.bytes_read, cap + 1)

    def test_size_mismatch_between_fstat_and_read_is_reported(self):
        (self.repo / "a.txt").write_bytes(b"B" * 100)
        for claimed in (50, 200):
            with self.subTest(claimed=claimed), ExitStack() as st:
                real_fstat = sa._fstat
                st.enter_context(mock.patch.object(
                    sa, "_fstat",
                    lambda fd, c=claimed: (lambda s: _with_size(s, c) if stat.S_ISREG(s.st_mode) else s)(real_fstat(fd))))
                result = sa.audit_tree(self.repo)
                self.assertEqual(_rules(result.findings), [("audit.size_mismatch", "a.txt")])

    # --- other coverage rules -------------------------------------------------
    def test_unparsable_python_is_a_gap(self):
        (self.repo / "broken.py").write_text("def (:\n eval('1')\n", encoding="utf-8")
        self.assertEqual(_rules(audit_directory(self.repo)), [("audit.not_parsed", "broken.py")])

    def test_secret_in_non_utf8_file_is_still_detected(self):
        (self.repo / "blob.bin").write_bytes(b"\xff\xfe\x00" + FAKE_KEY.encode())
        self.assertEqual(_rules(audit_directory(self.repo)), [("secret.private_key_header", "blob.bin")])

    def test_missing_os_support_reads_nothing_and_reports_gap(self):
        (self.repo / "key.pem").write_text(FAKE_KEY, encoding="utf-8")
        with ExitStack() as st:
            spy = Spy(st)
            st.enter_context(mock.patch.object(sa, "_boundary_supported", lambda: False))
            result = sa.audit_tree(self.repo)
        self.assertEqual(_rules(result.findings), [("audit.boundary_unsupported", ".")])
        self.assertEqual((spy.open_names, spy.read_inodes), ([], set()))


class TestCliExitCodes(unittest.TestCase):
    def _run(self, *argv):
        buf = io.StringIO()
        with redirect_stdout(buf):
            code = sa.main(list(argv))
        return code, buf.getvalue()

    def test_oversize_secret_passes_severity_gate_but_fails_strict(self):
        with tempfile.TemporaryDirectory() as repo:
            # A synthetic key padded past the default cap: the severity gate cannot see it.
            (Path(repo) / "padded.txt").write_bytes(b"x" * (sa.MAX_FILE_BYTES + 1) + FAKE_KEY.encode())
            self.assertEqual(self._run(repo, "--fail-on", "high")[0], 0)
            code, out = self._run(repo, "--fail-on", "high", "--strict")
            self.assertEqual(code, sa.EXIT_UNAUDITED)
            self.assertNotEqual(code, 0)
            self.assertIn("NOT audited", out)
            self.assertEqual(self._run(repo, "--strict")[0], sa.EXIT_UNAUDITED)

    def test_strict_passes_on_fully_audited_clean_repo(self):
        with tempfile.TemporaryDirectory() as repo:
            (Path(repo) / "ok.py").write_text("x = 1\n", encoding="utf-8")
            self.assertEqual(self._run(repo, "--fail-on", "high", "--strict")[0], 0)

    def test_severity_gate_takes_precedence_over_strict(self):
        with tempfile.TemporaryDirectory() as repo:
            (Path(repo) / "key.pem").write_text(FAKE_KEY, encoding="utf-8")
            if hasattr(os, "mkfifo"):
                os.mkfifo(Path(repo) / "pipe")
            self.assertEqual(self._run(repo, "--fail-on", "high", "--strict")[0], sa.EXIT_FINDINGS)

    def test_json_reports_coverage(self):
        import json
        with tempfile.TemporaryDirectory() as repo:
            (Path(repo) / "big.txt").write_bytes(b"x" * (sa.MAX_FILE_BYTES + 1))
            code, out = self._run(repo, "--json", "--strict")
            data = json.loads(out)
            self.assertEqual(code, sa.EXIT_UNAUDITED)
            self.assertEqual((data["unaudited_count"], data["coverage_complete"]), (1, False))


if __name__ == "__main__":
    unittest.main()
