"""Regression tests for tools/static_audit.py."""

from contextlib import ExitStack, redirect_stdout
from pathlib import Path
from unittest import mock
import builtins
import errno
import io
import mmap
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


class UnobservedRead(AssertionError):
    pass


class Spy:
    """Observes the walker at the OS-call level, not through static_audit's wrappers.

    Reads are counted by replacing os.read / os.pread / os.readv / os.preadv
    themselves (process-wide, for the duration of the audit), so code that
    bypasses any helper in static_audit is still counted. Every other way to
    read file contents from Python (builtins.open, io.open, io.FileIO,
    os.fdopen, mmap.mmap) raises UnobservedRead, so a read can never go uncounted: it is
    either counted or it fails the test. Listings are recorded by the inode
    of the directory fd, and stat/open calls by (name, inode of dir_fd).
    """

    def __init__(self, stack: ExitStack):
        self.lstat_names: list[str] = []
        self.open_names: list[str] = []
        self.lstat_calls: list[tuple[str, int]] = []   # (name, inode of dir_fd)
        self.open_calls: list[tuple[str, int]] = []
        self.listed_inodes: list[int] = []
        self.read_inodes: set[int] = set()
        self.bytes_read = 0
        real_open, real_lstat, real_list = sa._open_at, sa._lstat_at, sa._list_dir
        fstat = os.fstat

        def _open(name, flags, dir_fd):
            self.open_names.append(name)
            self.open_calls.append((name, fstat(dir_fd).st_ino))
            return real_open(name, flags, dir_fd)

        def _lstat(name, dir_fd):
            self.lstat_names.append(name)
            self.lstat_calls.append((name, fstat(dir_fd).st_ino))
            return real_lstat(name, dir_fd)

        def _list(dir_fd):
            self.listed_inodes.append(fstat(dir_fd).st_ino)
            return real_list(dir_fd)

        def counting(real):
            def wrapper(fd, *args, **kwargs):
                self.read_inodes.add(fstat(fd).st_ino)
                result = real(fd, *args, **kwargs)
                self.bytes_read += result if isinstance(result, int) else len(result)
                return result
            return wrapper

        def forbidden(what):
            def wrapper(*args, **kwargs):
                raise UnobservedRead(f"{what} used during audit: read path not observed by Spy")
            return wrapper

        stack.enter_context(mock.patch.object(sa, "_open_at", _open))
        stack.enter_context(mock.patch.object(sa, "_lstat_at", _lstat))
        stack.enter_context(mock.patch.object(sa, "_list_dir", _list))
        for fn in ("read", "pread", "readv", "preadv"):
            if hasattr(os, fn):
                stack.enter_context(mock.patch.object(os, fn, counting(getattr(os, fn))))
        stack.enter_context(mock.patch.object(builtins, "open", forbidden("builtins.open")))
        stack.enter_context(mock.patch.object(io, "open", forbidden("io.open")))
        stack.enter_context(mock.patch.object(io, "FileIO", forbidden("io.FileIO")))
        stack.enter_context(mock.patch.object(os, "fdopen", forbidden("os.fdopen")))
        stack.enter_context(mock.patch.object(mmap, "mmap", forbidden("mmap.mmap")))


_REAL_OS_OPEN, _REAL_OS_READ, _REAL_OS_CLOSE = os.open, os.read, os.close


def _proc_rchar():
    """Bytes this process has read via read(2)-family syscalls (Linux), or None.

    Uses the unpatched os functions captured at import, so it works while a Spy
    is active and its own read is not attributed to the audit.
    """
    try:
        fd = _REAL_OS_OPEN("/proc/self/io", os.O_RDONLY)
    except OSError:
        return None
    try:
        text = _REAL_OS_READ(fd, 4096).decode("ascii", "replace")
    finally:
        _REAL_OS_CLOSE(fd)
    for line in text.splitlines():
        if line.startswith("rchar:"):
            return int(line.split()[1])
    return None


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
        self.assertEqual(spy.bytes_read, len(FAKE_KEY.encode()))
        self.assertEqual(result.gaps, [])

    def test_spy_rejects_reads_it_cannot_count(self):
        # Self-test of the observation method: reading through a path other than
        # the os.read family must fail loudly instead of being counted as zero.
        (self.repo / "key.pem").write_text(FAKE_KEY, encoding="utf-8")
        with ExitStack() as st:
            Spy(st)
            with self.assertRaises(UnobservedRead):
                (self.repo / "key.pem").read_bytes()
            with self.assertRaises(UnobservedRead):
                open(self.repo / "key.pem", "rb")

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
        with ExitStack() as st:
            spy = Spy(st)
            result = sa.audit_tree(self.repo, max_file_bytes=512)
        self.assertEqual(_rules(result.findings), [("audit.file_too_large", "big.py")])
        self.assertEqual(spy.read_inodes, set())  # over the cap by fstat: not read at all
        self.assertEqual(sorted(f.rule for f in audit_directory(self.repo)),
                         ["py.dynamic_exec", "secret.private_key_header"])

    def test_read_is_bounded_even_if_fstat_size_is_stale(self):
        cap = 1024
        size = 1024 * 1024
        (self.repo / "grow.txt").write_bytes(b"A" * size + FAKE_KEY.encode())
        ino = (self.repo / "grow.txt").stat().st_ino
        with ExitStack() as st:
            spy = Spy(st)
            real_fstat = sa._fstat
            st.enter_context(mock.patch.object(
                sa, "_fstat",
                lambda fd: (lambda s: _with_size(s, 10) if stat.S_ISREG(s.st_mode) else s)(real_fstat(fd))))
            before = _proc_rchar()
            result = sa.audit_tree(self.repo, max_file_bytes=cap)
            after = _proc_rchar()
        self.assertEqual(_rules(result.findings), [("audit.file_too_large", "grow.txt")])
        # Lower bound: the file really was read (a zero count cannot pass).
        self.assertEqual(spy.read_inodes, {ino})
        self.assertEqual(spy.bytes_read, cap + 1)
        # Independent kernel-side counter (Linux): no hidden read path either.
        if before is not None and after is not None:
            self.assertGreaterEqual(after - before, cap + 1)
            self.assertLess(after - before, size // 4)

    def test_kernel_read_counter_sees_an_unbounded_read(self):
        # Positive control for the kernel counter used above.
        before = _proc_rchar()
        if before is None:
            self.skipTest("/proc/self/io unavailable")
        size = 1024 * 1024
        (self.repo / "big.bin").write_bytes(b"A" * size)
        fd = os.open(self.repo / "big.bin", os.O_RDONLY)
        try:
            while os.read(fd, 65536):
                pass
        finally:
            os.close(fd)
        self.assertGreaterEqual(_proc_rchar() - before, size)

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

    # --- dir_fd traversal: each step is relative to the right parent ---------
    def _nested_tree(self):
        """repo/d1/d2/d3/key.pem with unique names per level, plus a file per level."""
        d3 = self.repo / "d1" / "d2" / "d3"
        d3.mkdir(parents=True)
        (self.repo / "top.txt").write_text("x\n", encoding="utf-8")
        (self.repo / "d1" / "f1.txt").write_text("x\n", encoding="utf-8")
        (self.repo / "d1" / "d2" / "f2.txt").write_text("x\n", encoding="utf-8")
        (d3 / "key.pem").write_text(FAKE_KEY, encoding="utf-8")
        ino = lambda p: p.stat().st_ino  # noqa: E731
        # name -> inode of the directory that really contains it
        return {
            "d1": ino(self.repo), "top.txt": ino(self.repo),
            "d2": ino(self.repo / "d1"), "f1.txt": ino(self.repo / "d1"),
            "d3": ino(self.repo / "d1" / "d2"), "f2.txt": ino(self.repo / "d1" / "d2"),
            "key.pem": ino(d3),
        }, [ino(self.repo / "d1"), ino(self.repo / "d1" / "d2"), ino(d3)]

    def test_multilevel_traversal_positive_control(self):
        # Positive control: a secret 3 directories deep is found, with its full path,
        # and nothing is reported as unaudited.
        parent_of, _ = self._nested_tree()
        with ExitStack() as st:
            spy = Spy(st)
            result = sa.audit_tree(self.repo)
        self.assertEqual(_rules(result.findings), [("secret.private_key_header", "d1/d2/d3/key.pem")])
        self.assertEqual(result.gaps, [])
        self.assertIn((self.repo / "d1/d2/d3/key.pem").stat().st_ino, spy.read_inodes)
        self.assertEqual(sorted(n for n, _ in spy.lstat_calls), sorted(parent_of))

    def test_every_lstat_and_open_uses_the_real_parent_dir_fd(self):
        # Fails if any step passes the wrong parent fd (e.g. the root fd or the
        # grandparent) or a multi-component path instead of one name.
        parent_of, _ = self._nested_tree()
        with ExitStack() as st:
            spy = Spy(st)
            sa.audit_tree(self.repo)
        for name, dir_ino in spy.lstat_calls + spy.open_calls:
            with self.subTest(name=name):
                self.assertNotIn("/", name)
                self.assertNotEqual(name, "..")
                self.assertEqual(dir_ino, parent_of[name])
        self.assertEqual(sorted(n for n, _ in spy.open_calls), sorted(parent_of))

    def test_every_subdirectory_is_listed_exactly_once(self):
        # Fails if recursion is removed (subdirectories never listed) or if the
        # walker recurses with the parent fd (the same directory listed again).
        _, dir_inodes = self._nested_tree()
        with ExitStack() as st:
            spy = Spy(st)
            result = sa.audit_tree(self.repo)
        self.assertEqual(spy.listed_inodes, [self.repo.stat().st_ino] + dir_inodes)
        self.assertEqual(result.gaps, [])

    # --- directory identity (lstat vs fstat) --------------------------------
    def _lie_about(self, stack, name, **fields):
        inner = sa._lstat_at

        def lying(n, d):
            real = inner(n, d)
            if n != name:
                return real
            t = list(real[:10])
            for k, v in fields.items():
                t[getattr(stat, "ST_" + k.upper())] = v(real)
            return os.stat_result(t)

        stack.enter_context(mock.patch.object(sa, "_lstat_at", lying))

    def test_directory_inode_mismatch_is_unaudited_and_not_traversed(self):
        sub = self.repo / "sub"
        sub.mkdir()
        (sub / "key.pem").write_text(FAKE_KEY, encoding="utf-8")
        (self.repo / "sibling.pem").write_text(FAKE_KEY, encoding="utf-8")
        with ExitStack() as st:
            spy = Spy(st)
            self._lie_about(st, "sub", ino=lambda r: r.st_ino + 1)
            result = sa.audit_tree(self.repo)
        self.assertEqual(_rules(result.findings), [
            ("secret.private_key_header", "sibling.pem"),
            ("audit.changed_during_scan", "sub"),
        ])
        self.assertNotIn(sub.stat().st_ino, spy.listed_inodes)
        self.assertNotIn("key.pem", spy.lstat_names)
        self.assertNotIn((sub / "key.pem").stat().st_ino, spy.read_inodes)

    def test_directory_fstat_failure_is_reported_and_siblings_still_audited(self):
        sub = self.repo / "sub"
        sub.mkdir()
        (sub / "key.pem").write_text(FAKE_KEY, encoding="utf-8")
        (self.repo / "zz_sibling.pem").write_text(FAKE_KEY, encoding="utf-8")
        sub_ino = sub.stat().st_ino
        real_fstat = sa._fstat

        def failing(fd):
            s = real_fstat(fd)
            if s.st_ino == sub_ino:
                raise OSError(errno.EIO, "synthetic EIO")
            return s

        with ExitStack() as st:
            spy = Spy(st)
            st.enter_context(mock.patch.object(sa, "_fstat", failing))
            result = sa.audit_tree(self.repo)
        self.assertEqual(_rules(result.findings), [
            ("audit.unreadable", "sub"),
            ("secret.private_key_header", "zz_sibling.pem"),
        ])
        self.assertIn("EIO", result.findings[0].message)
        self.assertNotIn(sub_ino, spy.listed_inodes)

    # --- other filesystem: same rule for directories and regular files ------
    def test_other_filesystem_dir_and_file_are_not_entered_or_read(self):
        sub = self.repo / "mnt"
        sub.mkdir()
        (sub / "key.pem").write_text(FAKE_KEY, encoding="utf-8")
        (self.repo / "mounted.pem").write_text(FAKE_KEY, encoding="utf-8")
        with ExitStack() as st:
            spy = Spy(st)
            self._lie_about(st, "mnt", dev=lambda r: r.st_dev + 1)
            self._lie_about(st, "mounted.pem", dev=lambda r: r.st_dev + 1)
            result = sa.audit_tree(self.repo)
        self.assertEqual(_rules(result.findings), [
            ("audit.other_filesystem", "mnt"),
            ("audit.other_filesystem", "mounted.pem"),
        ])
        self.assertEqual(spy.open_names, [])
        self.assertEqual(spy.read_inodes, set())

    # --- other coverage rules -------------------------------------------------
    def test_too_deep_directory_is_unaudited_and_not_entered(self):
        self._nested_tree()
        with ExitStack() as st:
            spy = Spy(st)
            st.enter_context(mock.patch.object(sa, "MAX_DEPTH", 2))
            result = sa.audit_tree(self.repo)
        self.assertEqual(_rules(result.findings), [("audit.too_deep", "d1/d2/d3")])
        self.assertNotIn("key.pem", spy.lstat_names)
        self.assertNotIn("d3", spy.open_names)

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


# Expected values come from the public spec (README), not from static_audit's
# constants: exit 1 = --fail-on hit, exit 3 = --strict and something unaudited,
# per-file cap = 2 MiB.
SPEC_MAX_FILE_BYTES = 2 * 1024 * 1024


class TestCliExitCodes(unittest.TestCase):
    def _run(self, *argv):
        buf = io.StringIO()
        with redirect_stdout(buf):
            code = sa.main(list(argv))
        return code, buf.getvalue()

    def test_oversize_secret_passes_severity_gate_but_fails_strict(self):
        with tempfile.TemporaryDirectory() as repo:
            # A synthetic key padded past the default cap: the severity gate cannot see it.
            (Path(repo) / "padded.txt").write_bytes(b"x" * (SPEC_MAX_FILE_BYTES + 1) + FAKE_KEY.encode())
            self.assertEqual(self._run(repo, "--fail-on", "high")[0], 0)
            code, out = self._run(repo, "--fail-on", "high", "--strict")
            self.assertEqual(code, 3)
            self.assertNotEqual(code, 0)
            self.assertIn("NOT audited", out)
            self.assertEqual(self._run(repo, "--strict")[0], 3)

    def test_strict_passes_on_fully_audited_clean_repo(self):
        with tempfile.TemporaryDirectory() as repo:
            (Path(repo) / "ok.py").write_text("x = 1\n", encoding="utf-8")
            self.assertEqual(self._run(repo, "--fail-on", "high", "--strict")[0], 0)

    def test_severity_gate_takes_precedence_over_strict(self):
        with tempfile.TemporaryDirectory() as repo:
            (Path(repo) / "key.pem").write_text(FAKE_KEY, encoding="utf-8")
            if hasattr(os, "mkfifo"):
                os.mkfifo(Path(repo) / "pipe")
            self.assertEqual(self._run(repo, "--fail-on", "high", "--strict")[0], 1)

    def test_json_reports_coverage(self):
        import json
        with tempfile.TemporaryDirectory() as repo:
            (Path(repo) / "big.txt").write_bytes(b"x" * (SPEC_MAX_FILE_BYTES + 1))
            code, out = self._run(repo, "--json", "--strict")
            data = json.loads(out)
            self.assertEqual(code, 3)
            self.assertEqual((data["unaudited_count"], data["coverage_complete"]), (1, False))


# Built by concatenation so this test file itself never carries the marker.
MARKER = "audit:" + "ignore-secret"
FAKE_TOKEN = "ghp" + "_" + "A" * 36  # synthetic, matches secret.github_token


class TestTargetSuppression(unittest.TestCase):
    """The audited target's own audit:ignore-secret markers are not trusted by default.

    Expected values follow README: by default a match on a marked line is the
    coverage gap audit.suppressed_secret with the matched rule's severity; only
    --trust-suppressions skips the line, and then it is listed, not dropped.
    """

    def _run(self, *argv):
        buf = io.StringIO()
        with redirect_stdout(buf):
            code = sa.main(list(argv))
        return code, buf.getvalue()

    def _repo(self, text):
        d = tempfile.TemporaryDirectory()
        self.addCleanup(d.cleanup)
        Path(d.name, "fixture.py").write_text(text, encoding="utf-8")
        return d.name

    # --- normal: no marker ---------------------------------------------------
    def test_unmarked_secret_is_detected(self):
        findings = audit_secrets_source("a.py", f"t = '{FAKE_TOKEN}'\n")
        self.assertEqual([(f.rule, f.severity, f.line) for f in findings], [("secret.github_token", "high", 1)])
        self.assertNotIn(FAKE_TOKEN, repr(findings))
        repo = self._repo(f"t = '{FAKE_TOKEN}'\n")
        self.assertEqual(self._run(repo, "--fail-on", "high", "--strict")[0], 1)

    def test_marker_on_a_line_without_a_match_is_nothing(self):
        self.assertEqual(audit_secrets_source("a.py", f"x = 1  # {MARKER}\n"), [])
        repo = self._repo(f"x = 1  # {MARKER}\n")
        self.assertEqual(self._run(repo, "--fail-on", "high", "--strict")[0], 0)

    # --- default: marker not trusted ---------------------------------------
    def test_default_does_not_trust_marker_and_reports_gap(self):
        src = f"t = '{FAKE_TOKEN}'  # {MARKER}\nk = 1\n"
        trusted: list[str] = []
        findings = audit_secrets_source("a.py", src, trusted=trusted)
        self.assertEqual([(f.rule, f.line) for f in findings], [("audit.suppressed_secret", 1)])
        self.assertTrue(sa.is_gap(findings[0]))
        self.assertEqual(trusted, [])
        self.assertNotIn(FAKE_TOKEN, repr(findings))
        result = sa.audit_tree(self._repo(src))
        self.assertEqual([(f.rule, f.path) for f in result.gaps], [("audit.suppressed_secret", "fixture.py")])
        self.assertEqual(result.trusted_suppressions, [])

    def test_marking_never_weakens_severity_gate(self):
        # Same exit as the unmarked line: the marker buys the target nothing by default.
        repo = self._repo(f"t = '{FAKE_TOKEN}'  # {MARKER}\n")
        self.assertEqual(self._run(repo, "--fail-on", "high")[0], 1)
        self.assertEqual(audit_secrets_source("a.py", f"t = '{FAKE_TOKEN}'  # {MARKER}\n")[0].severity, "high")

    # --- strict --------------------------------------------------------------
    def test_strict_fails_on_suppressed_secret(self):
        import json
        repo = self._repo(f"t = '{FAKE_TOKEN}'  # {MARKER}\n")
        code, out = self._run(repo, "--strict")
        self.assertEqual(code, 3)
        self.assertIn("NOT audited", out)
        code, out = self._run(repo, "--json", "--strict")
        data = json.loads(out)
        self.assertEqual(code, 3)
        self.assertEqual((data["unaudited_count"], data["coverage_complete"]), (1, False))
        self.assertEqual((data["suppressions_trusted"], data["trusted_suppressions"]), (False, []))
        # Severity gate is checked first (README exit-code table).
        self.assertEqual(self._run(repo, "--fail-on", "high", "--strict")[0], 1)

    # --- explicit opt-in -----------------------------------------------------
    def test_opt_in_honors_marker_and_lists_it(self):
        import json
        src = f"t = '{FAKE_TOKEN}'  # {MARKER}\n"
        trusted: list[str] = []
        self.assertEqual(audit_secrets_source("a.py", src, trust_suppressions=True, trusted=trusted), [])
        self.assertEqual(trusted, ["a.py:1"])
        repo = self._repo(src)
        result = sa.audit_tree(repo, trust_suppressions=True)
        self.assertEqual((result.findings, result.trusted_suppressions), ([], ["fixture.py:1"]))
        code, out = self._run(repo, "--fail-on", "high", "--strict", "--trust-suppressions")
        self.assertEqual(code, 0)
        self.assertIn("fixture.py:1", out)
        data = json.loads(self._run(repo, "--json", "--strict", "--trust-suppressions")[1])
        self.assertEqual((data["coverage_complete"], data["suppressions_trusted"], data["trusted_suppressions"]),
                         (True, True, ["fixture.py:1"]))

    def test_opt_in_does_not_hide_unmarked_secrets(self):
        repo = self._repo(f"a = '{FAKE_TOKEN}'  # {MARKER}\nb = '{FAKE_TOKEN}'\n")
        result = sa.audit_tree(repo, trust_suppressions=True)
        self.assertEqual([(f.rule, f.line) for f in result.findings], [("secret.github_token", 2)])


def _py_rules(code):
    # ast.walk is breadth-first, so order findings by line for comparison.
    return sorted((f.rule, f.line) for f in audit_python_source("demo.py", code))


class TestExpandedPythonRules(unittest.TestCase):
    """Rules added 2026-12-18. Each has positive and negative synthetic cases (README rule table)."""

    def test_shell_exec_nonliteral(self):
        code = (
            "import os, subprocess, asyncio\n"
            "os.system('ls -l')\n"                         # literal: not injectable, not reported
            "subprocess.getoutput('date')\n"
            "os.system('ls ' + user)\n"                     # 4
            "os.popen(f'grep {pat} f')\n"                   # 5
            "subprocess.getstatusoutput(cmd)\n"             # 6
            "asyncio.create_subprocess_shell(command=cmd)\n"  # 7
            "subprocess.run(['ls', user])\n"               # argv list, no shell: not this rule
        )
        self.assertEqual(_py_rules(code), [("py.shell_exec_nonliteral", n) for n in (4, 5, 6, 7)])

    def test_tls_unverified_context(self):
        code = (
            "import ssl, urllib3\n"
            "ctx = ssl.create_default_context()\n"         # verified default: nothing
            "ctx.check_hostname = True\n"
            "ctx.verify_mode = ssl.CERT_REQUIRED\n"
            "ctx2 = ssl._create_unverified_context()\n"     # 5
            "ctx.check_hostname = False\n"                  # 6
            "ctx.verify_mode = ssl.CERT_NONE\n"             # 7
            "urllib3.PoolManager(cert_reqs='CERT_NONE')\n"  # 8
            "urllib3.PoolManager(cert_reqs='CERT_REQUIRED')\n"
            "check_hostname = False\n"                      # plain variable, not an attribute
        )
        self.assertEqual(_py_rules(code), [("py.tls_unverified_context", n) for n in (5, 6, 7, 8)])

    def test_insecure_mktemp(self):
        code = "import tempfile\ntempfile.mkstemp()\ntempfile.mkdtemp()\ntempfile.mktemp()\n"
        self.assertEqual(_py_rules(code), [("py.insecure_mktemp", 4)])

    def test_requests_no_timeout(self):
        code = (
            "import requests\n"
            "requests.get(u, timeout=5)\n"
            "requests.request('GET', u, timeout=(3, 10))\n"
            "requests.post(u, **opts)\n"     # timeout may be inside **opts: not judged
            "session.get(u)\n"               # Session objects are out of scope (documented)
            "requests.get(u)\n"              # 6
            "requests.put(u, data=b'')\n"    # 7
        )
        self.assertEqual(_py_rules(code), [("py.requests_no_timeout", 6), ("py.requests_no_timeout", 7)])

    def test_world_writable_chmod(self):
        code = (
            "import os\nfrom pathlib import Path\n"
            "os.chmod(p, 0o600)\n"
            "os.chmod(p, 0o755)\n"
            "os.chmod(3, mode)\n"              # non-constant mode: not judged
            "os.fchmod(2, 0o640)\n"            # fd 2 must not be read as a mode
            "sftp.chmod('/x', 0o644)\n"
            "os.chmod(p, 0o777)\n"             # 8
            "Path('x').chmod(0o666)\n"         # 9
            "os.chmod(p, mode=0o646)\n"        # 10
            "sftp.chmod('/x', 0o777)\n"        # 11
        )
        self.assertEqual(_py_rules(code), [("py.world_writable_chmod", n) for n in (8, 9, 10, 11)])

    def test_tarfile_extract_without_filter(self):
        code = (
            "import tarfile, zipfile\n"
            "with tarfile.open(p) as tf:\n"
            "    tf.extractall(d, filter='data')\n"
            "    tf.extractall(d)\n"                          # 4
            "t = tarfile.open(p)\n"
            "t.extract(m, d)\n"                               # 6
            "tarfile.open(p).extractall(d)\n"                 # 7
            "with zipfile.ZipFile(p) as zf:\n"
            "    zf.extractall(d)\n"                          # zip: sanitizes names, not reported
            "def f(arc):\n"
            "    arc.extractall(d)\n"                         # unknown type: not reported
        )
        self.assertEqual(_py_rules(code), [("py.tarfile_extract_no_filter", n) for n in (4, 6, 7)])

    def test_tarfile_name_reused_for_other_object_is_not_reported(self):
        code = (
            "import tarfile, zipfile\n"
            "a = tarfile.open(p)\n"
            "a = zipfile.ZipFile(q)\n"
            "a.extractall(d)\n"
        )
        self.assertEqual(_py_rules(code), [])

    def test_new_rules_skip_comments_and_strings(self):
        code = "# os.system(x); tempfile.mktemp()\ns = 'requests.get(u)'\n"
        self.assertEqual(_py_rules(code), [])


# Synthetic tokens, assembled at runtime so this file never matches the patterns itself.
FAKE_NEW_SECRETS = {
    "secret.github_fine_grained_pat": "github" + "_pat_" + "A1" * 41,
    "secret.slack_token": "xox" + "b-" + "0000000000-SYNTHETICONLY",
    "secret.stripe_live_key": "sk" + "_live_" + "Z9" * 12,
    "secret.encrypted_or_pgp_private_key": "-----BEGIN " + "ENCRYPTED PRIVATE KEY-----",
}


class TestExpandedSecretPatterns(unittest.TestCase):
    def test_each_new_pattern_detects_and_redacts(self):
        for rule, value in FAKE_NEW_SECRETS.items():
            with self.subTest(rule=rule):
                findings = audit_secrets_source("cfg.txt", f"v = {value}\n")
                self.assertEqual([(f.rule, f.severity) for f in findings], [(rule, "high")])
                self.assertNotIn(value, repr(findings))

    def test_pgp_block_and_near_misses(self):
        pgp = "-----BEGIN " + "PGP PRIVATE KEY BLOCK-----"
        self.assertEqual([f.rule for f in audit_secrets_source("k.asc", pgp)], ["secret.encrypted_or_pgp_private_key"])
        near = (
            "-----BEGIN " + "PGP PUBLIC KEY BLOCK-----\n"   # public key
            "sk" + "_test_" + "Z9" * 12 + "\n"               # Stripe test key
            "github" + "_pat_short\n"                       # too short
            "xox" + "b-short\n"
            "the github" + "_pat_ prefix and xox" + "b- prefix are documented\n"
        )
        self.assertEqual(audit_secrets_source("notes.txt", near), [])

    def test_new_patterns_follow_target_suppression_policy(self):
        line = f"t = '{FAKE_NEW_SECRETS['secret.slack_token']}'  # {MARKER}\n"
        self.assertEqual([(f.rule, f.severity) for f in audit_secrets_source("a.py", line)],
                         [("audit.suppressed_secret", "high")])
        self.assertEqual(audit_secrets_source("a.py", line, trust_suppressions=True), [])


WF = ".github/workflows/w.yml"
WF_HEAD = "on: [issues]\npermissions:\n  contents: read\njobs:\n  a:\n    runs-on: ubuntu-24.04\n    steps:\n"


def _wf_rules(body):
    return [(f.rule, f.line) for f in audit_workflow_source(WF, WF_HEAD + body)]


class TestExpandedWorkflowRules(unittest.TestCase):
    def test_script_injection_in_run(self):
        body = (
            "      - run: echo \"${{ github.event.issue.title }}\"\n"           # 8
            "      - run: |\n"
            "          echo start\n"
            "          # ${{ github.event.comment.body }} is still expanded\n"  # 11
            "          git checkout ${{ github.head_ref }}\n"                 # 12
            "      - name: commits\n"
            "        run: >\n"
            "          echo ${{ github.event.head_commit.author.email }}\n"   # 15
            "          echo ${{ github.event.pull_request.head.ref }}\n"      # 16
        )
        self.assertEqual(_wf_rules(body), [("ci.script_injection", n) for n in (8, 11, 12, 15, 16)])

    def test_env_if_with_and_trusted_contexts_are_not_reported(self):
        body = (
            "      - env:\n"
            "          TITLE: ${{ github.event.issue.title }}\n"
            "        if: contains(github.event.issue.body, 'x')\n"
            "        run: |\n"
            "          echo \"$TITLE\"\n"
            "          echo ${{ github.sha }} ${{ github.event.pull_request.number }}\n"
            "          echo ${{ github.event.issue.labels }} ${{ matrix.title }}\n"
            "      - uses: actions/github-script@" + "a" * 40 + "\n"
            "        with:\n"
            "          title: ${{ github.event.issue.title }}\n"
            "      - name: ${{ github.event.issue.title }}\n"
            "        run: echo done\n"
        )
        self.assertEqual(_wf_rules(body), [])

    def test_run_block_ends_at_dedent(self):
        body = (
            "      - run: |\n"
            "          echo ok\n"
            "        env:\n"
            "          T: ${{ github.event.issue.title }}\n"
        )
        self.assertEqual(_wf_rules(body), [])

    def test_secrets_inherit(self):
        wf = ("on: [push]\npermissions: {}\njobs:\n  call:\n    uses: ./.github/workflows/r.yml\n"
              "    secrets: inherit\n"
              "  call2:\n    uses: ./.github/workflows/r.yml\n    secrets:\n      token: ${{ secrets.T }}\n"
              "  # secrets: inherit\n")
        self.assertEqual([(f.rule, f.line) for f in audit_workflow_source(WF, wf)], [("ci.secrets_inherit", 6)])


class TestPipeToShell(unittest.TestCase):
    def test_detects_pipe_and_substitution_forms(self):
        src = (
            "#!/bin/sh\n"
            "curl -fsSL https://example.invalid/i.sh | sh\n"              # 2
            "wget -qO- https://example.invalid/i.sh | sudo -E bash -s\n"  # 3
            "bash <(curl -s https://example.invalid/i.sh)\n"              # 4
            "sh -c \"$(curl -fsSL https://example.invalid/i.sh)\"\n"       # 5
        )
        self.assertEqual([(f.rule, f.line) for f in sa.audit_pipe_to_shell("i.sh", src)],
                         [("shell.pipe_to_shell", n) for n in (2, 3, 4, 5)])

    def test_verified_or_non_shell_pipes_are_not_reported(self):
        src = (
            "# curl https://example.invalid/i.sh | sh   (comment)\n"
            "curl -fsSLo i.sh https://example.invalid/i.sh && sha256sum -c i.sh.sha256 && sh i.sh\n"
            "curl -s https://example.invalid/x | shasum -a 256\n"
            "curl -s https://example.invalid/x | jq .name | shellcheck -\n"
            "echo hi | sh\n"
        )
        self.assertEqual(sa.audit_pipe_to_shell("i.sh", src), [])

    def test_applies_to_scripts_dockerfiles_workflows_but_not_docs(self):
        line = "RUN curl -fsSL https://example.invalid/i.sh | bash\n"
        with tempfile.TemporaryDirectory() as repo:
            for rel in ("install.sh", "Dockerfile", "Dockerfile.dev", "x.dockerfile", "README.md", "notes.txt"):
                Path(repo, rel).write_text(line, encoding="utf-8")
            wf = Path(repo, ".github", "workflows")
            wf.mkdir(parents=True)
            (wf / "c.yml").write_text("permissions: {}\njobs:\n  a:\n    steps:\n      - " + line.replace("RUN", "run:"),
                                      encoding="utf-8")
            got = sorted((f.rule, f.path) for f in audit_directory(repo))
        self.assertEqual(got, sorted([
            ("shell.pipe_to_shell", "install.sh"), ("shell.pipe_to_shell", "Dockerfile"),
            ("shell.pipe_to_shell", "Dockerfile.dev"), ("shell.pipe_to_shell", "x.dockerfile"),
            ("shell.pipe_to_shell", ".github/workflows/c.yml")]))


class TestRuleCatalogue(unittest.TestCase):
    def test_every_detection_rule_is_listed_in_readme(self):
        import re
        source = Path(sa.__file__).read_text(encoding="utf-8")
        rules = set(re.findall(r'"((?:py|ci|systemd|secret|shell)\.[a-z_]+)"', source))
        self.assertGreaterEqual(len(rules), 25)
        readme = (Path(sa.__file__).resolve().parents[1] / "README.md").read_text(encoding="utf-8")
        for rule in sorted(rules):
            with self.subTest(rule=rule):
                self.assertIn(f"| `{rule}` |", readme)

    def test_readme_lists_no_unknown_detection_rule(self):
        import re
        source = Path(sa.__file__).read_text(encoding="utf-8")
        readme = (Path(sa.__file__).resolve().parents[1] / "README.md").read_text(encoding="utf-8")
        listed = set(re.findall(r"^\| `((?:py|ci|systemd|secret|shell)\.[a-z_]+)` \|", readme, re.MULTILINE))
        self.assertTrue(listed)
        for rule in sorted(listed):
            with self.subTest(rule=rule):
                self.assertIn(f'"{rule}"', source)


class TestGapRuleCatalogue(unittest.TestCase):
    def test_every_audit_rule_in_the_source_is_a_gap_rule(self):
        import re
        source = Path(sa.__file__).read_text(encoding="utf-8")
        used = set(re.findall(r'"(audit\.[a-z_]+)"', source))
        self.assertTrue(used)
        self.assertEqual(used, set(sa.GAP_RULES))
        self.assertTrue(all(r.startswith("audit.") for r in sa.GAP_RULES))

    def test_every_gap_rule_is_documented_in_readme(self):
        readme = (Path(sa.__file__).resolve().parents[1] / "README.md").read_text(encoding="utf-8")
        for rule in sa.GAP_RULES:
            with self.subTest(rule=rule):
                self.assertTrue(f"`{rule}`" in readme, f"{rule} missing from README")


if __name__ == "__main__":
    unittest.main()
