"""Mutation catalogue for tools/static_audit.py: each guard, how it is undone, which test must fail.

Every entry names one guard in static_audit.py, an exact text replacement that
undoes it (the `find` text must occur exactly once), and the single test that
is expected to catch it. Running this file applies each mutation with
tools/mutation_check.py (in a temporary copy; the tree is not modified) and
runs ONLY the named test, so a `detected` verdict shows that this specific test
protects this specific guard.

  python3 -B tools/static_audit_mutations.py          # all entries
  python3 -B tools/static_audit_mutations.py M04 M11  # selected entries

Exit 0 only if every selected entry is `detected`; an unknown id exits 2
before anything runs (so a typo cannot report "0/0 detected" and pass). Results are recorded in
docs/static-audit-mutations.md together with the commit they were measured on.
"""
from __future__ import annotations

from pathlib import Path
import sys

sys.path.insert(0, str(Path(__file__).resolve().parent))
from mutation_check import check  # noqa: E402

TARGET = "tools/static_audit.py"
T = "tools.test_static_audit."
B = T + "TestAuditTreeBoundary."
C = T + "TestCliExitCodes."
S = T + "TestTargetSuppression."

# (id, guard, find, replace, detecting test)
MUTATIONS: list[tuple[str, str, str, str, str]] = [
    ("M01", "O_NOFOLLOW when opening files",
     "return os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK",
     "return os.O_RDONLY | os.O_NONBLOCK",
     B + "test_o_nofollow_blocks_file_symlink_swapped_in_after_lstat"),
    ("M02", "O_NOFOLLOW when opening directories",
     "os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW |",
     "os.O_RDONLY | os.O_DIRECTORY |",
     B + "test_o_nofollow_blocks_dir_symlink_swapped_in_after_lstat"),
    ("M03", "symlinks skipped by lstat classification",
     "if stat.S_ISLNK(mode):",
     "if False:",
     B + "test_symlink_targets_are_never_opened_or_read"),
    ("M04", "read bounded to cap+1 bytes",
     "data = _read_bounded(fd, self.cap + 1)",
     "data = _read_bounded(fd, 1 << 40)",
     B + "test_read_is_bounded_even_if_fstat_size_is_stale"),
    ("M05", "post-open S_ISREG check on the fd",
     "if not stat.S_ISREG(st.st_mode):",
     "if False:",
     B + "test_regular_file_check_after_open_catches_non_regular"),
    ("M06", "file identity lstat vs fstat",
     "if (st.st_dev, st.st_ino) != (lst.st_dev, lst.st_ino):",
     "if False:",
     B + "test_file_replaced_between_lstat_and_open_is_not_read"),
    ("M07", "directory identity lstat vs fstat",
     "if not stat.S_ISDIR(st.st_mode) or (st.st_dev, st.st_ino) != (lst.st_dev, lst.st_ino):",
     "if not stat.S_ISDIR(st.st_mode):",
     B + "test_directory_inode_mismatch_is_unaudited_and_not_traversed"),
    ("M08", "directory fstat failure reported as audit.unreadable",
     'except OSError as e:\n                self.gap("audit.unreadable", rel, f"directory fstat failed',
     'except ZeroDivisionError as e:\n                self.gap("audit.unreadable", rel, f"directory fstat failed',
     B + "test_directory_fstat_failure_is_reported_and_siblings_still_audited"),
    ("M09", "SKIP_DIRS pruned before any stat/open",
     "if name in SKIP_DIRS:",
     "if False:",
     B + "test_skip_dirs_are_never_entered"),
    ("M10", "hard-linked files not read",
     "if st.st_nlink > 1:",
     "if False:",
     B + "test_hardlinked_file_is_reported_unaudited_and_not_read"),
    ("M11", "files over the cap (by fstat) not read",
     "if st.st_size > self.cap:",
     "if False:",
     B + "test_oversize_is_reported_not_scanned"),
    ("M12", "growth past the cap while reading reported",
     "if len(data) > self.cap:",
     "if False:",
     B + "test_read_is_bounded_even_if_fstat_size_is_stale"),
    ("M13", "fstat size vs bytes read mismatch reported",
     "if len(data) != st.st_size:",
     "if False:",
     B + "test_size_mismatch_between_fstat_and_read_is_reported"),
    ("M14", "no weaker fallback without OS support",
     "if not _boundary_supported():",
     "if False:",
     B + "test_missing_os_support_reads_nothing_and_reports_gap"),
    ("M15", "other filesystem (dirs and regular files) not entered/read",
     "and lst.st_dev != dev:",
     "and False:",
     B + "test_other_filesystem_dir_and_file_are_not_entered_or_read"),
    ("M16", "nesting depth limit",
     "if len(parts) > MAX_DEPTH:",
     "if False:",
     B + "test_too_deep_directory_is_unaudited_and_not_entered"),
    ("M17", "recursion uses the child fd (wrong parent fd)",
     "self.walk(fd, parts, dev)",
     "self.walk(dir_fd, parts, dev)",
     B + "test_every_subdirectory_is_listed_exactly_once"),
    ("M18", "recursion into subdirectories (deleted)",
     "self.walk(fd, parts, dev)",
     "pass",
     B + "test_multilevel_traversal_positive_control"),
    ("M19", "lstat one name relative to parent fd (not a path)",
     "lst = _lstat_at(name, dir_fd)",
     "lst = _lstat_at(rel, dir_fd)",
     B + "test_every_lstat_and_open_uses_the_real_parent_dir_fd"),
    ("M20", "open file by one name relative to parent fd (not a path)",
     "fd = _open_at(name, _file_flags(), dir_fd)",
     'fd = _open_at("/".join(parts), _file_flags(), dir_fd)',
     B + "test_every_lstat_and_open_uses_the_real_parent_dir_fd"),
    ("M21", "--strict exits non-zero on gaps",
     "if args.strict and gaps:",
     "if False:",
     C + "test_oversize_secret_passes_severity_gate_but_fails_strict"),
    ("M22", "--strict exit code is the documented 3",
     "EXIT_OK, EXIT_FINDINGS, EXIT_USAGE, EXIT_UNAUDITED = 0, 1, 2, 3",
     "EXIT_OK, EXIT_FINDINGS, EXIT_USAGE, EXIT_UNAUDITED = 0, 1, 2, 4",
     C + "test_oversize_secret_passes_severity_gate_but_fails_strict"),
    ("M23", "non-UTF-8 bytes still scanned for secrets",
     'data.decode("utf-8", errors="replace")',
     'data.decode("utf-8", errors="ignore")[:0]',
     B + "test_secret_in_non_utf8_file_is_still_detected"),
    ("M24", "target-side audit:ignore-secret not trusted by default",
     "            if trust_suppressions:\n                if trusted is not None:",
     "            if True:\n                if trusted is not None:",
     S + "test_default_does_not_trust_marker_and_reports_gap"),
    ("M25", "suppressed match keeps the matched rule's severity",
     "sev = max((s for _r, s in matched), key=SEVERITY_RANK.__getitem__)",
     'sev = "low"',
     S + "test_marking_never_weakens_severity_gate"),
    ("M26", "audit.suppressed_secret counted as a coverage gap",
     '    "audit.suppressed_secret",     # secret match',
     '    "audit.unused_placeholder",    # secret match',
     S + "test_strict_fails_on_suppressed_secret"),
    ("M27", "opt-in suppressions are listed, not dropped",
     'trusted.append(f"{rel_path}:{idx}")',
     "pass",
     S + "test_opt_in_honors_marker_and_lists_it"),
]


def main(argv: list[str]) -> int:
    root = Path(__file__).resolve().parents[1]
    known = {m[0] for m in MUTATIONS}
    unknown = [a for a in argv if a not in known]
    if unknown:
        print(f"error: unknown mutation id(s): {', '.join(unknown)}", file=sys.stderr)
        return 2
    selected = [m for m in MUTATIONS if not argv or m[0] in argv]
    failed = 0
    for mid, guard, find, replace, test in selected:
        res = check(root, TARGET, find, replace, [sys.executable, "-B", "-m", "unittest", "-q", test],
                    timeout=120)
        failed += res["verdict"] != "detected"
        print(f"{mid} {res['verdict']:<16} {guard} <- {test.rsplit('.', 1)[-1]}")
    print(f"{len(selected) - failed}/{len(selected)} detected")
    return 0 if failed == 0 else 1


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
