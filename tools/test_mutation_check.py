import os
import sys
import tempfile
import unittest
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))
from mutation_check import check, main  # noqa: E402

REPO = Path(__file__).resolve().parents[1]
PY = sys.executable


def project(test_body: str) -> tempfile.TemporaryDirectory:
    d = tempfile.TemporaryDirectory()
    Path(d.name, "gate.py").write_text("def allowed(n):\n    return n > 0\n")
    Path(d.name, "test_gate.py").write_text("import unittest\nfrom gate import allowed\n\n"
                                            "class T(unittest.TestCase):\n" + test_body)
    return d


CMD = [PY, "-B", "-m", "unittest", "-q", "test_gate"]


class MutationCheck(unittest.TestCase):
    def test_detected_when_a_test_covers_the_boundary(self):
        with project("    def test_zero(self):\n        self.assertFalse(allowed(0))\n") as d:
            r = check(d, "gate.py", "n > 0", "n >= 0", CMD, timeout=60)
        self.assertEqual(r["verdict"], "detected")

    def test_vacuous_when_tests_miss_the_boundary(self):
        with project("    def test_positive(self):\n        self.assertTrue(allowed(5))\n") as d:
            r = check(d, "gate.py", "n > 0", "n >= 0", CMD, timeout=60)
        self.assertEqual(r["verdict"], "vacuous")

    def test_baseline_failing(self):
        with project("    def test_wrong(self):\n        self.assertTrue(allowed(0))\n") as d:
            r = check(d, "gate.py", "n > 0", "n >= 0", CMD, timeout=60)
        self.assertEqual(r["verdict"], "baseline-failing")

    def test_original_tree_is_not_modified(self):
        with project("    def test_zero(self):\n        self.assertFalse(allowed(0))\n") as d:
            check(d, "gate.py", "n > 0", "n >= 0", CMD, timeout=60)
            self.assertIn("n > 0", Path(d, "gate.py").read_text())

    def test_rejects_ambiguous_or_outside_targets(self):
        with project("    def test_zero(self):\n        self.assertFalse(allowed(0))\n") as d:
            with self.assertRaises(ValueError):
                check(d, "gate.py", "n", "m", CMD)            # occurs more than once
            with self.assertRaises(ValueError):
                check(d, "gate.py", "absent", "x", CMD)       # does not occur
            with self.assertRaises(ValueError):
                check(d, "../gate.py", "n > 0", "n >= 0", CMD)  # outside the project
            with tempfile.TemporaryDirectory() as outside:
                Path(outside, "x.py").write_text("n > 0\n")
                os.symlink(Path(outside, "x.py"), Path(d, "link.py"))
                with self.assertRaises(ValueError):
                    check(d, "link.py", "n > 0", "n >= 0", CMD)  # symlink to outside
            os.symlink(Path(d, "gate.py"), Path(d, "inner_link.py"))
            with self.assertRaisesRegex(ValueError, "symlink"):
                check(d, "inner_link.py", "n > 0", "n >= 0", CMD)  # symlink inside the project

    def test_cli_exit_codes(self):
        body = "    def test_zero(self):\n        self.assertFalse(allowed(0))\n"
        with project(body) as d:
            self.assertEqual(main([d, "--file", "gate.py", "--find", "n > 0", "--replace", "n >= 0", "--", *CMD]), 0)
            self.assertEqual(main([d, "--file", "gate.py", "--find", "n > 0", "--replace", "n > 0 or n > 1", "--", *CMD]), 1)
            self.assertEqual(main([d, "--file", "gate.py", "--find", "absent", "--replace", "x", "--", *CMD]), 2)
            with self.assertRaises(SystemExit):
                main([d, "--file", "gate.py", "--find", "n > 0", "--replace", "n >= 0"])  # no command

    def test_lab02_realpath_fix_is_protected(self):
        # Dogfooding: undoing lab 02's realpath() must break its tests.
        r = check(REPO, "path_boundary.py", "os.path.realpath(base / user_path)",
                  "os.path.abspath(base / user_path)",
                  [PY, "-B", "-m", "unittest", "-q", "test_path_boundary"], timeout=120)
        self.assertEqual(r["verdict"], "detected", r)


if __name__ == "__main__":
    unittest.main()
