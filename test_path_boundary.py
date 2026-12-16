"""Regression tests for Defensive Lab 02 (path_boundary.py)."""

import os
import tempfile
import unittest
from pathlib import Path

from path_boundary import resolve_within, safe_same_origin_path


class TestPathBoundary(unittest.TestCase):
    def test_valid_relative_file_resolves_inside_base(self):
        with tempfile.TemporaryDirectory() as base:
            sub = Path(base) / "notes"
            sub.mkdir()
            target = sub / "ok.txt"
            target.write_text("ok", encoding="utf-8")
            resolved = resolve_within(base, "notes/ok.txt")
            self.assertEqual(resolved, Path(os.path.realpath(target)))

    def test_rejects_traversal_and_absolute_and_null_byte(self):
        with tempfile.TemporaryDirectory() as base:
            for bad in ("../outside.txt", "/etc/passwd", "", "   ", ".", "a\x00b"):
                with self.subTest(bad=bad), self.assertRaises(ValueError):
                    resolve_within(base, bad)

    def test_rejects_symlink_escape(self):
        with tempfile.TemporaryDirectory() as outer, tempfile.TemporaryDirectory() as inner:
            secret = Path(outer) / "secret.txt"
            secret.write_text("DEMO_OUTSIDE", encoding="utf-8")
            link = Path(inner) / "escape.txt"
            try:
                os.symlink(secret, link)
            except (OSError, NotImplementedError):
                self.skipTest("symlinks unavailable in this environment")
            with self.assertRaisesRegex(ValueError, "escapes"):
                resolve_within(inner, "escape.txt")

    def test_safe_same_origin_path(self):
        self.assertEqual(safe_same_origin_path("testdata"), "testdata/")
        self.assertEqual(safe_same_origin_path("../state/"), "../state/")
        self.assertEqual(safe_same_origin_path("testdata?q=1#frag"), "testdata/")
        for bad in (
            "https://evil.example/state/",
            "http://127.0.0.1:9999/state/",
            "//evil.example/state/",
            "javascript:alert(1)",
            "data:text/plain,hello",
            r"..\evil",
            "",
        ):
            with self.subTest(bad=bad):
                self.assertEqual(safe_same_origin_path(bad), "../state/")


if __name__ == "__main__":
    unittest.main()
