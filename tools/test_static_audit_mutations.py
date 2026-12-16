"""Keeps the mutation catalogue traceable: every entry must still point at real code and a real test."""
from pathlib import Path
import unittest

from tools import test_static_audit
from tools.static_audit_mutations import MUTATIONS, TARGET

ROOT = Path(__file__).resolve().parents[1]


class MutationCatalogue(unittest.TestCase):
    def test_ids_are_unique(self):
        ids = [m[0] for m in MUTATIONS]
        self.assertEqual(len(ids), len(set(ids)))

    def test_every_find_text_occurs_exactly_once(self):
        source = (ROOT / TARGET).read_text(encoding="utf-8")
        for mid, _guard, find, replace, _test in MUTATIONS:
            with self.subTest(mid=mid):
                self.assertNotEqual(find, replace)
                self.assertEqual(source.count(find), 1)

    def test_every_detecting_test_exists(self):
        for mid, _guard, _find, _replace, test in MUTATIONS:
            with self.subTest(mid=mid):
                module, cls, name = test.rsplit(".", 2)
                self.assertEqual(module, test_static_audit.__name__)
                self.assertTrue(callable(getattr(getattr(test_static_audit, cls), name, None)), test)

    def test_unknown_id_is_an_error_not_an_empty_pass(self):
        from contextlib import redirect_stderr
        import io
        from tools.static_audit_mutations import main
        err = io.StringIO()
        with redirect_stderr(err):
            self.assertEqual(main(["M999"]), 2)
            self.assertEqual(main([MUTATIONS[0][0], "m01"]), 2)  # one bad id rejects the whole run
        self.assertIn("M999", err.getvalue())


if __name__ == "__main__":
    unittest.main()
