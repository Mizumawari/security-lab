"""Regression tests for Defensive Lab 06 (nonce_store.py), one test per ground-truth row.

Development lab; not an unused pilot-production lab.
"""

import unittest

from nonce_store import MAX_NONCE_LENGTH, NonceRejected, NonceStore, StoreFull

BAD_NUMBERS = (True, False, "1000", None, float("nan"), float("inf"), float("-inf"))


class TestNonceStore(unittest.TestCase):
    def setUp(self):
        self.store = NonceStore(capacity=3)

    # Row 1
    def test_issued_nonce_is_accepted_once_up_to_and_including_expiry(self):
        nonce = self.store.issue(ttl_seconds=60, now=1000.0)
        self.store.consume(nonce, now=1060.0)  # exp == now is still valid
        other = self.store.issue(ttl_seconds=60, now=1060.0)
        self.assertNotEqual(nonce, other)
        self.store.consume(other, now=1061)  # int time accepted

    # Row 2
    def test_second_use_is_rejected(self):
        nonce = self.store.issue(ttl_seconds=60, now=1000.0)
        self.store.consume(nonce, now=1001.0)
        with self.assertRaisesRegex(NonceRejected, "already used"):
            self.store.consume(nonce, now=1002.0)

    # Row 3
    def test_never_issued_nonce_is_rejected(self):
        self.store.issue(ttl_seconds=60, now=1000.0)
        with self.assertRaisesRegex(NonceRejected, "not issued"):
            self.store.consume("synthetic-unknown-value", now=1001.0)

    # Row 4
    def test_expired_nonce_is_rejected_and_not_marked_used(self):
        nonce = self.store.issue(ttl_seconds=60, now=1000.0)
        with self.assertRaisesRegex(NonceRejected, "expired"):
            self.store.consume(nonce, now=1060.5)
        with self.assertRaisesRegex(NonceRejected, "expired"):
            self.store.consume(nonce, now=1061.0)

    # Row 5
    def test_malformed_nonce_is_rejected_without_echo(self):
        for bad in (None, 123, True, b"bytes", "", "x" * (MAX_NONCE_LENGTH + 1), ["list"]):
            with self.subTest(bad=bad):
                with self.assertRaisesRegex(NonceRejected, "malformed") as ctx:
                    self.store.consume(bad, now=1000.0)
                if isinstance(bad, str) and bad:
                    self.assertNotIn(bad, str(ctx.exception))

    # Row 6
    def test_bad_time_or_ttl_raises_and_leaves_store_unchanged(self):
        nonce = self.store.issue(ttl_seconds=60, now=1000.0)
        for bad in BAD_NUMBERS:
            with self.subTest(now=bad):
                with self.assertRaises(ValueError):
                    self.store.consume(nonce, now=bad)
                with self.assertRaises(ValueError):
                    self.store.issue(ttl_seconds=60, now=bad)
                with self.assertRaises(ValueError):
                    self.store.purge(now=bad)
            with self.subTest(ttl=bad):
                with self.assertRaises(ValueError):
                    self.store.issue(ttl_seconds=bad, now=1000.0)
        for bad_ttl in (0, -1, 0.0):
            with self.subTest(ttl=bad_ttl):
                with self.assertRaises(ValueError):
                    self.store.issue(ttl_seconds=bad_ttl, now=1000.0)
        self.assertEqual(len(self.store), 1)
        self.store.consume(nonce, now=1000.0)  # still unused after all the rejections

    # Row 7
    def test_clock_going_backwards_is_refused(self):
        nonce = self.store.issue(ttl_seconds=60, now=1000.0)
        with self.assertRaisesRegex(NonceRejected, "expired"):
            self.store.consume(nonce, now=1100.0)
        with self.assertRaisesRegex(ValueError, "backwards"):
            self.store.consume(nonce, now=1010.0)  # would otherwise look unexpired
        with self.assertRaisesRegex(ValueError, "backwards"):
            self.store.issue(ttl_seconds=60, now=1050.0)
        with self.assertRaisesRegex(ValueError, "backwards"):
            self.store.purge(now=1050.0)

    # Row 8
    def test_full_store_refuses_instead_of_evicting(self):
        first = self.store.issue(ttl_seconds=60, now=1000.0)
        self.store.consume(first, now=1000.0)  # used, but unexpired: its record must survive
        self.store.issue(ttl_seconds=60, now=1000.0)
        self.store.issue(ttl_seconds=60, now=1000.0)
        with self.assertRaises(StoreFull):
            self.store.issue(ttl_seconds=60, now=1030.0)
        self.assertEqual(len(self.store), 3)
        with self.assertRaisesRegex(NonceRejected, "already used"):
            self.store.consume(first, now=1031.0)

    # Row 9
    def test_full_store_purges_expired_entries_then_issues(self):
        old = self.store.issue(ttl_seconds=10, now=1000.0)
        keep_a = self.store.issue(ttl_seconds=100, now=1000.0)
        keep_b = self.store.issue(ttl_seconds=100, now=1000.0)
        fresh = self.store.issue(ttl_seconds=100, now=1020.0)
        self.assertEqual(len(self.store), 3)
        with self.assertRaisesRegex(NonceRejected, "not issued"):
            self.store.consume(old, now=1021.0)
        for nonce in (keep_a, keep_b, fresh):
            self.store.consume(nonce, now=1021.0)

    # Row 10
    def test_purge_removes_only_strictly_expired(self):
        short = self.store.issue(ttl_seconds=10, now=1000.0)  # exp 1010
        boundary = self.store.issue(ttl_seconds=20, now=1000.0)  # exp 1020
        long = self.store.issue(ttl_seconds=60, now=1000.0)  # exp 1060
        self.assertEqual(self.store.purge(now=1020.0), 1)
        self.assertEqual(len(self.store), 2)
        with self.assertRaisesRegex(NonceRejected, "not issued"):
            self.store.consume(short, now=1020.0)
        self.store.consume(boundary, now=1020.0)
        self.store.consume(long, now=1020.0)

    # Row 11
    def test_used_nonce_stays_rejected_after_purge(self):
        nonce = self.store.issue(ttl_seconds=10, now=1000.0)
        self.store.consume(nonce, now=1001.0)
        self.assertEqual(self.store.purge(now=1011.0), 1)
        with self.assertRaisesRegex(NonceRejected, "not issued"):
            self.store.consume(nonce, now=1012.0)

    # Row 12
    def test_capacity_must_be_positive_int(self):
        for bad in (0, -1, True, False, 1.0, "3", None):
            with self.subTest(capacity=bad):
                with self.assertRaises(ValueError):
                    NonceStore(capacity=bad)
        self.assertEqual(NonceStore(capacity=1).capacity, 1)


if __name__ == "__main__":
    unittest.main()
