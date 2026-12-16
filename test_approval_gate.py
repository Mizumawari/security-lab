"""Regression tests for Defensive Lab 03 (approval_gate.py)."""

import unittest

from approval_gate import approve_outbound, check_expiry_fail_closed, verify_before_send


class TestApprovalGate(unittest.TestCase):
    def test_exact_approved_payload_passes_before_expiry(self):
        ticket = approve_outbound("owner", "channel:demo", "status ok", ttl_seconds=60, now=1000.0)
        verify_before_send(ticket, "channel:demo", "status ok", now=1059.0)

    def test_modified_destination_or_body_is_rejected(self):
        ticket = approve_outbound("owner", "channel:demo", "status ok", ttl_seconds=60, now=1000.0)
        with self.assertRaisesRegex(ValueError, "changed after approval"):
            verify_before_send(ticket, "channel:other", "status ok", now=1010.0)
        with self.assertRaisesRegex(ValueError, "changed after approval"):
            verify_before_send(ticket, "channel:demo", "status ok!", now=1010.0)

    def test_expired_ticket_is_rejected(self):
        ticket = approve_outbound("owner", "channel:demo", "status ok", ttl_seconds=60, now=1000.0)
        with self.assertRaisesRegex(ValueError, "expired"):
            verify_before_send(ticket, "channel:demo", "status ok", now=1060.1)

    def test_fail_closed_expiry_rejects_missing_or_malformed_exp(self):
        for bad in (
            {},
            {"exp": None},
            {"exp": "9999999999"},
            {"exp": True},
            {"exp": float("nan")},
            {"exp": float("inf")},
            {"exp": 999.0},
        ):
            with self.subTest(bad=bad):
                self.assertFalse(check_expiry_fail_closed(bad, now=1000.0))
        self.assertTrue(check_expiry_fail_closed({"exp": 1000.0}, now=1000.0))


if __name__ == "__main__":
    unittest.main()
