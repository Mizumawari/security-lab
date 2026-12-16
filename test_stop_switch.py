"""Regression tests for Defensive Lab 04 (stop_switch.py)."""

import unittest

from stop_switch import StopState


class TestStopSwitch(unittest.TestCase):
    def test_stop_blocks_scheduled_and_retry_jobs_from_old_generation(self):
        state = StopState()
        self.assertTrue(state.can_run(job_generation=0))

        gen1 = state.engage_stop("operator pause")
        self.assertEqual(gen1, 1)
        self.assertFalse(state.can_run(job_generation=0))
        self.assertFalse(state.can_run(job_generation=1))

        # Stale resume for generation 0 must be rejected.
        with self.assertRaisesRegex(ValueError, "generation mismatch"):
            state.resume("owner", expected_generation=0)
        self.assertTrue(state.stopped)

        # Explicit resume for generation 1 allows only generation-1 jobs; old gen-0 retries stay blocked.
        state.resume("owner", expected_generation=1)
        self.assertFalse(state.can_run(job_generation=0))
        self.assertTrue(state.can_run(job_generation=1))

    def test_rejects_empty_reason_or_operator_or_bool_generation(self):
        state = StopState()
        with self.assertRaises(ValueError):
            state.engage_stop("  ")
        state.engage_stop("maintenance")
        with self.assertRaises(ValueError):
            state.resume("", expected_generation=1)
        with self.assertRaises(ValueError):
            state.resume("owner", expected_generation=True)  # bool is not int
        self.assertFalse(state.can_run(job_generation=True))


if __name__ == "__main__":
    unittest.main()
