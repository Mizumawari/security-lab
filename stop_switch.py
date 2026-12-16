"""Defensive Lab 04: Stop switch and generation-bound resume guard.

Ensures that once a stop switch is engaged, neither scheduled jobs nor queued
retries can run automatically until an operator explicitly issues a resume for
the current stop generation.
"""

from dataclasses import dataclass


@dataclass
class StopState:
    stopped: bool = False
    generation: int = 0
    reason: str = ""

    def engage_stop(self, reason: str) -> int:
        if not isinstance(reason, str) or not reason.strip():
            raise ValueError("stop reason is required")
        self.stopped = True
        self.generation += 1
        self.reason = reason.strip()
        return self.generation

    def resume(self, operator: str, expected_generation: int) -> None:
        if not isinstance(operator, str) or not operator.strip():
            raise ValueError("operator is required to resume")
        if type(expected_generation) is not int or expected_generation != self.generation:
            raise ValueError("generation mismatch; refusing stale resume")
        self.stopped = False
        self.reason = ""

    def can_run(self, job_generation: int) -> bool:
        """A job or retry may run only if not stopped AND created at the current generation."""
        if self.stopped:
            return False
        if type(job_generation) is not int:
            return False
        return job_generation == self.generation
