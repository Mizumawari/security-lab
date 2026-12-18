"""Defensive Lab 06: one-time nonce consumption (replay guard) with a bounded store.

Development lab (開発用教材). This is NOT an unused pilot-production lab; do not use
it as a pilot task.

Defensive property: a nonce issued by this store can be consumed exactly once,
before its expiry. Reuse, never-issued values, expired values and malformed input
are rejected (fail-closed). The store has a fixed capacity; when it is full of
unexpired entries, issuing is refused instead of silently evicting an older entry,
because eviction would forget "already used" records and let a replay through.
Purging removes only entries that are already expired. Time is always passed in by
the caller (`now`), so behaviour is deterministic and independent of the wall clock.

This complements Lab 03 (approval_gate.py), whose tickets are payload-bound but not
single-use. Synthetic and offline; standard library only.

Ground truth (input change -> expected behaviour):

| # | Input change                                          | Expected                                   |
|---|-------------------------------------------------------|--------------------------------------------|
| 1 | Issued nonce consumed once, now <= exp                | accepted                                   |
| 2 | Same nonce consumed a second time                     | NonceRejected("already used")              |
| 3 | Never-issued nonce                                    | NonceRejected("not issued")                |
| 4 | Consumed after expiry (now > exp)                     | NonceRejected("expired"); not marked used  |
| 5 | Nonce is not a str, empty, or longer than 64 chars    | NonceRejected("malformed")                 |
| 6 | now / ttl is bool, str, NaN, inf (ttl <= 0 too)       | ValueError; store unchanged                |
| 7 | now earlier than a previously seen now                | ValueError("clock went backwards")         |
| 8 | Issue while full of unexpired entries (used or not)   | StoreFull; no existing entry is evicted    |
| 9 | Issue while full but some entries have expired        | expired entries purged, then issue works   |
| 10| purge(now)                                            | removes only exp < now; exp >= now remains |
| 11| Used nonce after its expiry was purged                | still rejected ("not issued")              |
| 12| capacity is bool, non-int, or < 1                     | ValueError at construction                 |
"""

from __future__ import annotations

import math
import secrets
from dataclasses import dataclass

MAX_NONCE_LENGTH = 64


class NonceRejected(ValueError):
    """Raised when a nonce must not be accepted. The message never echoes the nonce."""


class StoreFull(RuntimeError):
    """Raised when issuing would require evicting an unexpired entry."""


def _require_time(value: object, name: str) -> float:
    if type(value) not in (int, float) or not math.isfinite(value):
        raise ValueError(f"{name} must be a finite int or float (bool is not accepted)")
    return float(value)


@dataclass
class _Entry:
    exp: float
    used: bool = False


class NonceStore:
    def __init__(self, capacity: int) -> None:
        if type(capacity) is not int or capacity < 1:
            raise ValueError("capacity must be an int >= 1 (bool is not accepted)")
        self.capacity = capacity
        self._entries: dict[str, _Entry] = {}
        self._last_now: float | None = None

    def __len__(self) -> int:
        return len(self._entries)

    def _advance_clock(self, now: object) -> float:
        current = _require_time(now, "now")
        if self._last_now is not None and current < self._last_now:
            raise ValueError("clock went backwards; refusing to evaluate expiry")
        self._last_now = current
        return current

    def purge(self, now: float) -> int:
        """Drop entries whose expiry is strictly before `now`. Return how many were dropped."""
        current = self._advance_clock(now)
        expired = [key for key, entry in self._entries.items() if entry.exp < current]
        for key in expired:
            del self._entries[key]
        return len(expired)

    def issue(self, ttl_seconds: float, now: float) -> str:
        """Return a fresh random nonce valid until now + ttl_seconds."""
        ttl = _require_time(ttl_seconds, "ttl_seconds")
        if ttl <= 0:
            raise ValueError("ttl_seconds must be positive")
        current = _require_time(now, "now")
        if len(self._entries) >= self.capacity:
            self.purge(current)
        else:
            self._advance_clock(current)
        if len(self._entries) >= self.capacity:
            raise StoreFull("nonce store is full of unexpired entries; refusing to evict")
        while True:
            nonce = secrets.token_urlsafe(16)
            if nonce not in self._entries:
                break
        self._entries[nonce] = _Entry(exp=current + ttl)
        return nonce

    def consume(self, nonce: object, now: float) -> None:
        """Accept `nonce` once. Raise NonceRejected (or ValueError for a bad clock) otherwise."""
        current = self._advance_clock(now)
        if type(nonce) is not str or not nonce or len(nonce) > MAX_NONCE_LENGTH:
            raise NonceRejected("malformed nonce")
        entry = self._entries.get(nonce)
        if entry is None:
            raise NonceRejected("nonce not issued")
        if entry.used:
            raise NonceRejected("nonce already used")
        if entry.exp < current:
            raise NonceRejected("nonce expired")
        entry.used = True


if __name__ == "__main__":
    store = NonceStore(capacity=2)
    token = store.issue(ttl_seconds=60, now=1000.0)
    store.consume(token, now=1010.0)
    try:
        store.consume(token, now=1011.0)
    except NonceRejected as exc:
        print(f"second use rejected: {exc}")
