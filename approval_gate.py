"""Defensive Lab 03: Human approval binding (TOCTOU guard) and fail-closed expiry.

Binds a human approval token to the canonical SHA-256 digest of the exact outbound
payload (destination + body). Any modification between approval and send is rejected.

Scope note: a ticket is payload-bound but NOT single-use. Within its expiry window the
same ticket verifies the same payload any number of times (no nonce / used-ticket
store). Callers that need replay protection must add a one-time nonce and record its
consumption themselves; that is outside this lab.
"""

from dataclasses import dataclass
import hashlib
import hmac
import json
import math
import time


def payload_digest(destination: str, body: str) -> str:
    """Canonical SHA-256 digest of an outbound request."""
    if not isinstance(destination, str) or not destination.strip():
        raise ValueError("destination must be a non-empty string")
    if not isinstance(body, str):
        raise ValueError("body must be a string")
    canonical = json.dumps(
        {"destination": destination, "body": body},
        sort_keys=True,
        separators=(",", ":"),
        ensure_ascii=True,
    ).encode("utf-8")
    return hashlib.sha256(canonical).hexdigest()


def check_expiry_fail_closed(claims: dict, now: float | None = None) -> bool:
    """Return True only when `exp` is a finite numeric (non-bool) timestamp >= now."""
    if not isinstance(claims, dict):
        return False
    exp = claims.get("exp")
    if type(exp) not in (int, float) or not math.isfinite(exp):
        return False
    current = time.time() if now is None else now
    return exp >= current


@dataclass(frozen=True)
class ApprovalTicket:
    approver: str
    digest: str
    exp: float


def approve_outbound(approver: str, destination: str, body: str, ttl_seconds: float, now: float | None = None) -> ApprovalTicket:
    if not isinstance(approver, str) or not approver.strip():
        raise ValueError("approver is required")
    if type(ttl_seconds) not in (int, float) or not math.isfinite(ttl_seconds) or ttl_seconds <= 0:
        raise ValueError("ttl_seconds must be positive")
    current = time.time() if now is None else now
    return ApprovalTicket(
        approver=approver.strip(),
        digest=payload_digest(destination, body),
        exp=current + ttl_seconds,
    )


def verify_before_send(ticket: ApprovalTicket, destination: str, body: str, now: float | None = None) -> None:
    """Raise ValueError unless the ticket is unexpired and matches the exact payload."""
    if not isinstance(ticket, ApprovalTicket):
        raise ValueError("missing approval ticket")
    if not check_expiry_fail_closed({"exp": ticket.exp}, now=now):
        raise ValueError("approval ticket expired or invalid")
    actual = payload_digest(destination, body)
    if not hmac.compare_digest(ticket.digest, actual):
        raise ValueError("payload changed after approval; re-approval required")
