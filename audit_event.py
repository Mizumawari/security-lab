"""Minimal audit events for a fictional job runner. No I/O on import."""

import json


def audit_event(record: dict) -> str:
    """Return only approved category values. Never serialize the raw record."""
    if type(record) is not dict:
        raise ValueError("expected a dictionary")
    result = {}
    for key, allowed in (
        ("action", ("read", "write", "publish")),
        ("decision", ("allow", "deny", "review")),
    ):
        value = record.get(key)
        if type(value) is not str or value not in allowed:
            raise ValueError("invalid audit category")
        result[key] = value
    return json.dumps(result, separators=(",", ":"))


if __name__ == "__main__":
    print(audit_event({"action": "publish", "decision": "review",
                       "prompt": "DEMO_PRIVATE", "details": {"key": "DEMO_ONLY"}}))
