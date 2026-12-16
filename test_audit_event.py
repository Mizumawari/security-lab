import json
import unittest

from audit_event import audit_event


class AuditEventTests(unittest.TestCase):
    def setUp(self):
        self.event = {"action": "read", "decision": "deny"}

    def test_all_categories(self):
        for action in ("read", "write", "publish"):
            for decision in ("allow", "deny", "review"):
                row = dict(action=action, decision=decision)
                self.assertEqual(json.loads(audit_event(row)), row)

    def test_omit_unexpected_fields(self):
        row = dict(self.event, prompt="DEMO", headers={"token": "DEMO"},
                   future_field=["DEMO"], error=object())
        self.assertEqual(json.loads(audit_event(row)), self.event)

    def test_no_free_text_or_newlines(self):
        for key in self.event:
            with self.assertRaises(ValueError) as caught:
                audit_event({**self.event, key: "read\nDEMO"})
            self.assertNotIn("DEMO", str(caught.exception))

    def test_no_default_decision(self):
        with self.assertRaises(ValueError):
            audit_event({"action": "read"})

    def test_bad_types(self):
        for row in (None, [], dict(self.event, decision=True),
                    dict(self.event, action=["read"])):
            with self.assertRaises(ValueError):
                audit_event(row)
