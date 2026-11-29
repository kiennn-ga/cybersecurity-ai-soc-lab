import importlib.util
import json
from pathlib import Path
import unittest

from pydantic import ValidationError


schema_path = Path(__file__).resolve().parents[1] / "ai-service" / "schemas.py"
spec = importlib.util.spec_from_file_location("week6_schema", schema_path)
schema = importlib.util.module_from_spec(spec)
spec.loader.exec_module(schema)


class TriageContextTests(unittest.TestCase):
    def test_unknown_rule_is_distinct_from_complete_known_rule(self):
        result = {"rule_id": "BF-TYPO", "event_key": "fixture-key",
                  "EventCode": "4625", "src_ip": "192.0.2.1", "failed_events": 0}
        self.assertFalse(schema.TriageInput.from_webhook({"result": result}).supports_rule())
        result["rule_id"] = "BF-001"
        known = schema.TriageInput.from_webhook({"result": result})
        self.assertTrue(known.supports_rule())
        self.assertEqual(known.missing_context(), ())
        self.assertEqual(known.context["failed_events"], 0)

    def test_placeholder_in_required_context_is_missing(self):
        for placeholder in ("-", " Unknown ", "NULL", "N/A", "", None):
            with self.subTest(placeholder=placeholder):
                payload = {"result": {"rule_id": "PS-001", "event_key": "fixture-key",
                                      "EventCode": "4104", "CommandLine": placeholder}}
                alert = schema.TriageInput.from_webhook(payload)
                self.assertIsNone(alert.context["CommandLine"])
                self.assertEqual(alert.missing_context(), ("CommandLine",))

    def test_context_markers_can_be_identifiers(self):
        for identifier in ("unknown", "-", "null"):
            with self.subTest(identifier=identifier):
                alert = schema.TriageInput.from_webhook({
                    "result": {"rule_id": identifier, "event_key": identifier}
                })
                self.assertEqual(alert.event_key, identifier)
                self.assertFalse(alert.supports_rule())

    def test_invalid_identifier_reports_specific_reason(self):
        for field in ("rule_id", "event_key"):
            for value, message in (
                ("", "Identifier must not be blank"),
                ("   ", "Identifier must not be blank"),
                (" N/A ", "Identifier must not be blank"),
                (" k1", "Identifier must not have outer whitespace"),
                ("k1 ", "Identifier must not have outer whitespace"),
            ):
                with self.subTest(field=field, value=value):
                    row = {"rule_id": "PS-001", "event_key": "k1"}
                    row[field] = value
                    with self.assertRaisesRegex(ValidationError, message):
                        schema.TriageInput.from_webhook({"result": row})

    def test_missing_identifiers_are_rejected(self):
        for field in ("rule_id", "event_key"):
            with self.subTest(field=field):
                row = {"rule_id": "PS-001", "event_key": "k1"}
                del row[field]
                with self.assertRaises(ValidationError) as caught:
                    schema.TriageInput.from_webhook({"result": row})
                self.assertEqual(caught.exception.errors()[0]["loc"], (field,))

    def test_all_week5_fixtures_have_required_context(self):
        directory = schema_path.parent / "tests" / "fixtures" / "payloads"
        fixtures = sorted(directory.glob("*.json"))
        self.assertEqual(len(fixtures), 5)
        for fixture in fixtures:
            with self.subTest(fixture=fixture.name):
                payload = json.loads(fixture.read_text(encoding="utf-8"))
                alert = schema.TriageInput.from_webhook(payload)
                self.assertTrue(alert.supports_rule())
                self.assertEqual(alert.missing_context(), ())
                self.assertEqual(alert.event_key, payload["result"]["event_key"])
