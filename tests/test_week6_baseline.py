import json
from pathlib import Path
import sys
import unittest


ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "ai-service"))
try:
    from baseline_triage import RULE_GUIDANCE, baseline_triage
    from schemas import REQUIRED_CONTEXT, TriageInput, TriageOutput
finally:
    sys.path.pop(0)


def alert(**row):
    return TriageInput.from_webhook({"result": row})


class BaselineTriageTests(unittest.TestCase):
    def test_rule_tables_cover_the_same_rules(self):
        self.assertEqual(RULE_GUIDANCE.keys(), REQUIRED_CONTEXT.keys())

    def test_all_week5_fixtures(self):
        fixtures = ROOT / "ai-service" / "tests" / "fixtures" / "payloads"
        expected = {
            "ps-001-1.json": "medium",
            "ps-001-4104.json": "medium",
            "persist-review-4698.json": "low",
            "cd-001-10.json": "high",
            "bf-001-4625.json": "medium",
        }
        for name, severity in expected.items():
            with self.subTest(fixture=name):
                payload = json.loads((fixtures / name).read_text(encoding="utf-8"))
                row = payload["result"]
                report = baseline_triage(TriageInput.from_webhook(payload))
                self.assertEqual(TriageOutput.model_validate_json(report.model_dump_json()), report)
                self.assertEqual(report.event_key, row["event_key"])
                self.assertEqual(report.source, "baseline")
                self.assertEqual(report.severity, severity)
                self.assertEqual(report.verdict, "needs_context")
                self.assertEqual(report.next_steps, [RULE_GUIDANCE[row["rule_id"]][1]])
                self.assertIn(f"event code {row['EventCode']}", report.summary)
                self.assertTrue(report.evidence)
                for item in report.evidence:
                    self.assertEqual(item.value, row[item.field])
                    self.assertIs(type(item.value), type(row[item.field]))

    def test_missing_context_preserves_only_available_evidence(self):
        report = baseline_triage(alert(
            rule_id="BF-001", event_key="partial",
            EventCode="4625", src_ip="unknown", failed_events=0,
        ))
        self.assertEqual(report.verdict, "needs_context")
        self.assertIn("src_ip", report.summary)
        self.assertIn("src_ip", report.next_steps[0])
        self.assertEqual(
            {item.field: item.value for item in report.evidence},
            {"EventCode": "4625", "failed_events": 0},  # 0 is data, not missing
        )

    def test_placeholder_values_count_as_missing(self):
        for marker in ("unknown", "-", "null", "n/a", ""):
            with self.subTest(marker=marker):
                t = alert(rule_id="PS-001", event_key="k", EventCode="1", CommandLine=marker)
                self.assertEqual(t.missing_context(), ("CommandLine",))
                self.assertIn("CommandLine", baseline_triage(t).summary)

    def test_unsupported_rule_requests_manual_triage(self):
        t = alert(rule_id="NEW-999", event_key="unknown-rule")
        self.assertFalse(t.supports_rule())
        report = baseline_triage(t)
        self.assertEqual(report.event_key, "unknown-rule")
        self.assertEqual(report.verdict, "needs_context")
        self.assertEqual(report.severity, "low")
        self.assertEqual(report.evidence, [])
        self.assertIn("no baseline policy", report.summary)

    def test_optional_process_context_stays_in_evidence(self):
        command = "sample command text " * 20
        report = baseline_triage(alert(
            rule_id="PS-001", event_key="process-context",
            EventCode="1", CommandLine=command,
            ParentImage="example.exe", host="fixture-host", User="-",
        ))
        evidence = {item.field: item.value for item in report.evidence}
        self.assertEqual(evidence["ParentImage"], "example.exe")
        self.assertEqual(evidence["host"], "fixture-host")
        self.assertNotIn("User", evidence)
        self.assertEqual(evidence["CommandLine"], command)
        self.assertNotIn("sample command text", report.summary)

    def test_numeric_event_code_is_echoed_in_summary(self):
        for code in ("1", 1, "4104"):
            with self.subTest(code=code):
                report = baseline_triage(alert(
                    rule_id="PS-001", event_key="k", EventCode=code, CommandLine="x"))
                self.assertIn(f"event code {code}", report.summary)

    def test_unusual_event_code_falls_back_to_generic_summary(self):
        for code in ("1; drop", "123456789", "\u0661\u0662\u0663", True, 1.5):
            with self.subTest(code=code):
                report = baseline_triage(alert(
                    rule_id="PS-001", event_key="k", EventCode=code, CommandLine="x"))
                self.assertNotIn("event code", report.summary)
                self.assertIn("supplied the required alert context", report.summary)
                self.assertEqual(report.verdict, "needs_context")


if __name__ == "__main__":
    unittest.main()
