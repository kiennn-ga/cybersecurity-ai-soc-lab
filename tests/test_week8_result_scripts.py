"""Week 8: counting rules of summarize_results.py and compare_runs.py (protocol section 5.1)."""

import csv
from pathlib import Path
import sys
import tempfile
import unittest
from unittest.mock import patch

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "evaluation"))
try:
    import classify_rejections
    import compare_runs
    import summarize_results
finally:
    sys.path.pop(0)

import json  # noqa: E402

SENT = {"rule_id": "PS-001", "supported_rule": True, "missing_context": [],
        "context": {"EventCode": "1", "CommandLine": "powershell.exe -NoProfile -enc AAAA"},
        "enrichment": {"status": "ok", "rows": [{"id": "ctx-1", "time": "1.0", "event_code": "1",
                                                 "relation": "process", "fields": {"Image": "C:\\p.exe"}}]}}
GOOD = {"severity": "low", "verdict": "needs_context", "summary": "s", "next_steps": ["n"],
        "evidence": [{"field": "EventCode", "value": "1"}]}


class ClassifyTests(unittest.TestCase):
    def reason(self, content):
        return classify_rejections.classify(SENT, content if isinstance(content, str) else json.dumps(content))

    def test_early_close_both_ways(self):
        closed = '{"severity": "low", "verdict": "needs_context", "summary": "s", "evidence": [' \
                 '{"field": "Image", "value": "C:\\\\p.exe", "source": "enrichment", "ref": "ctx-1"}]}'
        self.assertEqual(self.reason(closed), "closed early: next_steps missing")
        self.assertEqual(self.reason(closed + ' , "next_steps": ["n"]}'), "closed early: trailing next_steps")
        self.assertEqual(self.reason("not json at all"), "not JSON")

    def test_evidence_reasons(self):
        self.assertEqual(self.reason({**GOOD, "evidence": [{"field": "User", "value": "x"}]}),
                         "payload evidence: field not in context")
        self.assertEqual(self.reason({**GOOD, "evidence": [{"field": "CommandLine", "value": "powershell.exe -NoProfile -enc AAA"}]}),
                         "payload evidence: value differs (near-copy)")
        self.assertEqual(self.reason({**GOOD, "evidence": [{"field": "Image", "value": "C:\\p.exe",
                                                            "source": "enrichment", "ref": "ctx-9"}]}),
                         "ctx evidence: unknown ref")
        self.assertEqual(self.reason(GOOD), "passes on re-check")

    def test_other_schema_and_missing_context(self):
        self.assertEqual(self.reason({**GOOD, "verdict": "maybe"}), "schema: literal_error at verdict")
        sent = {**SENT, "context": {"EventCode": "1", "CommandLine": "N/A"}}
        content = json.dumps({**GOOD, "verdict": "true_positive"})
        self.assertEqual(classify_rejections.classify(sent, content), "conclusive with missing context")


def row(sample, branch, label, verdict, status="200", case="variant", **extra):
    base = {"sample_id": sample, "branch": branch, "label": label, "case_type": case, "verdict": verdict,
            "http_status": status, "error_code": "" if status == "200" else "LLM_TIMEOUT", "rest_ms": "",
            "total_ms": "100", "provider_ms": "90", "provider_http": "200", "provider_error": "",
            "prompt_tokens": "", "completion_tokens": "", "cached_tokens": "", "served_model": "",
            "enrichment_status": "", "evidence_ctx": "0"}
    return {**base, **extra}


class SummaryTests(unittest.TestCase):
    def test_errors_are_their_own_column_and_unknown_is_not_scored(self):
        rows = [row("1", "B", "attack", "true_positive"), row("2", "B", "attack", "", status="504"),
                row("3", "B", "attack", "false_positive"), row("4", "B", "unknown", "false_positive"),
                row("5", "B", "benign", "false_positive", case="benign")]
        text = "\n".join(summarize_results.summarise(rows))
        self.assertIn("| attack | 1 | 1 | 0 | 1 |", text)
        self.assertIn("| unknown | 0 | 1 | 0 | 0 |", text)
        self.assertIn("correct among conclusive (attack/benign): 2/3", text)
        self.assertIn("missed attacks (attack -> false_positive): 1", text)

    def test_wilson_interval(self):
        self.assertEqual(summarize_results.wilson(0, 0), "-")
        self.assertEqual(summarize_results.wilson(10, 10), "10/10 [0.72-1.00]")


class CompareTests(unittest.TestCase):
    def write(self, tmp, name, rows):
        folder = Path(tmp) / "evaluation" / "results" / name
        folder.mkdir(parents=True)
        with (folder / "calls.csv").open("w", encoding="utf-8", newline="") as handle:
            writer = csv.DictWriter(handle, fieldnames=list(rows[0]))
            writer.writeheader()
            writer.writerows(rows)

    def test_flip_rate_counts_only_alerts_answered_in_every_run(self):
        with tempfile.TemporaryDirectory() as tmp, patch.object(compare_runs, "ROOT", Path(tmp)):
            self.write(tmp, "r1", [row("1", "B", "attack", "true_positive"), row("2", "B", "attack", "needs_context"),
                                   row("3", "B", "attack", "true_positive")])
            self.write(tmp, "r2", [row("1", "B", "attack", "true_positive"), row("2", "B", "attack", "true_positive"),
                                   row("3", "B", "attack", "", status="504")])
            text = "\n".join(compare_runs.compare(["r1", "r2"]))
        self.assertIn("verdict changed (f): 1/2 = 0.500; alerts with an error in at least one run: 1", text)
        self.assertIn("needs_context -> true_positive: 1", text)


if __name__ == "__main__":
    unittest.main()
