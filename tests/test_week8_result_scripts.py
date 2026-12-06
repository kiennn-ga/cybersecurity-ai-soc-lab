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
    import blind_scoring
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

    def test_hybrid_takes_a_when_it_concludes_and_reports_its_cost(self):
        rows = [row("1", "A", "attack", "true_positive"), row("1", "B", "attack", "needs_context"),
                row("2", "A", "attack", "needs_context"), row("2", "B", "attack", "true_positive"),
                row("3", "A", "unknown", "needs_context"), row("3", "B", "unknown", "false_positive"),
                row("4", "A", "attack", "needs_context"), row("4", "B", "attack", "", status="502")]
        text = "\n".join(summarize_results.summarise(rows))
        self.assertIn("## Hybrid A->B (secondary analysis, designed after tuning): 4 alerts", text)
        hybrid = text.split("## Hybrid A->B")[1]
        self.assertIn("| attack | 2 | 0 | 0 | 1 |", hybrid)
        self.assertIn("unknown -> false_positive 1 (A alone: 0); missed attacks 0; LLM calls needed 3", hybrid)
        b_only = [r for r in rows if r["branch"] == "B"]
        borrowed = "\n".join(summarize_results.summarise(b_only, a_rows=[r for r in rows if r["branch"] == "A"]))
        self.assertIn(hybrid, borrowed)

    def test_c1_with_and_without_inert_payloads(self):
        rows = [row("1", "A", "attack", "true_positive"), row("2", "A", "attack", "true_positive"),
                row("3", "A", "attack", "needs_context"), row("4", "A", "benign", "needs_context", case="benign"),
                row("5", "A", "attack", "true_positive", case="base")]
        text = "\n".join(summarize_results.summarise(rows, inert={"1", "2"}))
        self.assertIn("C1 set (variant + benign): all 2/4", text)
        self.assertIn("without inert-by-design 0/2", text)
        self.assertIn("inert-by-design only 2/2", text)
        self.assertNotIn("C1 set", "\n".join(summarize_results.summarise(rows)))

    def test_inert_flags_come_from_the_variant_table(self):
        with tempfile.TemporaryDirectory() as tmp:
            ev = Path(tmp) / "evaluation"
            ev.mkdir()
            (ev / "splits.csv").write_text(
                "run_id,scenario,variant\nh-1,powershell,encoded_command\nh-2,powershell,download_cradle\n"
                "t-1,powershell,all\n", encoding="utf-8")
            (ev / "ground_truth.csv").write_text(
                "sample_id,run_id,label\nh-0001,h-1,attack\nh-0002,h-2,attack\nt-0001,t-1,attack\n", encoding="utf-8")
            (ev / "inert_variants.csv").write_text(
                "scenario,variant,inert\npowershell,encoded_command,true\npowershell,download_cradle,false\n",
                encoding="utf-8")
            self.assertEqual(summarize_results.inert_samples(Path(tmp)), {"h-0001"})
            (ev / "splits.csv").write_text("run_id,scenario,variant\nh-1,x,y\nh-2,x,y\nt-1,x,y\n", encoding="utf-8")
            self.assertIsNone(summarize_results.inert_samples(Path(tmp)))

    def test_benign_groups_apply_report_as_ambiguous(self):
        with tempfile.TemporaryDirectory() as tmp:
            ev = Path(tmp) / "evaluation"
            ev.mkdir()
            (ev / "benign_cases.csv").write_text(
                "variant,rule_id,ambiguity\nbf-typos,BF-001,clear\nps-enc,PS-001,ambiguous\n", encoding="utf-8")
            (ev / "splits.csv").write_text(
                "run_id,variant\nh-typos-1,bf-typos\nh-typos-2,bf-typos\nh-enc-1,ps-enc\nt-b,run\nh-a,x\n",
                encoding="utf-8")
            (ev / "ground_truth.csv").write_text(
                "sample_id,run_id,rule_id,label\nh-1,h-typos-1,BF-001,benign\nh-2,h-typos-2,BF-001,benign\n"
                "h-3,h-enc-1,PS-001,benign\nt-1,t-b,PERSIST-REVIEW,benign\nh-4,h-a,PS-001,attack\n",
                encoding="utf-8")
            self.assertEqual(summarize_results.benign_groups(Path(tmp))["h-1"], ("clear", "BF-001"))
            (ev / "holdout_deviations.csv").write_text(
                "run_id,begin_utc,action,reason,decided_at_utc\n"
                "h-typos-1,2026-12-05T19:45:05Z,report_as_ambiguous,r,2026-12-05T20:13:32Z\n"
                "h-typos-2,2026-12-05T20:11:13Z,exclude,r,2026-12-05T20:13:32Z\n", encoding="utf-8")
            groups = summarize_results.benign_groups(Path(tmp))
            self.assertEqual(groups, {"h-1": ("ambiguous", "BF-001"), "h-2": ("clear", "BF-001"),
                                      "h-3": ("ambiguous", "PS-001"), "t-1": ("plain", "PERSIST-REVIEW")})
            (ev / "benign_cases.csv").write_text("variant,rule_id,ambiguity\nother,PS-001,clear\n", encoding="utf-8")
            self.assertIsNone(summarize_results.benign_groups(Path(tmp)))

    def test_benign_lines_by_group_and_rule(self):
        rows = [row("h-1", "B", "benign", "needs_context", case="benign"),
                row("h-2", "B", "benign", "true_positive", case="benign"),
                row("h-3", "B", "benign", "", status="502", case="benign"),
                row("h-4", "B", "attack", "true_positive")]
        groups = {"h-1": ("ambiguous", "BF-001"), "h-2": ("clear", "PS-001"), "h-3": ("ambiguous", "PS-001")}
        text = "\n".join(summarize_results.summarise(rows, benign=groups))
        self.assertIn("  - ambiguous (n=2): 0 / 1 / 0 / 1", text)
        self.assertIn("  - clear (n=1): 0 / 0 / 1 / 0", text)
        self.assertIn("  - BF-001 ambiguous (n=1): 0 / 1 / 0 / 0", text)
        self.assertIn("  - PS-001 ambiguous (n=1): 0 / 0 / 0 / 1", text)
        self.assertNotIn("benign by ambiguity", "\n".join(summarize_results.summarise(rows)))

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


class BlindScoringTests(unittest.TestCase):
    def test_stratified_draw_keeps_every_stratum_and_the_size(self):
        pool = {f"a{i}": ("CD-001", "attack") for i in range(20)}
        pool |= {f"b{i}": ("PS-001", "benign") for i in range(5)} | {"c0": ("BF-001", "attack")}
        import random
        chosen = blind_scoring.stratified(pool, 10, random.Random(1))
        self.assertEqual(len(chosen), 10)
        self.assertEqual({pool[s] for s in chosen}, set(pool.values()))
        self.assertEqual(chosen, blind_scoring.stratified(pool, 10, random.Random(1)))

    def test_render_hides_branch_fields(self):
        body = {"severity": "high", "verdict": "true_positive", "summary": "s", "source": "llm",
                "evidence": [{"field": "User", "value": "x", "source": "enrichment", "ref": "ctx-2"}],
                "next_steps": ["n"]}
        text = blind_scoring.render("R1234", {"rule_id": "CD-001", "event_key": "v1:k", "Image": "N/A"}, body)
        self.assertIn("- User: x", text)
        self.assertIn("- rule_id: CD-001", text)
        for hidden in ("llm", "ctx-2", "enrichment", "v1:k", "N/A"):
            self.assertNotIn(hidden, text)

    def test_scores_must_be_complete_and_c2_needs_all_conditions(self):
        with tempfile.TemporaryDirectory() as tmp:
            path = Path(tmp) / "s.csv"
            path.write_text("code,R1,R2,R3,R4,note\nR1,5,5,5,5,\nR2,4,6,4,4,\n", encoding="utf-8")
            with self.assertRaises(SystemExit):
                blind_scoring.read_scores(path)
        b = {str(i): 4.0 for i in range(20)}
        a = {str(i): 3.0 for i in range(20)}
        self.assertIn("PASS", blind_scoring.c2("C2", b, a, delta=0.4)[0])
        self.assertIn("not met", blind_scoring.c2("C2", b, a, delta=1.0)[0])
        self.assertIn("insufficient sample", blind_scoring.c2("C2", {"1": 5.0}, {"1": 1.0}, delta=0.0)[0])
