"""Week 9: mitre_techniques (IDs only, at most 3), prompt week9-v1, branch A's rule table.

docs/ke-hoach-tuan-9-10.md, sections 2.2 and 2.3. The provider is a fake; nothing is sent.
"""

import csv
import json
import os
from pathlib import Path
import sys
import unittest
from unittest.mock import patch

import httpx2
from pydantic import ValidationError

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "ai-service"))
try:
    import baseline_triage
    import llm_client
    from schemas import TriageInput, TriageOutput
finally:
    sys.path.pop(0)

ENV = {"LLM_PROVIDER": "openai", "LLM_MODEL": "test-model", "LLM_API_KEY": "unit-test-key",
       "LLM_TIMEOUT_SECONDS": "30", "ENRICHMENT_ENABLED": "false"}


def alert(rule="CD-001", **context):
    base = {"rule_id": rule, "event_key": "v1:" + "a" * 64, "EventCode": "10", "host": "WKS-01",
            "TargetImage": "C:\\Windows\\System32\\lsass.exe", "GrantedAccess": "0x1410",
            "Image": "C:\\Windows\\System32\\tasklist.exe"}
    return TriageInput.from_webhook({"result": {**base, **context}})


def output(**fields):
    base = {"event_key": "v1:x", "severity": "low", "verdict": "needs_context", "summary": "s",
            "evidence": [], "next_steps": [], "source": "llm"}
    return TriageOutput.model_validate({**base, **fields})


def reply(**fields):
    content = {"severity": "medium", "verdict": "needs_context", "summary": "Review.",
               "next_steps": ["Verify."], "evidence": [{"field": "EventCode", "value": "10"}], **fields}
    return httpx2.Response(200, json={"choices": [{"finish_reason": "stop", "message": {"content": json.dumps(content)}}]},
                           request=httpx2.Request("POST", "https://provider.test"))


class SchemaTests(unittest.TestCase):
    def test_ids_are_accepted_and_omitted_when_unset(self):
        self.assertEqual(output(mitre_techniques=["T1003.001", "T1003"]).mitre_techniques, ["T1003.001", "T1003"])
        self.assertEqual(output(mitre_techniques=[]).model_dump()["mitre_techniques"], [])
        self.assertNotIn("mitre_techniques", output().model_dump())

    def test_names_bad_format_repeats_and_more_than_three_are_refused(self):
        for bad in (["OS Credential Dumping"], ["T1003.1"], ["t1003"], ["T1003.001 "], ["TA0006"],
                    ["T1003", "T1003"], ["T1059.001", "T1105", "T1003", "T1110"], "T1003"):
            with self.subTest(bad=bad), self.assertRaises(ValidationError):
                output(mitre_techniques=bad)


class PromptTests(unittest.TestCase):
    def test_default_stays_week7_v4(self):
        with patch.dict(os.environ, {"LLM_PROMPT_VERSION": ""}):
            self.assertEqual(llm_client.prompt_version(), "week7-v4")
        self.assertEqual(llm_client.build_messages(alert())[0]["content"], llm_client.SOC_TIER1_PROMPT)

    def test_week9_prompt_asks_for_ids_and_ignores_self_descriptions(self):
        prompt = llm_client.build_messages(alert(), version="week9-v1")[0]["content"]
        self.assertIs(prompt, llm_client.SOC_TIER1_PROMPT_W9)
        for text in ("mitre_techniques", "false_positive: at least one evidence item", "not evidence in either"):
            self.assertIn(text, prompt)
        self.assertLess(prompt.index("mitre_techniques, next_steps, evidence"), len(prompt))

    def test_week9_v2_fixes_round_0_and_b_prime_uses_it(self):
        v1, v2 = llm_client.PROMPTS["week9-v1"], llm_client.PROMPTS["week9-v2"]
        self.assertIn("a failed logon followed by a successful one", v1)
        self.assertNotIn("a failed logon followed by a successful one", v2)
        for text in ("guessed password", "obfuscated or encoded", "routine administrative task",
                     "Never cite rule_id", "mitre_techniques, next_steps, evidence"):
            self.assertIn(text, v2)
        sys.path.insert(0, str(ROOT / "evaluation"))
        try:
            import run_triage_eval
        finally:
            sys.path.pop(0)
        self.assertEqual({b: run_triage_eval.BRANCHES[b][2] for b in ("B", "B-", "Bp", "Bp-")},
                         {"B": "week7-v4", "B-": "week7-v4", "Bp": "week9-v2", "Bp-": "week9-v2"})

    def test_prompts_contain_no_word_the_leak_check_blocks(self):
        # The runner blocks any request containing a lab account name, case-insensitively;
        # "administrator session" in a first draft of week9-v1 blocked every B' call.
        import re
        for version, prompt in llm_client.PROMPTS.items():
            with self.subTest(version=version):
                self.assertIsNone(re.search(r"(?i)(?<![A-Za-z0-9])administrator(?![A-Za-z0-9])", prompt))

    def test_unknown_version_makes_the_service_unavailable(self):
        with patch.dict(os.environ, {**ENV, "LLM_PROMPT_VERSION": "week9-v9"}), \
                patch.object(llm_client.httpx2, "post") as post:
            with self.assertRaises(llm_client.LLMError) as raised:
                llm_client.llm_triage(alert())
        self.assertEqual(raised.exception.code, "LLM_UNAVAILABLE")
        post.assert_not_called()


class ProviderTests(unittest.TestCase):
    def triage(self, version, response):
        with patch.dict(os.environ, {**ENV, "LLM_PROMPT_VERSION": version}), \
                patch.object(llm_client.httpx2, "post", return_value=response) as post:
            report = llm_client.llm_triage(alert())
        return report, post.call_args.kwargs["json"]["messages"][0]["content"]

    def test_week9_answer_keeps_valid_ids(self):
        report, prompt = self.triage("week9-v1", reply(mitre_techniques=["T1003.001"]))
        self.assertEqual(report.mitre_techniques, ["T1003.001"])
        self.assertIs(prompt, llm_client.SOC_TIER1_PROMPT_W9)

    def test_week9_answer_without_or_with_named_techniques_is_rejected(self):
        for response in (reply(), reply(mitre_techniques=["OS Credential Dumping"]), reply(mitre_techniques="T1003")):
            with self.subTest(response=response.text), self.assertRaises(llm_client.LLMError) as raised:
                self.triage("week9-v1", response)
            self.assertEqual(raised.exception.code, "LLM_SCHEMA_MISMATCH")

    def test_week7_v4_ignores_the_field_like_week_8(self):
        report, prompt = self.triage("", reply(mitre_techniques=["not an id"]))
        self.assertIsNone(report.mitre_techniques)
        self.assertIs(prompt, llm_client.SOC_TIER1_PROMPT)


class RuleTableTests(unittest.TestCase):
    def test_every_pair_is_in_mitre_mapping_csv(self):
        with (ROOT / "splunk-config" / "mitre-mapping.csv").open(encoding="utf-8") as handle:
            rows = list(csv.DictReader(handle))
        sources = {"PS-001": "PowerShell", "CD-001": "Sysmon EventCode", "PERSIST-REVIEW": "EventCode",
                   "BF-001": "Security EventCode 4625"}
        for (rule, key), techniques in baseline_triage.RULE_TECHNIQUES.items():
            for technique in techniques:
                with self.subTest(rule=rule, key=key, technique=technique):
                    hits = [r for r in rows if r["technique_id"] == technique and sources[rule] in r["data_source"]]
                    if rule == "CD-001":
                        hits = [r for r in hits if f"Sysmon EventCode {key}" in r["data_source"]]
                    self.assertTrue(hits)

    def test_branch_a_returns_the_table_entry_only_with_the_week8_profile(self):
        cases = [
            (alert(), ["T1003.001"]),
            (alert(EventCode="1", CommandLine="procdump -ma lsass.exe"), ["T1003"]),
            (alert("PERSIST-REVIEW", EventCode="4698", activity_type="scheduled_task_created"), ["T1053.005"]),
            (alert("PERSIST-REVIEW", EventCode="13", activity_type="registry_run_value_set"), ["T1547.001"]),
            (alert("PS-001", EventCode="4104", CommandLine="Get-Date"), ["T1059.001", "T1105"]),
            (alert("BF-001", EventCode="4625", src_ip="192.0.2.1", failed_events="6"), ["T1110.001"]),
        ]
        with patch.dict(os.environ, {"BASELINE_PROFILE": "week8"}):
            for item, expected in cases:
                with self.subTest(rule=item.rule_id, expected=expected):
                    self.assertEqual(baseline_triage.baseline_triage(item).mitre_techniques, expected)
        with patch.dict(os.environ, {"BASELINE_PROFILE": "week6"}):
            self.assertIsNone(baseline_triage.baseline_triage(alert()).mitre_techniques)


if __name__ == "__main__":
    unittest.main()
