"""Week 11 real-time demo: webhook receiver and Splunk demo switch, offline (no Splunk, no LLM)."""

import json
import re
import sys
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "tools"))
import demo_realtime_receiver as receiver  # noqa: E402
import demo_realtime_splunk as switch  # noqa: E402

KEY = "v1:" + "a" * 64


def body(**payload) -> bytes:
    return json.dumps(payload).encode("utf-8")


class ReceiverTests(unittest.TestCase):
    def test_accepts_soc_lab_webhook_once_per_event_key(self):
        seen = set()
        good = body(search_name="SOC Lab - PS-001", sid="s1", result={"event_key": KEY, "rule_id": "PS-001"})
        status, reason, item = receiver.accept(good, seen)
        self.assertEqual((status, reason), (202, "queued"))
        self.assertEqual(item["result"]["event_key"], KEY)
        self.assertEqual(receiver.accept(good, seen)[:2], (200, "duplicate"))

    def test_rejects_other_bodies(self):
        cases = [b"not json", body(result=[]), body(search_name="Other", result={"event_key": KEY}),
                 body(search_name="SOC Lab - PS-001", result={"event_key": "v1:xyz"})]
        for case in cases:
            with self.subTest(case=case[:40]):
                status, _, item = receiver.accept(case, set())
                self.assertIsNone(item)
                self.assertGreaterEqual(status, 400)

    def test_off_peak_hours_match_deepseek_schedule(self):
        self.assertEqual(sorted(h for h in range(24) if receiver.off_peak(h)),
                         [0, 1, 2, 3, 4, 5, 6, 7, 11, 12, 17, 18, 19, 20, 21, 22, 23])

    def test_env_uses_frozen_settings_and_takes_no_key_for_mock(self):
        frozen = json.loads(receiver.FROZEN.read_text(encoding="utf-8"))["settings"]
        dotenv = {"SPLUNK_HOST": "127.0.0.1", "DEEPSEEK_API_KEY": "sk-test", "OTHER": "x"}
        env = receiver.triage_env("mock", dotenv, frozen)
        self.assertEqual(env["LLM_PROVIDER"], "mock")
        self.assertEqual(env["LLM_PROMPT_VERSION"], "week9-v2")
        self.assertEqual(env["ENRICHMENT_ENABLED"], "true")
        self.assertNotIn("DEEPSEEK_API_KEY", env)
        self.assertNotIn("OTHER", env)
        self.assertEqual(receiver.triage_env("deepseek", dotenv, frozen)["DEEPSEEK_API_KEY"], "sk-test")
        with self.assertRaises(ValueError):
            receiver.triage_env("deepseek", {}, frozen)

    ITEM = {"result": {"rule_id": "PS-001", "EventCode": "1", "host": "WIN10-CLIENT", "event_key": KEY,
                       "User": "LAB\\labuser", "soc_time_text": "100"}, "_search": "SOC Lab - PS-001", "_sid": "s1"}
    BASE = {"verdict": "needs_context", "severity": "high", "summary": "PS-001 reported event code 1.",
            "evidence": [{"field": "Image", "value": "powershell.exe"}], "mitre_techniques": ["T1059.001"],
            "next_steps": ["Review the alert."]}
    LLM = {"verdict": "true_positive", "severity": "high", "summary": "labuser ran it on WIN10-CLIENT | x",
           "next_steps": ["Isolate win10-client"],
           "evidence": [{"field": "CommandLine", "value": "C:\\Users\\labuser\\a.ps1 -enc AAA"},
                        {"field": "User", "value": "S-1-5-21-111-222-333-500", "ref": "ctx-1"}],
           "mitre_techniques": ["T1059.001"],
           "enrichment": {"status": "ok", "rows_used": 1, "rest_latency_ms": 300, "llm_latency_ms": 2000}}

    def lab(self):
        lab = receiver.Labeler({"hosts": ["dc01"], "users": [], "domains": [], "ips": []})
        lab.learn_row(self.ITEM["result"])
        return lab

    def test_labels_are_readable_and_stable(self):
        lab = self.lab()
        self.assertEqual(lab("labuser ran it on WIN10-CLIENT, then dc01"), "<USER> ran it on <HOST_2>, then <HOST>")
        self.assertEqual(lab("C:\\Users\\LABUSER\\x"), "C:\\Users\\<USER>\\x")
        self.assertEqual(lab("LAB\\labuser"), "<DOMAIN>\\<USER>")
        self.assertEqual(lab("S-1-5-21-111-222-333-500"), "S-1-5-21-<DOMAIN_ID>-500")
        self.assertEqual(lab("Administrators"), "Administrators")

    def test_screen_text_masks_lab_names(self):
        text = "\n".join(receiver.format_report(self.ITEM, (200, self.BASE, 0.004), (200, self.LLM, None, 2.5),
                                                150.0, 160.0, self.lab()))
        self.assertNotIn("WIN10-CLIENT", text.upper())
        self.assertNotIn("labuser", text.lower())
        self.assertIn("<USER> ran it on <HOST_2>", text)
        self.assertIn("TRUE_POSITIVE", text)
        self.assertIn("60 s", text)

    def test_comparison_shows_both_branches_on_one_line_each(self):
        lines = receiver.format_report(self.ITEM, (200, self.BASE, 0.004), (200, self.LLM, None, 2.5),
                                       150.0, 160.0, self.lab())
        verdict = next(line for line in lines if line.strip().startswith("Kết luận"))
        self.assertLess(verdict.index("NEEDS_CONTEXT"), verdict.index("TRUE_POSITIVE"))
        evidence = next(line for line in lines if line.strip().startswith("Bằng chứng"))
        self.assertIn("1 trường alert, 1 dòng ngữ cảnh", evidence)
        failed = receiver.format_report(self.ITEM, (200, self.BASE, 0.004),
                                        (502, {"error": {"code": "LLM_TIMEOUT"}}, None, 30.0), 150.0, 180.0, self.lab())
        self.assertTrue(any("LỖI LLM_TIMEOUT" in line for line in failed))

    def test_comparison_file_masks_names_and_counts_agreement(self):
        lab = self.lab()
        section = receiver.alert_markdown(self.ITEM, (200, self.BASE, 0.004), (200, self.LLM, None, 2.5),
                                          150.0, 160.0, lab)
        failed = receiver.alert_markdown(self.ITEM, (200, self.BASE, 0.004),
                                         (502, {"error": {"code": "LLM_TIMEOUT"}}, None, 30.0), 150.0, 180.0, lab)
        text = receiver.session_markdown(100.0, "deepseek-flash", [("NEEDS_CONTEXT", "TRUE_POSITIVE"),
                                                                   ("NEEDS_CONTEXT", "NEEDS_CONTEXT"),
                                                                   ("NEEDS_CONTEXT", "LỖI LLM_TIMEOUT")],
                                         [section, failed])
        self.assertNotIn("labuser", text.lower())
        self.assertNotIn("WIN10-CLIENT", text.upper())
        self.assertNotIn("333", text)
        self.assertIn("| Kết luận | needs_context | true_positive |", text)
        self.assertIn("<USER> ran it on <HOST_2> \\| x", text)  # cell separator escaped
        self.assertIn("`C:\\Users\\<USER>\\a.ps1 -enc AAA`", text)
        self.assertIn("Hai nhánh cùng kết luận: 1/2.", text)
        self.assertIn("| needs_context | 1 | 0 | 1 |", text)

    def test_comparison_file_lists_every_context_row(self):
        from splunk_context import ContextRow, EnrichmentResult

        rows = [ContextRow("ctx-1", "100", "1", "process", {"IntegrityLevel": "High", "User": "OTHERDOM\\svc_backup"}),
                ContextRow("ctx-2", "101", "1", "child_process", {"Image": "C:\\Windows\\System32\\conhost.exe"}),
                ContextRow("ctx-3", "102", "3", "process_io", {"DestinationIp": "10.9.8.7", "DestinationPort": "8080"})]
        capture = receiver.ContextCapture(lambda alert, row, remaining: EnrichmentResult("ok", rows=rows))
        result = capture(None, {}, 1.0)
        self.assertIs(capture.last, result)
        lab = self.lab()
        for row in rows:
            lab.learn_fields(row.fields)
        text = receiver.alert_markdown(self.ITEM, (200, self.BASE, 0.004), (200, self.LLM, None, 2.5),
                                       150.0, 160.0, lab, rows)
        self.assertIn("**ctx-1** · chính tiến trình đó · EventCode 1", text)
        self.assertIn("B' có trích", text.split("**ctx-1**")[1].split("\n")[0])
        self.assertNotIn("B' có trích", text.split("**ctx-2**")[1].split("\n")[0])
        self.assertIn("- IntegrityLevel: `High`", text)
        self.assertIn("conhost.exe", text)
        for name in ("svc_backup", "OTHERDOM", "10.9.8.7"):
            self.assertNotIn(name, text)
        empty = receiver.alert_markdown(self.ITEM, (200, self.BASE, 0.004), (200, self.LLM, None, 2.5),
                                        150.0, 160.0, lab, [])
        self.assertIn("(không có dòng nào)", empty)

    def test_branch_a_uses_the_evaluated_week8_profile(self):
        frozen = json.loads(receiver.FROZEN.read_text(encoding="utf-8"))["settings"]
        self.assertEqual(receiver.triage_env("mock", {}, frozen)["BASELINE_PROFILE"], "week8")


class SplunkSwitchTests(unittest.TestCase):
    def test_disable_restores_committed_draft(self):
        draft = switch.draft_values(switch.DEFAULT_CONF.read_text(encoding="utf-8"))
        self.assertEqual(draft["disabled"], "1")
        self.assertEqual(draft["is_scheduled"], "0")
        self.assertEqual(draft["action.webhook"], "0")
        self.assertEqual(draft["actions"], "")
        self.assertEqual((draft["dispatch.earliest_time"], draft["dispatch.latest_time"]), ("-7m@m", "-2m@m"))

    def test_disable_restores_each_rule_from_its_own_stanza(self):
        conf = switch.DEFAULT_CONF.read_text(encoding="utf-8")
        for rule in switch.RULES:
            with self.subTest(rule=rule):
                draft = switch.draft_values(conf, rule)
                self.assertEqual((draft["disabled"], draft["is_scheduled"], draft["action.webhook"]), ("1", "0", "0"))
        self.assertEqual(switch.draft_values(conf, "BF-001")["cron_schedule"], "2-59/5 * * * *")

    def test_rule_list(self):
        self.assertEqual(switch.parse_rules("all"), list(switch.RULES))
        self.assertEqual(switch.parse_rules("ps-001, CD-001,PS-001"), ["PS-001", "CD-001"])
        for bad in ("", "PS-002", "PS-001;CD-001"):
            with self.subTest(bad=bad), self.assertRaises(ValueError):
                switch.parse_rules(bad)

    def test_demo_mode_changes_only_the_listed_keys(self):
        demo = switch.demo_values(switch.DEFAULT_URL)
        draft = switch.draft_values(switch.DEFAULT_CONF.read_text(encoding="utf-8"))
        self.assertEqual(set(demo), set(draft))
        self.assertEqual(demo["alert.suppress.fields"], "event_key")
        self.assertEqual(demo["action.webhook.param.url"], "http://host.docker.internal:8766/webhook")

    def test_url_check(self):
        self.assertTrue(switch.URL_RE.fullmatch(switch.DEFAULT_URL))
        for bad in ("http://user:pw@host:8766/webhook", "ftp://host:8766/webhook", "http://host/webhook"):
            self.assertIsNone(switch.URL_RE.fullmatch(bad))


if __name__ == "__main__":
    unittest.main()
