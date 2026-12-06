"""Week 8 day 2: Splunk context templates for all four core rules (offline).

PS-001 gains a Sysmon 1 branch, CD-001 leaves draft, PERSIST-REVIEW and BF-001 are new.
REST goes to an httpx2.MockTransport; tests check the SPL that would be sent, input
validation before any call, and how results become ctx-n rows. The same templates were
checked on the lab Splunk on day 2 (docs/week8-day2.md).
"""

import json
import os
from pathlib import Path
import sys
import unittest
from unittest.mock import patch
from urllib.parse import parse_qs

import httpx2
from fastapi.testclient import TestClient

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "ai-service"))
try:
    from llm_client import DEEPSEEK_URL
    from main import app
    from splunk_context import (
        EnrichmentConfig, FIELD_ALLOWLIST, QUERIES, bf001_query, cd001_query, fetch_context,
        persist_query, ps001_query, to_rows,
    )
finally:
    sys.path.pop(0)

GUID = "{AAAA1111-2222-3333-4444-555555555555}"
CFG = EnrichmentConfig(enabled=True, username="reader", password="secret", base_url="https://splunk.test:8089")
BASE = {"host": "FIXTURE-HOST", "_time": "1800000000.250"}
PS1 = {**BASE, "rule_id": "PS-001", "EventCode": "1", "ProcessGuid": GUID}
CD10 = {**BASE, "rule_id": "CD-001", "EventCode": "10", "SourceProcessGUID": GUID}
CD1 = {**BASE, "rule_id": "CD-001", "EventCode": "1", "ProcessGuid": GUID}
EVIL = 'x" OR index=* | delete "'
PERSIST = {
    "1": {**BASE, "rule_id": "PERSIST-REVIEW", "EventCode": "1",
          "CommandLine": f'schtasks /create /tn "{EVIL}"', "Image": "C:\\Windows\\System32\\schtasks.exe"},
    "13": {**BASE, "rule_id": "PERSIST-REVIEW", "EventCode": "13",
           "TargetObject": f"HKU\\S-1-5-21-1-2-3-1001\\Software\\Microsoft\\Windows\\CurrentVersion\\Run\\{EVIL}"},
    "4698": {**BASE, "rule_id": "PERSIST-REVIEW", "EventCode": "4698", "TaskName": f"\\{EVIL}",
             "TaskContent": f"&lt;Command&gt;{EVIL}&lt;/Command&gt;"},
}
BF = {**BASE, "rule_id": "BF-001", "EventCode": "4625", "src_ip": "192.0.2.10", "User": "Test_User",
      "first_seen": "1800000010.500", "last_seen": "1800000200.000", "failed_events": "12"}


class FakeSplunk:
    def __init__(self, results=()):
        self.requests = []
        self.results = list(results)

    def __call__(self, request):
        self.requests.append(request)
        return httpx2.Response(200, json={"results": self.results})

    def client(self):
        return httpx2.Client(transport=httpx2.MockTransport(self))

    def form(self):
        return {k: v[0] for k, v in parse_qs(self.requests[0].content.decode()).items()}


def fetch(rule, row, cfg=CFG, results=()):
    fake = FakeSplunk(results)
    result = fetch_context(rule, row, cfg, client=fake.client())
    return result, fake


class CoverageTests(unittest.TestCase):
    def test_all_four_core_rules_have_a_template(self):
        self.assertEqual(set(QUERIES), {"PS-001", "CD-001", "PERSIST-REVIEW", "BF-001"})

    def test_every_template_is_one_call_within_the_role_limits(self):
        for rule, row in (("PS-001", PS1), ("CD-001", CD10), ("CD-001", CD1), ("BF-001", BF),
                          *(("PERSIST-REVIEW", r) for r in PERSIST.values())):
            with self.subTest(rule=rule, code=row["EventCode"]):
                result, fake = fetch(rule, row)
                self.assertEqual((result.status, len(fake.requests)), ("empty", 1))
                form = fake.form()
                self.assertLessEqual(float(form["latest_time"]) - float(form["earliest_time"]), 3600)
                self.assertIn("| head 30", form["search"])
                self.assertTrue(form["search"].endswith("| fields - _raw"))


class Ps001ProcessTests(unittest.TestCase):
    def test_sysmon1_alert_joins_on_its_own_process_guid(self):
        query = ps001_query(PS1, CFG)
        g = GUID.lower()
        self.assertTrue(query.spl.startswith('search index=windows_sysmon host="FIXTURE-HOST" EventCode IN (1,3,10,11)'))
        for arm in (f'lower(ProcessGuid)="{g}", "process"', f'lower(ParentProcessGuid)="{g}", "child_process"',
                    f'lower(SourceProcessGUID)="{g}", "process_access"', f'lower(ProcessGuid)="{g}", "process_io"'):
            self.assertIn(arm, query.spl)
        self.assertEqual(query.indexes, frozenset({"windows_sysmon"}))
        self.assertEqual((query.earliest, query.latest), (1799999700.25, 1800000300.25))

    def test_sysmon1_alert_needs_a_valid_process_guid(self):
        for guid in (None, "", "not-a-guid", GUID + '" OR "1"="1'):
            with self.subTest(guid=guid):
                result, fake = fetch("PS-001", {**PS1, "ProcessGuid": guid})
                self.assertEqual((result.status, result.reason), ("invalid_input", "invalid_ProcessGuid"))
                self.assertEqual(fake.requests, [])

    def test_4104_branch_is_unchanged(self):
        row = {**BASE, "EventCode": "4104", "ScriptBlockId": "0f8c1e2a-3b4d-4c5e-8f6a-7b8c9d0e1f2a"}
        self.assertIn("EventCode=4104 ScriptBlockId=", ps001_query(row, CFG).spl)


class Cd001Tests(unittest.TestCase):
    def test_sysmon10_uses_the_source_guid_and_sysmon1_its_own_guid(self):
        for row in (CD10, CD1, {**CD10, "SourceProcessGUID": None, "SourceProcessGuid": GUID}):
            with self.subTest(code=row["EventCode"]):
                spl = cd001_query(row, CFG).spl
                self.assertIn(f'lower(ProcessGuid)="{GUID.lower()}", "process"', spl)
                self.assertIn('"file_write"', spl)
                self.assertIn('"debug_library"', spl)

    def test_repeated_accesses_are_folded_with_a_count(self):
        spl = cd001_query(CD10, CFG).spl
        self.assertIn('soc_fold=if(soc_rel="process_access", lower(TargetImage)."|".GrantedAccess, _cd)', spl)
        self.assertIn("dedup soc_fold", spl)
        self.assertIn("access_count", FIELD_ALLOWLIST["10"])

    def test_other_event_codes_and_bad_guids_are_rejected(self):
        self.assertEqual(fetch("CD-001", {**CD10, "EventCode": "11"})[0].reason, "invalid_EventCode")
        self.assertEqual(fetch("CD-001", {**CD10, "SourceProcessGUID": EVIL})[0].reason, "invalid_SourceProcessGUID")
        self.assertEqual(fetch("CD-001", {**CD1, "ProcessGuid": None})[0].reason, "invalid_ProcessGuid")


class PersistTests(unittest.TestCase):
    def test_alert_strings_never_reach_the_spl(self):
        for code, row in PERSIST.items():
            with self.subTest(code=code):
                spl = persist_query(row, CFG).spl
                self.assertNotIn(EVIL, spl)
                self.assertNotIn("index=*", spl)
                self.assertNotIn("delete", spl)

    def test_anchor_is_the_alert_event_at_its_time(self):
        anchors = {
            "1": 'EventCode=1 AND abs(_time-1800000000.250)<=0.5 AND match(Image, "(?i)\\\\\\\\(schtasks|reg)\\\\.exe$")',
            "13": 'EventCode=13 AND abs(_time-1800000000.250)<=0.5 AND match(TargetObject, "(?i)\\\\\\\\currentversion',
            "4698": "EventCode=4698 AND abs(_time-1800000000.250)<=0.5",
        }
        for code, anchor in anchors.items():
            with self.subTest(code=code):
                spl = persist_query(PERSIST[code], CFG).spl
                self.assertIn(f"eval soc_anchor=if({anchor}", spl)
                self.assertIn("eventstats max(eval(if(soc_anchor=1, lower(ProcessGuid), null()))) AS soc_guid", spl)

    def test_relations_per_alert_source(self):
        expected = {
            "1": ("alert_event", "parent_process", "child_process", "registry_set", "task_created"),
            "13": ("writer_process", "registry_set"),
            "4698": ("task_created", "creator_process"),
        }
        all_relations = {r for rels in expected.values() for r in rels}
        for code, relations in expected.items():
            with self.subTest(code=code):
                spl = persist_query(PERSIST[code], CFG).spl
                case = spl.split("eval soc_rel=case(", 1)[1].split(") | where", 1)[0]
                for rel in all_relations:
                    self.assertEqual(f'"{rel}"' in case, rel in relations, rel)

    def test_creator_process_keeps_only_the_latest_pid_match(self):
        spl = persist_query(PERSIST["4698"], CFG).spl
        self.assertIn("ProcessId=soc_pid AND _time<=1800000000.250", spl)
        self.assertIn('where soc_rel!="creator_process" OR _time=soc_last', spl)

    def test_needs_windows_security_and_a_supported_event_code(self):
        cfg = EnrichmentConfig(enabled=True, username="u", password="p",
                               indexes=frozenset({"windows_sysmon", "windows_powershell"}))
        self.assertEqual(fetch("PERSIST-REVIEW", PERSIST["4698"], cfg)[0].reason, "index_not_allowed")
        self.assertEqual(fetch("PERSIST-REVIEW", {**PERSIST["13"], "EventCode": "12"})[0].reason, "invalid_EventCode")

    def test_task_command_is_extracted_and_unescaped(self):
        spl = persist_query(PERSIST["4698"], CFG).spl
        self.assertIn('rex field=TaskContent "(?s)(?:<|&lt;)Command(?:>|&gt;)(?<task_command>.*?)', spl)
        rows, _ = to_rows([{"EventCode": "4698", "soc_epoch": "1800000000.250", "_cd": "3:9", "index": "windows_security",
                            "soc_rel": "task_created", "TaskName": "\\T", "TaskContent": "<xml>...</xml>",
                            "task_command": "cmd.exe", "task_arguments": "/c echo &quot;a &amp; b&quot;"}], CFG)
        self.assertEqual(rows[0].fields, {"TaskName": "\\T", "task_command": "cmd.exe", "task_arguments": '/c echo "a & b"'})


class Bf001Tests(unittest.TestCase):
    def test_query_window_spans_the_bucket_and_lockouts_are_not_host_scoped(self):
        query = bf001_query(BF, CFG)
        self.assertEqual((query.earliest, query.latest), (1800000000.25 - 300, 1800000200.0 + 300))
        self.assertTrue(query.spl.startswith(
            'search index=windows_security ((host="FIXTURE-HOST" EventCode IN (4624,4625)) OR EventCode=4740)'))
        self.assertIn('soc_ip="192.0.2.10" AND (LogonType=3 OR LogonType=10), "logon_success_same_source"', query.spl)
        self.assertIn('EventCode=4740 AND soc_user="test_user", "account_lockout"', query.spl)
        self.assertIn('where EventCode=4625 AND soc_ip="192.0.2.10" | stats count AS failure_count', query.spl)
        self.assertEqual(query.indexes, frozenset({"windows_security"}))

    def test_ipv6_source_is_accepted(self):
        self.assertIn('soc_ip="2001:db8::1"', bf001_query({**BF, "src_ip": "2001:db8::1"}, CFG).spl)

    def test_values_placed_in_the_spl_are_validated(self):
        cases = [
            ("src_ip", EVIL, "invalid_src_ip"), ("src_ip", "999.1.1.1", "invalid_src_ip"), ("src_ip", None, "invalid_src_ip"),
            ("User", EVIL, "invalid_User"), ("User", "a b", "invalid_User"), ("User", "", "invalid_User"),
            ("first_seen", "now", "invalid_first_seen"), ("last_seen", "1800000000 | x", "invalid_last_seen"),
            ("last_seen", "1800009999", "invalid_first_seen"),  # window would exceed the role's 1 h cap
            ("EventCode", "4624", "invalid_EventCode"),
        ]
        for field, value, reason in cases:
            with self.subTest(field=field, value=value):
                result, fake = fetch("BF-001", {**BF, field: value})
                self.assertEqual((result.status, result.reason), ("invalid_input", reason))
                self.assertEqual(fake.requests, [])

    def test_aggregated_rows_get_ids_and_an_empty_cd_in_the_trace(self):
        results = [
            {"EventCode": "4625", "soc_epoch": "1800000010.500", "index": "windows_security",
             "soc_rel": "failures_by_account", "TargetUserName": "test_user", "failure_count": "12"},
            {"EventCode": "4740", "soc_epoch": "1800000150.000", "_cd": "7:42", "index": "windows_security",
             "soc_rel": "account_lockout", "TargetUserName": "test_user", "TargetDomainName": "CALLER-PC"},
        ]
        result, _ = fetch("BF-001", BF, results=results)
        self.assertEqual([(r.id, r.relation, r.fields) for r in result.rows], [
            ("ctx-1", "failures_by_account", {"TargetUserName": "test_user", "failure_count": "12"}),
            ("ctx-2", "account_lockout", {"TargetUserName": "test_user", "TargetDomainName": "CALLER-PC"}),
        ])
        self.assertEqual(result.trace[0]["_cd"], "")


class EndToEndWithRedactionTests(unittest.TestCase):
    """Day 1 + day 2: a BF-001 alert with Splunk context goes to DeepSeek redacted, and
    evidence citing a redacted context row is accepted and restored."""

    def setUp(self):
        results = [
            {"EventCode": "4624", "soc_epoch": "1800000250.000", "_cd": "7:50", "index": "windows_security",
             "soc_rel": "logon_success_same_source", "TargetUserName": "test_user", "TargetDomainName": "ACME",
             "LogonType": "3", "IpAddress": "192.0.2.10", "WorkstationName": "KALI-BOX",
             "AuthenticationPackageName": "NTLM"},
        ]
        self.enterContext(patch.dict(os.environ, {
            "LLM_PROVIDER": "deepseek", "LLM_MODEL": "deepseek-flash", "DEEPSEEK_API_KEY": "sk-unit-test",
            "LLM_API_KEY": "", "LLM_REDACT_NAMES_FILE": "", "LLM_REDACT_MAP_FILE": "", "LLM_TEMPERATURE": "",
            "LLM_REASONING_EFFORT": "", "ENRICHMENT_ENABLED": "true", "SPLUNK_REST_URL": "https://splunk.test:8089",
            "SPLUNK_TRIAGE_USERNAME": "reader", "SPLUNK_TRIAGE_PASSWORD": "secret", "SPLUNK_CA_FILE": "",
            "ENRICHMENT_INDEXES": "windows_sysmon,windows_powershell,windows_security"}))
        import redaction
        self.enterContext(patch.object(redaction, "DEFAULT_NAMES_FILE", ROOT / ".local" / "no-such-names.json"))
        real_client = httpx2.Client
        self.enterContext(patch("splunk_context.httpx2.Client", side_effect=lambda **_: real_client(
            transport=httpx2.MockTransport(lambda request: httpx2.Response(200, json={"results": results})))))
        self.bodies = []

        def provider(url, **kwargs):
            self.bodies.append(kwargs["json"])
            data = json.loads(kwargs["json"]["messages"][1]["content"])
            row = data["enrichment"]["rows"][0]
            content = {"severity": "high", "verdict": "needs_context", "summary": "Success after failures.",
                       "evidence": [{"field": "IpAddress", "value": row["fields"]["IpAddress"],
                                     "source": "enrichment", "ref": row["id"]}],
                       "next_steps": ["Check the session."]}
            return httpx2.Response(200, json={"choices": [{"finish_reason": "stop", "message": {
                "content": json.dumps(content)}}]}, request=httpx2.Request("POST", DEEPSEEK_URL))
        self.enterContext(patch("llm_client.httpx2.post", side_effect=provider))
        self.client = self.enterContext(TestClient(app))

    def test_context_row_is_redacted_on_the_wire_and_restored_in_the_report(self):
        payload = {"result": {**BF, "event_key": "v1:" + "cd" * 32, "CommandLine": "Repeated logons",
                              "Image": "N/A", "ParentImage": "N/A", "ParentCommandLine": "N/A"}}
        response = self.client.post("/triage", params={"mode": "llm"}, json=payload)
        self.assertEqual(response.status_code, 200, response.text)
        wire = json.dumps(self.bodies[0]).casefold()
        for original in ("192.0.2.10", "test_user", "fixture-host", "kali-box", "acme"):
            self.assertNotIn(original, wire)
        report = response.json()
        self.assertEqual(report["evidence"], [{"field": "IpAddress", "value": "192.0.2.10",
                                               "source": "enrichment", "ref": "ctx-1"}])
        self.assertEqual(report["enrichment"]["status"], "ok")


if __name__ == "__main__":
    unittest.main()
