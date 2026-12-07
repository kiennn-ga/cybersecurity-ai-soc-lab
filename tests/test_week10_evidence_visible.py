"""Week 10: the evidence-visibility check (evaluation/check_evidence_visible.py)."""

import json
from pathlib import Path
import sys
import unittest

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "evaluation"))
import check_evidence_visible as cev  # noqa: E402


def message(context: dict, rows: list[dict] | None = None) -> str:
    return json.dumps({"rule_id": "x", "context": context,
                       "enrichment": {"status": "ok", "rows": rows or []}})


def row(code: str, relation: str, **fields) -> dict:
    return {"id": "ctx-1", "event_code": code, "relation": relation, "fields": fields}


class PowerShellTests(unittest.TestCase):
    launcher = [row("1", "process", Image="powershell.exe")]

    def test_download_with_a_variable_url_has_no_visible_destination(self):
        sent = message({"CommandLine": "$wc.DownloadFile($Uri, $out)"}, self.launcher)
        self.assertEqual(cev.check_alert("PS-001", sent, []), ["network_destination"])

    def test_literal_url_or_a_connection_row_answers_the_destination(self):
        sent = message({"CommandLine": "$wc.DownloadFile('http://intranet.lab/notes', $out)"}, self.launcher)
        self.assertEqual(cev.check_alert("PS-001", sent, []), [])
        sent = message({"CommandLine": "Invoke-WebRequest $u"},
                       self.launcher + [row("3", "network", DestinationIp="<IP-1>")])
        self.assertEqual(cev.check_alert("PS-001", sent, []), [])

    def test_redacted_hosts_still_count_as_literal(self):
        for url in ("http://IP-1:8000/notes", "https://portal.DOMAIN-1/notes", "http://HOST-2/x"):
            sent = message({"CommandLine": f"Invoke-WebRequest '{url}'"}, self.launcher)
            self.assertEqual(cev.check_alert("PS-001", sent, []), [], url)

    def test_no_network_api_means_the_question_does_not_apply(self):
        sent = message({"CommandLine": "Get-ChildItem C:\\ProgramData"}, self.launcher)
        self.assertEqual(cev.check_alert("PS-001", sent, []), [])

    def test_missing_launcher_and_case_regex_are_reported(self):
        sent = message({"CommandLine": "Get-Date"})
        self.assertEqual(cev.check_alert("PS-001", sent, ["X509Certificate2"]),
                         ["launcher", "case:X509Certificate2"])


class PersistenceTests(unittest.TestCase):
    action = {"CommandLine": "reg add HKLM\\...\\RunOnce /v X /d \"cmd /c rmdir C:\\ProgramData\\X\""}

    def test_interactive_shell_parent_gives_no_provenance(self):
        sent = message({**self.action, "ParentCommandLine": "\"C:\\Windows\\System32\\WindowsPowerShell\\v1.0\\powershell.exe\""})
        self.assertEqual(cev.check_alert("PERSIST-REVIEW", sent, []), ["provenance"])

    def test_installer_script_in_the_parent_chain_gives_provenance(self):
        sent = message({**self.action, "ParentCommandLine": "\"C:\\Windows\\system32\\cmd.exe\" /c \"C:\\Program Files\\App\\setup.cmd\""})
        self.assertEqual(cev.check_alert("PERSIST-REVIEW", sent, []), [])
        # A 4698 alert: the creator process row carries the chain.
        sent = message({"TaskName": "\\App\\Daily"},
                       [row("4698", "task_created", task_command="C:\\Windows\\System32\\robocopy.exe"),
                        row("1", "creator_process", CommandLine="schtasks /create",
                            ParentCommandLine="cmd.exe /c C:\\Tools\\install.ps1")])
        self.assertEqual(cev.check_alert("PERSIST-REVIEW", sent, []), [])

    def test_no_action_is_reported(self):
        sent = message({"ParentCommandLine": "cmd.exe /c C:\\Tools\\install.ps1"})
        self.assertEqual(cev.check_alert("PERSIST-REVIEW", sent, []), ["action"])


class OtherRuleTests(unittest.TestCase):
    def test_brute_force_needs_a_success_row(self):
        self.assertEqual(cev.check_alert("BF-001", message({"failed_events": "6"}), []), ["followup"])
        sent = message({"failed_events": "6"}, [row("4624", "logon_success_same_source")])
        self.assertEqual(cev.check_alert("BF-001", sent, []), [])

    def test_credential_access_needs_image_and_granted_access(self):
        self.assertEqual(cev.check_alert("CD-001", message({"Image": "C:\\x.exe"}), []), ["accessor"])
        self.assertEqual(cev.check_alert("CD-001", message({"Image": "C:\\x.exe", "GrantedAccess": "0x1410"}), []), [])


if __name__ == "__main__":
    unittest.main()
