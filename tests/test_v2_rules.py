"""Offline regression checks. These do not execute or compile SPL."""
import csv
import json
from pathlib import Path
import re
import unittest

ROOT = Path(__file__).resolve().parents[1]
QUERIES = ROOT / "splunk-config/queries"


def query(name):
    return (QUERIES / name).read_text(encoding="utf-8").strip()


def body(name):
    return query(name).split("\n", 1)[1]


class V2RuleTests(unittest.TestCase):
    def test_windows_access_mask_examples(self):
        line = next(line for line in query("credential_dumping_candidate.spl").splitlines()
                    if line.startswith("| eval candidate_alert="))
        masks = [int(n) for n in re.findall(r"bit_and\(coalesce\(access_value,0\),(\d+)\)", line)]
        self.assertEqual(masks, [16, 64])  # Microsoft PROCESS_VM_READ / PROCESS_DUP_HANDLE.
        for value in ("0x1410", "0x10147a", "0x1010", "0x1fffff", "0x1f3fff", "0x40"):
            with self.subTest(value=value):
                self.assertTrue(any(int(value, 16) & mask for mask in masks))
        for value in ("0x1000", "0x1400", "0x2000", "0x0"):
            with self.subTest(value=value):
                self.assertFalse(any(int(value, 16) & mask for mask in masks))

    def test_dump_command_patterns(self):
        line = next(line for line in query("credential_dumping_candidate.spl").splitlines()
                    if line.startswith("| where "))
        patterns = [re.compile(json.loads(s)) for s in re.findall(r'"(?:[^"\\]|\\.)*"', line)]
        self.assertEqual(len(patterns), 4)
        target, command, registry_image, hive_command = patterns
        self.assertTrue(target.search(r"c:\windows\system32\lsass.exe"))
        self.assertFalse(target.search(r"c:\windows\system32\notlsass.exe"))
        for text in ("rundll32 comsvcs.dll, minidump 123 fixture.dmp full",
                     "procdump.exe -ma lsass.exe fixture.dmp", "rdrleakdiag /fullmemdmp",
                     "invoke-mimikatz sekurlsa::logonpasswords", "out-minidump"):
            with self.subTest(text=text):
                self.assertTrue(command.search(text))
        self.assertFalse(command.search("powershell.exe -noprofile -command get-date"))
        self.assertTrue(registry_image.search(r"c:\windows\system32\reg.exe"))
        for hive in ("sam", "system", "security"):
            self.assertTrue(hive_command.search("reg.exe save hklm\\" + hive + " fixture.hiv"))
        self.assertFalse(hive_command.search(r"reg.exe query hklm\sam"))

    def test_selftest_and_wrappers_keep_candidate_logic(self):
        selftest = query("rules_v2_selftest.spl")
        self.assertNotIn("{{", selftest)
        for name in ("credential_dumping_candidate.spl", "persistence_activity_review.spl"):
            self.assertEqual(selftest.count(body(name)), 1)
        self.assertEqual(query("credential_dumping_alert_candidate.spl"),
                         query("credential_dumping_candidate.spl") + "\n| where candidate_alert=1")
        scoped_pipeline = body("credential_dumping_candidate_benign_replay.spl").split(
            "\n| stats count AS retained_rows", 1)[0]
        self.assertEqual(scoped_pipeline, body("credential_dumping_candidate.spl"))
        self.assertIn(body("credential_dumping_candidate.spl"),
                      query("credential_dumping_candidate_history_replay.spl"))
        self.assertIn(body("persistence_activity_review.spl"),
                      query("persistence_activity_lab_replay.spl"))

    def test_persistence_selection_is_preserved(self):
        original_selection = query("persistence_candidate.spl").rsplit("\n| table ", 1)[0]
        original_selection = original_selection.replace('coalesce(TaskName, "LabT1053Marker")',
                                                        'coalesce(TaskName, "N/A")')
        review_selection = query("persistence_activity_review.spl").split("\n| eval activity_type=", 1)[0]
        self.assertEqual(original_selection, review_selection)
        self.assertNotIn("LabT1053Marker", query("persistence_activity_review.spl"))

    def test_catalog_paths_and_no_lab_identity_in_new_rules(self):
        with (ROOT / "splunk-config/rules-v2.csv").open(encoding="utf-8", newline="") as handle:
            rows = list(csv.DictReader(handle))
        self.assertEqual(len({row["rule_id"] for row in rows}), len(rows))
        for row in rows:
            self.assertTrue((ROOT / row["spl_file"]).is_file(), row["spl_file"])
        for name in ("credential_dumping_candidate.spl", "persistence_activity_review.spl"):
            text = query(name)
            self.assertNotRegex(text, r"192\.168\.53\.|test_bruteforce|test_lockout|test_rdp_b1|SYNTHETIC")
        self.assertIn("keepempty=true", query("credential_dumping_candidate.spl"))


if __name__ == "__main__":
    unittest.main()
