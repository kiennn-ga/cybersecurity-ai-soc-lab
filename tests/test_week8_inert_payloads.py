"""Week 8: the inert-by-design flag is decided mechanically from script content."""

from pathlib import Path
import sys
import unittest

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "evaluation"))
try:
    import inert_payloads
finally:
    sys.path.pop(0)


class RuleTests(unittest.TestCase):
    def test_literal_output_echo_and_null_strings_are_inert(self):
        for payload in ('Write-Host "x marker"', "Write-Output 'abc'", "cmd.exe /c echo T1053.005 marker",
                        "/c echo simulated -ma lsass.exe $out",
                        "Write-Host 'a'; `$null = '$iex'; `$null = '$dl'"):
            with self.subTest(payload=payload):
                self.assertTrue(inert_payloads.is_inert(payload))

    def test_anything_that_acts_is_not_inert(self):
        for payload in ("IEX ([Text.Encoding]::UTF8.GetString($bytes))", "Write-Host $secret",
                        "Write-Host 'a'; IEX $x", "cmd.exe /c echo a & procdump -ma lsass.exe",
                        "rundll32 comsvcs.dll, MiniDump 624 out.dmp full", "Write-Host (Get-Content x)", ""):
            with self.subTest(payload=payload):
                self.assertFalse(inert_payloads.is_inert(payload))


class ScriptTests(unittest.TestCase):
    def test_holdout_variants_are_classified_from_the_scripts(self):
        flags = {(r["scenario"], r["variant"]): r["inert"] for r in inert_payloads.classify()}
        self.assertEqual({k for k, v in flags.items() if v == "true"}, {
            ("powershell", "encoded_command"), ("powershell", "obfuscated"), ("persistence", "scheduled_task"),
            ("persistence", "registry_run_key"), ("credential-dumping", "procdump_renamed")})
        self.assertEqual(flags[("powershell", "download_cradle")], "false")

    def test_committed_table_matches_the_scripts(self):
        self.assertEqual(inert_payloads.main(["--check"]), 0)


if __name__ == "__main__":
    unittest.main()
