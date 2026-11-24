"""Offline package guards: temporary files only; no SPL execution or lab access."""
import importlib.util
from pathlib import Path
import shutil
import tempfile
import unittest


ROOT = Path(__file__).resolve().parents[1]
SPEC = importlib.util.spec_from_file_location("verify_splunk_app", ROOT / "tools/verify_splunk_app.py")
VERIFY = importlib.util.module_from_spec(SPEC)
SPEC.loader.exec_module(VERIFY)
BUILD = VERIFY.BUILD


class PackageGuards(unittest.TestCase):
    def setUp(self):
        self.temp = tempfile.TemporaryDirectory()
        self.addCleanup(self.temp.cleanup)
        self.root = Path(self.temp.name)
        for directory in ("splunk-config/queries", "evaluation"):
            (self.root / directory).mkdir(parents=True)
        for line in (ROOT / "splunk-config/rules-v2.sha256").read_text().splitlines():
            _, relative = line.split(None, 1)
            target = self.root / relative
            target.parent.mkdir(parents=True, exist_ok=True)
            shutil.copyfile(ROOT / relative, target)
        shutil.copyfile(ROOT / "splunk-config/rules-v2.sha256", self.root / "splunk-config/rules-v2.sha256")
        shutil.copyfile(ROOT / "evaluation/week5_rule_scope.csv", self.root / "evaluation/week5_rule_scope.csv")
        for relative, text in BUILD.expected_files(self.root).items():
            target = self.root / BUILD.APP / relative
            target.parent.mkdir(parents=True, exist_ok=True)
            target.write_text(text, encoding="utf-8", newline="\n")
        self.conf = self.root / BUILD.APP / "default/savedsearches.conf"

    def test_disabled_package_and_source_selection_preserved(self):
        self.assertEqual(VERIFY.verify(self.root)["status"], "PASS_OFFLINE")
        searches = VERIFY.parse_conf(self.conf.read_text(encoding="utf-8"))
        self.assertEqual(len(searches), 4)
        for row in BUILD.scope(self.root):
            query = searches[row["saved_search_name"]]["search"]
            source = (self.root / row["source_query"]).read_text(encoding="utf-8").splitlines()
            before_adapter = query.split('\n| eval rule_id=', 1)[0].splitlines()
            self.assertEqual(before_adapter, [line for line in source if not line.startswith("| table ")])
            # Adapter chi them eval/table; khong chen loc de che row thieu key.
            adapter = query.split('\n| eval rule_id=', 1)[1].splitlines()[1:]
            self.assertTrue(all(line.startswith(("| eval ", "| table ")) for line in adapter))
        self.assertEqual(BUILD.snapshot_errors(self.root), [])

    def test_each_enablement_guard_is_rejected(self):
        original = self.conf.read_text(encoding="utf-8")
        for old, new in (("disabled = 1", "disabled = 0"), ("enableSched = 0", "enableSched = 1"),
                         ("action.webhook = 0", "action.webhook = 1")):
            with self.subTest(setting=old):
                self.conf.write_text(original.replace(old, new, 1), encoding="utf-8")
                report = VERIFY.verify(self.root)
                self.assertEqual(report["status"], "FAIL")
                self.assertTrue(any(error.startswith("unsafe_or_wrong_setting:") for error in report["errors"]))
        self.conf.write_text(original, encoding="utf-8")

    def test_key_serializer_disables_numeric_inference_on_every_key_path(self):
        # Native BF evidence showed tostring(epoch) still serialized as Number.
        # This is a guard on key-producing paths, not a claim to execute SPL.
        for row in BUILD.scope(self.root):
            query = BUILD.adapted_search(self.root, row)
            material_lines = [line for line in query.splitlines() if 'key_material=' in line]
            self.assertEqual(len(material_lines), 1)
            material = material_lines[0]
            self.assertNotIn('json_array(', material.replace('mv_to_json_array(', 'STRING_ARRAY('))
            paths = 1 if row['rule_id'] == 'BF-001' else 2
            self.assertEqual(material.count('mv_to_json_array(mvappend('), paths)
            self.assertEqual(material.count('),false())'), paths)
            if row['rule_id'] != 'BF-001':
                self.assertIn('key_method="record_id"', material)
                self.assertIn('key_method="raw_sha256"', material)
                self.assertIn('"record_id",soc_record_id', material)
                self.assertIn('"raw_sha256",soc_raw_sha256', material)

    def test_invalid_actions_conf_key_is_rejected(self):
        # Regression tu btool 10.6.0.5: REST "actions" khong duoc chep vao .conf.
        original = self.conf.read_text(encoding="utf-8")
        self.conf.write_text(original.replace("action.webhook = 0", "actions = webhook\naction.webhook = 0", 1), encoding="utf-8")
        report = VERIFY.verify(self.root)
        self.assertEqual(report["status"], "FAIL")
        self.assertIn("invalid_conf_setting:PS-001:actions", report["errors"])

    def test_snapshot_drift_blocks_build_and_verify(self):
        source = self.root / "splunk-config/queries/bruteforce_threshold_candidate.spl"
        source.write_bytes(source.read_bytes().replace(b"failed_events>=5", b"failed_events>=4"))
        with self.assertRaisesRegex(ValueError, "week4_checksum_mismatch"):
            BUILD.expected_files(self.root)
        self.assertEqual(VERIFY.verify(self.root)["status"], "FAIL")

    def test_scope_cannot_change_review_role_or_source(self):
        path = self.root / "evaluation/week5_rule_scope.csv"
        original = path.read_text(encoding="utf-8")
        for text in (original.replace(
                "persistence_activity_review.spl,week4-v2,1.0,review,needs_context",
                "persistence_activity_review.spl,week4-v2,1.0,alert,malicious"),
                original.replace("powershell_suspicious_candidate.spl", "account_lockout.spl")):
            path.write_text(text, encoding="utf-8")
            with self.assertRaisesRegex(ValueError, "scope contract mismatch"):
                BUILD.expected_files(self.root)

    def test_override_and_extra_search_files_are_rejected(self):
        local = self.root / BUILD.APP / "local/savedsearches.conf"
        local.parent.mkdir()
        local.write_text("[extra]\ndisabled = 0\n")
        report = VERIFY.verify(self.root)
        self.assertIn("unexpected_local_override_in_package", report["errors"])
        self.assertTrue(any(error.startswith("unexpected_package_file:") for error in report["errors"]))

    def test_endpoint_or_selection_tamper_is_rejected(self):
        original = self.conf.read_text(encoding="utf-8")
        for text in (original.replace(BUILD.ENDPOINT, "http://127.0.0.1:9999/webhook", 1),
                     original.replace("failed_events>=5", "failed_events>=4", 1)):
            self.conf.write_text(text, encoding="utf-8")
            self.assertEqual(VERIFY.verify(self.root)["status"], "FAIL")

    def test_parser_preserves_regex_and_rejects_ambiguous_conf(self):
        text = '[one]\nsearch = index=x \\\n| where match(cmd,"\\\\lsass")\ndisabled = 1\n'
        parsed = VERIFY.parse_conf(text)
        self.assertIn('match(cmd,"\\\\lsass")', parsed["one"]["search"])
        for broken in ("[a]\nx = 1\nx = 2\n", "[a]\n[a]\n", "[a]\nx = value \\\n"):
            with self.subTest(conf=broken), self.assertRaises(ValueError):
                VERIFY.parse_conf(broken)


if __name__ == "__main__":
    unittest.main()
