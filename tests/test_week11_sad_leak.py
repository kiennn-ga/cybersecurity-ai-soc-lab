import sys
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "evaluation"))
sys.path.insert(0, str(ROOT / "ai-service"))

import run_external_eval_sad as sad  # noqa: E402


def payload(user, host="WS-ALPHA01", src_ip="10.9.8.7"):
    return {"result": {"host": host, "src_ip": src_ip, "User": user}}


class LeakExceptionsTest(unittest.TestCase):
    def test_runner_uses_patched_check(self):
        self.assertIs(sad.rte.leak_terms, sad.leak_terms)

    def test_ordinary_account_still_checked(self):
        pat = sad.leak_terms(payload("CORPX\\alice"), {})
        for term in ("corpx", "alice", "ws-alpha01", "10.9.8.7"):
            self.assertTrue(pat.search(f"x {term} y"), term)

    def test_structure_word_account_skipped_domain_kept(self):
        pat = sad.leak_terms(payload("DESKTOP-ABC123\\user"), {})
        self.assertIsNone(pat.search('{"user": "USER-1"}'))
        self.assertTrue(pat.search("DESKTOP-ABC123"))

    def test_well_known_sid_skipped_domain_sid_kept(self):
        pat = sad.leak_terms(payload("SID:S-1-5-18"), {})
        self.assertIsNone(pat.search("User SID:S-1-5-18"))
        domain_sid = "S-1-5-21-1111-2222-3333-1001"
        self.assertTrue(sad.leak_terms(payload("SID:" + domain_sid), {}).search(domain_sid))

    def test_names_file_still_checked(self):
        pat = sad.leak_terms(payload("SID:S-1-5-18"), {"people": ["Zelda"]})
        self.assertTrue(pat.search("by zelda"))


if __name__ == "__main__":
    unittest.main()
