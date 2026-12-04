"""Week 8: hard-case benign runs (docs/week8-eval-protocol.md, 5.8) agree with run.ps1."""

import csv
from pathlib import Path
import re
import unittest

ROOT = Path(__file__).resolve().parents[1]
RUN_PS1 = ROOT / "benign" / "admin-tasks" / "run.ps1"


def read_csv(name):
    with (ROOT / "evaluation" / name).open(encoding="utf-8") as handle:
        return list(csv.DictReader(handle))


class BenignCaseTests(unittest.TestCase):
    def test_case_list_matches_the_launcher(self):
        text = RUN_PS1.read_text(encoding="utf-8")
        allowed = re.search(r"\[ValidateSet\(([^)]*)\)\]", text).group(1)
        self.assertEqual(sorted(re.findall(r"'([a-z0-9-]+)'", allowed)),
                         sorted(r["variant"] for r in read_csv("benign_cases.csv")))
        self.assertEqual({r["ambiguity"] for r in read_csv("benign_cases.csv")}, {"ambiguous", "clear"})


class CdRunTableTests(unittest.TestCase):
    def setUp(self):
        self.runs = read_csv("cd_runs.csv")

    def triples(self, row):
        return {(row["host"].lower(), row["account"].lower(), image.lower()) for image in row["images"].split(";")}

    def test_no_benign_run_shares_host_account_and_image_with_another_run(self):
        # CD-001 dedups on host, Image and User (and GrantedAccess) over the whole search window.
        for n, row in enumerate(self.runs):
            if row["run_kind"] != "benign":
                continue
            for other in self.runs[:n] + self.runs[n + 1:]:
                self.assertFalse(self.triples(row) & self.triples(other), (row["run_id"], other["run_id"]))

    def test_launcher_allows_exactly_the_benign_rows(self):
        text = RUN_PS1.read_text(encoding="utf-8")
        pairs = re.findall(r"@\{ Case = '([^']+)';\s*Host = '([^']+)';\s*User = '([^']+)' \}", text)
        expected = [(r["case"], r["host"], r["account"].split("\\")[-1]) for r in self.runs if r["run_kind"] == "benign"]
        self.assertEqual(sorted(pairs), sorted(expected))


if __name__ == "__main__":
    unittest.main()
