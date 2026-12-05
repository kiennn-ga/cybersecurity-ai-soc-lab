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


class HoldoutPlanTests(unittest.TestCase):
    def test_every_case_has_two_planned_benign_runs_and_cd_hosts_match_the_table(self):
        plan = [r for r in read_csv("holdout_plan.csv") if r["run_kind"] == "benign"]
        cases = [r["variant"] for r in read_csv("benign_cases.csv")]
        # Two runs per case, plus a replacement run for each run reported as deviating from its design.
        replaced = {r["run_id"] for r in read_csv("holdout_deviations.csv") if r["action"] == "report_as_ambiguous"}
        extra = {f"{run_id.rsplit('-', 1)[0]}-3" for run_id in replaced}
        self.assertEqual(sorted(r["run_id"] for r in plan),
                         sorted([f"h-benign-{c}-{n}" for c in cases for n in (1, 2)] + list(extra)))
        self.assertTrue(all(r["variant"] in cases and r["split"] == "holdout" and r["case_type"] == "benign" for r in plan))
        cd_hosts = {r["run_id"]: r["host"] for r in read_csv("cd_runs.csv") if r["run_kind"] == "benign"}
        for row in plan:
            if row["run_id"] in cd_hosts:
                self.assertIn(f"host={cd_hosts[row['run_id']]}", row["notes"])


class CdRunTableTests(unittest.TestCase):
    def setUp(self):
        self.runs = read_csv("cd_runs.csv")

    def triples(self, row):
        return {(row["host"].lower(), row["account"].lower(), image.lower()) for image in row["images"].split(";")}

    def test_no_benign_run_shares_host_account_and_image_with_an_attack_run(self):
        # CD-001 dedups on host, Image and User (and GrantedAccess) within one search. Holdout
        # is searched in 5-minute slices and CD runs start >= 5 minutes apart, so repeats of
        # one case cannot merge; a benign run must still never look like an attack run.
        attacks = [r for r in self.runs if r["run_kind"] == "attack"]
        for row in self.runs:
            if row["run_kind"] == "benign":
                for other in attacks:
                    self.assertFalse(self.triples(row) & self.triples(other), (row["run_id"], other["run_id"]))

    def test_launcher_allows_exactly_the_benign_rows(self):
        text = RUN_PS1.read_text(encoding="utf-8")
        pairs = re.findall(r"@\{ Case = '([^']+)';\s*Host = '([^']+)';\s*User = '([^']+)' \}", text)
        expected = [(r["case"], r["host"], r["account"].split("\\")[-1]) for r in self.runs if r["run_kind"] == "benign"]
        self.assertEqual(len(pairs), len(set(pairs)))
        self.assertEqual(set(pairs), set(expected))


if __name__ == "__main__":
    unittest.main()
