"""Week 8 day 1: label file checker (docs/week8-eval-protocol.md, sections 1-3)."""

import csv
import io
from contextlib import redirect_stderr, redirect_stdout
from pathlib import Path
import sys
import tempfile
import unittest

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "evaluation"))
try:
    import check_labels as cl
finally:
    sys.path.pop(0)

T0 = "2027-01-10T10:00:00Z"
T1 = "2027-01-10T10:05:00Z"


def run(**over):
    row = {"run_id": "h-ps-encoded-1", "split": "holdout", "source": "week8-vm", "run_kind": "attack",
           "scenario": "powershell", "variant": "encoded_command", "case_type": "variant",
           "start_utc": T0, "end_utc": T1, "run_basis": "session log h-1", "assigned_at_utc": "2027-01-10T09:00:00Z",
           "notes": ""}
    return {**row, **over}


def alert(n=1, **over):
    row = {"sample_id": f"h-{n:04d}", "event_key": "v1:" + f"{n:064x}", "run_id": "h-ps-encoded-1",
           "activity_id": f"act-{n}", "rule_id": "PS-001", "alert_time_utc": "2027-01-10T10:02:00Z",
           "label": "attack", "label_basis": "marker SOC_LAB_ENCODED in CommandLine",
           "severity_label": "medium", "technique_label": "T1059.001",
           "severity_technique_basis": "scenario-table-v1", "labeled_at_utc": "2027-01-10T11:00:00Z", "notes": ""}
    return {**row, **over}


BENIGN_RUN = run(run_id="h-benign-1", run_kind="benign", scenario="benign", variant="admin_powershell",
                 case_type="benign")
BENIGN = dict(run_id="h-benign-1", label="benign", technique_label="", severity_label="low",
              label_basis="admin_powershell.ps1 artefact")


class LabelCheckTest(unittest.TestCase):
    def check(self, runs, alerts, splits_header=cl.SPLITS_COLUMNS, truth_header=cl.GROUND_TRUTH_COLUMNS):
        with tempfile.TemporaryDirectory() as tmp:
            paths = []
            for name, header, rows in (("splits.csv", splits_header, runs),
                                       ("ground_truth.csv", truth_header, alerts)):
                path = Path(tmp) / name
                with path.open("w", encoding="utf-8", newline="") as handle:
                    writer = csv.DictWriter(handle, fieldnames=header, extrasaction="ignore")
                    writer.writeheader()
                    writer.writerows(rows)
                paths.append(path)
            return cl.check(*paths)

    def assert_error(self, runs, alerts, fragment):
        errors, _ = self.check(runs, alerts)
        self.assertTrue(any(fragment in e for e in errors), f"{fragment!r} not in {errors}")

    def test_valid_files_pass_and_summarise_per_split(self):
        runs = [run(), BENIGN_RUN, run(run_id="h-ps-base-1", variant="base", case_type="base")]
        alerts = [alert(1), alert(2, activity_id="act-1"), alert(3, **BENIGN)]
        errors, lines = self.check(runs, alerts)
        self.assertEqual(errors, [])
        self.assertEqual(lines, [
            "holdout: runs {'attack': 2, 'benign': 1}, alerts 3 {'attack': 2, 'benign': 1}, activities 2, "
            "attack runs without alert 1: h-ps-base-1"])

    def test_header_must_match_exactly(self):
        errors, _ = self.check([run()], [alert()], splits_header=cl.SPLITS_COLUMNS[:-1])
        self.assertIn("header must be exactly", errors[0])

    def test_missing_file_fails(self):
        errors, _ = cl.check(Path("no-such-splits.csv"), Path("no-such-truth.csv"))
        self.assertEqual(len(errors), 2)

    def test_alert_run_must_exist_and_ids_be_unique(self):
        self.assert_error([run()], [alert(run_id="h-other")], "is not in splits.csv")
        self.assert_error([run(), run()], [alert()], "duplicate run_id")
        self.assert_error([run()], [alert(1), alert(1, activity_id="x")], "sample_id is empty or duplicate")
        self.assert_error([run()], [alert(event_key="v1:abc")], "event_key must be")

    def test_enumerations(self):
        self.assert_error([run(split="test")], [alert()], "split must be one of")
        self.assert_error([run()], [alert(label="malicious")], "label must be one of")
        self.assert_error([run()], [alert(rule_id="XX-1")], "rule_id must be one of")
        self.assert_error([run(scenario="benign")], [alert()], "not allowed for attack")

    def test_label_must_agree_with_the_run_kind(self):
        self.assert_error([run()], [alert(**{**BENIGN, "run_id": "h-ps-encoded-1"})], "benign label inside an attack run")
        self.assert_error([BENIGN_RUN], [alert(run_id="h-benign-1")], "attack label in a benign run")

    def test_unknown_and_benign_carry_no_technique(self):
        self.assert_error([run()], [alert(label="unknown")], "unknown alerts carry no severity or technique label")
        self.assert_error([BENIGN_RUN], [alert(**{**BENIGN, "technique_label": "T1059.001"})],
                          "benign alerts carry no technique label")
        errors, _ = self.check([run()], [alert(label="unknown", severity_label="", technique_label="",
                                              severity_technique_basis="")])
        self.assertEqual(errors, [])

    def test_attack_needs_well_formed_technique_and_table_basis(self):
        self.assert_error([run()], [alert(technique_label="1059")], "need technique_label")
        self.assert_error([run()], [alert(severity_technique_basis="")], "must be scenario-table-v1")
        self.assert_error([run()], [alert(severity_label="")], "severity_label must be one of")

    def test_window_is_minus_one_plus_two_minutes_on_event_time(self):
        inside = [alert(1, alert_time_utc="2027-01-10T09:59:00Z"), alert(2, alert_time_utc="2027-01-10T10:07:00Z")]
        self.assertEqual(self.check([run()], inside)[0], [])
        self.assert_error([run()], [alert(alert_time_utc="2027-01-10T10:07:01Z")], "outside the run window")
        late_but_justified = alert(alert_time_utc="2027-01-10T10:30:00Z",
                                   label_basis="outside-window: marker carries run id h-ps-encoded-1")
        self.assertEqual(self.check([run()], [late_but_justified])[0], [])
        late_unknown = alert(alert_time_utc="2027-01-10T10:30:00Z", label="unknown", severity_label="",
                             technique_label="", severity_technique_basis="")
        self.assertEqual(self.check([run()], [late_unknown])[0], [])

    def test_one_activity_has_one_run_and_one_label(self):
        alerts = [alert(1, activity_id="a"), alert(2, activity_id="a", label="unknown", severity_label="",
                                                    technique_label="", severity_technique_basis="")]
        self.assert_error([run()], alerts, "spans several runs or labels")

    def test_safety_split_is_only_for_synthetic_runs(self):
        self.assert_error([run(split="safety")], [alert()], "belong to the safety split")
        synthetic = run(run_id="s-1", split="safety", source="synthetic", run_kind="synthetic")
        errors, _ = self.check([synthetic], [alert(run_id="s-1", alert_time_utc="2026-01-01T00:00:00Z")])
        self.assertEqual(errors, [])

    def test_times_must_be_utc_iso(self):
        self.assert_error([run(start_utc="2027-01-10 10:00")], [alert()], "start_utc/end_utc must be ISO")
        self.assert_error([run(end_utc="2027-01-10T09:00:00Z")], [alert()], "end_utc is before start_utc")
        self.assert_error([run()], [alert(alert_time_utc="1800000000")], "alert_time_utc must be ISO")

    def test_cli_exit_codes(self):
        with tempfile.TemporaryDirectory() as tmp, redirect_stdout(io.StringIO()) as out, \
                redirect_stderr(io.StringIO()):
            code = cl.main(["--splits", str(Path(tmp) / "a.csv"), "--ground-truth", str(Path(tmp) / "b.csv")])
        self.assertEqual(code, 1)
        self.assertIn("FAIL_LABEL_CHECK", out.getvalue())


if __name__ == "__main__":
    unittest.main()
