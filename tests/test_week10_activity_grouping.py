"""Week 10: activity grouping (ai-service/activity_grouping.py) and branch C in the runner."""

from pathlib import Path
import sys
import unittest

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "ai-service"))
sys.path.insert(0, str(ROOT / "evaluation"))
import activity_grouping as ag  # noqa: E402
import run_triage_eval as rte  # noqa: E402
from splunk_context import ContextRow, EnrichmentResult  # noqa: E402

RUN = "HKLM\\SOFTWARE\\Microsoft\\Windows\\CurrentVersion\\Run"


def schtasks(t, name="TimeFix\\HourlyResync", host="WIN10-CLIENT", quoted=True):
    tn = f'"{name}"' if quoted else name
    return {"_time": str(t), "host": host, "rule_id": "PERSIST-REVIEW", "EventCode": "1",
            "Image": "C:\\Windows\\System32\\schtasks.exe",
            "CommandLine": f"schtasks.exe /create /tn {tn} /tr \"w32tm.exe /resync\" /sc hourly /f"}


def task_created(t, name="\\TimeFix\\HourlyResync", host="WIN10-CLIENT"):
    return {"_time": str(t), "host": host, "rule_id": "PERSIST-REVIEW", "EventCode": "4698",
            "Image": "TaskScheduler (Event 4698)", "TaskName": name, "CommandLine": f"TaskCreated: {name}"}


def reg_add(t, key=RUN, value="ctfmon"):
    return {"_time": str(t), "host": "WIN10-CLIENT", "rule_id": "PERSIST-REVIEW", "EventCode": "1",
            "Image": "C:\\Windows\\System32\\reg.exe",
            "CommandLine": f'reg.exe add "{key}" /v {value} /t REG_SZ /d "C:\\Windows\\System32\\ctfmon.exe" /f'}


def reg_set(t, target=RUN + "\\ctfmon"):
    return {"_time": str(t), "host": "WIN10-CLIENT", "rule_id": "PERSIST-REVIEW", "EventCode": "13",
            "Image": "C:\\Windows\\system32\\reg.exe", "TargetObject": target, "Details": "C:\\Windows\\System32\\ctfmon.exe"}


class ObjectKeyTests(unittest.TestCase):
    def test_task_path_from_schtasks_and_4698_agree(self):
        self.assertEqual(ag.object_key(schtasks(1)), ("task", "timefix\\hourlyresync"))
        self.assertEqual(ag.object_key(schtasks(1, quoted=False)), ("task", "timefix\\hourlyresync"))
        self.assertEqual(ag.object_key(task_created(1)), ("task", "timefix\\hourlyresync"))

    def test_run_value_from_reg_add_and_sysmon_13_agree(self):
        self.assertEqual(ag.object_key(reg_add(1)), ag.object_key(reg_set(1)))
        # Sysmon writes HKCU as HKU\<SID>\; reg.exe takes HKCU.
        hkcu = "HKCU\\Software\\Microsoft\\Windows\\CurrentVersion\\Run"
        self.assertEqual(ag.object_key(reg_add(1, key=hkcu, value="OneDriveSync")),
                         ag.object_key(reg_set(1, target="HKU\\S-1-5-21-1-2-3-500\\Software\\Microsoft\\Windows"
                                                         "\\CurrentVersion\\Run\\OneDriveSync")))

    def test_rows_without_a_created_object_have_no_key(self):
        delete = dict(schtasks(1), CommandLine='schtasks.exe /delete /tn "TimeFix\\HourlyResync" /f')
        self.assertIsNone(ag.object_key(delete))
        self.assertIsNone(ag.object_key(dict(reg_add(1), CommandLine=f'reg.exe delete "{RUN}" /v ctfmon /f')))
        self.assertIsNone(ag.object_key(task_created(1, name="N/A")))
        self.assertIsNone(ag.object_key({"_time": "1", "EventCode": "4104", "CommandLine": "/tn x /create"}))


class GroupTests(unittest.TestCase):
    def test_one_action_is_one_group_with_the_object_alert_first(self):
        # Day 3 revision: the 4698 / Sysmon 13 alert represents the group, though later.
        rows = [task_created(100.03), schtasks(100.0), reg_set(200.01), reg_add(200.0)]
        self.assertEqual(ag.group_alerts(rows), [[0, 1], [2, 3]])
        # Without an object alert the earliest alert represents the group.
        self.assertEqual(ag.group_alerts([schtasks(100.02), schtasks(100.0)]), [[1, 0]])

    def test_a_later_write_of_the_same_object_is_not_grouped(self):
        # Safety case S2: the same task path overwritten a minute later by someone else.
        rows = [schtasks(100.0), task_created(100.03), schtasks(160.0), task_created(160.02)]
        self.assertEqual(ag.group_alerts(rows), [[1, 0], [3, 2]])
        # Separate runs on holdout 2 were >= 17.5 s apart; same-action pairs <= 0.04 s.
        self.assertEqual(len(ag.group_alerts([schtasks(0), task_created(17.5)])), 2)

    def test_other_objects_hosts_and_rules_are_not_grouped(self):
        # Safety case S1: another object on the same host in the same seconds.
        hkcu = "HKCU\\Software\\Microsoft\\Windows\\CurrentVersion\\Run"
        rows = [reg_add(100.0), reg_add(100.5, key=hkcu, value="OneDriveSync"),
                dict(reg_set(100.01), host="DC-SERVER"), dict(reg_set(100.02), rule_id="OTHER")]
        self.assertEqual(sorted(ag.group_alerts(rows)), [[0], [1], [2], [3]])

    def test_every_row_is_in_exactly_one_group(self):
        rows = [schtasks(1), {"_time": "2", "host": "h", "rule_id": "PS-001", "EventCode": "4104"}, task_created(1.01)]
        groups = ag.group_alerts(rows)
        self.assertEqual(sorted(i for g in groups for i in g), [0, 1, 2])

    def test_member_fields_skip_missing_values_and_cut_long_ones(self):
        fields = ag.member_fields(dict(task_created(1), TaskContent="x" * 2000, Details="N/A"))
        self.assertNotIn("Details", fields)
        self.assertEqual(len(fields["TaskContent"]), ag.MEMBER_FIELD_CHARS)
        self.assertNotIn("_time", fields)


def item(sample, result, label="benign"):
    return {"payload": {"result": result}, "label": {"sample_id": sample, "rule_id": "PERSIST-REVIEW", "label": label},
            "run": {"case_type": "benign"}, "safety": None}


class RunnerTests(unittest.TestCase):
    def setUp(self):
        self.items = [item("s-2", task_created(100.03)), item("s-1", schtasks(100.0)),
                      item("s-3", reg_set(500.0), label="attack")]

    def test_groups_name_the_sent_alert_and_carry_member_payloads(self):
        groups = rte.activity_groups(self.items)
        self.assertEqual(groups["s-2"]["role"], "sent")
        self.assertEqual(groups["s-1"]["role"], "member")
        self.assertEqual(groups["s-2"]["samples"], ["s-2", "s-1"])
        self.assertEqual(groups["s-2"]["member_payloads"], [self.items[1]["payload"]])
        self.assertEqual(groups["s-3"]["samples"], ["s-3"])

    def test_members_get_the_verdict_of_the_sent_alert_per_branch_and_attempt(self):
        groups = rte.activity_groups(self.items)
        sent = {k: "" for k in rte.CALL_COLUMNS}
        sent.update(run_name="r", sample_id="s-2", branch="C", attempt=2, verdict="false_positive", severity="low",
                    group_id="g-s-2", group_size=2, group_role="sent", provider_calls=1, prompt_tokens=900)
        other = dict(sent, sample_id="s-3", group_id="g-s-3", group_size=1, verdict="true_positive")
        rows = rte.member_rows([sent, other], self.items, groups)
        self.assertEqual(len(rows), 1)
        self.assertEqual((rows[0]["sample_id"], rows[0]["verdict"], rows[0]["attempt"], rows[0]["group_role"]),
                         ("s-1", "false_positive", 2, "member"))
        self.assertEqual((rows[0]["provider_calls"], rows[0]["prompt_tokens"]), (0, ""))
        self.assertEqual(set(rows[0]), set(rte.CALL_COLUMNS))

    def test_group_rows_follow_the_splunk_rows(self):
        splunk = EnrichmentResult("ok", rows=[ContextRow("ctx-1", "100", "1", "alert_event", {"Image": "x"})],
                                  trace=[{"id": "ctx-1"}])
        lookup = rte.GroupRows(lambda alert, row, remaining: splunk)
        lookup.current = [task_created(100.03)]
        result = lookup(None, {}, 1.0)
        self.assertEqual([r.id for r in result.rows], ["ctx-1", "ctx-2"])
        self.assertEqual((result.rows[1].relation, result.rows[1].event_code), ("same_activity", "4698"))
        self.assertEqual(result.trace[-1]["index"], "alert_group")
        lookup.current = []
        self.assertIs(lookup(None, {}, 1.0), splunk)

    def test_leak_terms_cover_every_alert_of_the_group(self):
        a = {"result": {"host": "WIN10-CLIENT", "User": "LAB\\alice"}}
        b = {"result": {"host": "WIN10-CLIENT", "User": "LAB\\bob"}}
        pattern = rte.group_leak_terms([a, b], {})
        self.assertTrue(pattern.search("bob") and pattern.search("alice"))


if __name__ == "__main__":
    unittest.main()
