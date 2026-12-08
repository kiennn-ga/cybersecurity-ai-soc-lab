"""Week 11: the Splunk Attack Data adapter (evaluation/prepare_external_sad.py), offline."""
import sys
import unittest
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "evaluation"))
import prepare_external_sad as pes  # noqa: E402

NS = "http://schemas.microsoft.com/win/2004/08/events/event"


def event(code, channel, system_time, data, user_id=None):
    security = f"<Security UserID='{user_id}'/>" if user_id else "<Security/>"
    fields = "".join(f"<Data Name='{k}'>{v}</Data>" for k, v in data.items())
    return (f"<Event xmlns='{NS}'><System><Provider Name='P'/><EventID>{code}</EventID>"
            f"<TimeCreated SystemTime='{system_time}'/><EventRecordID>42</EventRecordID>"
            f"<Channel>{channel}</Channel><Computer>win-dc-1</Computer>{security}</System>"
            f"<EventData>{fields}</EventData></Event>")


class ParseTime(unittest.TestCase):
    def test_formats(self):
        iso = pes.parse_time("2023-01-26T10:11:12.123456789Z", False)
        spaced = pes.parse_time("2023-01-26 10:11:12.123456 UTC", False)
        self.assertAlmostEqual(iso, spaced, places=5)
        self.assertIsNotNone(pes.parse_time("2023-01-26 10:11:12.123", True))   # Sysmon UtcTime
        self.assertIsNone(pes.parse_time("2023-01-26 10:11:12.123", False))     # no zone, not assumed
        self.assertIsNone(pes.parse_time("", False))


class AdaptEvent(unittest.TestCase):
    def test_sysmon_fields_and_utctime_first(self):
        xml = event(1, "Microsoft-Windows-Sysmon/Operational", "2023-01-26T10:11:15.0000000Z",
                    {"UtcTime": "2023-01-26 10:11:12.000", "Image": r"C:\Windows\System32\cmd.exe"})
        out = pes.adapt_event(xml, 1, "SAD-T1053.005-x", "a.log")
        self.assertEqual(out["EventCode"], 1)
        self.assertEqual(out["Image"], r"C:\Windows\System32\cmd.exe")
        self.assertEqual(out["timestamp_source_field"], "UtcTime")
        self.assertEqual(out["dataset_channel"], "Microsoft-Windows-Sysmon/Operational")
        self.assertEqual(out["dataset_host"], "win-dc-1")
        self.assertEqual(out["Channel"], "Microsoft-Windows-Sysmon/Operational")
        self.assertEqual(out["EventRecordID"], "42")

    def test_powershell_systemtime_and_userid(self):
        xml = event(4104, "Microsoft-Windows-PowerShell/Operational", "2023-01-26 10:11:12.5 UTC",
                    {"ScriptBlockText": "Get-Date"}, user_id="S-1-5-18")
        out = pes.adapt_event(xml, 3, "SAD-T1059.001-x", "b.log")
        self.assertEqual(out["timestamp_source_field"], "SystemTime")
        self.assertEqual(out["UserID"], "S-1-5-18")
        self.assertEqual(out["source_line"], 3)

    def test_refuses_dtd_and_field_clash(self):
        with self.assertRaises(ValueError):
            pes.adapt_event("<!DOCTYPE x [<!ENTITY a 'b'>]>" + event(1, "c", "2023-01-01T00:00:00Z", {}), 1, "d", "f")
        with self.assertRaises(ValueError):
            pes.adapt_event(event(1, "c", "2023-01-01T00:00:00Z", {"dataset_id": "x"}), 1, "d", "f")

    def test_multiline_events_are_split_by_element(self):
        text = event(1, "c", "2023-01-01T00:00:00Z", {"A": "1"}).replace("><", ">\n<") + "\n" + \
            event(2, "c", "2023-01-01T00:00:01Z", {"B": "2"})
        self.assertEqual(len(pes.EVENT_RE.findall(text)), 2)


if __name__ == "__main__":
    unittest.main()
