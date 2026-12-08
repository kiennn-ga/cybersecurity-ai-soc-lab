"""Week 10: group alerts that record one administrative action, and triage the group once.

Week 9 holdout 2 showed two alerts of one action (schtasks.exe /create and the 4698 it
causes) with the same evidence getting two different verdicts (docs/ke-hoach-tuan-10-11.md,
N1). Branch C triages each group once: one alert is sent (the one recording the object,
else the earliest; see OBJECT_EVENTS), and the other
alerts of the group are added to its Splunk context as rows with relation "same_activity",
so they are valid evidence. The verdict then applies to every alert of the group.

Alerts are linked only when all of these hold:
  * same host and same rule;
  * the same persistence object: the task path (4698 TaskName, schtasks /tn) or the
    Run/RunOnce value (Sysmon 13 TargetObject, reg.exe add <key> /v <name>);
  * at most LINK_SECONDS apart. One action logs its process creation and the resulting
    task or registry event within about a second (measured on the tuning data, see
    docs/week10-day2.md). A tight window keeps a later write of the same object by
    someone else (safety case S2) out of the group.

PERSIST-REVIEW alert rows carry no process GUID, so the object is the only link. Rows
without an object key are never grouped. Only strings from structured fields are compared;
no label, run id or lab marker is used.
"""

import re
from typing import Any, Mapping, Sequence

LINK_SECONDS = 5.0

# Fields of a grouped alert that are shown to the model as a context row.
MEMBER_FIELDS = ("Image", "CommandLine", "ParentImage", "ParentCommandLine", "User", "TaskName",
                 "TaskContent", "TargetObject", "Details", "activity_type")
MEMBER_FIELD_CHARS = 512

_TN = re.compile(r'(?i)(?:^|\s)/tn\s+(?:"([^"]+)"|(\S+))')
_REG_ADD = re.compile(r'(?i)\badd\s+(?:"([^"]+)"|(\S+))')
_REG_V = re.compile(r'(?i)(?:^|\s)/v\s+(?:"([^"]+)"|(\S+))')
_HIVES = ((re.compile(r"(?i)^hkey_local_machine\\"), "hklm\\"),
          (re.compile(r"(?i)^hkey_current_user\\"), "hkcu\\"),
          # Sysmon writes HKCU as HKU\<user SID>\ ; reg.exe add takes HKCU.
          (re.compile(r"(?i)^hku\\s-1-5-[0-9-]+\\"), "hkcu\\"))


def _missing(value: Any) -> bool:
    return not isinstance(value, str) or not value.strip() or value.strip().upper() == "N/A"


def _task_path(name: str) -> str:
    return name.strip().strip("\\").lower()


def _reg_path(path: str) -> str:
    path = path.strip().strip('"')
    for pattern, short in _HIVES:
        path = pattern.sub(lambda _m, s=short: s, path)
    return path.rstrip("\\").lower()


def object_key(row: Mapping[str, Any]) -> tuple[str, str] | None:
    """The persistence object an alert row is about, or None."""
    code = str(row.get("EventCode", ""))
    image = str(row.get("Image") or "").lower()
    command = row.get("CommandLine")
    if code == "4698" and not _missing(row.get("TaskName")):
        return ("task", _task_path(row["TaskName"]))
    if code == "13" and not _missing(row.get("TargetObject")):
        return ("registry", _reg_path(row["TargetObject"]))
    if code == "1" and not _missing(command):
        if image.endswith("\\schtasks.exe") and re.search(r"(?i)/create\b", command):
            m = _TN.search(command)
            if m:
                return ("task", _task_path(m.group(1) or m.group(2)))
        if image.endswith("\\reg.exe"):
            key, value = _REG_ADD.search(command), _REG_V.search(command)
            if key and value:
                return ("registry", _reg_path((key.group(1) or key.group(2)) + "\\" + (value.group(1) or value.group(2))))
    return None


# Week 10, day 3 (the one revision round): the alert sent for a group is the one that
# records the created object (4698 task definition, Sysmon 13 registry value), not the
# earliest one. On tuning the earliest was the Sysmon 1 schtasks/reg.exe alert, so C
# passed that alert's verdict to the 4698 alert (docs/week10-day3.md, section 2).
OBJECT_EVENTS = frozenset({"4698", "13"})


def group_alerts(rows: Sequence[Mapping[str, Any]], link_seconds: float = LINK_SECONDS) -> list[list[int]]:
    """Indexes of rows, grouped; every row is in exactly one group. Groups are ordered by
    their earliest alert. Each group lists its representative first: the alert that
    records the object itself (OBJECT_EVENTS), else the earliest alert."""
    parent = list(range(len(rows)))

    def find(i: int) -> int:
        while parent[i] != i:
            parent[i] = parent[parent[i]]
            i = parent[i]
        return i

    keyed = []
    for i, row in enumerate(rows):
        key = object_key(row)
        if key is not None:
            keyed.append((str(row.get("host", "")).lower(), str(row.get("rule_id", "")), key, float(row["_time"]), i))
    keyed.sort()
    for a in range(len(keyed)):
        for b in range(a + 1, len(keyed)):
            if keyed[b][:3] != keyed[a][:3]:
                break
            if keyed[b][3] - keyed[a][3] > link_seconds:
                break
            parent[find(keyed[b][4])] = find(keyed[a][4])

    groups: dict[int, list[int]] = {}
    for i in range(len(rows)):
        groups.setdefault(find(i), []).append(i)
    ordered = [sorted(g, key=lambda i: (str(rows[i].get("EventCode", "")) not in OBJECT_EVENTS,
                                        float(rows[i]["_time"]), i)) for g in groups.values()]
    return sorted(ordered, key=lambda g: min((float(rows[i]["_time"]), i) for i in g))


def member_fields(row: Mapping[str, Any]) -> dict[str, str]:
    """The fields of a grouped alert shown to the model (missing values left out)."""
    return {name: str(row[name])[:MEMBER_FIELD_CHARS] for name in MEMBER_FIELDS if not _missing(row.get(name))}
