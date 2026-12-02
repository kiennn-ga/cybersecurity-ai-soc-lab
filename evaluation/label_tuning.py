"""Label the week 8 tuning set (historical lab alerts, Oct-Nov 2026).

Rules: docs/week8-eval-protocol.md, section 2. For the tuning set only, a run may be
evidenced by launcher telemetry in Splunk (Sysmon 1 / 4104 of the lab's own scripts or
Invoke-AtomicTest) or by artefacts only the lab scripts produce (protocol section 7,
2026-12-03). Holdout runs use run_id records written before the run (day 4).

An alert is labelled with its run's kind only when it falls inside the run window
[start - 1 min, end + 2 min] on the same host AND matches one of the run's artefacts.
Everything else is unknown and lands in a per-day background group, so every alert
belongs to exactly one run and one split.

    python -B evaluation/label_tuning.py          # writes splits.csv, ground_truth.csv
    python -B evaluation/check_labels.py

Input: .local/eval/alerts-tuning.jsonl from build_alert_set.py (kept out of git).
Times below are UTC, converted from epoch. Splunk's strftime shows the admin's local
time (UTC+07), which is why launcher times in ad hoc searches looked 7 hours late.
"""

import csv
import json
import re
import sys
from dataclasses import dataclass, field
from datetime import datetime, timedelta, timezone
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "evaluation"))
import check_labels as cl  # noqa: E402

ALERTS = ROOT / ".local" / "eval" / "alerts-tuning.jsonl"
LABELED_AT = "2026-12-03T00:00:00Z"
ASSIGNED_AT = "2026-12-03T00:00:00Z"
WIN10, DC = "WIN10-CLIENT", "DC-SERVER"
BASIS_TABLE = "scenario-table-v1"
LAUNCH = "launcher telemetry (Splunk 4104/Sysmon 1)"
ARTEFACT = "lab-only artefacts (run window taken from the artefact events)"


@dataclass(frozen=True)
class Artefact:
    rule: str
    field: str          # alert field the pattern is matched against
    pattern: str        # case-insensitive regex
    technique: str      # technique_label for attack alerts ("" for benign)
    note: str = ""


@dataclass
class Run:
    run_id: str
    host: str
    kind: str           # attack | benign
    scenario: str
    variant: str
    case_type: str
    start: str
    end: str
    basis: str
    artefacts: tuple[Artefact, ...] = ()
    severity: str = "medium"
    notes: str = ""


ENCODED = Artefact("PS-001", "CommandLine", r"-EncodedCommand|Encoded payload in next command", "T1059.001")
CRADLE = Artefact("PS-001", "CommandLine", r"DownloadString|Net\.WebClient", "T1059.001;T1105")
OBFUSCATED = Artefact("PS-001", "CommandLine", r"obfuscated marker", "T1059.001")
VARIANT_FILES = Artefact("PS-001", "CommandLine", r"DOT-SOURCE boi run\.ps1|run\.ps1 provides the common host guard",
                         "T1059.001", "lab variant file loaded by attacks/powershell/run.ps1")
ART_BOOTSTRAP = Artefact("PS-001", "CommandLine",
                         r"invoke-atomicredteam|Install-AtomicRedTeam|Invoke-AtomicRunner|Invoke-FetchFromZip|"
                         r"Invoke-WebRequestVerifyHash|ServicePointManager",
                         "T1059.001;T1105", "Atomic Red Team setup/prereq step inside a credential-dumping run; "
                                            "technique differs from scenario-table-v1 row")
MIMIKATZ_PS = Artefact("PS-001", "CommandLine",
                       r"PowerSploit|reflectively loaded|Win32Functions|DllMain|ImportDescriptor|PEHandle|"
                       r"process ID: \$ProcId|^[A-Za-z0-9+/]{60,}",
                       "T1059.001;T1003.001", "Invoke-Mimikatz (T1003.001 atomic) script blocks; "
                                              "technique differs from scenario-table-v1 row")
LSASS_DUMP = Artefact("CD-001", "CommandLine", r"lsass|comsvcs|sekurlsa|rdrleakdiag|ProcessAccess to", "T1003.001")
RENAMED_PROCDUMP = Artefact("CD-001", "CommandLine", r"simulated_procdump", "T1003.001")
TASK_MARKER = Artefact("PERSIST-REVIEW", "TaskName", r"^\\LabT1053Marker$", "T1053.005")
RUN_MARKER = Artefact("PERSIST-REVIEW", "TargetObject", r"\\CurrentVersion\\Run\\LabT1547Marker$", "T1547.001")
BENIGN_TASK = Artefact("PERSIST-REVIEW", "TaskName", r"^\\LabBenignCleanup$", "")
W5_E2E = Artefact("PS-001", "CommandLine", r"FromBase64String\('VzUtRTJFLVBTLVBPU0lUSVZF|-EncodedCommand", "T1059.001")


def bf(user_pattern: str) -> Artefact:
    return Artefact("BF-001", "User", user_pattern, "T1110.001")


RUNS = [
    Run("t-ps-atomic-2026-10-16", WIN10, "attack", "powershell", "atomic-T1059.001", "base",
        "2026-10-16T19:57:48Z", "2026-10-16T19:58:07Z",
        f"{LAUNCH}: Invoke-AtomicTest T1059.001 -TestNumbers 15/16 and 10", (ENCODED,)),
    Run("t-ps-variants-2026-10-17a", WIN10, "attack", "powershell", "all", "variant",
        "2026-10-17T16:19:52Z", "2026-10-17T16:21:47Z",
        f"{LAUNCH}: .\\run.ps1 x3 in this window; script blocks of attacks/powershell/variants",
        (ENCODED, CRADLE, OBFUSCATED, VARIANT_FILES)),
    Run("t-ps-variants-2026-10-17b", WIN10, "attack", "powershell", "all", "variant",
        "2026-10-17T16:52:49Z", "2026-10-17T17:00:45Z",
        f"{LAUNCH}: .\\run.ps1 at 16:52:49, 16:53:47, 17:00:45", (ENCODED, CRADLE, OBFUSCATED, VARIANT_FILES)),
    Run("t-persist-2026-10-17", WIN10, "attack", "persistence", "all", "variant",
        "2026-10-17T19:44:34Z", "2026-10-17T19:52:19Z",
        f"{LAUNCH}: attacks\\persistence\\run.ps1 at 19:44:34, .\\run.ps1 at 19:52:00-19:52:19",
        (TASK_MARKER, RUN_MARKER)),
    Run("t-cd-atomic-2026-10-17a", WIN10, "attack", "credential-dumping", "atomic-T1003.001", "base",
        "2026-10-17T20:03:58Z", "2026-10-17T20:34:50Z",
        f"{LAUNCH}: attacks\\credential-dumping\\run.ps1 at 20:03:58-20:06:22 and 20:32:30-20:34:24",
        (LSASS_DUMP, ART_BOOTSTRAP, MIMIKATZ_PS), severity="high"),
    Run("t-cd-renamed-2026-10-17", WIN10, "attack", "credential-dumping", "procdump_renamed", "variant",
        "2026-10-17T20:41:20Z", "2026-10-17T20:41:20Z",
        f"{LAUNCH}: attacks\\credential-dumping\\variants\\procdump_renamed.ps1 at 20:41:20",
        (RENAMED_PROCDUMP,), severity="high"),
    Run("t-cd-atomic-2026-10-17b", WIN10, "attack", "credential-dumping", "atomic-T1003.001", "base",
        "2026-10-17T21:04:47Z", "2026-10-17T21:28:04Z",
        f"{LAUNCH}: ./run.ps1 at 21:04:47, attacks\\credential-dumping\\run.ps1 at 21:13:47 and 21:25:32-21:28:04",
        (LSASS_DUMP, ART_BOOTSTRAP, MIMIKATZ_PS), severity="high"),
    Run("t-bf-2026-10-18a", DC, "attack", "bruteforce-rdp-smb", "unrecorded", "base",
        "2026-10-18T11:00:00Z", "2026-10-18T11:05:00Z",
        f"{ARTEFACT}: failed logons for dedicated lab account test_bruteforce", (bf(r"^test_bruteforce$"),),
        notes="no attacks.log entry; tool and variant unknown"),
    Run("t-bf-2026-10-18b", DC, "attack", "bruteforce-rdp-smb", "unrecorded", "base",
        "2026-10-18T18:15:00Z", "2026-10-18T18:30:00Z",
        f"{ARTEFACT}: failed logons for dedicated lab account test_bruteforce", (bf(r"^test_bruteforce$"),),
        notes="no attacks.log entry; two source addresses in this window"),
    Run("t-bf-2026-10-18c", DC, "attack", "bruteforce-rdp-smb", "unrecorded", "base",
        "2026-10-18T20:20:00Z", "2026-10-18T20:25:00Z",
        f"{ARTEFACT}: failed logons for dedicated lab account test_bruteforce", (bf(r"^test_bruteforce$"),),
        notes="no attacks.log entry"),
    Run("t-bf-rdp-2026-10-21", DC, "attack", "bruteforce-rdp-smb", "rdp", "variant",
        "2026-10-21T13:35:32Z", "2026-10-21T13:35:46Z",
        "attacks/logs/attacks.log lines 1-12: variant rdp, users test_bruteforce, test_spray1, test_spray2",
        (bf(r"^test_(bruteforce|spray1|spray2)$"),),
        notes="BF buckets are 5 minutes; bucket_start 13:35:00 precedes the first attempt by 32 s"),
    Run("t-ps-variants-2026-10-30", WIN10, "attack", "powershell", "all", "variant",
        "2026-10-30T16:15:24Z", "2026-10-30T16:15:27Z", f"{ARTEFACT}: obfuscated marker, variant file notes",
        (ENCODED, OBFUSCATED, VARIANT_FILES)),
    Run("t-cd-renamed-2026-10-30", WIN10, "attack", "credential-dumping", "procdump_renamed", "variant",
        "2026-10-30T16:15:27Z", "2026-10-30T16:15:27Z", f"{ARTEFACT}: simulated_procdump marker",
        (RENAMED_PROCDUMP,), severity="high"),
    Run("t-persist-task-2026-10-30", WIN10, "attack", "persistence", "scheduled_task", "variant",
        "2026-10-30T16:40:00Z", "2026-10-30T16:42:20Z", f"{ARTEFACT}: task \\LabT1053Marker", (TASK_MARKER,)),
    Run("t-persist-runkey-2026-10-30", WIN10, "attack", "persistence", "registry_run_key", "variant",
        "2026-10-30T17:58:32Z", "2026-10-30T17:58:32Z", f"{ARTEFACT}: Run value LabT1547Marker", (RUN_MARKER,)),
    Run("t-cd-atomic-2026-10-30", WIN10, "attack", "credential-dumping", "atomic-T1003.001-1", "base",
        "2026-10-30T19:49:33Z", "2026-10-30T19:54:10Z",
        f"{LAUNCH}: Invoke-AtomicTest T1003.001 -TestNumbers 1 -GetPrereqs 19:49:33, run 19:49:57, -Cleanup 19:54:10",
        (LSASS_DUMP, ART_BOOTSTRAP), severity="high"),
    Run("t-bf-2026-10-31", DC, "attack", "bruteforce-rdp-smb", "unrecorded", "base",
        "2026-10-31T17:40:00Z", "2026-10-31T17:45:00Z",
        f"{ARTEFACT}: failed logons for dedicated lab account test_bruteforce", (bf(r"^test_bruteforce$"),),
        notes="no attacks.log entry"),
    Run("t-ps-variants-2026-11-04", WIN10, "attack", "powershell", "all", "variant",
        "2026-11-04T16:23:21Z", "2026-11-04T16:50:40Z",
        f"{LAUNCH}: attacks\\powershell\\run.ps1 16:23:21-16:50:40; docs/evaluation.md 'Obfuscated', "
        "'Encoded_command', 'Download_cradle' operator evidence",
        (ENCODED, CRADLE, OBFUSCATED, VARIANT_FILES,
         Artefact("PS-001", "CommandLine", r"attacks\\powershell\\variants", "T1059.001;T1105"))),
    Run("t-bf-b1-2026-11-04", WIN10, "attack", "bruteforce-rdp-smb", "rdp-b1", "variant",
        "2026-11-04T18:12:06Z", "2026-11-04T18:12:09Z", "attacks/logs/attacks.log: START/END rdp-b1 account test_rdp_b1",
        (bf(r"^test_rdp_b1$"),)),
    Run("t-bf-lockout-2026-11-04", WIN10, "attack", "bruteforce-rdp-smb", "rdp-lockout", "variant",
        "2026-11-04T18:29:12Z", "2026-11-04T18:48:28Z",
        "attacks/logs/attacks.log: 24 START rdp-lockout account test_lockout 18:29:12-18:48:28; "
        "docs/evaluation.md 'B2 lockout'", (bf(r"^test_lockout$"),),
        notes="BF bucket 18:40 holds attempts from 18:40-18:45"),
    Run("t-ps-w5e2e-2026-11-22", WIN10, "attack", "powershell", "w5-e2e-positive", "base",
        "2026-11-22T19:52:34Z", "2026-11-22T19:52:35Z",
        "docs/week5-validation.md: run W5-E2E-PS-POSITIVE-WIN10-CLIENT-20261122T195234Z-b9de9b43", (W5_E2E,)),
    # Benign runs.
    Run("t-benign-2026-10-26", WIN10, "benign", "benign", "run", "benign",
        "2026-10-26T18:47:28Z", "2026-10-26T18:49:16Z", f"{LAUNCH}: benign\\run.ps1 at 18:48:24, .\\run.ps1 18:47:28-18:49:16",
        (BENIGN_TASK,), severity="low"),
    Run("t-benign-tasks-2026-10-30", WIN10, "benign", "benign", "scheduled_tasks", "benign",
        "2026-10-30T15:47:29Z", "2026-10-30T15:48:00Z",
        f"{LAUNCH}: .\\run.ps1 15:47:29, benign\\scheduled_tasks.ps1 15:48:00", (BENIGN_TASK,), severity="low"),
    Run("t-benign-2026-10-31", WIN10, "benign", "benign", "run", "benign",
        "2026-10-31T18:14:07Z", "2026-10-31T18:16:40Z", f"{LAUNCH}: .\\run.ps1 18:14:07-18:16:40 with _common.ps1 guard",
        (BENIGN_TASK,), severity="low"),
    Run("t-benign-session-2026-11-03", WIN10, "benign", "benign", "run+normal-use", "benign",
        "2026-11-03T18:30:18Z", "2026-11-03T18:55:30Z",
        "docs/evaluation.md 'Kiểm thử sơ bộ Nmap': benign run.ps1 then normal use, 01:30:18-01:55:30 UTC+07",
        (BENIGN_TASK,), severity="low"),
    Run("t-benign-2026-11-04a", WIN10, "benign", "benign", "run", "benign",
        "2026-11-04T14:30:36Z", "2026-11-04T14:30:36Z", f"{LAUNCH}: benign\\run.ps1 at 14:30:36", (BENIGN_TASK,),
        severity="low"),
    Run("t-benign-2026-11-04b", WIN10, "benign", "benign", "run", "benign",
        "2026-11-04T16:55:29Z", "2026-11-04T16:55:29Z", f"{LAUNCH}: benign\\run.ps1 at 16:55:29", (BENIGN_TASK,),
        severity="low"),
    Run("t-benign-2026-11-04c", WIN10, "benign", "benign", "run", "benign",
        "2026-11-04T19:45:22Z", "2026-11-04T19:45:23Z",
        f"{LAUNCH}: benign\\run.ps1 at 19:45:22; docs/evaluation.md 'Kiểm tra audit trước mẫu scheduled task benign mới'",
        (BENIGN_TASK,), severity="low"),
]


def parse(text: str) -> datetime:
    return datetime.strptime(text, "%Y-%m-%dT%H:%M:%SZ").replace(tzinfo=timezone.utc)


def iso(moment: datetime) -> str:
    return moment.strftime("%Y-%m-%dT%H:%M:%SZ")


def epoch_iso(value: str) -> str:
    # Keep sub-second precision out of the CSV; the window check works on seconds.
    return iso(datetime.fromtimestamp(float(value), timezone.utc))


def in_window(run: Run, host: str, moment: datetime) -> bool:
    return host == run.host and parse(run.start) - cl.BEFORE <= moment <= parse(run.end) + cl.AFTER


def match(run: Run, alert: dict) -> Artefact | None:
    for artefact in run.artefacts:
        value = alert.get(artefact.field)
        if artefact.rule == alert["rule_id"] and isinstance(value, str) and re.search(artefact.pattern, value, re.I):
            return artefact
    return None


def label(alert: dict) -> dict:
    moment = datetime.fromtimestamp(float(alert["_time"]), timezone.utc).replace(microsecond=0)
    host = alert.get("host", "")
    candidates = [run for run in RUNS if in_window(run, host, moment)]
    for run in candidates:
        artefact = match(run, alert)
        if artefact is None:
            continue
        attack = run.kind == "attack"
        return {
            "run_id": run.run_id, "label": run.kind,
            "label_basis": f"in window of {run.run_id}; artefact /{artefact.pattern}/ on {artefact.field}",
            "severity_label": run.severity, "technique_label": artefact.technique if attack else "",
            "severity_technique_basis": BASIS_TABLE, "notes": artefact.note,
        }
    day = moment.strftime("%Y-%m-%d")
    if candidates:
        basis = f"in window of {', '.join(r.run_id for r in candidates)} but matches no scenario artefact"
    else:
        basis = "no run record covers this time and host; undocumented background activity"
    return {"run_id": f"t-background-{day}-{host.lower()}", "label": "unknown", "label_basis": basis,
            "severity_label": "", "technique_label": "", "severity_technique_basis": "", "notes": ""}


def activity_ids(rows: list[dict]) -> None:
    """One activity = same run, rule and label, alerts no more than 2 s apart (e.g. the
    Sysmon 1 and 4104 alerts of one PowerShell command)."""
    last: dict[tuple, tuple[float, str]] = {}
    counter = 0
    for row in sorted(rows, key=lambda r: r["_epoch"]):
        key = (row["run_id"], row["rule_id"], row["label"])
        previous = last.get(key)
        if previous is not None and row["_epoch"] - previous[0] <= 2.0:
            row["activity_id"] = previous[1]
        else:
            counter += 1
            row["activity_id"] = f"t-act-{counter:03d}"
        last[key] = (row["_epoch"], row["activity_id"])


def main() -> int:
    lines = ALERTS.read_text(encoding="utf-8").splitlines()
    alerts = [json.loads(line)["result"] for line in lines[1:]]
    rows = []
    for n, alert in enumerate(sorted(alerts, key=lambda a: float(a["_time"])), start=1):
        rows.append({"sample_id": f"t-{n:04d}", "event_key": alert["event_key"], "rule_id": alert["rule_id"],
                     "alert_time_utc": epoch_iso(alert["_time"]), "labeled_at_utc": LABELED_AT,
                     "_epoch": float(alert["_time"]), "_host": alert.get("host", ""), **label(alert)})
    activity_ids(rows)

    background: dict[str, list[dict]] = {}
    for row in rows:
        if row["run_id"].startswith("t-background-"):
            background.setdefault(row["run_id"], []).append(row)
    splits = [{"run_id": r.run_id, "split": "tuning", "source": "historical-lab", "run_kind": r.kind,
               "scenario": r.scenario, "variant": r.variant, "case_type": r.case_type, "start_utc": r.start,
               "end_utc": r.end, "run_basis": r.basis, "assigned_at_utc": ASSIGNED_AT, "notes": r.notes}
              for r in RUNS]
    for run_id, members in sorted(background.items()):
        times = [m["_epoch"] for m in members]
        splits.append({"run_id": run_id, "split": "tuning", "source": "historical-lab", "run_kind": "background",
                       "scenario": "none", "variant": "none", "case_type": "none",
                       "start_utc": iso(datetime.fromtimestamp(min(times), timezone.utc)),
                       "end_utc": iso(datetime.fromtimestamp(max(times), timezone.utc)),
                       "run_basis": "alerts outside any recorded run on this day and host",
                       "assigned_at_utc": ASSIGNED_AT, "notes": ""})

    with (ROOT / "evaluation" / "splits.csv").open("w", encoding="utf-8", newline="") as handle:
        writer = csv.DictWriter(handle, fieldnames=cl.SPLITS_COLUMNS)
        writer.writeheader()
        writer.writerows(splits)
    with (ROOT / "evaluation" / "ground_truth.csv").open("w", encoding="utf-8", newline="") as handle:
        writer = csv.DictWriter(handle, fieldnames=cl.GROUND_TRUTH_COLUMNS, extrasaction="ignore")
        writer.writeheader()
        writer.writerows(rows)
    print(f"{len(rows)} alerts, {len(splits)} runs written")
    return 0


if __name__ == "__main__":
    sys.exit(main())
