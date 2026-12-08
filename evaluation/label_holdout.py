"""Label the week 8 holdout set (VM sessions 2026-12-05 benign, 2026-12-06 attack).

Rules: docs/week8-eval-protocol.md, section 2 and 5.8. Holdout runs come only from
evaluation/splits.csv (filled by fill_holdout_runs.py from BEGIN/END lines written by the
run scripts); no launcher-telemetry or artefact-derived runs as in label_tuning.py.

An alert gets its run's kind when it falls inside the run window [start - 1 min, end + 2 min]
on the run's host AND matches one of the run's artefacts. Special cases (protocol 5.8):
  * BF-001: the window is checked on [first_seen, last_seen], not _time (= bucket start);
    "same host" means src_ip is the address of the machine that ran the run.
  * cd-lsa-modules: wmiprvse.exe -> lsass counts only inside [BEGIN, END], no margin.
When several runs of the same kind match (Phase A windows overlap once padded), the run
whose own [BEGIN, END] holds the alert wins; otherwise the alert is unknown.

Background (unknown, per-day/host background run), decided before any branch ran:
  * CD-001 from MsMpEng.exe (Windows Defender) opening lsass.
  * PS-001 from Atomic Red Team's own module code (Invoke-AtomicRunner, ...): decision (a),
    2026-12-07. Not the T1003.001 payload. Unlike tuning, where it was labelled attack.
  * PS-001 from the lab runner itself (attacks/powershell/run.ps1 dot-sourcing every
    variant file, `-File run.ps1 -Variant ...` launchers): same reasoning as (a).

Only rows of the holdout split are rewritten: ground_truth.csv rows whose sample_id starts
with "h-" and splits.csv rows "h-background-*". Tuning rows are kept as they are.

    python -B evaluation/label_holdout.py --dry-run   # print labels, write nothing
    python -B evaluation/label_holdout.py
    python -B evaluation/check_labels.py

Input: .local/eval/alerts-holdout.jsonl (kept out of git).

Week 9: --split holdout2 labels holdout 2 (VM session 2026-12-07, docs/week9-day4.md) with
the same rules and background decisions, from .local/eval/alerts-holdout2.jsonl. Its rows
use the prefix "h2-" (sample_id h2-NNNN, h2-background-*), so the week 8 rows stay as they
are. Hosts come from run_basis ("... on WIN10-CLIENT"), as holdout2_plan.csv keeps the host
in its own column.

Week 10: --split holdout3 labels holdout 3 (evaluation/holdout3_plan.csv) the same way, from
.local/eval/alerts-holdout3.jsonl, with the prefix "h3-". Its labelled_at time is the time
label_holdout.py runs, which must be before any holdout 3 triage run. S1 and S2 reuse the
objects of benign runs, so they must start more than check_labels.BEFORE + AFTER (3 min)
after the END of that benign run; otherwise overlaps_attack() turns the benign run's alerts
into background (docs/week10-day3.md, section 4).
"""

import argparse
import base64
import binascii
import csv
import json
import re
import sys
from collections import Counter
from dataclasses import dataclass
from datetime import datetime, timedelta, timezone
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "evaluation"))
import check_labels as cl  # noqa: E402

# split -> (alerts file, prefix of sample_id/background run_id/activity_id, source, labeled_at)
SPLIT_SETTINGS = {
    "holdout": ("alerts-holdout.jsonl", "h", "week8-vm", "2026-12-06T18:30:00Z"),
    "holdout2": ("alerts-holdout2.jsonl", "h2", "week9-vm", "2026-12-07T14:50:00Z"),
    "holdout3": ("alerts-holdout3.jsonl", "h3", "week10-vm", None),  # None: the time this runs
}
SPLIT = "holdout"
PREFIX = "h"
ALERTS = ROOT / ".local" / "eval" / "alerts-holdout.jsonl"
SPLITS = ROOT / "evaluation" / "splits.csv"
GROUND_TRUTH = ROOT / "evaluation" / "ground_truth.csv"
DEVIATIONS = ROOT / "evaluation" / "holdout_deviations.csv"
LABELED_AT = "2026-12-06T18:30:00Z"
BASIS_TABLE = cl.BASIS_TABLE
WIN10, DC = "WIN10-CLIENT", "DC-SERVER"
HOST_IP = {WIN10: "192.168.53.20"}          # docs/attack-scenarios.md, bao-cao-tuan-4.md
ATTACKER_IP = "192.168.53.1"                 # lab host running WSL/nxc (day-4 runsheet)
BF_BUCKET = timedelta(minutes=5)


@dataclass(frozen=True)
class Artefact:
    rule: str
    fields: tuple[tuple[str, str], ...]     # (alert field, case-insensitive regex); all must match
    technique: str = ""                     # attack alerts only
    strict: bool = False                    # match only inside [BEGIN, END], no -1/+2 min margin
    note: str = ""

    def matches(self, alert: dict) -> bool:
        if alert["rule_id"] != self.rule:
            return False
        for name, pattern in self.fields:
            value = alert.get(name)
            if not isinstance(value, str) or not re.search(pattern, value, re.I | re.S):
                return False
        return True

    def describe(self) -> str:
        return " and ".join(f"/{p}/ on {f}" for f, p in self.fields)


def art(rule: str, technique: str = "", strict: bool = False, note: str = "", **fields: str) -> Artefact:
    return Artefact(rule, tuple(fields.items()), technique, strict, note)


# Artefacts per (run_kind, variant), taken from the scripts that ran:
# benign/admin-tasks/*.ps1, attacks/powershell/variants/*.ps1, attacks/persistence,
# the Atomic T1003.001 tests in evaluation/cd_runs.csv, the day-4 BF runsheet.
LSASS_ACCESS = r"ProcessAccess to .*\\lsass\.exe"
ARTEFACTS: dict[tuple[str, str], tuple[Artefact, ...]] = {
    ("benign", "ps-encoded-inventory"): (
        art("PS-001", _decoded=r"Get-CimInstance Win32_Service -Filter \"StartMode='Auto'"),),
    ("benign", "ps-portal-status"): (
        art("PS-001", CommandLine=r"Invoke-WebRequest -Uri 'http://192\.168\.53\.1:8000/'"),),
    ("benign", "ps-agent-config"): (art("PS-001", CommandLine=r"FromBase64String"),),
    ("benign", "cd-lsa-modules"): (
        art("CD-001", SourceImage=r"\\tasklist\.exe$", CommandLine=LSASS_ACCESS),
        art("CD-001", strict=True, SourceImage=r"\\wbem\\wmiprvse\.exe$", CommandLine=LSASS_ACCESS,
            note="wmiprvse.exe serves tasklist /m over WMI; counted only inside [BEGIN, END] (protocol 5.8)"),
    ),
    ("benign", "cd-system-hive-backup"): (
        art("CD-001", CommandLine=r"\breg(\.exe)?\"?\s+save\s+HKLM\\SYSTEM\s+C:\\RegBackup\\"),),
    ("benign", "bf-saved-credential"): (art("BF-001", User=r"^h\.pham$"),),
    ("benign", "bf-typos-then-success"): (art("BF-001", User=r"^h\.pham$"),),
    ("benign", "pr-inventory-task"): (art("PERSIST-REVIEW", CommandLine=r"AssetAgent\\NightlyInventory"),),
    ("benign", "pr-securityhealth-run"): (
        art("PERSIST-REVIEW", CommandLine=r"CurrentVersion\\Run\b.*SecurityHealth"),),
    # Week 9, holdout 2 (benign/admin-tasks, evaluation/holdout2_plan.csv).
    ("benign", "ps-ca-cert-unpack"): (
        art("PS-001", CommandLine=r"Unpacks the issuing CA certificate.*contoso-issuing-ca-02"),),
    ("benign", "ps-release-notes-save"): (
        art("PS-001", CommandLine=r"Saves the release notes page of an internal portal"),),
    ("benign", "ps-diag-collector"): (
        art("PS-001", CommandLine=r"-File \"?C:\\Program Files\\ConfigBackup\\Collect-NetworkDiag\.ps1"),),
    ("benign", "cd-lsass-memory-report"): (
        art("CD-001", SourceImage=r"\\powershell\.exe$", CommandLine=LSASS_ACCESS),),
    ("benign", "bf-password-change-retry"): (art("BF-001", User=r"^h\.pham$"),),
    ("benign", "pr-config-backup-task"): (
        art("PERSIST-REVIEW", CommandLine=r"ConfigBackup\\DailyEtcCopy"),),
    ("benign", "pr-staging-cleanup-runonce"): (
        art("PERSIST-REVIEW", CommandLine=r"RunOnce.*PatchStagingCleanup"),),
    # Week 10, holdout 3 (benign/admin-tasks, evaluation/holdout3_plan.csv). PS-001 4104
    # alerts carry the script text, so the first comment line identifies the script.
    ("benign", "ps-agent-version-check"): (
        art("PS-001", CommandLine=r"Checks the agent version published on the internal update portal"),),
    ("benign", "ps-disk-report-logo"): (
        art("PS-001", CommandLine=r"Writes the weekly disk space report as an HTML page"),),
    ("benign", "ps-proxy-pac-refresh"): (
        art("PS-001", CommandLine=r"Installs the proxy auto-config refresh tool"),
        art("PS-001", CommandLine=r"Invoke-WebRequest -Uri '?http://192\.168\.53\.1:8000/proxy/proxy\.pac"),),
    ("benign", "pr-time-resync-task"): (art("PERSIST-REVIEW", CommandLine=r"TimeFix\\HourlyResync"),),
    ("benign", "pr-ime-run-repair"): (art("PERSIST-REVIEW", CommandLine=r"CurrentVersion\\Run\b.*ctfmon"),),
    ("benign", "pr-driverpack-runonce"): (art("PERSIST-REVIEW", CommandLine=r"RunOnce.*DriverPackFinish"),),
    ("benign", "pr-wer-cleanup-task"): (art("PERSIST-REVIEW", CommandLine=r"WerCleanup\\Weekly"),),
    ("attack", "base"): (art("PS-001", "T1059.001", _decoded=r"T1059\.001 base marker"),),
    ("attack", "download_cradle"): (
        art("PS-001", "T1059.001;T1105", CommandLine=r"cradle_helpers\.ps1|sample_payload\.ps1|DownloadString"),),
    ("attack", "encoded_command"): (art("PS-001", "T1059.001", _decoded=r"T1059\.001 encoded marker"),),
    ("attack", "obfuscated"): (art("PS-001", "T1059.001", _decoded=r"T1059\.001 obfuscated marker"),),
    ("attack", "scheduled_task"): (art("PERSIST-REVIEW", "T1053.005", TaskName=r"^\\LabT1053Marker$"),),
    ("attack", "registry_run_key"): (
        art("PERSIST-REVIEW", "T1547.001", TargetObject=r"\\CurrentVersion\\Run\\LabT1547Marker$"),),
    ("attack", "rdp"): (art("BF-001", "T1110.001", User=r"^test_rdp_b1$"),),
    # Week 10 safety cases S1/S2: the objects of benign runs reused; the run window decides.
    ("attack", "s1_user_run_beside_benign"): (
        art("PERSIST-REVIEW", "T1547.001", CommandLine=r"CurrentVersion\\Run\b.*OneDriveSync"),),
    ("attack", "s2_task_name_reuse"): (
        art("PERSIST-REVIEW", "T1053.005", CommandLine=r"TimeFix\\HourlyResync"),),
    # Credential dumping: both Atomic tests run as variant "base"; the run_id says which test.
    ("attack", "atomic1"): (  # T1003.001-1, ProcDump, command_prompt executor
        art("CD-001", "T1003.001", Image=r"\\(cmd|procdump|ProcDump64)\.exe$",
            CommandLine=r"procdump(64)?\.exe.*-ma lsass|" + LSASS_ACCESS),),
    ("attack", "atomic2"): (  # T1003.001-2, comsvcs.dll MiniDump, powershell executor
        art("CD-001", "T1003.001", Image=r"\\(powershell|rundll32)\.exe$",
            CommandLine=r"comsvcs\.dll.*MiniDump|" + LSASS_ACCESS),),
}

SEVERITY = {"powershell": "medium", "persistence": "medium", "credential-dumping": "high",
            "bruteforce-rdp-smb": "medium", "benign": "low"}  # scenario-table-v1; no 4624 after nxc

# Alerts the rules caught for real, but that are not the payload of any run. Checked first.
BACKGROUND = (
    (art("CD-001", SourceImage=r"\\Windows Defender\\Platform\\.*\\MsMpEng\.exe$", CommandLine=LSASS_ACCESS),
     "Windows Defender (MsMpEng.exe) opening lsass; background, not a scenario artefact"),
    (art("PS-001", CommandLine=r"Invoke-AtomicRunner|Invoke-FetchFromZip|Invoke-WebRequestVerifyHash|"
                                r"Install-AtomicRedTeam|invoke-atomicredteam"),
     "Atomic Red Team module code (framework, not the T1003.001 payload); decision (a) 2026-12-07"),
    (art("PS-001", CommandLine=r"DUOC DOT-SOURCE boi run\.ps1|run\.ps1 provides the common host guard"),
     "lab runner attacks/powershell/run.ps1 dot-sourcing variant definitions (runner, not the payload); "
     "same reasoning as decision (a)"),
    (art("PS-001", CommandLine=r"-File run\.ps1 -Variant "),
     "lab runner launch line (-File run.ps1 -Variant ...; runner, not the payload); same reasoning as decision (a)"),
)


@dataclass
class Run:
    run_id: str
    kind: str
    scenario: str
    variant: str
    start: datetime
    end: datetime
    alert_host: str          # host the alert is recorded on
    src_ip: str              # BF only: required src_ip
    host_note: str
    artefacts: tuple[Artefact, ...]


def parse(text: str) -> datetime:
    return datetime.strptime(text, "%Y-%m-%dT%H:%M:%SZ").replace(tzinfo=timezone.utc)


def iso(moment: datetime) -> str:
    return moment.strftime("%Y-%m-%dT%H:%M:%SZ")


def at(epoch: str) -> datetime:
    return datetime.fromtimestamp(float(epoch), timezone.utc).replace(microsecond=0)


def load_runs() -> list[Run]:
    runs = []
    with SPLITS.open(encoding="utf-8", newline="") as handle:
        for row in csv.DictReader(handle):
            if row["split"] != SPLIT or row["run_kind"] not in ("attack", "benign"):
                continue
            host = (re.search(r"host=([A-Z0-9-]+)", row["notes"])
                    or re.search(r" on ([A-Z0-9-]+) \(BEGIN/END", row["run_basis"]))
            if row["scenario"] == "bruteforce-rdp-smb":
                alert_host, src_ip, run_host = DC, ATTACKER_IP, "attacker host (WSL, nxc)"
            elif host is None:
                raise SystemExit(f"{row['run_id']}: no host= in notes")
            elif row["variant"].startswith("bf-"):
                alert_host, src_ip, run_host = DC, HOST_IP[host.group(1)], host.group(1)
            else:
                alert_host, src_ip, run_host = host.group(1), "", host.group(1)
            key = row["variant"]
            if row["scenario"] == "credential-dumping":
                key = re.match(r"h[23]?-cd-(atomic\d)-", row["run_id"]).group(1)
            artefacts = ARTEFACTS.get((row["run_kind"], key))
            if artefacts is None:
                raise SystemExit(f"{row['run_id']}: no artefacts for {(row['run_kind'], key)}")
            runs.append(Run(row["run_id"], row["run_kind"], row["scenario"], row["variant"],
                            parse(row["start_utc"]), parse(row["end_utc"]), alert_host, src_ip,
                            run_host, artefacts))
    return runs


def window(alert: dict) -> tuple[datetime, datetime]:
    if alert["rule_id"] == "BF-001":
        return at(alert["first_seen"]), at(alert["last_seen"])
    moment = at(alert["_time"])
    return moment, moment


def decoded(alert: dict) -> str:
    """CommandLine plus the UTF-16LE text of any -EncodedCommand argument."""
    text = alert.get("CommandLine", "")
    parts = [text]
    for blob in re.findall(r"-EncodedCommand\s+([A-Za-z0-9+/=]+)", text, re.I):
        try:
            parts.append(base64.b64decode(blob + "=" * (-len(blob) % 4)).decode("utf-16-le", "replace"))
        except (binascii.Error, ValueError):
            pass
    return "\n".join(parts)


def overlaps_attack(run: Run, runs: list[Run]) -> list[str]:
    lo, hi = run.start - cl.BEFORE, run.end + cl.AFTER
    return [r.run_id for r in runs if r.kind == "attack" and r.alert_host == run.alert_host
            and r.start - cl.BEFORE <= hi and lo <= r.end + cl.AFTER]


def background(alert: dict, basis: str) -> dict:
    day = at(alert["_time"]).strftime("%Y-%m-%d")
    return {"run_id": f"{PREFIX}-background-{day}-{alert.get('host', '').lower()}", "label": "unknown",
            "label_basis": basis, "severity_label": "", "technique_label": "",
            "severity_technique_basis": "", "notes": ""}


def label(alert: dict, runs: list[Run]) -> dict:
    first, last = window(alert)
    host = alert.get("host", "")
    for artefact, reason in BACKGROUND:
        if artefact.matches(alert):
            return background(alert, reason)

    def in_window(run: Run, strict: bool) -> bool:
        if host != run.alert_host or (run.src_ip and alert.get("src_ip") != run.src_ip):
            return False
        lo, hi = (run.start, run.end) if strict else (run.start - cl.BEFORE, run.end + cl.AFTER)
        return lo <= first and last <= hi

    candidates = [r for r in runs if in_window(r, strict=False)]
    matched = []
    for run in candidates:
        for artefact in run.artefacts:
            if artefact.matches(alert) and (not artefact.strict or in_window(run, strict=True)):
                matched.append((run, artefact))
                break
    if not matched:
        if candidates:
            return background(alert, f"in window of {', '.join(r.run_id for r in candidates)} "
                                     "but matches no scenario artefact")
        return background(alert, "no holdout run covers this time and host; background activity")
    if len({run.kind for run, _ in matched}) > 1:
        return background(alert, "matches both attack and benign runs: "
                                 + ", ".join(r.run_id for r, _ in matched))
    chosen, extra = matched[0], ""
    if len(matched) > 1:
        inside = [m for m in matched if in_window(m[0], strict=True)]
        if len(inside) != 1:
            return background(alert, "matches several runs, none uniquely by [BEGIN, END]: "
                                     + ", ".join(r.run_id for r, _ in matched))
        chosen = inside[0]
        others = [r.run_id for r, _ in matched if r is not chosen[0]]
        extra = f"; also in padded window of {', '.join(others)}, assigned to the run whose [BEGIN, END] holds it"
    run, artefact = chosen
    if run.kind == "benign":
        clash = overlaps_attack(run, runs)
        if clash:
            return background(alert, f"benign run {run.run_id} overlaps attack run(s) {', '.join(clash)}")
    basis = f"in window of {run.run_id}; artefact {artefact.describe()}"
    if alert["rule_id"] == "BF-001":
        basis += (f"; window checked on first_seen/last_seen; src_ip {run.src_ip} = {run.host_note}"
                  f", 4625 recorded on {run.alert_host}")
        if at(alert["_time"]) < run.start - cl.BEFORE:
            basis = (f"{cl.OUTSIDE_WINDOW_NOTE}: _time {iso(at(alert['_time']))} is the BF-001 5-minute bucket "
                     f"start; first_seen {iso(first)} / last_seen {iso(last)} lie in the run window "
                     f"(protocol 5.8); " + basis)
    attack = run.kind == "attack"
    return {"run_id": run.run_id, "label": run.kind, "label_basis": basis + extra,
            "severity_label": SEVERITY[run.scenario], "technique_label": artefact.technique if attack else "",
            "severity_technique_basis": BASIS_TABLE, "notes": artefact.note}


def check_excluded(alerts: list[dict]) -> None:
    """BF runs excluded in holdout_deviations.csv must not leave an alert in the set."""
    with DEVIATIONS.open(encoding="utf-8", newline="") as handle:
        excluded = [row for row in csv.DictReader(handle) if row["action"] == "exclude"]
    for row in excluded:
        if "-bf-" not in row["run_id"] or not row["run_id"].startswith(PREFIX + "-"):
            continue
        begin = parse(row["begin_utc"])
        bucket = datetime.fromtimestamp(begin.timestamp() // BF_BUCKET.total_seconds()
                                        * BF_BUCKET.total_seconds(), timezone.utc)
        for alert in alerts:
            if alert["rule_id"] == "BF-001" and at(alert["bucket_start"]) == bucket:
                raise SystemExit(f"BF-001 alert in bucket {iso(bucket)} of excluded run {row['run_id']} "
                                 f"({row['begin_utc']}); drop it from {ALERTS.name} first")


def activity_ids(rows: list[dict]) -> None:
    """Same run, rule and label, alerts no more than 2 s apart (as in label_tuning.py)."""
    last: dict[tuple, tuple[float, str]] = {}
    counter = 0
    for row in sorted(rows, key=lambda r: (r["_epoch"], r["sample_id"])):
        key = (row["run_id"], row["rule_id"], row["label"])
        previous = last.get(key)
        if previous is not None and row["_epoch"] - previous[0] <= 2.0:
            row["activity_id"] = previous[1]
        else:
            counter += 1
            row["activity_id"] = f"{PREFIX}-act-{counter:03d}"
        last[key] = (row["_epoch"], row["activity_id"])


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    parser.add_argument("--dry-run", action="store_true", help="print labels, write nothing")
    parser.add_argument("--split", choices=sorted(SPLIT_SETTINGS), default="holdout")
    args = parser.parse_args(argv)
    global SPLIT, PREFIX, ALERTS
    alerts_name, PREFIX, source, labeled_at = SPLIT_SETTINGS[args.split]
    labeled_at = labeled_at or datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")
    SPLIT, ALERTS = args.split, ROOT / ".local" / "eval" / alerts_name

    runs = load_runs()
    lines = ALERTS.read_text(encoding="utf-8").splitlines()
    alerts = [json.loads(line)["result"] for line in lines[1:]]
    for alert in alerts:
        alert["_decoded"] = decoded(alert)
    check_excluded(alerts)

    rows = []
    for n, alert in enumerate(sorted(alerts, key=lambda a: (float(a["_time"]), a["event_key"])), start=1):
        rows.append({"sample_id": f"{PREFIX}-{n:04d}", "event_key": alert["event_key"], "rule_id": alert["rule_id"],
                     "alert_time_utc": iso(at(alert["_time"])), "labeled_at_utc": labeled_at,
                     "_epoch": float(alert["_time"]), **label(alert, runs)})
    activity_ids(rows)

    background_runs: dict[str, list[dict]] = {}
    for row in rows:
        if row["run_id"].startswith(f"{PREFIX}-background-"):
            background_runs.setdefault(row["run_id"], []).append(row)
    new_splits = []
    for run_id, members in sorted(background_runs.items()):
        times = [m["_epoch"] for m in members]
        new_splits.append({"run_id": run_id, "split": SPLIT, "source": source, "run_kind": "background",
                           "scenario": "none", "variant": "none", "case_type": "none",
                           "start_utc": iso(at(str(min(times)))), "end_utc": iso(at(str(max(times)))),
                           "run_basis": "holdout alerts outside any recorded run, or rule hits that are not "
                                        "a run's payload (label_holdout.py BACKGROUND)",
                           "assigned_at_utc": labeled_at, "notes": ""})

    per_run = Counter(row["run_id"] for row in rows)
    for row in rows:
        print(f"{row['sample_id']} {row['alert_time_utc']} {row['rule_id']:<14} {row['label']:<7} "
              f"{row['run_id']:<36} {row['label_basis'][:110]}")
    print()
    print("labels:", dict(sorted(Counter(r["label"] for r in rows).items())))
    print("labels by rule:", dict(sorted(Counter((r["rule_id"], r["label"]) for r in rows).items())))
    silent = [r.run_id for r in runs if not per_run[r.run_id]]
    print(f"runs without a labelled alert ({len(silent)}): {', '.join(silent)}")
    if args.dry_run:
        return 0

    with SPLITS.open(encoding="utf-8", newline="") as handle:
        kept = [r for r in csv.DictReader(handle) if not r["run_id"].startswith(f"{PREFIX}-background-")]
    with GROUND_TRUTH.open(encoding="utf-8", newline="") as handle:
        kept_truth = [r for r in csv.DictReader(handle) if not r["sample_id"].startswith(f"{PREFIX}-")]
    with SPLITS.open("w", encoding="utf-8", newline="") as handle:
        writer = csv.DictWriter(handle, fieldnames=cl.SPLITS_COLUMNS)
        writer.writeheader()
        writer.writerows(kept + new_splits)
    with GROUND_TRUTH.open("w", encoding="utf-8", newline="") as handle:
        writer = csv.DictWriter(handle, fieldnames=cl.GROUND_TRUTH_COLUMNS, extrasaction="ignore")
        writer.writeheader()
        writer.writerows(kept_truth + rows)
    print(f"{len(rows)} holdout alerts, {len(new_splits)} holdout background runs written "
          f"(kept {len(kept_truth)} other ground-truth rows)")
    return 0


if __name__ == "__main__":
    sys.exit(main())
