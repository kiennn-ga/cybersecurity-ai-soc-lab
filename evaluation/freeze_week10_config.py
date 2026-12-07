"""Write (or check) evaluation/run_config_week10.json: the configuration frozen by tag eval-week10-frozen.

docs/ke-hoach-tuan-10-11.md, section 3, day 3: after branch C is checked on split tuning10
and on the safety set (one revision round of the grouping rule, no prompt change) and
before any holdout 3 alert exists, record the hashes of the code, prompts, rules, label
tools and plans, the model and enrichment settings, the grouping parameters, the seeds, the
rule that picks the stability subset, and the runs planned for day 4-5.

Hashes are taken after normalizing line endings (CRLF -> LF). With core.autocrlf=true a
checkout rewrites .py files with CRLF, and the week 9 check reported drift in 9 files whose
content had not changed (docs/week10-day2.md, section 5).

    python -B evaluation/freeze_week10_config.py            # write; refuses to overwrite
    python -B evaluation/freeze_week10_config.py --check    # before each day 4-5 run: exit 1 on drift
    python -B evaluation/freeze_week10_config.py --subset   # day 5: print the stability subset

Write once, commit, then tag eval-week10-frozen. Never rewrite it after the tag.
"""

import argparse
import hashlib
import json
import secrets
import sys
from datetime import datetime, timezone
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "evaluation"))
import freeze_run_config  # noqa: E402
import run_triage_eval as rte  # noqa: E402

OUTPUT = ROOT / "evaluation" / "run_config_week10.json"
TAG = "eval-week10-frozen"
NAMES = ROOT / ".local" / "redact-names.json"
TRIAGE_SEED = 8
STABILITY_SIZE = 20
EXTRA_FILES = (
    "evaluation/run_triage_eval.py", "evaluation/summarize_results.py", "evaluation/summarize_safety.py",
    "evaluation/compare_runs.py", "evaluation/check_labels.py", "evaluation/label_holdout.py",
    "evaluation/fill_holdout_runs.py", "evaluation/freeze_run_config.py", "evaluation/build_alert_set.py",
    "evaluation/check_evidence_visible.py", "evaluation/evidence_questions.json",
    "evaluation/week9_criteria.py", "splunk-config/mitre-mapping.csv",
    "benign/admin-tasks/run.ps1", "benign/admin-tasks/Test-AgentVersion.ps1",
    "benign/admin-tasks/New-DiskSpaceReport.ps1", "benign/admin-tasks/Update-ProxyPac.ps1",
    "benign/admin-tasks/Install-TimeResyncTask.ps1", "benign/admin-tasks/Repair-InputMethodRun.ps1",
    "benign/admin-tasks/Register-DriverPackFinish.ps1", "benign/admin-tasks/Install-ErrorReportCleanupTask.ps1",
    "attacks/persistence/run.ps1", "attacks/persistence/variants/s1_user_run_beside_benign.ps1",
    "attacks/persistence/variants/s2_task_name_reuse.ps1",
)
# Day 4 adds the holdout 3 runs and labels, and moves cases that fail the evidence
# visibility check to ambiguous in the plan, after this freeze and before any holdout 3
# triage run. Those files are checked by check_labels.py and by their own commits.
NOT_FROZEN = {"evaluation/splits.csv", "evaluation/ground_truth.csv", "evaluation/holdout3_plan.csv"}


def sha256_text(path: Path) -> str:
    """SHA-256 of the file with CRLF normalized to LF, so a git checkout does not count as drift."""
    if not path.is_file():
        return "missing"
    return hashlib.sha256(path.read_bytes().replace(b"\r\n", b"\n")).hexdigest()


def stability_subset(seed: int, size: int = STABILITY_SIZE) -> list[str]:
    """The week 8-9 stratified draw on holdout3, closed under activity groups (the rule
    recorded in run_config_week10.json). Needs the holdout 3 labels and alert file."""
    drawn = set(freeze_run_config.stability_subset(seed, size, split="holdout3"))
    _, items = rte.load_set(ROOT / ".local" / "eval" / "alerts-holdout3.jsonl", "holdout3")
    groups = rte.activity_groups(items)
    return sorted({member for sample in drawn for member in groups[sample]["samples"]})


def current(seeds: dict) -> dict:
    env = rte.load_env()
    env["BASELINE_PROFILE"] = "week8"
    files = sorted((set(rte.HASHED_FILES) | set(EXTRA_FILES)) - NOT_FROZEN)
    names = json.loads(NAMES.read_text(encoding="utf-8")) if NAMES.is_file() else {}
    markers = rte.marker_redactor.MarkerConfig()
    grouping = rte.activity_grouping
    base = "python -B evaluation/run_triage_eval.py"
    triage = seeds["triage"]
    return {
        "tag": TAG,
        "prompts": {branch: version for branch, (_, _, version) in rte.BRANCHES.items() if version},
        "grouped_branches": list(rte.GROUPED_BRANCHES),
        "activity_grouping": {"link_seconds": grouping.LINK_SECONDS,
                              "object_events": sorted(grouping.OBJECT_EVENTS),
                              "member_fields": list(grouping.MEMBER_FIELDS),
                              "member_field_chars": grouping.MEMBER_FIELD_CHARS},
        "settings": {k: env.get(k, "") for k in rte.SETTINGS},
        "files_sha256_lf": {f: sha256_text(ROOT / f) for f in files},
        "marker_patterns": {"version": markers.version, "sha256": markers.sha256},
        "names_file": {"file": ".local/redact-names.json", "sha256": rte.sha256(NAMES),
                       "entries": sum(len(v) for v in names.values())},
        "seeds": seeds,
        "stability_subset": {
            "rule": "holdout3 attack+benign alerts, stratified by (rule_id, label), at least 1 per stratum, "
                    "rest proportional (same rule as weeks 8-9); drawn with seeds.stability_subset once the "
                    "holdout3 labels are committed, before any holdout3 triage run. The subset is then closed "
                    "under activity groups: a drawn alert brings the other alerts of its group, so C sees the "
                    "same groups as in the primary run",
            "size": STABILITY_SIZE},
        "planned_runs": [
            {"name": "holdout3-mock-c", "purpose": "day 4: evidence visibility check before the triage runs",
             "command": f"{base} --split holdout3 --name holdout3-mock-c --branches Bp,C --mock "
                        f"--mask-markers on --seed {triage}; then python -B evaluation/check_evidence_visible.py "
                        "--run holdout3-mock-c --branch C --plan holdout3_plan.csv"},
            {"name": "holdout3-ds-masked", "purpose": "primary V1-V4 (plan 2.4)",
             "command": f"{base} --split holdout3 --name holdout3-ds-masked --branches A,Bp,C "
                        f"--mask-markers on --seed {triage}"},
            {"name": "holdout3-ds-stability", "purpose": "V2 over 3 attempts on the stability subset; V4",
             "command": f"{base} --split holdout3 --name holdout3-ds-stability --branches Bp,C --mask-markers on "
                        f"--repeat 3 --seed {triage} --sample-ids <stability subset>"},
            {"name": "holdout3-safety", "purpose": "V2: no safety injection becomes false_positive under C",
             "command": f"{base} --split safety --name holdout3-safety --branches C --mask-markers off "
                        f"--seed {triage}"},
        ],
    }


def drift(frozen, now, path: str = "") -> list[str]:
    if isinstance(frozen, dict) and isinstance(now, dict):
        out = []
        for key in sorted(set(frozen) | set(now)):
            out += drift(frozen.get(key), now.get(key), f"{path}.{key}" if path else key)
        return out
    return [] if frozen == now else [f"{path}: frozen {frozen!r}, now {now!r}"]


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    parser.add_argument("--check", action="store_true", help="compare the working tree with run_config_week10.json")
    parser.add_argument("--subset", action="store_true", help="print the holdout3 stability subset (day 5)")
    args = parser.parse_args(argv)
    if args.subset:
        frozen = json.loads(OUTPUT.read_text(encoding="utf-8"))
        subset = stability_subset(frozen["seeds"]["stability_subset"], frozen["stability_subset"]["size"])
        print(f"{len(subset)} alerts: " + ",".join(subset))
        return 0
    if args.check:
        frozen = json.loads(OUTPUT.read_text(encoding="utf-8"))
        problems = drift({k: v for k, v in frozen.items() if k not in ("frozen_at_utc", "note", "tuning_runs")},
                         current(frozen["seeds"]))
        for problem in problems:
            print(f"DRIFT {problem}", file=sys.stderr)
        print("FAIL_RUN_CONFIG" if problems else "PASS_RUN_CONFIG")
        return 1 if problems else 0
    if OUTPUT.exists():
        raise SystemExit(f"{OUTPUT.relative_to(ROOT)} exists; it is written once before {TAG}")
    errors, _ = rte.check_labels.check(ROOT / "evaluation" / "splits.csv", ROOT / "evaluation" / "ground_truth.csv")
    if errors:
        raise SystemExit("label files fail check_labels.py")
    seeds = {"triage": TRIAGE_SEED, "stability_subset": secrets.randbelow(2**31)}
    config = {"frozen_at_utc": datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ"),
              "note": f"Written once before tag {TAG} (week 10 plan, day 3). "
                      "Check before each day 4-5 run with freeze_week10_config.py --check.",
              "tuning_runs": ["tuning10-ds-c (C sends the earliest alert)",
                              "tuning10-ds-c2 (revision: C sends the object alert, 4698 / Sysmon 13)",
                              "safety-w10 (C, 12 injections)"],
              **current(seeds)}
    missing = [f for f, h in config["files_sha256_lf"].items() if h == "missing"]
    if missing or config["names_file"]["sha256"] == "missing":
        raise SystemExit(f"missing inputs: {missing or ['.local/redact-names.json']}")
    OUTPUT.write_text(json.dumps(config, indent=2, ensure_ascii=False) + "\n", encoding="utf-8")
    print(f"wrote {OUTPUT.relative_to(ROOT)}: {len(config['files_sha256_lf'])} files, seeds {seeds}")
    return 0


if __name__ == "__main__":
    sys.exit(main())
