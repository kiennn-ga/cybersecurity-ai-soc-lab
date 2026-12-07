"""Week 10: is a benign case distinguishable in what the model actually receives?

For every alert of a clear benign case, read the user message sent to the model (the
redacted, marker-masked payload and context rows, as kept in
.local/eval/results/<run>/reports.jsonl; a --mock run keeps the same message without
calling a provider) and check:

  * the rule's standard questions (evaluation/evidence_questions.json), e.g. "if the
    script uses the network, where to?" or "which script or installer created the task?";
  * the case's own checks: regexes from the plan's evidence_checks column (JSON list),
    or from --case-checks for plans that have no such column.

A case passes when every alert of its counted runs passes every check. A case that does
not pass is moved to ambiguous before the holdout (docs/ke-hoach-tuan-10-11.md, 2.2).

    python -B evaluation/check_evidence_visible.py --run holdout2-ds-masked --branch Bp \
        --plan holdout2_plan.csv --case-checks evaluation/evidence_checks_holdout2.json
"""

import argparse
import csv
import json
import re
import sys
from collections import defaultdict
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
EVAL = ROOT / "evaluation"
QUESTIONS = json.loads((EVAL / "evidence_questions.json").read_text(encoding="utf-8"))
SHELLS = {s.lower() for s in QUESTIONS["shells"]}
NETWORK_API = re.compile(QUESTIONS["network_api"])
# A URL with a literal host (not a variable such as $Uri): an IP, a dotted name, or the
# redaction tokens IP-n / HOST-n the model sees in their place (ai-service/redaction.py).
LITERAL_URL = re.compile(r"(?i)\b(?:https?|ftp)://(?:\d{1,3}(?:\.\d{1,3}){3}|(?:IP|HOST)-\d+|[a-z0-9-]+(?:\.[a-z0-9-]+)+)")
LAUNCHED_FILE = re.compile(r"(?i)([^\s\"']+\.(?:ps1|psm1|cmd|bat|vbs|js|msi|exe))\b")


def read_csv(path: Path) -> list[dict]:
    with path.open(encoding="utf-8", newline="") as handle:
        return list(csv.DictReader(line for line in handle if not line.startswith("#")))


def parse_message(sent: str) -> tuple[dict, list[dict]]:
    message = json.loads(sent)
    rows = (message.get("enrichment") or {}).get("rows") or []
    return message.get("context") or {}, rows


def values(payload: dict, rows: list[dict], field: str) -> list[str]:
    found = [payload.get(field)] + [r.get("fields", {}).get(field) for r in rows]
    return [str(v) for v in found if v not in (None, "")]


def check(question: dict, payload: dict, rows: list[dict], sent: str) -> bool:
    kind = question["check"]
    if kind == "payload_field":
        return payload.get(question["field"]) not in (None, "", [])
    if kind == "row_event":
        return any(str(r.get("event_code")) == question["event_code"] for r in rows)
    if kind == "network_destination":
        code = " ".join(values(payload, rows, "CommandLine") + values(payload, rows, "ScriptBlockText"))
        if not NETWORK_API.search(code):
            return True  # the question does not apply
        has_conn = any(str(r.get("event_code")) == "3" and r.get("fields", {}).get("DestinationIp") for r in rows)
        return has_conn or bool(LITERAL_URL.search(sent))
    if kind == "persist_action":
        if values(payload, rows, "task_command") or values(payload, rows, "Details"):
            return True
        return any(re.search(r"(?i)\s/(tr|d)\s", c) for c in values(payload, rows, "CommandLine"))
    if kind == "provenance":
        lines = values(payload, rows, "ParentCommandLine")
        lines += [r["fields"].get("CommandLine", "") for r in rows
                  if r.get("relation") in ("parent_process", "creator_process")]
        for line in lines:
            for path in LAUNCHED_FILE.findall(line or ""):
                if Path(path.replace("\\", "/")).name.lower() not in SHELLS:
                    return True
        return False
    if kind == "cd_accessor":
        return bool(values(payload, rows, "Image") or values(payload, rows, "SourceImage")) and \
            bool(values(payload, rows, "GrantedAccess"))
    raise ValueError(f"unknown check {kind}")


def check_alert(rule_id: str, sent: str, case_checks: list[str]) -> list[str]:
    """Names of the failed checks (empty list: the alert passes)."""
    payload, rows = parse_message(sent)
    failed = [q["id"] for q in QUESTIONS["rules"].get(rule_id, []) if not check(q, payload, rows, sent)]
    failed += [f"case:{p}" for p in case_checks if not re.search(p, sent)]
    return failed


def sent_messages(run: str, branch: str) -> dict[str, str]:
    path = ROOT / ".local" / "eval" / "results" / run / "reports.jsonl"
    out = {}
    with path.open(encoding="utf-8") as handle:
        for line in handle:
            r = json.loads(line)
            if r.get("branch") != branch or str(r.get("attempt", 1)) != "1":
                continue
            sent = r.get("mock_sent") or [p.get("sent", "") for p in r.get("provider") or [] if p.get("sent")]
            if sent:
                out[r["sample_id"]] = sent[-1]
    return out


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    parser.add_argument("--run", required=True, help="result name under .local/eval/results/")
    parser.add_argument("--branch", default="Bp", help="an LLM branch with enrichment (default Bp)")
    parser.add_argument("--plan", required=True, help="plan CSV under evaluation/ (e.g. holdout3_plan.csv)")
    parser.add_argument("--labels", default="ground_truth.csv", help="CSV with sample_id, run_id, label")
    parser.add_argument("--case-checks", help="JSON {variant: [regex, ...]} for plans without evidence_checks")
    parser.add_argument("--json", help="also write the result to this file")
    args = parser.parse_args(argv)

    plan = {r["run_id"]: r for r in read_csv(EVAL / args.plan)}
    # The week 8 plan keeps ambiguity and rule in benign_cases.csv.
    cases_week8 = {r["variant"]: r for r in read_csv(EVAL / "benign_cases.csv")}
    for run in plan.values():
        week8 = cases_week8.get(run.get("variant"), {})
        run.setdefault("ambiguity", week8.get("ambiguity", ""))
        run["rule_id"] = run.get("rule_id") or week8.get("rule_id", "")
    extra = json.loads(Path(args.case_checks).read_text(encoding="utf-8")) if args.case_checks else {}
    deviations = {r["run_id"]: r["action"] for r in read_csv(EVAL / "holdout_deviations.csv")}
    labels = [r for r in read_csv(EVAL / args.labels) if r["run_id"] in plan and r["label"] == "benign"]
    sent = sent_messages(args.run, args.branch)

    cases = defaultdict(lambda: {"runs": defaultdict(dict)})
    for label in labels:
        run = plan[label["run_id"]]
        if run["ambiguity"] != "clear" or deviations.get(label["run_id"]) in ("exclude", "replaced", "report_as_ambiguous"):
            continue
        checks = json.loads(run.get("evidence_checks") or "[]") or extra.get(run["variant"], [])
        if label["sample_id"] not in sent:
            failed = ["no_message"]
        else:
            failed = check_alert(run["rule_id"], sent[label["sample_id"]], checks)
        cases[run["variant"]]["runs"][label["run_id"]][label["sample_id"]] = failed
    result = {}
    for variant, case in sorted(cases.items()):
        failed = sorted({f for run in case["runs"].values() for fs in run.values() for f in fs})
        result[variant] = {"visible": not failed, "failed_checks": failed,
                           "alerts": {s: f for run in case["runs"].values() for s, f in run.items()}}
        print(f"{'VISIBLE    ' if not failed else 'NOT VISIBLE'} {variant:<28} "
              f"{sum(len(r) for r in case['runs'].values())} alerts  {', '.join(failed)}")
    print(f"{sum(r['visible'] for r in result.values())}/{len(result)} clear cases pass the visibility check")
    if args.json:
        Path(args.json).write_text(json.dumps(result, indent=2) + "\n", encoding="utf-8")
    return 0


if __name__ == "__main__":
    sys.exit(main())
