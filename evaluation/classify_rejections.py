"""Classify rejected model answers (502 LLM_SCHEMA_MISMATCH / LLM_BAD_JSON) of one run by
the first check they fail. Works offline on the local reports file, which holds the
redacted request exactly as sent and the model's raw answer (run_triage_eval.py).

    python -B evaluation/classify_rejections.py tuning-ds-3

Prints counts only (branch, rule, reason); never field values. Reasons:
  closed early: next_steps missing   JSON object closed right after evidence, then stopped
  closed early: trailing next_steps  ... then wrote next_steps after the object (bad JSON)
  not JSON                           any other parse failure
  schema: <type> at <field>          other contract violations (pydantic)
  conclusive with missing context    verdict != needs_context although required fields miss
  payload evidence: ...              field not in context / value differs (near-copy or not)
  ctx evidence: ...                  unknown ref / field not in row / value differs
Runs made before the request was stored count as "no stored request".
"""

import argparse
import json
import sys
from collections import Counter
from pathlib import Path

from pydantic import ValidationError

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "ai-service"))

from llm_client import evidence_matches  # noqa: E402
from schemas import Evidence, TriageInput, TriageOutput  # noqa: E402
from splunk_context import ContextRow, EnrichmentResult  # noqa: E402

REJECTED = ("LLM_SCHEMA_MISMATCH", "LLM_BAD_JSON")


def near(a, b) -> str:
    return " (near-copy)" if str(a)[:20] == str(b)[:20] else ""


def classify(sent: dict, content: str) -> str:
    alert = TriageInput(rule_id=sent["rule_id"], event_key="v1:classify", context=sent["context"])
    view = sent.get("enrichment") or {"status": "disabled"}
    enrichment = None
    if view.get("status") != "disabled":
        enrichment = EnrichmentResult(view["status"], rows=[
            ContextRow(id=r["id"], time=r["time"], event_code=r["event_code"], relation=r["relation"], fields=r["fields"])
            for r in view.get("rows", [])])
    try:
        data = json.loads(content)
    except json.JSONDecodeError as error:
        return "closed early: trailing next_steps" if '"next_steps"' in content[error.pos:] else "not JSON"
    if not isinstance(data, dict):
        return "not JSON"
    try:
        report = TriageOutput.model_validate(
            {**data, "event_key": alert.event_key, "source": "llm", "enrichment": None}, strict=True)
    except ValidationError as error:
        first = error.errors()[0]
        where = ".".join(str(part) for part in first["loc"])
        if first["type"] == "missing" and where == "next_steps":
            return "closed early: next_steps missing"
        return f"schema: {first['type']} at {where}"
    if report.verdict != "needs_context" and (alert.missing_context() or not report.evidence):
        return "conclusive with missing context"
    for item in report.evidence:
        if evidence_matches(item, alert, enrichment):
            continue
        if item.source is None:
            actual = alert.context.get(item.field)
            if actual is None:
                return "payload evidence: field not in context"
            return "payload evidence: value differs" + near(item.value, actual)
        row = next((r for r in (enrichment.rows if enrichment else []) if r.id == item.ref), None)
        if row is None:
            return "ctx evidence: unknown ref"
        if item.field not in row.fields:
            return "ctx evidence: field not in row"
        return "ctx evidence: value differs" + near(item.value, row.fields[item.field])
    return "passes on re-check"


def run(name: str) -> Counter:
    counts: Counter = Counter()
    path = ROOT / ".local" / "eval" / "results" / name / "reports.jsonl"
    for line in path.read_text(encoding="utf-8").splitlines():
        report = json.loads(line)
        code = (report.get("body") or {}).get("error", {}).get("code")
        if code not in REJECTED:
            continue
        last = (report.get("provider") or [{}])[-1]
        if not last.get("sent"):
            reason = "no stored request"
            rule = "?"
        else:
            sent = json.loads(last["sent"])
            reason = classify(sent, last.get("content") or "")
            rule = sent["rule_id"]
        counts[(report["branch"], rule, reason)] += 1
    return counts


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    parser.add_argument("name")
    args = parser.parse_args(argv)
    counts = run(args.name)
    print(f"# {args.name}: {sum(counts.values())} rejected answers")
    for (branch, rule, reason), n in sorted(counts.items()):
        print(f"{n:4d}  {branch:3s} {rule:15s} {reason}")
    return 0


if __name__ == "__main__":
    sys.exit(main())
