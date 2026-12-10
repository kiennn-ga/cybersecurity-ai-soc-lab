"""Week 11: run the four frozen detections over the Splunk Attack Data datasets.

Same method as the week 9 OTRF run (build_external_alerts.py): only the source line of each
frozen search changes, everything after it is the rule character for character. The 22
datasets were uploaded as one file, so a dataset is selected by its dataset_id field
instead of by source:

  index=external_validation sourcetype=sad_json dataset_id="<id>"

and, as in week 9, host comes from dataset_host, _time from event_epoch, and each event gets
the lab index its channel would have had, so the rule's own first line still selects it.

Scoring follows the rules committed before the download (EXTERNAL-VALIDATION.md, week 11):
a dataset is detected when its target rule gives at least one alert that matches one group of
its detect_condition (build_external_alerts.detected). For triage, at most 5 matching
target-rule alerts per dataset are selected, by time then event_key; other alerts are counted
only.

    python -B evaluation/build_external_alerts_sad.py

Writes .local/eval/alerts-external-sad.jsonl (alert rows, local only) and
evaluation/external_reports/SAD-spl-summary.json (counts only). Read-only on Splunk.
"""

import csv
import hashlib
import json
import re
import sys
from datetime import datetime, timezone
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "evaluation"))
import build_alert_set as bas  # noqa: E402
import build_external_alerts as bea  # noqa: E402

MANIFEST = ROOT / "evaluation" / "external_validation_manifest_sad.csv"
OUT = ROOT / ".local" / "eval" / "alerts-external-sad.jsonl"
SUMMARY = ROOT / "evaluation" / "external_reports" / "SAD-spl-summary.json"
TRIAGE_CAP = 5
ROUTING = bea.ROUTING.replace('source="otrf_{dataset}_normalized.jsonl"', 'sourcetype=sad_json dataset_id="{dataset}"')
assert ROUTING != bea.ROUTING


def external_spl(rule: str, dataset: str) -> str:
    lines = (bas.SEARCHES / f"{rule}.spl").read_text(encoding="utf-8").strip().splitlines()
    first = re.sub(r"\bindex=", "idx=", lines[0])
    return ROUTING.format(dataset=dataset, first_line=first) + "\n".join(lines[1:])


def datasets() -> list[dict]:
    with MANIFEST.open(encoding="utf-8", newline="") as handle:
        return list(csv.DictReader(handle))


def select_for_triage(alerts: list[dict], hits: list[int], cap: int = TRIAGE_CAP) -> list[int]:
    """At most `cap` matching target-rule alerts, earliest first, ties by event_key."""
    return sorted(hits, key=lambda n: (float(alerts[n]["_time"]), str(alerts[n].get("event_key", ""))))[:cap]


def main() -> int:
    env = bas.load_env()
    client = bas.httpx2.Client(verify=bas._ssl_context())
    records, summary = [], []
    for ds in datasets():
        alerts = []
        for rule in bas.RULES:
            alerts += bea.run(client, env, external_spl(rule, ds["dataset_id"]))
        hits = bea.detected(alerts, ds["target_rule"], ds["detect_condition"])
        chosen = select_for_triage(alerts, hits)
        per_rule = {r: sum(1 for a in alerts if a.get("rule_id") == r) for r in bas.RULES}
        summary.append({"dataset_id": ds["dataset_id"], "target_rule": ds["target_rule"],
                        "year_group": ds["year_group"], "detect_condition_source": ds["detect_condition_source"],
                        "condition_reachable": ds["condition_reachable"], "alerts_per_rule": per_rule,
                        "target_alerts": per_rule[ds["target_rule"]], "matching_alerts": len(hits),
                        "selected_for_triage": len(chosen), "detected": bool(hits)})
        for n, alert in enumerate(alerts):
            records.append({"result": alert, "_external": {
                "dataset_id": ds["dataset_id"], "target_rule": ds["target_rule"], "year_group": ds["year_group"],
                "matches_condition": n in hits, "selected_for_triage": n in chosen}})
    records.sort(key=lambda r: (r["_external"]["dataset_id"], float(r["result"]["_time"]), r["result"]["rule_id"]))
    meta = {"name": "external-sad", "built_at": datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ"),
            "routing": ROUTING.split("\n")[0], "spl_sha256": bas.spl_hashes(),
            "manifest_sha256": hashlib.sha256(MANIFEST.read_bytes()).hexdigest(), "triage_cap": TRIAGE_CAP,
            "alerts": len(records), "selected": sum(r["_external"]["selected_for_triage"] for r in records),
            "datasets": summary}
    OUT.parent.mkdir(parents=True, exist_ok=True)
    with OUT.open("w", encoding="utf-8", newline="\n") as handle:
        handle.write(json.dumps({"_meta": meta}) + "\n")
        for record in records:
            handle.write(json.dumps(record, ensure_ascii=False) + "\n")
    SUMMARY.write_text(json.dumps(meta, indent=2) + "\n", encoding="utf-8", newline="\n")
    print(f"{len(records)} alerts, {meta['selected']} selected for triage -> {OUT.relative_to(ROOT)}")
    for s in summary:
        print(f"  {s['dataset_id']:<58} {s['target_rule']:<14} reach {s['condition_reachable']:<7} "
              f"alerts {s['alerts_per_rule']} matching {s['matching_alerts']} selected {s['selected_for_triage']} "
              f"{'DETECTED' if s['detected'] else 'not detected'}")
    print(f"detected {sum(s['detected'] for s in summary)}/{len(summary)} datasets")
    return 0


if __name__ == "__main__":
    sys.exit(main())
