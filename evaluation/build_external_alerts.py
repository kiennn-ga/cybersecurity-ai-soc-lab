"""Week 9, day 5: build the external alert set from the OTRF data in index external_validation.

Runs the four frozen detections (splunk-config/apps/soc_lab/searches/*.spl, the same files
build_alert_set.py runs on the lab) over each formal_holdout dataset of
evaluation/external_validation_manifest.csv. Only the source line of a search changes:

  * index=external_validation source="otrf_<dataset>_normalized.jsonl" replaces the lab
    indexes, and each event gets the lab index it would have had from its channel
    (Sysmon -> windows_sysmon, PowerShell/Operational -> windows_powershell,
    Security -> windows_security), so the rule's own first line still selects the events;
  * host comes from dataset_host and _time from event_epoch, as in the week 6 pilot
    (evaluation/PILOT-OTRF.md): the upload gave every event the Splunk host
    "external-holdout-input" and an ingest-era _time.

Everything after the first line is the frozen rule, character for character. One search
per dataset and rule over the whole dataset (as the tuning set was built, no 5-minute
slices). Then each dataset is scored against its detect_condition, written in the manifest
before the archive was opened: detected when the target rule gives at least one alert that
matches one condition group (all fields of the group match re.search).

    python -B evaluation/build_external_alerts.py

Writes .local/eval/alerts-external.jsonl (raw alert rows, local only) and prints, per
dataset, the alert count per rule and whether the target rule detected it. Read-only on
Splunk (oneshot searches).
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

MANIFEST = ROOT / "evaluation" / "external_validation_manifest.csv"
OUT = ROOT / ".local" / "eval" / "alerts-external.jsonl"
SPLUNK_EPOCH_RANGE = ("0", "now")    # upload-time _time; the dataset's own time is event_epoch
ROUTING = (
    'search index=external_validation source="otrf_{dataset}_normalized.jsonl"\n'
    '| eval EventCode=tonumber(EventCode), host=coalesce(nullif(dataset_host,""),"N/A"), '
    '_time=coalesce(tonumber(event_epoch),_time), '
    'idx=case(dataset_channel=="Microsoft-Windows-Sysmon/Operational","windows_sysmon", '
    'dataset_channel=="Microsoft-Windows-PowerShell/Operational","windows_powershell", '
    'lower(dataset_channel)=="security","windows_security", true(),"other")\n'
    '| search {first_line}\n'
)


def external_spl(rule: str, dataset: str) -> str:
    """The frozen rule with its source line routed to one external dataset."""
    lines = (bas.SEARCHES / f"{rule}.spl").read_text(encoding="utf-8").strip().splitlines()
    first = re.sub(r"\bindex=", "idx=", lines[0])
    return ROUTING.format(dataset=dataset, first_line=first) + "\n".join(lines[1:])


def datasets() -> list[dict]:
    with MANIFEST.open(encoding="utf-8", newline="") as handle:
        return [r for r in csv.DictReader(handle) if r["intended_use"] == "formal_holdout"]


def detected(alerts: list[dict], target_rule: str, condition: str) -> list[int]:
    """Indexes of target-rule alerts that match at least one detect_condition group."""
    groups = json.loads(condition)
    hits = []
    for n, alert in enumerate(alerts):
        if alert.get("rule_id") != target_rule:
            continue
        for group in groups:
            if all(isinstance(alert.get(f), (str, int, float)) and re.search(p, str(alert.get(f)))
                   for f, p in group.items()):
                hits.append(n)
                break
    return hits


def run(client, env, spl: str) -> list[dict]:
    response = client.post(
        f"https://127.0.0.1:{env.get('SPLUNK_MGMT_PORT', '8089')}/services/search/jobs",
        auth=(env["SPLUNK_USERNAME"], env["SPLUNK_PASSWORD"]),
        data={"search": spl, "exec_mode": "oneshot", "output_mode": "json", "count": "0",
              "earliest_time": SPLUNK_EPOCH_RANGE[0], "latest_time": SPLUNK_EPOCH_RANGE[1]},
        timeout=600,
    )
    response.raise_for_status()
    rows = response.json().get("results", [])
    for row in rows:
        row["_time"] = row.get("soc_time_text", row.get("_time"))
    return rows


def main() -> int:
    env = bas.load_env()
    client = bas.httpx2.Client(verify=bas._ssl_context())
    records, summary = [], []
    for ds in datasets():
        alerts = []
        for rule in bas.RULES:
            alerts += run(client, env, external_spl(rule, ds["dataset_id"]))
        hits = detected(alerts, ds["target_rule"], ds["detect_condition"])
        per_rule = {r: sum(1 for a in alerts if a.get("rule_id") == r) for r in bas.RULES}
        summary.append({"dataset_id": ds["dataset_id"], "technique_ids": ds["technique_ids"],
                        "target_rule": ds["target_rule"], "alerts_per_rule": per_rule,
                        "target_alerts": per_rule[ds["target_rule"]], "matching_alerts": len(hits),
                        "detected": bool(hits)})
        for n, alert in enumerate(alerts):
            records.append({"result": alert, "_external": {"dataset_id": ds["dataset_id"],
                                                           "target_rule": ds["target_rule"],
                                                           "matches_condition": n in hits}})
    records.sort(key=lambda r: (r["_external"]["dataset_id"], float(r["result"]["_time"]), r["result"]["rule_id"]))
    keys = [r["result"].get("event_key") for r in records]
    meta = {"_meta": {"name": "external", "built_at": datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ"),
                      "routing": ROUTING.split("\n")[1][:80] + "...", "spl_sha256": bas.spl_hashes(),
                      "manifest_sha256": hashlib.sha256(MANIFEST.read_bytes()).hexdigest(),
                      "alerts": len(records), "datasets": summary}}
    OUT.parent.mkdir(parents=True, exist_ok=True)
    with OUT.open("w", encoding="utf-8") as handle:
        handle.write(json.dumps(meta) + "\n")
        for record in records:
            handle.write(json.dumps(record, ensure_ascii=False) + "\n")
    print(f"{len(records)} alerts ({len(keys) - len(set(keys))} duplicate event_key) -> {OUT.relative_to(ROOT)}")
    for s in summary:
        print(f"  {s['dataset_id']} {s['technique_ids']:<10} target {s['target_rule']:<15} "
              f"alerts {s['alerts_per_rule']}  matching {s['matching_alerts']}  "
              f"{'DETECTED' if s['detected'] else 'not detected'}")
    print(f"detected {sum(s['detected'] for s in summary)}/{len(summary)} datasets")
    return 0


if __name__ == "__main__":
    sys.exit(main())
