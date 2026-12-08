"""Week 10 day 4: evidence visibility check for branch C, counting group members.

check_evidence_visible.py reads the message sent for each alert. Under branch C a group
member is not sent on its own: it reaches the model as a same_activity row in the message of
the alert sent for its group, so the frozen tool reports it as no_message. This wrapper
gives each member the message of its group's sent alert (group_id in calls.csv) and runs the
frozen tool unchanged (docs/week10-day4.md, section 2). Same arguments as that tool:

    python -B evaluation/check_evidence_visible_groups.py --run holdout3-mock-c --branch C \
        --plan holdout3_plan.csv
"""

import csv
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "evaluation"))
import check_evidence_visible as cev  # noqa: E402

frozen_sent_messages = cev.sent_messages


def sent_with_members(run_name: str, branch: str) -> dict[str, str]:
    sent = frozen_sent_messages(run_name, branch)
    path = ROOT / "evaluation" / "results" / run_name / "calls.csv"
    with path.open(encoding="utf-8", newline="") as handle:
        rows = [r for r in csv.DictReader(handle) if r["branch"] == branch]
    sent_of_group = {r["group_id"]: r["sample_id"] for r in rows
                     if r.get("group_role") == "sent" and r["sample_id"] in sent}
    for r in rows:
        if r.get("group_role") == "member" and r["group_id"] in sent_of_group:
            sent.setdefault(r["sample_id"], sent[sent_of_group[r["group_id"]]])
    return sent


if __name__ == "__main__":
    cev.sent_messages = sent_with_members
    sys.exit(cev.main())
