"""Week 9, day 5: run branches over the external alert set (planned run "external-ds").

The external alerts (.local/eval/alerts-external.jsonl, build_external_alerts.py) have no
rows in ground_truth.csv: each dataset is scored against the detect_condition of
evaluation/external_validation_manifest.csv, with the label the dataset publishes. So this
script runs the frozen evaluation/run_triage_eval.py unchanged and replaces only its
alert loader: every alert gets sample_id x-NNNN (file order), label "external", and its
dataset_id in case_type. Branches, redaction, marker masking, leak check, warm-up and
output files are those of run_triage_eval.py.

    python -B evaluation/run_external_eval.py --name external-ds --branches A,B,Bp --seed 8
    python -B evaluation/run_external_eval.py --name external-mock --branches A,B,Bp --mock

Other options are passed through to run_triage_eval.py (--split and --alerts are set here).
config.json gets "split": "external" and the dataset of every sample_id.

Note on context: the service looks up Splunk context in the lab indexes only
(ai-service/splunk_context.py), so B and B' find no rows for an external alert; their
enrichment status is recorded per call.
"""

import json
import sys
from pathlib import Path
from unittest.mock import patch

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "evaluation"))
import run_triage_eval as rte  # noqa: E402

ALERTS = ROOT / ".local" / "eval" / "alerts-external.jsonl"


def load_external(alerts_path: Path, split: str) -> tuple[dict, list[dict]]:
    lines = alerts_path.read_text(encoding="utf-8").splitlines()
    meta = json.loads(lines[0]).get("_meta", {})
    items = []
    for n, line in enumerate(lines[1:], start=1):
        payload = json.loads(line)
        external = payload.pop("_external")
        row = payload["result"]
        label = {"sample_id": f"x-{n:04d}", "rule_id": row["rule_id"], "label": "external",
                 "event_key": row.get("event_key", "")}
        items.append({"payload": payload, "label": label, "safety": None,
                      "run": {"case_type": external["dataset_id"]}, "external": external})
    return meta, sorted(items, key=lambda i: i["label"]["sample_id"])


def main(argv: list[str] | None = None) -> int:
    args = list(sys.argv[1:] if argv is None else argv)
    if any(a in ("--split", "--alerts") or a.startswith(("--split=", "--alerts=")) for a in args):
        raise SystemExit("--split and --alerts are fixed by run_external_eval.py")
    if "--name" not in args:
        raise SystemExit("--name is required")
    name = args[args.index("--name") + 1]
    # --split holdout2 only satisfies the runner's argument check; load_set is replaced below.
    with patch.object(rte, "load_set", load_external):
        code = rte.main(["--split", "holdout2", "--alerts", str(ALERTS), *args])
    config_path = ROOT / "evaluation" / "results" / name / "config.json"
    if config_path.is_file():
        config = json.loads(config_path.read_text(encoding="utf-8"))
        _, items = load_external(ALERTS, "external")
        config["split"] = "external"
        config["runner"] = "evaluation/run_external_eval.py (run_triage_eval.py with an external alert loader)"
        config["external_samples"] = {i["label"]["sample_id"]: i["external"] for i in items}
        config_path.write_text(json.dumps(config, indent=2, ensure_ascii=False) + "\n", encoding="utf-8")
    return code


if __name__ == "__main__":
    sys.exit(main())
