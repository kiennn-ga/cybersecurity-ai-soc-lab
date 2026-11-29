"""Export two verified reports from the local triage API using a single fixture."""

import argparse
import json
import os
from pathlib import Path
import sys
from unittest.mock import patch

from fastapi.testclient import TestClient


ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "ai-service"))
try:
    from main import app
    from schemas import TriageOutput, WebhookPayload, is_missing
finally:
    sys.path.pop(0)


FIXTURE = ROOT / "ai-service" / "tests" / "fixtures" / "payloads" / "ps-001-4104.json"
OUTPUT_DIR = ROOT / "evaluation" / "week6_demo"


def export_demo(check: bool) -> None:
    payload = json.loads(FIXTURE.read_text(encoding="utf-8"))
    row = WebhookPayload.model_validate(payload).result
    reports: dict[str, TriageOutput] = {}

    with (
        patch.dict(os.environ, {"LLM_PROVIDER": "mock"}),
        patch("llm_client.httpx2.post", side_effect=RuntimeError("Demo must stay offline")),
        TestClient(app) as client,
    ):
        for mode, source in (("baseline", "baseline"), ("llm", "llm-mock")):
            response = client.post("/triage", params={"mode": mode}, json=payload)
            if response.status_code != 200:
                raise ValueError(f"{mode}: POST /triage returned HTTP {response.status_code}")
            report = TriageOutput.model_validate(response.json())
            if report.source != source or report.event_key != row["event_key"]:
                raise ValueError(f"{mode}: unexpected source or event key")
            if report.verdict != "needs_context" or not report.evidence:
                raise ValueError(f"{mode}: unexpected verdict or empty evidence")
            for item in report.evidence:
                expected = row.get(item.field)
                if is_missing(expected) or json.dumps(
                    item.value, sort_keys=True
                ) != json.dumps(expected, sort_keys=True):
                    raise ValueError(f"{mode}: evidence mismatch for {item.field}")
            reports[source] = report

    for source, report in reports.items():
        path = OUTPUT_DIR / f"{source}.json"
        name = path.relative_to(ROOT).as_posix()
        expected = (report.model_dump_json(indent=2) + "\n").encode("utf-8")
        try:
            existing = path.read_bytes()
        except FileNotFoundError:
            existing = None

        status = "unchanged"
        if existing != expected:
            status = "missing" if existing is None else "out of date"
            if check:
                raise ValueError(f"{name}: {status}. Run the exporter without --check.")
            OUTPUT_DIR.mkdir(parents=True, exist_ok=True)
            path.write_bytes(expected)
            status = "created" if existing is None else "updated"

        print(f"{name} ({status})")
        print(f"  {report.summary}")
    print("PASS_WEEK6_OFFLINE_DEMO")


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--check", action="store_true", help="Compare existing reports without writing.")
    args = parser.parse_args()
    try:
        export_demo(check=args.check)
    except (OSError, ValueError, RuntimeError) as error:
        # Keep multi-line validation details out of the demo console.
        message = str(error).partition("\n")[0] or type(error).__name__
        print(f"FAIL_WEEK6_OFFLINE_DEMO: {message}", file=sys.stderr)
        return 1
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
