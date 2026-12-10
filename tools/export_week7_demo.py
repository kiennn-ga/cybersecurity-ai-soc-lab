"""Export the week 7 with/without Splunk context pair for one alert.

Both runs use the same alert, the same event_key, the mock LLM and the same prompt;
only ENRICHMENT_ENABLED differs. Splunk is replaced by the simulated oneshot reply in
ai-service/tests/fixtures/week7/, so the export runs offline. A third file, trace.json,
records per run whether REST was called, its source, status, latency and how each
ctx-n maps back to a Splunk row.

Latencies change between runs, so --check compares everything except *_latency_ms.
"""

import argparse
import json
import os
from pathlib import Path
import sys
from unittest.mock import patch

import httpx2
from fastapi.testclient import TestClient

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "ai-service"))
sys.path.insert(0, str(ROOT / "tools"))
try:
    import main
    from llm_client import PROMPT_VERSION
    from schemas import TriageInput, TriageOutput, is_missing
    from week7_compare import build_comparison, model_input
finally:
    sys.path.pop(0)
    sys.path.pop(0)

FIXTURES = ROOT / "ai-service" / "tests" / "fixtures" / "week7"
PAYLOAD = FIXTURES / "ps-001-4104-enrichment.json"
SPLUNK_REPLY = FIXTURES / "splunk-context-ps-001.json"
OUTPUT_DIR = ROOT / "evaluation" / "week7_demo"
REAL_CLIENT = httpx2.Client

BASE_ENV = {
    "LLM_PROVIDER": "mock",
    "SPLUNK_REST_URL": "https://splunk.simulated:8089",
    "SPLUNK_TRIAGE_USERNAME": "simulated-reader",
    "SPLUNK_TRIAGE_PASSWORD": "simulated",
    "SPLUNK_CA_FILE": "",
    "ENRICHMENT_INDEXES": "windows_sysmon,windows_powershell",
}


def strip_latency(value):
    if isinstance(value, dict):
        return {k: strip_latency(v) for k, v in value.items() if not k.endswith("_latency_ms")}
    if isinstance(value, list):
        return [strip_latency(v) for v in value]
    return value


def run(client, payload, enabled: bool) -> tuple[dict, dict]:
    calls = []
    reply = json.loads(SPLUNK_REPLY.read_text(encoding="utf-8"))

    def handler(request):
        calls.append(request)
        return httpx2.Response(200, json=reply)

    captured = {}
    real_fetch = main.fetch_context

    def capture(*args, **kwargs):
        captured["result"] = real_fetch(*args, **kwargs)
        return captured["result"]

    env = {**BASE_ENV, "ENRICHMENT_ENABLED": "true" if enabled else "false"}
    with (
        patch.dict(os.environ, env),
        patch("splunk_context.httpx2.Client",
              side_effect=lambda **_: REAL_CLIENT(transport=httpx2.MockTransport(handler))),
        patch("main.fetch_context", side_effect=capture),
    ):
        response = client.post("/triage", params={"mode": "llm"}, json=payload)
    if response.status_code != 200:
        raise ValueError(f"enrichment={enabled}: POST /triage returned HTTP {response.status_code}")
    report = response.json()
    TriageOutput.model_validate(report)

    result = captured["result"]
    trace = {
        "enrichment_enabled": enabled,
        "rest_called": bool(calls),
        "rest_calls": len(calls),
        "rest_source": "simulated" if calls else None,
        "status": result.status,
        "reason": result.reason,
        "rows_used": len(result.rows),
        "rest_latency_ms": result.rest_latency_ms,
        "llm_provider": "mock",
        "prompt_version": PROMPT_VERSION,
        "ctx_mapping": result.trace,
        "evidence_refs": [e["ref"] for e in report["evidence"] if e.get("source") == "enrichment"],
    }
    return report, trace, result


def verify(without: dict, with_ctx: dict, payload: dict) -> None:
    row = payload["result"]
    for name, report in (("without_context", without), ("with_context", with_ctx)):
        if report["event_key"] != row["event_key"] or report["source"] != "llm-mock":
            raise ValueError(f"{name}: unexpected event_key or source")
        for item in report["evidence"]:
            if item.get("source") is None and (
                is_missing(row.get(item["field"])) or item["value"] != row[item["field"]]
            ):
                raise ValueError(f"{name}: payload evidence mismatch for {item['field']}")
    if "enrichment" in without or any("ref" in e for e in without["evidence"]):
        raise ValueError("without_context: must keep the week 6 shape")
    if with_ctx.get("enrichment", {}).get("status") != "ok":
        raise ValueError("with_context: enrichment status is not ok")
    if not any(e.get("source") == "enrichment" for e in with_ctx["evidence"]):
        raise ValueError("with_context: no evidence cites a context row")


def export_demo(check: bool) -> None:
    payload = json.loads(PAYLOAD.read_text(encoding="utf-8"))
    with TestClient(main.app) as client:
        without, trace_off, res_off = run(client, payload, enabled=False)
        with_ctx, trace_on, res_on = run(client, payload, enabled=True)
    verify(without, with_ctx, payload)
    if trace_off["rest_called"] or trace_on["rest_calls"] != 1:
        raise ValueError("REST call count is not 0 (off) / 1 (on)")

    alert = TriageInput.from_webhook(payload)
    comparison = build_comparison(
        "So sánh trước và sau khi bổ sung ngữ cảnh (offline, Splunk giả lập)",
        without, with_ctx, model_input(alert, res_off), model_input(alert, res_on), trace_on,
        ["- Cảnh báo: fixture tổng hợp PS-001/4104 (`ai-service/tests/fixtures/week7/`).",
         "- Splunk: phản hồi `oneshot` giả lập, dữ liệu tổng hợp. LLM: mock. Prompt: `" + PROMPT_VERSION + "`.",
         "- Tái lập: `python -B tools/export_week7_demo.py`."])

    files = {
        "without_context.json": without,
        "with_context.json": with_ctx,
        "trace.json": {"alert_event_key": payload["result"]["event_key"],
                       "runs": {"without_context": trace_off, "with_context": trace_on}},
    }
    md_path = OUTPUT_DIR / "comparison.md"
    md_rel = md_path.relative_to(ROOT).as_posix()
    md_existing = md_path.read_text(encoding="utf-8") if md_path.exists() else None
    if check and md_existing != comparison:
        raise ValueError(f"{md_rel}: {'missing' if md_existing is None else 'out of date'}. "
                         "Run the exporter without --check.")
    if not check:
        OUTPUT_DIR.mkdir(parents=True, exist_ok=True)
        md_path.write_text(comparison, encoding="utf-8", newline="\n")  # LF, as .gitattributes
    print(f"{md_rel} ({'unchanged' if md_existing == comparison else 'created' if md_existing is None else 'updated'})")

    for name, data in files.items():
        path = OUTPUT_DIR / name
        rel = path.relative_to(ROOT).as_posix()
        text = json.dumps(data, indent=2, ensure_ascii=False) + "\n"
        try:
            existing = json.loads(path.read_text(encoding="utf-8"))
        except FileNotFoundError:
            existing = None
        same = existing is not None and strip_latency(existing) == strip_latency(data)
        if check:
            if not same:
                raise ValueError(f"{rel}: {'missing' if existing is None else 'out of date'}. "
                                 "Run the exporter without --check.")
            print(f"{rel} (unchanged)")
            continue
        OUTPUT_DIR.mkdir(parents=True, exist_ok=True)
        path.write_text(text, encoding="utf-8", newline="\n")
        print(f"{rel} ({'unchanged' if same else 'created' if existing is None else 'updated'})")

    print(f"  without_context: {without['summary']}")
    print(f"  with_context:    {with_ctx['summary']}")
    print(f"  REST calls off/on: {trace_off['rest_calls']}/{trace_on['rest_calls']}, "
          f"evidence refs: {trace_on['evidence_refs']}")
    print("PASS_WEEK7_OFFLINE_DEMO")


def main_cli() -> int:
    parser = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    parser.add_argument("--check", action="store_true", help="Compare existing files without writing.")
    args = parser.parse_args()
    try:
        export_demo(check=args.check)
    except (OSError, ValueError, RuntimeError) as error:
        message = str(error).partition("\n")[0] or type(error).__name__
        print(f"FAIL_WEEK7_OFFLINE_DEMO: {message}", file=sys.stderr)
        return 1
    return 0


if __name__ == "__main__":
    raise SystemExit(main_cli())
