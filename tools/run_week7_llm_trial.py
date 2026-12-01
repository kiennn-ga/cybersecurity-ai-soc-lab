"""Week 7 day 6: one preliminary run of a real model (Gemini free tier by default).

Safety rails:
  * input is the synthetic week 7 fixture only; the script refuses anything else;
  * Splunk is the simulated oneshot reply, so no lab log leaves the machine;
  * the API key is read from .env and never printed; errors show HTTP status only;
  * exactly two model calls per run (context off, then on).

Results are a preliminary integration trial, not evaluation data.

Usage (from the repo root, after setting LLM_PROVIDER/LLM_MODEL/LLM_API_KEY in .env):
  python -B tools/run_week7_llm_trial.py --list-models    # model ids your key can use
  python -B tools/run_week7_llm_trial.py
"""

import argparse
import json
import os
from datetime import datetime, timezone
from pathlib import Path
import sys
import time
from unittest.mock import patch

import httpx2
from fastapi.testclient import TestClient

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "ai-service"))
sys.path.insert(0, str(ROOT / "tools"))
try:
    import main
    from llm_client import PROMPT_VERSION, PROVIDER_URLS
    from schemas import TriageOutput
    from week7_lab_probe import load_env
finally:
    sys.path.pop(0)
    sys.path.pop(0)

FIXTURES = ROOT / "ai-service" / "tests" / "fixtures" / "week7"
PAYLOAD = FIXTURES / "ps-001-4104-enrichment.json"
SPLUNK_REPLY = FIXTURES / "splunk-context-ps-001.json"
OUTPUT_DIR = ROOT / "evaluation" / "week7_llm_trial"
MODELS_URLS = {"gemini": "https://generativelanguage.googleapis.com/v1beta/openai/models",
               "deepseek": "https://api.deepseek.com/models"}
REAL_POST = httpx2.post
REAL_CLIENT = httpx2.Client
LLM_KEYS = ("LLM_PROVIDER", "LLM_MODEL", "LLM_API_KEY", "GEMINI_API_KEY", "DEEPSEEK_API_KEY",
            "LLM_MAX_TOKENS", "LLM_TIMEOUT_SECONDS", "LLM_TEMPERATURE", "LLM_REASONING_EFFORT")
SIMULATED_SPLUNK = {"SPLUNK_REST_URL": "https://splunk.simulated:8089", "SPLUNK_TRIAGE_USERNAME": "simulated",
                    "SPLUNK_TRIAGE_PASSWORD": "simulated", "SPLUNK_CA_FILE": "",
                    "ENRICHMENT_INDEXES": "windows_sysmon,windows_powershell"}


def list_models(provider: str, key: str) -> int:
    if provider not in MODELS_URLS:
        print(f"--list-models supports {sorted(MODELS_URLS)}; set LLM_PROVIDER first.", file=sys.stderr)
        return 2
    response = httpx2.get(MODELS_URLS[provider], headers={"Authorization": f"Bearer {key}"}, timeout=20)
    if response.status_code != 200:
        print(f"Listing models failed: HTTP {response.status_code}", file=sys.stderr)
        return 1
    ids = sorted(m.get("id", "") for m in response.json().get("data", []))
    for model_id in ids:
        print(model_id.removeprefix("models/"))
    return 0


def run(client, payload, env, enabled):
    calls = []

    def provider(url, **kwargs):
        started = time.monotonic()
        try:
            response = REAL_POST(url, **kwargs)
        except httpx2.HTTPError as error:
            calls.append({"error": type(error).__name__, "latency_ms": int((time.monotonic() - started) * 1000)})
            raise
        entry = {"http_status": response.status_code, "latency_ms": int((time.monotonic() - started) * 1000)}
        try:
            data = response.json()
            entry["finish_reason"] = data["choices"][0].get("finish_reason")
            # The model that actually answered; aliases such as deepseek-flash can move.
            entry["served_model"] = data.get("model")
            entry["system_fingerprint"] = data.get("system_fingerprint")
            usage = data.get("usage") or {}
            entry["usage"] = {k: v for k, v in usage.items() if isinstance(v, int)}
            reasoning = (usage.get("completion_tokens_details") or {}).get("reasoning_tokens")
            if isinstance(reasoning, int):
                entry["usage"]["reasoning_tokens"] = reasoning
        except (ValueError, KeyError, IndexError, TypeError, AttributeError):
            pass
        calls.append(entry)
        return response

    reply = json.loads(SPLUNK_REPLY.read_text(encoding="utf-8"))
    splunk = lambda request: httpx2.Response(200, json=reply)
    with (
        patch.dict(os.environ, {**env, "ENRICHMENT_ENABLED": "true" if enabled else "false"}),
        patch("splunk_context.httpx2.Client", side_effect=lambda **_: REAL_CLIENT(transport=httpx2.MockTransport(splunk))),
        patch("llm_client.httpx2.post", side_effect=provider),
    ):
        started = time.monotonic()
        response = client.post("/triage", params={"mode": "llm"}, json=payload)
        total_ms = int((time.monotonic() - started) * 1000)

    body = response.json()
    outcome = {"enrichment_enabled": enabled, "http_status": response.status_code, "total_latency_ms": total_ms,
               "provider_calls": calls}
    if response.status_code == 200:
        TriageOutput.model_validate(body)
        outcome.update({
            "schema_valid": True,
            "verdict": body["verdict"], "severity": body["severity"],
            "evidence": [{"field": e["field"], "source": e.get("source", "payload"), "ref": e.get("ref")}
                         for e in body["evidence"]],
            "cites_context_row": any(e.get("source") == "enrichment" for e in body["evidence"]),
        })
    else:
        outcome.update({"schema_valid": False, "error_code": body.get("error", {}).get("code")})
    return body, outcome


def main_cli() -> int:
    parser = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    parser.add_argument("--list-models", action="store_true")
    args = parser.parse_args()

    dotenv = load_env(ROOT / ".env")
    env = {k: dotenv[k] for k in LLM_KEYS if dotenv.get(k)}
    provider, model = env.get("LLM_PROVIDER", ""), env.get("LLM_MODEL", "")
    key_var = {"gemini": "GEMINI_API_KEY", "deepseek": "DEEPSEEK_API_KEY"}.get(provider, "")
    key = env.get(key_var, "") or env.get("LLM_API_KEY", "")
    if not key or key == "changeme":
        print(f"Set {key_var or 'LLM_API_KEY'} in .env first (never paste it into chat or commit it).",
              file=sys.stderr)
        return 2
    if args.list_models:
        return list_models(provider, key)
    if provider not in PROVIDER_URLS or not model or model == "changeme":
        print(f"Set LLM_PROVIDER to one of {sorted(PROVIDER_URLS)} and LLM_MODEL in .env.", file=sys.stderr)
        return 2

    payload = json.loads(PAYLOAD.read_text(encoding="utf-8"))
    if not str(payload.get("run_id", "")).startswith("fixture-") or payload["result"].get("host") != "FIXTURE-HOST":
        print("Refusing: the trial only runs on the synthetic fixture.", file=sys.stderr)
        return 2

    env = {**env, **SIMULATED_SPLUNK}
    with TestClient(main.app) as client:
        without, out_off = run(client, payload, env, enabled=False)
        with_ctx, out_on = run(client, payload, env, enabled=True)

    trial = {
        "recorded_at": datetime.now(timezone.utc).isoformat(timespec="seconds"),
        "kind": "preliminary integration trial; not counted in final metrics",
        "input": "synthetic fixture ai-service/tests/fixtures/week7 (no lab logs)",
        "splunk": "simulated oneshot reply",
        "provider": provider, "endpoint": PROVIDER_URLS[provider], "model": model,
        "served_models": sorted({c.get("served_model") for r in (out_off, out_on)
                                 for c in r["provider_calls"] if c.get("served_model")}),
        "settings": {k: env.get(k) for k in ("LLM_MAX_TOKENS", "LLM_TIMEOUT_SECONDS", "LLM_TEMPERATURE",
                                              "LLM_REASONING_EFFORT")},
        "prompt_version": PROMPT_VERSION,
        "runs": {"without_context": out_off, "with_context": out_on},
    }
    OUTPUT_DIR.mkdir(parents=True, exist_ok=True)
    for name, data in (("without_context.json", without), ("with_context.json", with_ctx), ("trial.json", trial)):
        text = json.dumps(data, indent=2, ensure_ascii=False) + "\n"
        if key in text:
            print("Refusing to write: API key found in output.", file=sys.stderr)
            return 1
        (OUTPUT_DIR / name).write_text(text, encoding="utf-8")
        print(f"{(OUTPUT_DIR / name).relative_to(ROOT).as_posix()} (written)")

    for name, out in trial["runs"].items():
        detail = (f"verdict={out['verdict']}, evidence={[e['field'] + ('@' + e['ref'] if e['ref'] else '') for e in out['evidence']]}"
                  if out["schema_valid"] else f"error={out.get('error_code')}")
        calls = out["provider_calls"]
        print(f"  {name}: HTTP {out['http_status']}, {out['total_latency_ms']} ms, {detail}, "
              f"provider={[c.get('http_status', c.get('error')) for c in calls]}")
    ok = out_off["schema_valid"] and out_on["schema_valid"]
    print("PASS_WEEK7_LLM_TRIAL" if ok else "FAIL_WEEK7_LLM_TRIAL: see trial.json")
    return 0 if ok else 1


if __name__ == "__main__":
    raise SystemExit(main_cli())
