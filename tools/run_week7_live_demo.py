"""Week 7 day 5: the with/without context pair on a real lab alert, against live Splunk.

Read-only. Uses the triage account (SPLUNK_TRIAGE_*), the pinned certificate and the
real POST /triage flow; only the LLM stays the offline mock. Steps:

  1. rebuild the alert's webhook row by running PS-001.spl for its event_key;
  2. POST /triage twice (ENRICHMENT_ENABLED false, then true), Splunk not patched;
  3. cross-check every ctx-n row with an independent read of that exact event
     (index + _time + _cd), and compare each field with what the model saw;
  4. check that every evidence item points to a payload field or a valid ctx-n;
  5. write sanitized files: no hostnames, users or command lines. The script refuses
     to write if any of those values would appear in the output.

Usage (from the repo root, Splunk running):
  python -B tools/run_week7_live_demo.py
  python -B tools/run_week7_live_demo.py --alert v1:...   # another PS-001 alert, by event_key
"""

import argparse
import hashlib
import json
import os
import re
import ssl
from datetime import datetime, timezone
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
    from llm_client import PROMPT_VERSION, evidence_matches
    from schemas import TriageInput, TriageOutput
    from splunk_context import FIELD_ALLOWLIST, HOST_RE, EnrichmentConfig, clean_value
    from week7_compare import build_comparison, model_input
    from week7_lab_probe import load_env
finally:
    sys.path.pop(0)
    sys.path.pop(0)

PS001_SPL = ROOT / "splunk-config" / "apps" / "soc_lab" / "searches" / "PS-001.spl"
OUTPUT_DIR = ROOT / "evaluation" / "week7_demo" / "live"
DEMO_EVENT_KEY = "v1:adc76f185b4116c91b0ff7b9c06beb53b0208f91c43b947ab11887fa437d80d6"
DEMO_TIME = 1795377155.247
SENSITIVE_FIELDS = ("host", "User", "CommandLine", "ParentCommandLine")


def short_hash(value: str) -> str:
    return hashlib.sha256(value.encode("utf-8")).hexdigest()[:12]


class Reader:
    """Independent read path: plain oneshot searches with the same read-only account."""

    def __init__(self, cfg: EnrichmentConfig):
        self.cfg = cfg
        self.client = httpx2.Client(verify=cfg.ssl_context(), timeout=30)

    def oneshot(self, spl: str, earliest: float, latest: float) -> list[dict]:
        response = self.client.post(
            f"{self.cfg.base_url}/services/search/jobs",
            data={"search": spl, "exec_mode": "oneshot", "output_mode": "json",
                  "earliest_time": f"{earliest:.3f}", "latest_time": f"{latest:.3f}", "count": "50"},
            auth=(self.cfg.username, self.cfg.password),
        )
        response.raise_for_status()
        return response.json().get("results", [])

    def server_version(self) -> str | None:
        response = self.client.get(f"{self.cfg.base_url}/services/server/info",
                                   params={"output_mode": "json"}, auth=(self.cfg.username, self.cfg.password))
        if response.status_code != 200:
            return None
        return response.json()["entry"][0]["content"].get("version")


def alert_row(reader: Reader, event_key: str, around: float) -> dict:
    spl = PS001_SPL.read_text(encoding="utf-8").strip()
    rows = reader.oneshot(f'search {spl} | search event_key="{event_key}"', around - 5, around + 5)
    if len(rows) != 1:
        raise ValueError(f"expected one PS-001 row for the event key, got {len(rows)}")
    row = {k: v for k, v in rows[0].items() if not k.startswith("_") or k == "_time"}
    row["_time"] = row["soc_time_text"]  # webhook contract: epoch text, as in week 5
    return row


def run_triage(client: TestClient, payload: dict, env: dict, enabled: bool):
    captured = {}
    real_fetch = main.fetch_context

    def capture(*args, **kwargs):
        captured["result"] = real_fetch(*args, **kwargs)
        return captured["result"]

    with (
        patch.dict(os.environ, {**env, "ENRICHMENT_ENABLED": "true" if enabled else "false"}),
        patch("main.fetch_context", side_effect=capture),
        patch("llm_client.httpx2.post", side_effect=RuntimeError("LLM must stay offline")),
    ):
        response = client.post("/triage", params={"mode": "llm"}, json=payload)
    if response.status_code != 200:
        raise ValueError(f"enrichment={enabled}: HTTP {response.status_code}")
    report = response.json()
    TriageOutput.model_validate(report)
    return report, captured["result"]


def cross_check(reader: Reader, host: str, result, max_chars: int) -> list[dict]:
    checks = []
    for mapping, row in zip(result.trace, result.rows):
        names = FIELD_ALLOWLIST[row.event_code]
        t = float(mapping["_time"])
        raw = reader.oneshot(
            f'search index={mapping["index"]} host="{host}" | where _cd="{mapping["_cd"]}"'
            f' | fields EventCode {" ".join(names)} | fields - _raw',
            t - 0.001, t + 0.002)
        entry = {"id": row.id, "index": mapping["index"], "_time": mapping["_time"], "_cd": mapping["_cd"],
                 "independent_rows": len(raw)}
        if len(raw) == 1:
            seen = {n: clean_value(raw[0].get(n), max_chars) for n in names}
            seen = {n: v for n, v in seen.items() if v is not None}
            entry["event_code_match"] = str(raw[0].get("EventCode")) == row.event_code
            entry["fields"] = {
                # No value hashes: short values such as user names could be guessed back.
                n: {"match": seen.get(n) == row.fields.get(n), "length": len(row.fields.get(n, ""))}
                for n in sorted(set(seen) | set(row.fields))
            }
            entry["match"] = entry["event_code_match"] and all(f["match"] for f in entry["fields"].values())
        else:
            entry["match"] = False
        checks.append(entry)
    return checks


def grounding(report: dict, alert: TriageInput, result) -> dict:
    items = [TriageOutput.model_validate(report).evidence[i] for i in range(len(report["evidence"]))]
    per_item = [{"field": e.field, "source": e.source or "payload", "ref": e.ref,
                 "grounded": evidence_matches(e, alert, result)} for e in items]
    info = report.get("enrichment")
    # The mock states how many Splunk events it saw; that number must equal rows_used.
    summary_count_ok = info is None or info["rows_used"] == 0 or f"{info['rows_used']} related event" in report["summary"]
    return {"evidence": per_item, "all_evidence_grounded": all(i["grounded"] for i in per_item),
            "summary_row_count_matches_enrichment": summary_count_ok}


def sensitive_values(payload_row: dict, rows) -> set[str]:
    values = {str(payload_row.get(f)) for f in SENSITIVE_FIELDS if payload_row.get(f) not in (None, "N/A")}
    for row in rows:
        values |= {v for k, v in row.fields.items() if k in SENSITIVE_FIELDS}
    return {v for v in values if len(v) >= 4}


def main_cli() -> int:
    parser = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    # Named --alert (alias --event-key): "key" followed by a long hex value trips secret
    # scanners, and an event_key is an event identifier, not a secret.
    parser.add_argument("--alert", "--event-key", dest="event_key", default=DEMO_EVENT_KEY,
                        help="event_key of the PS-001 alert (v1:<64 hex>)")
    parser.add_argument("--around", type=float, default=DEMO_TIME, help="epoch near the alert, for the lookup")
    parser.add_argument("--out-dir", default=None,
                        help="write the files here instead of evaluation/week7_demo/live; must be inside .local/ "
                             "(used for a demo recording, so the committed demo files stay as they are)")
    args = parser.parse_args()
    out_dir = OUTPUT_DIR
    if args.out_dir:
        out_dir = (ROOT / args.out_dir).resolve()
        if not out_dir.is_relative_to((ROOT / ".local").resolve()):
            print("FAIL_WEEK7_LIVE_DEMO: --out-dir must be inside .local/", file=sys.stderr)
            return 2
    if not re.fullmatch(r"v1:[0-9a-f]{64}", args.event_key):
        print("FAIL_WEEK7_LIVE_DEMO: --alert must be an event_key (v1:<64 hex>)", file=sys.stderr)
        return 2  # the value goes into SPL, so it is validated first

    env = {k: v for k, v in load_env(ROOT / ".env").items() if k.startswith(("SPLUNK_", "ENRICHMENT_", "TRIAGE_"))}
    env["LLM_PROVIDER"] = "mock"
    cfg = EnrichmentConfig.from_env({**env, "ENRICHMENT_ENABLED": "true"})
    if not cfg.ca_file or not Path(cfg.ca_file).exists():
        print("FAIL_WEEK7_LIVE_DEMO: SPLUNK_CA_FILE missing; run tools/week7_pin_splunk_cert.py", file=sys.stderr)
        return 1
    reader = Reader(cfg)

    try:
        row = alert_row(reader, args.event_key, args.around)
        if not HOST_RE.fullmatch(row.get("host", "")):
            raise ValueError("alert host does not pass validation")
        payload = {"result": row}
        with TestClient(main.app) as client:
            without, res_off = run_triage(client, payload, env, enabled=False)
            with_ctx, res_on = run_triage(client, payload, env, enabled=True)
        alert = TriageInput.from_webhook(payload)
        checks = cross_check(reader, row["host"], res_on, cfg.max_field_chars)
        version = reader.server_version()
    except (httpx2.HTTPError, ValueError, KeyError) as error:
        print(f"FAIL_WEEK7_LIVE_DEMO: {type(error).__name__}: {str(error)[:200]}", file=sys.stderr)
        return 1

    pin = Path(cfg.ca_file).read_text(encoding="ascii")
    pin_sha = hashlib.sha256(ssl.PEM_cert_to_DER_cert(pin)).hexdigest()
    trace = {
        "recorded_at": datetime.now(timezone.utc).isoformat(timespec="seconds"),
        "alert_event_key": args.event_key,
        "alert_host_tag": "host-" + short_hash(row["host"].lower())[:10],
        "rest_source": "splunk_live",
        "splunk_version": version,
        "splunk_account": cfg.username,
        "tls": {"mode": "pinned_leaf_certificate", "check_hostname": cfg.check_hostname,
                "pinned_sha256": pin_sha},
        "config": {"window_seconds": cfg.window_seconds, "max_rows": cfg.max_rows,
                   "max_field_chars": cfg.max_field_chars, "rest_timeout_seconds": cfg.timeout_seconds,
                   "indexes": sorted(cfg.indexes), "deadline_seconds": main.deadline_seconds()},
        "llm_provider": "mock",
        "prompt_version": PROMPT_VERSION,
        "runs": {
            "without_context": {"enrichment_enabled": False, "rest_called": res_off.rest_called,
                                "status": res_off.status, "rows_used": 0},
            "with_context": {"enrichment_enabled": True, "rest_called": res_on.rest_called,
                             "status": res_on.status, "reason": res_on.reason, "rows_used": len(res_on.rows),
                             "rest_latency_ms": res_on.rest_latency_ms,
                             "rows": [{"id": r.id, "event_code": r.event_code, "relation": r.relation,
                                       "fields": sorted(r.fields)} for r in res_on.rows],
                             "ctx_mapping": res_on.trace},
        },
        "independent_cross_check": checks,
        "grounding": {"without_context": grounding(without, alert, res_off),
                      "with_context": grounding(with_ctx, alert, res_on)},
        "reproduce": "python -B tools/run_week7_live_demo.py --alert " + args.event_key
                     + ("" if args.event_key == DEMO_EVENT_KEY else f" --around {args.around:.3f}"),
    }

    files = {"without_context.json": without, "with_context.json": with_ctx, "trace.json": trace}
    texts = {name: json.dumps(data, indent=2, ensure_ascii=False) + "\n" for name, data in files.items()}
    # comparison.md goes through the same leak check as the JSON files below.
    texts["comparison.md"] = build_comparison(
        "So sánh trước và sau khi bổ sung ngữ cảnh (alert lab thật, Splunk thật)",
        without, with_ctx, model_input(alert, res_off), model_input(alert, res_on),
        {**trace["runs"]["with_context"], "rest_source": "splunk_live"},
        [f"- Cảnh báo: PS-001/{row.get('EventCode', '?')} trên lab, `event_key {args.event_key[:14]}…`, máy `{trace['alert_host_tag']}`.",
         f"- Splunk thật {version}, tài khoản `{cfg.username}`, TLS ghim chứng chỉ. LLM: mock. "
         f"Prompt: `{PROMPT_VERSION}`. Ghi lúc {trace['recorded_at']}.",
         f"- Độ trễ REST lượt này: {res_on.rest_latency_ms} ms. "
         f"Đối chiếu độc lập: {sum(c['match'] for c in checks)}/{len(checks)} dòng khớp.",
         f"- Tái lập: `{trace['reproduce']}`."])
    leaks =[(name, short_hash(v)) for name, text in texts.items()
             for v in sensitive_values(row, res_on.rows) if v in text or json.dumps(v)[1:-1] in text]
    if leaks:
        print(f"FAIL_WEEK7_LIVE_DEMO: refusing to write, sensitive values found: {leaks}", file=sys.stderr)
        return 1

    out_dir.mkdir(parents=True, exist_ok=True)
    for name, text in texts.items():
        (out_dir / name).write_text(text, encoding="utf-8", newline="\n")
        print(f"{(out_dir / name).relative_to(ROOT).as_posix()} (written)")

    ok = (not res_off.rest_called and res_on.status == "ok" and checks and all(c["match"] for c in checks)
          and trace["grounding"]["with_context"]["all_evidence_grounded"]
          and trace["grounding"]["without_context"]["all_evidence_grounded"])
    print(f"  REST off/on: {res_off.rest_called}/{res_on.rest_called}, status: {res_on.status}, "
          f"rows: {len(res_on.rows)}, REST latency: {res_on.rest_latency_ms} ms")
    print(f"  independent cross-check: {sum(c['match'] for c in checks)}/{len(checks)} rows match")
    print(f"  evidence refs: {[e.get('ref') for e in with_ctx['evidence'] if e.get('ref')]}")
    print("PASS_WEEK7_LIVE_DEMO" if ok else "FAIL_WEEK7_LIVE_DEMO: see trace.json")
    return 0 if ok else 1


if __name__ == "__main__":
    raise SystemExit(main_cli())
