"""Week 11 real-time demo: Splunk alert webhook -> POST /triage (LLM + Splunk context) -> console.

The lab Splunk runs the saved search "SOC Lab - PS-001" every minute and sends each new
alert to this receiver as a webhook (switch it on and off with tools/demo_realtime_splunk.py).
The receiver passes the webhook body unchanged to the triage service's POST /triage
(mode=llm, in-process, same code as uvicorn) and prints the report for the analyst.

LLM settings are the frozen week 9 ones (evaluation/run_config_week9.json) with prompt
week9-v2, i.e. branch B'. With --llm deepseek:
  * the service masks host, account, IP and the names in .local/redact-names.json before
    anything is built for the provider (ai-service/redaction.py);
  * every provider request is also checked by the evaluation leak guard
    (run_triage_eval.ProviderRecorder + leak_terms): a request that still holds a lab name
    is not sent, and the alert shows LEAK_BLOCKED;
  * outside DeepSeek's off-peak hours (VN time 17-24, 00-08, 11-13) it refuses to start
    unless --allow-peak is given.
On screen, lab names in the report are replaced by <lab>; the full report is kept in
.local/demo-realtime/ (ignored by git). The API key is read from .env and never printed.

    python -B tools/demo_realtime_receiver.py --llm mock        # rehearsal, nothing leaves the host
    python -B tools/demo_realtime_receiver.py --llm deepseek    # recording
"""

import argparse
import hashlib
import json
import os
import queue
import re
import sys
import threading
import time
from datetime import datetime
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from unittest.mock import patch

ROOT = Path(__file__).resolve().parents[1]
for sub in ("ai-service", "evaluation", "tools"):
    sys.path.insert(0, str(ROOT / sub))

from fastapi.testclient import TestClient  # noqa: E402

import llm_client  # noqa: E402
import main  # noqa: E402
import run_triage_eval as rte  # noqa: E402
from week7_lab_probe import load_env  # noqa: E402

OUT_DIR = ROOT / ".local" / "demo-realtime"
NAMES_FILE = ROOT / ".local" / "redact-names.json"
FROZEN = ROOT / "evaluation" / "run_config_week9.json"
PROMPT = "week9-v2"  # branch B'
EVENT_KEY_RE = re.compile(r"v1:[0-9a-f]{64}")
MAX_BODY = 256 * 1024
OFF_PEAK_HOURS = set(range(17, 24)) | set(range(0, 8)) | {11, 12}


def off_peak(hour: int) -> bool:
    return hour in OFF_PEAK_HOURS


def host_tag(host: str) -> str:
    return "host-" + hashlib.sha256(host.lower().encode("utf-8")).hexdigest()[:10]


def triage_env(llm: str, dotenv: dict[str, str], frozen: dict[str, str]) -> dict[str, str]:
    """Environment for the in-process service. Only the keys the service needs are taken
    from .env; the LLM settings come from the frozen week 9 config."""
    env = {k: v for k, v in dotenv.items() if k.startswith(("SPLUNK_", "ENRICHMENT_", "TRIAGE_"))}
    env.update({k: v for k, v in frozen.items() if k.startswith(("LLM_", "ENRICHMENT_", "TRIAGE_", "SPLUNK_"))})
    env["ENRICHMENT_ENABLED"] = "true"
    env["LLM_PROMPT_VERSION"] = PROMPT
    env["LLM_PROVIDER"] = llm
    if llm == "deepseek":
        if not dotenv.get("DEEPSEEK_API_KEY"):
            raise ValueError("DEEPSEEK_API_KEY missing in .env")
        env["DEEPSEEK_API_KEY"] = dotenv["DEEPSEEK_API_KEY"]
    return env


def accept(body: bytes, seen: set[str]) -> tuple[int, str, dict | None]:
    """Check one webhook body. Returns (HTTP status, reason, payload to triage or None)."""
    try:
        payload = json.loads(body)
    except ValueError:
        return 400, "not JSON", None
    row = payload.get("result") if isinstance(payload, dict) else None
    if not isinstance(row, dict):
        return 400, "no result row", None
    search = str(payload.get("search_name", ""))
    if not search.startswith("SOC Lab - "):
        return 403, "not a soc_lab search", None
    key = str(row.get("event_key", ""))
    if not EVENT_KEY_RE.fullmatch(key):
        return 400, "bad event_key", None
    if key in seen:
        return 200, "duplicate", None
    seen.add(key)
    return 202, "queued", {"result": row, "_search": search, "_sid": str(payload.get("sid", ""))}


def mask(text: str, pattern: re.Pattern | None) -> str:
    return pattern.sub("<lab>", text) if pattern is not None and text else (text or "")


def format_report(item: dict, status: int, report: dict, call: dict | None, received: float,
                  done: float, pattern: re.Pattern | None) -> list[str]:
    row = item["result"]
    try:
        event_time = float(row.get("soc_time_text") or row.get("_time"))
    except (TypeError, ValueError):
        event_time = None
    lines = [
        "-" * 72,
        f"[{datetime.fromtimestamp(received):%H:%M:%S}] ALERT {row.get('rule_id', '?')} · "
        f"EventCode {row.get('EventCode', '?')} · {host_tag(str(row.get('host', '')))} · "
        f"{item['_search']}",
    ]
    if event_time is not None:
        lines.append(f"  Sự kiện lúc {datetime.fromtimestamp(event_time):%H:%M:%S} -> báo cáo lúc "
                     f"{datetime.fromtimestamp(done):%H:%M:%S} ({done - event_time:.0f} s từ sự kiện, "
                     f"triage {done - received:.1f} s)")
    if status != 200:
        error = (report.get("error") or {}) if isinstance(report, dict) else {}
        reason = "LEAK_BLOCKED (request not sent)" if call and call.get("leak") else error.get("code", status)
        lines.append(f"  Triage lỗi: {reason}")
        return lines
    verdict = str(report.get("verdict", "?")).upper()
    severity = str(report.get("severity", "?")).upper()
    mitre = ", ".join(report.get("mitre_techniques") or []) or "-"
    lines.append(f"  Kết luận: {verdict}   Mức độ: {severity}   ATT&CK: {mitre}")
    lines.append(f"  Tóm tắt: {mask(str(report.get('summary', '')), pattern)}")
    evidence = []
    for item_ev in report.get("evidence") or []:
        ref = item_ev.get("ref")
        evidence.append(f"{ref} {item_ev.get('field')}" if ref else f"alert {item_ev.get('field')}")
    lines.append(f"  Bằng chứng: {'; '.join(evidence) or '-'}")
    for step in (report.get("next_steps") or [])[:3]:
        lines.append(f"  - {mask(str(step), pattern)}")
    enrichment = report.get("enrichment") or {}
    tail = (f"  Ngữ cảnh Splunk: {enrichment.get('status', '-')}, {enrichment.get('rows_used', 0)} dòng, "
            f"REST {enrichment.get('rest_latency_ms', '-')} ms · LLM {enrichment.get('llm_latency_ms', '-')} ms")
    if call and call.get("model"):
        tail += f" · {call['model']} · token {call.get('prompt', '?')}/{call.get('completion', '?')}"
    lines.append(tail)
    lines.append("  Đề xuất cho analyst; LLM không tự đóng cảnh báo.")
    return lines


class Worker(threading.Thread):
    def __init__(self, jobs: queue.Queue, names: dict, recorder: rte.ProviderRecorder):
        super().__init__(daemon=True)
        self.jobs, self.names, self.recorder = jobs, names, recorder

    def run(self) -> None:
        OUT_DIR.mkdir(parents=True, exist_ok=True)
        with TestClient(main.app) as client:
            while True:
                received, item = self.jobs.get()
                payload = {"result": item["result"]}
                pattern = rte.leak_terms(payload, self.names)
                self.recorder.terms = pattern
                before = len(self.recorder.calls)
                try:
                    response = client.post("/triage", params={"mode": "llm"}, json=payload)
                    status, report = response.status_code, response.json()
                except Exception as error:  # keep the receiver alive for the next alert
                    status, report = 500, {"error": {"code": type(error).__name__}}
                done = time.time()
                call = self.recorder.calls[-1] if len(self.recorder.calls) > before else None
                print("\n".join(format_report(item, status, report, call, received, done, pattern)), flush=True)
                key = item["result"]["event_key"]
                record = {"received": received, "done": done, "search": item["_search"], "sid": item["_sid"],
                          "event_key": key, "http": status, "report": report,
                          "provider_call": {k: v for k, v in (call or {}).items() if k not in ("sent", "content")}}
                name = f"{datetime.fromtimestamp(received):%Y%m%d-%H%M%S}-{key[3:15]}.json"
                (OUT_DIR / name).write_text(json.dumps(record, ensure_ascii=False, indent=2), encoding="utf-8")


def make_handler(jobs: queue.Queue, seen: set[str], lock: threading.Lock):
    class Handler(BaseHTTPRequestHandler):
        def _reply(self, status: int, text: str) -> None:
            body = json.dumps({"status": text}).encode("utf-8")
            self.send_response(status)
            self.send_header("Content-Type", "application/json")
            self.send_header("Content-Length", str(len(body)))
            self.end_headers()
            self.wfile.write(body)

        def do_GET(self) -> None:  # connectivity check from the Splunk container
            self._reply(200 if self.path == "/health" else 404, "ok" if self.path == "/health" else "not found")

        def do_POST(self) -> None:
            if self.path.split("?")[0] != "/webhook":
                return self._reply(404, "not found")
            length = int(self.headers.get("Content-Length") or 0)
            if not 0 < length <= MAX_BODY:
                return self._reply(413, "body size")
            body = self.rfile.read(length)
            with lock:
                status, reason, item = accept(body, seen)
            if item is not None:
                jobs.put((time.time(), item))
                row = item["result"]
                print(f"[{datetime.now():%H:%M:%S}] webhook từ Splunk: {row.get('rule_id')} "
                      f"EventCode {row.get('EventCode')} -> /triage ...", flush=True)
            self._reply(status, reason)

        def log_message(self, *_args) -> None:  # no request lines with client details
            pass

    return Handler


def main_cli() -> int:
    parser = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    parser.add_argument("--llm", choices=("mock", "deepseek"), required=True)
    parser.add_argument("--bind", default="127.0.0.1", help="listen address (default 127.0.0.1)")
    parser.add_argument("--port", type=int, default=8766)
    parser.add_argument("--allow-peak", action="store_true", help="allow DeepSeek calls outside off-peak hours")
    args = parser.parse_args()
    for stream in (sys.stdout, sys.stderr):
        stream.reconfigure(encoding="utf-8")  # Vietnamese labels, also when redirected to a file

    if args.llm == "deepseek" and not off_peak(datetime.now().hour) and not args.allow_peak:
        print("Outside DeepSeek off-peak hours (VN 17-24, 00-08, 11-13); use --allow-peak to run anyway.",
              file=sys.stderr)
        return 2
    try:
        frozen = json.loads(FROZEN.read_text(encoding="utf-8"))["settings"]
        env = triage_env(args.llm, load_env(ROOT / ".env"), frozen)
        names = json.loads(NAMES_FILE.read_text(encoding="utf-8")) if NAMES_FILE.is_file() else {}
    except (OSError, ValueError, KeyError) as error:
        print(f"Setup failed: {error}", file=sys.stderr)
        return 1
    os.environ.update(env)

    recorder = rte.ProviderRecorder(llm_client.httpx2.post)
    jobs: queue.Queue = queue.Queue()
    with patch.object(llm_client.httpx2, "post", recorder):
        Worker(jobs, names, recorder).start()
        server = ThreadingHTTPServer((args.bind, args.port), make_handler(jobs, set(), threading.Lock()))
        model = env.get("LLM_MODEL") if args.llm == "deepseek" else "mock"
        print(f"Đang chờ webhook từ Splunk tại http://{args.bind}:{args.port}/webhook "
              f"(LLM: {model}, prompt {PROMPT}, ngữ cảnh Splunk bật). Ctrl+C để dừng.", flush=True)
        try:
            server.serve_forever()
        except KeyboardInterrupt:
            print("\nĐã dừng.")
        finally:
            server.server_close()
    return 0


if __name__ == "__main__":
    raise SystemExit(main_cli())
