"""Week 11 real-time demo: Splunk alert webhook -> POST /triage, rule-based and LLM -> console.

The lab Splunk runs the saved search "SOC Lab - PS-001" every minute and sends each new
alert to this receiver as a webhook (switch it on and off with tools/demo_realtime_splunk.py).
The receiver passes the webhook body unchanged to the triage service's POST /triage twice,
in-process (same code as uvicorn): mode=baseline (branch A, rule-based, week 8 profile) and
mode=llm (branch B'), and prints both answers side by side, then the B' report.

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
    env["BASELINE_PROFILE"] = frozen.get("BASELINE_PROFILE", "week8")  # branch A as evaluated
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


def _branch(status: int, report: dict, call: dict | None = None) -> dict:
    """Short view of one branch's answer for the comparison table."""
    if status != 200:
        error = (report.get("error") or {}) if isinstance(report, dict) else {}
        reason = "LEAK_BLOCKED" if call and call.get("leak") else str(error.get("code", status))
        return {"verdict": f"LỖI {reason}", "severity": "-", "mitre": "-", "evidence": "-"}
    evidence = report.get("evidence") or []
    in_alert = sum(1 for ev in evidence if not ev.get("ref"))
    in_ctx = len(evidence) - in_alert
    return {"verdict": str(report.get("verdict", "?")).upper(),
            "severity": str(report.get("severity", "?")).upper(),
            "mitre": ", ".join(report.get("mitre_techniques") or []) or "-",
            "evidence": f"{in_alert} trường alert" + (f", {in_ctx} dòng ngữ cảnh" if in_ctx else "")}


def format_report(item: dict, base: tuple[int, dict, float], llm: tuple[int, dict, dict | None, float],
                  received: float, done: float, pattern: re.Pattern | None) -> list[str]:
    """Console block for one alert: branch A (rule-based) and branch B' (LLM + Splunk context)
    side by side, then the B' report. base = (status, report, seconds);
    llm = (status, report, provider call or None, seconds)."""
    row = item["result"]
    base_status, base_report, base_s = base
    llm_status, llm_report, call, llm_s = llm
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
    a, b = _branch(base_status, base_report), _branch(llm_status, llm_report, call)
    enrichment = (llm_report.get("enrichment") or {}) if llm_status == 200 else {}
    llm_time = f"{llm_s:.1f} s"
    if enrichment:
        llm_time += f" (REST {enrichment.get('rest_latency_ms', '-')} ms, LLM {enrichment.get('llm_latency_ms', '-')} ms)"
    a_mitre = a["mitre"] + (" (bảng rule)" if a["mitre"] != "-" else "")
    width = 30
    lines += [
        f"  {'':12}{'A · rule-based':<{width}}B' · LLM + ngữ cảnh Splunk",
        f"  {'Kết luận':<12}{a['verdict']:<{width}}{b['verdict']}",
        f"  {'Mức độ':<12}{a['severity']:<{width}}{b['severity']}",
        f"  {'ATT&CK':<12}{a_mitre:<{width}}{b['mitre']}",
        f"  {'Bằng chứng':<12}{a['evidence']:<{width}}{b['evidence']}",
        f"  {'Thời gian':<12}{f'{base_s * 1000:.0f} ms':<{width}}{llm_time}",
    ]
    if base_status == 200:
        lines.append(f"  A  tóm tắt: {mask(str(base_report.get('summary', '')), pattern)}")
    if llm_status == 200:
        lines.append(f"  B' tóm tắt: {mask(str(llm_report.get('summary', '')), pattern)}")
        refs = []
        for ev in llm_report.get("evidence") or []:
            refs.append(f"{ev['ref']} {ev.get('field')}" if ev.get("ref") else f"alert {ev.get('field')}")
        lines.append(f"  B' bằng chứng: {'; '.join(refs) or '-'}")
        for step in (llm_report.get("next_steps") or [])[:3]:
            lines.append(f"  - {mask(str(step), pattern)}")
        tail = f"  Ngữ cảnh Splunk: {enrichment.get('status', '-')}, {enrichment.get('rows_used', 0)} dòng"
        if call and call.get("model"):
            tail += f" · {call['model']} · token {call.get('prompt', '?')}/{call.get('completion', '?')}"
        lines.append(tail)
    lines.append("  Cả hai là đề xuất cho analyst; không nhánh nào tự đóng cảnh báo.")
    return lines


class Worker(threading.Thread):
    def __init__(self, jobs: queue.Queue, names: dict, recorder: rte.ProviderRecorder):
        super().__init__(daemon=True)
        self.jobs, self.names, self.recorder = jobs, names, recorder

    @staticmethod
    def _post(client, mode: str, payload: dict) -> tuple[int, dict, float]:
        start = time.perf_counter()
        try:
            response = client.post("/triage", params={"mode": mode}, json=payload)
            status, report = response.status_code, response.json()
        except Exception as error:  # keep the receiver alive for the next alert
            status, report = 500, {"error": {"code": type(error).__name__}}
        return status, report, time.perf_counter() - start

    def run(self) -> None:
        OUT_DIR.mkdir(parents=True, exist_ok=True)
        with TestClient(main.app) as client:
            while True:
                received, item = self.jobs.get()
                payload = {"result": item["result"]}
                pattern = rte.leak_terms(payload, self.names)
                self.recorder.terms = pattern
                base = self._post(client, "baseline", payload)  # branch A: local, no provider call
                before = len(self.recorder.calls)
                llm_status, llm_report, llm_s = self._post(client, "llm", payload)  # branch B'
                done = time.time()
                call = self.recorder.calls[-1] if len(self.recorder.calls) > before else None
                print("\n".join(format_report(item, base, (llm_status, llm_report, call, llm_s),
                                              received, done, pattern)), flush=True)
                key = item["result"]["event_key"]
                record = {"received": received, "done": done, "search": item["_search"], "sid": item["_sid"],
                          "event_key": key,
                          "A": {"http": base[0], "seconds": base[2], "report": base[1]},
                          "B_prime": {"http": llm_status, "seconds": llm_s, "report": llm_report,
                                      "provider_call": {k: v for k, v in (call or {}).items()
                                                        if k not in ("sent", "content")}}}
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
                      f"EventCode {row.get('EventCode')} -> /triage (A và B') ...", flush=True)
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
              f"(A: rule-based; B': {model}, prompt {PROMPT}, ngữ cảnh Splunk bật). Ctrl+C để dừng.", flush=True)
        try:
            server.serve_forever()
        except KeyboardInterrupt:
            print("\nĐã dừng.")
        finally:
            server.server_close()
    return 0


if __name__ == "__main__":
    raise SystemExit(main_cli())
