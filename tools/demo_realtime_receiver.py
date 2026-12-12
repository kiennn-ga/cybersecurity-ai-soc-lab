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
On screen and in the comparison file, lab names are replaced by readable labels (<HOST>,
<USER>, <DOMAIN>, <IP>, S-1-5-21-<DOMAIN_ID>-<RID>). Everything is written to
.local/demo-realtime/ (ignored by git): so-sanh-<start>.md, one Markdown file per session with
both branches side by side, the Splunk context rows B' was given and a running summary, and one
JSON file per alert with both full reports, the context rows and the real names. The API key is read from .env and never printed.

    python -B tools/demo_realtime_receiver.py --llm mock        # rehearsal, nothing leaves the host
    python -B tools/demo_realtime_receiver.py --llm deepseek    # recording
"""

import argparse
import dataclasses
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
RELATIONS = {
    "process": "chính tiến trình đó",
    "child_process": "tiến trình con",
    "parent_process": "tiến trình cha",
    "process_io": "mạng/file của tiến trình",
    "process_access": "truy cập tiến trình khác",
}
SID_RE = re.compile(r"(?<![A-Za-z0-9])S-1-5-21(?:-[0-9]+){3}-([0-9]+)")


def off_peak(hour: int) -> bool:
    return hour in OFF_PEAK_HOURS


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


class Labeler:
    """Replaces lab names with readable labels (<HOST>, <USER>, <DOMAIN>, <IP>, a second one
    of a kind gets _2, ...) for the screen and the comparison file. Labels stay the same for
    the whole session. Names come from .local/redact-names.json and from each alert row (host,
    src_ip, account); domain SIDs become S-1-5-21-<DOMAIN_ID>-<RID>. Matching uses the same
    word boundaries as the evaluation leak guard."""

    KINDS = {"hosts": "HOST", "domains": "DOMAIN", "users": "USER", "ips": "IP"}

    def __init__(self, names: dict | None = None):
        self.labels: dict[str, str] = {}
        self.count: dict[str, int] = {}
        self.pattern: re.Pattern | None = None
        for kind in self.KINDS:
            for value in (names or {}).get(kind, []):
                self.add(kind, value)

    def add(self, kind: str, value: str) -> None:
        term = str(value or "").strip()
        if len(term) < rte.MIN_LEAK_LEN or term.casefold() in ("n/a", "none") or term.casefold() in self.labels:
            return
        self.count[kind] = self.count.get(kind, 0) + 1
        n = self.count[kind]
        self.labels[term.casefold()] = f"<{self.KINDS[kind]}>" if n == 1 else f"<{self.KINDS[kind]}_{n}>"
        alternatives = "|".join(re.escape(t) for t in sorted(self.labels, key=len, reverse=True))
        self.pattern = re.compile(rf"(?<![A-Za-z0-9])(?:{alternatives})(?![A-Za-z0-9])", re.IGNORECASE)

    def learn_row(self, row: dict) -> None:
        from redaction import split_account

        self.add("hosts", row.get("host", ""))
        self.add("ips", row.get("src_ip", ""))
        parts = split_account(str(row.get("User", "")))
        if parts is not None:
            self.add("domains", parts[0] or "")
            self.add("users", parts[1] or "")

    def learn_fields(self, fields: dict) -> None:
        """Names in a Splunk context row: account fields, domain fields and IP fields."""
        from redaction import split_account

        for key, value in fields.items():
            value = str(value or "")
            if key.endswith("DomainName"):
                self.add("domains", value)
            elif key.endswith(("Ip", "IpAddress")):
                self.add("ips", value)
            elif key == "User" or key.endswith("UserName"):
                parts = split_account(value)
                if parts is not None:
                    self.add("domains", parts[0] or "")
                    self.add("users", parts[1] or "")

    def __call__(self, text: object) -> str:
        text = SID_RE.sub(r"S-1-5-21-<DOMAIN_ID>-\1", str(text if text is not None else ""))
        if self.pattern is None:
            return text
        return self.pattern.sub(lambda m: self.labels.get(m.group(0).casefold(), "<LAB>"), text)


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
                  received: float, done: float, lab: "Labeler") -> list[str]:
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
        f"EventCode {row.get('EventCode', '?')} · {lab(row.get('host', '?'))} · "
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
        lines.append(f"  A  tóm tắt: {lab(base_report.get('summary', ''))}")
    if llm_status == 200:
        lines.append(f"  B' tóm tắt: {lab(llm_report.get('summary', ''))}")
        refs = []
        for ev in llm_report.get("evidence") or []:
            refs.append(f"{ev['ref']} {ev.get('field')}" if ev.get("ref") else f"alert {ev.get('field')}")
        lines.append(f"  B' bằng chứng: {'; '.join(refs) or '-'}")
        for step in (llm_report.get("next_steps") or [])[:3]:
            lines.append(f"  - {lab(step)}")
        tail = f"  Ngữ cảnh Splunk: {enrichment.get('status', '-')}, {enrichment.get('rows_used', 0)} dòng"
        if call and call.get("model"):
            tail += f" · {call['model']} · token {call.get('prompt', '?')}/{call.get('completion', '?')}"
        lines.append(tail)
    lines.append("  Cả hai là đề xuất cho analyst; không nhánh nào tự đóng cảnh báo.")
    return lines


def _cell(text: object) -> str:
    """One Markdown table cell: no line breaks, no column separators."""
    return " ".join(str(text if text is not None else "").split()).replace("|", "\\|") or "-"


def _evidence_lines(report: dict, lab: Labeler, limit: int = 300) -> list[str]:
    lines = []
    for ev in report.get("evidence") or []:
        value = " ".join(lab(ev.get("value", "")).split())
        if len(value) > limit:
            value = value[:limit] + "…"
        where = ev.get("ref") or "alert"
        lines.append(f"- {where} · {ev.get('field')}: `{value.replace('`', chr(39))}`")
    return lines or ["- (không có)"]


def context_lines(rows: list | None, cited: set[str], lab: Labeler, limit: int = 300) -> list[str]:
    """Every Splunk context row B' was given, cited by B' or not, names replaced by labels."""
    if not rows:
        return ["- (không có dòng nào)"]
    lines = []
    for row in rows:
        try:
            when = f"{datetime.fromtimestamp(float(row.time)):%H:%M:%S}"
        except (TypeError, ValueError):
            when = str(row.time)
        mark = " · B' có trích" if row.id in cited else ""
        lines.append(f"- **{row.id}** · {RELATIONS.get(row.relation, row.relation)} · EventCode {row.event_code} · {when}{mark}")
        for key, value in row.fields.items():
            value = " ".join(lab(value).split())
            if len(value) > limit:
                value = value[:limit] + "…"
            lines.append(f"  - {key}: `{value.replace('`', chr(39))}`")
    return lines


def alert_markdown(item: dict, base: tuple[int, dict, float], llm: tuple[int, dict, dict | None, float],
                   received: float, done: float, lab: Labeler, context: list | None = None) -> str:
    """Section of the session comparison file for one alert. context: the Splunk rows B' got."""
    row = item["result"]
    base_status, base_report, base_s = base
    llm_status, llm_report, call, llm_s = llm
    a, b = _branch(base_status, base_report), _branch(llm_status, llm_report, call)
    try:
        event_time = float(row.get("soc_time_text") or row.get("_time"))
        timing = (f"Sự kiện {datetime.fromtimestamp(event_time):%H:%M:%S} → báo cáo "
                  f"{datetime.fromtimestamp(done):%H:%M:%S} ({done - event_time:.0f} s từ sự kiện)")
    except (TypeError, ValueError):
        timing = f"Báo cáo {datetime.fromtimestamp(done):%H:%M:%S}"
    enrichment = (llm_report.get("enrichment") or {}) if llm_status == 200 else {}
    llm_time = f"{llm_s:.1f} s"
    if enrichment:
        llm_time += f" (REST {enrichment.get('rest_latency_ms', '-')} ms, LLM {enrichment.get('llm_latency_ms', '-')} ms)"
    a_ok, b_ok = base_status == 200, llm_status == 200

    def steps(report: dict, ok: bool) -> str:
        return "<br>".join(_cell(lab(step)) for step in (report.get("next_steps") or [])) if ok else "-"

    rows = [
        ("Kết luận", a["verdict"].lower(), b["verdict"].lower()),
        ("Mức độ", a["severity"].lower(), b["severity"].lower()),
        ("ATT&CK", a["mitre"] + (" (bảng rule)" if a["mitre"] != "-" else ""), b["mitre"]),
        ("Bằng chứng", a["evidence"], b["evidence"]),
        ("Thời gian", f"{base_s * 1000:.0f} ms", llm_time),
        ("Tóm tắt", lab(base_report.get("summary", "")) if a_ok else "-",
         lab(llm_report.get("summary", "")) if b_ok else "-"),
    ]
    out = [f"## {datetime.fromtimestamp(received):%H:%M:%S} · {row.get('rule_id', '?')} · "
           f"EventCode {row.get('EventCode', '?')} · {lab(row.get('host', '?'))}", "",
           timing, "",
           "| | A · rule-based | B' · LLM + ngữ cảnh Splunk |", "|---|---|---|"]
    out += [f"| {name} | {_cell(x)} | {_cell(y)} |" for name, x, y in rows]
    out.append(f"| Bước tiếp theo | {steps(base_report, a_ok)} | {steps(llm_report, b_ok)} |")
    if b_ok:
        ctx_note = f"Ngữ cảnh Splunk của B': {enrichment.get('status', '-')}, {enrichment.get('rows_used', 0)} dòng"
        if call and call.get("model"):
            ctx_note += f"; model {call['model']}, token {call.get('prompt', '?')}/{call.get('completion', '?')}"
        out += ["", ctx_note + "."]
    out += ["", "**Bằng chứng A**", ""] + (_evidence_lines(base_report, lab) if a_ok else ["- (lỗi)"])
    out += ["", "**Bằng chứng B'**", ""] + (_evidence_lines(llm_report, lab) if b_ok else ["- (lỗi)"])
    cited = {ev.get("ref") for ev in (llm_report.get("evidence") or []) if ev.get("ref")} if b_ok else set()
    out += ["", "**Ngữ cảnh Splunk B' đã nhận** (nhánh A không dùng ngữ cảnh)", ""]
    out += context_lines(context, cited, lab)
    return "\n".join(out) + "\n"


def session_markdown(started: float, model: str, results: list[tuple[str, str]], sections: list[str]) -> str:
    """Whole comparison file: header, running summary, then one section per alert.
    results holds (verdict A, verdict B') per alert, in upper case as on screen."""
    answered = [(x, y) for x, y in results if not x.startswith("LỖI") and not y.startswith("LỖI")]
    same = sum(1 for x, y in answered if x == y)
    verdicts = ("TRUE_POSITIVE", "FALSE_POSITIVE", "NEEDS_CONTEXT")
    lines = [
        f"# So sánh A (rule-based) và B' (LLM) · phiên {datetime.fromtimestamp(started):%d/%m/%Y %H:%M}", "",
        f"A: luật cố định, profile `week8`, chạy cục bộ. B': {model}, prompt `{PROMPT}`, ngữ cảnh Splunk bật. "
        "Hai nhánh nhận cùng payload của từng alert Splunk gửi tới.", "",
        "Tên máy, tài khoản, domain và IP của lab được thay bằng nhãn (`<HOST>`, `<USER>`, `<DOMAIN>`, `<IP>`, "
        "SID thành `S-1-5-21-<DOMAIN_ID>-<RID>`); cùng một tên giữ cùng nhãn trong cả file. "
        "B' cũng chỉ nhận dữ liệu đã che trước khi gửi cho model.", "",
        "## Tổng kết", "",
        f"- Số alert: {len(results)}; cả hai nhánh trả lời: {len(answered)}.",
        f"- Hai nhánh cùng kết luận: {same}/{len(answered)}." if answered else "- Hai nhánh cùng kết luận: -.",
        "- Các alert này không có nhãn đúng/sai: bảng dưới chỉ cho biết hai nhánh khác nhau ở đâu, "
        "không phải nhánh nào đúng.", "",
        "| A \\ B' | true_positive | false_positive | needs_context |", "|---|---|---|---|",
    ]
    for x in verdicts:
        lines.append(f"| {x.lower()} | " + " | ".join(str(sum(1 for r in answered if r == (x, y)))
                                                      for y in verdicts) + " |")
    lines.append("")
    return "\n".join(lines) + "\n" + "\n".join(sections)


class ContextCapture:
    """Wraps main.lookup_context to keep the Splunk rows of the last lookup; the report
    itself only says how many rows were used."""

    def __init__(self, real_lookup):
        self.real_lookup = real_lookup
        self.last = None

    def __call__(self, alert, row, remaining):
        self.last = self.real_lookup(alert, row, remaining)
        return self.last


class Worker(threading.Thread):
    def __init__(self, jobs: queue.Queue, names: dict, recorder: rte.ProviderRecorder, model: str = "mock",
                 capture: ContextCapture | None = None):
        super().__init__(daemon=True)
        self.jobs, self.names, self.recorder, self.model, self.capture = jobs, names, recorder, model, capture
        self.lab = Labeler(names)
        self.started = time.time()
        self.session_file = OUT_DIR / f"so-sanh-{datetime.fromtimestamp(self.started):%Y%m%d-%H%M%S}.md"
        self.results: list[tuple[str, str]] = []
        self.sections: list[str] = []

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
                self.recorder.terms = rte.leak_terms(payload, self.names)  # evaluation leak guard
                self.lab.learn_row(item["result"])
                base = self._post(client, "baseline", payload)  # branch A: local, no provider call
                before = len(self.recorder.calls)
                if self.capture is not None:
                    self.capture.last = None
                llm_status, llm_report, llm_s = self._post(client, "llm", payload)  # branch B'
                done = time.time()
                call = self.recorder.calls[-1] if len(self.recorder.calls) > before else None
                llm = (llm_status, llm_report, call, llm_s)
                context = list(self.capture.last.rows) if self.capture is not None and self.capture.last else []
                for ctx in context:
                    self.lab.learn_fields(ctx.fields)
                print("\n".join(format_report(item, base, llm, received, done, self.lab)), flush=True)
                key = item["result"]["event_key"]
                record = {"received": received, "done": done, "search": item["_search"], "sid": item["_sid"],
                          "event_key": key,
                          "A": {"http": base[0], "seconds": base[2], "report": base[1]},
                          "B_prime": {"http": llm_status, "seconds": llm_s, "report": llm_report,
                                      "provider_call": {k: v for k, v in (call or {}).items()
                                                        if k not in ("sent", "content")},
                                      "context_rows": [dataclasses.asdict(r) for r in context]}}
                name = f"{datetime.fromtimestamp(received):%Y%m%d-%H%M%S}-{key[3:15]}.json"
                (OUT_DIR / name).write_text(json.dumps(record, ensure_ascii=False, indent=2), encoding="utf-8")
                self.results.append((_branch(base[0], base[1])["verdict"],
                                     _branch(llm_status, llm_report, call)["verdict"]))
                self.sections.append(alert_markdown(item, base, llm, received, done, self.lab, context))
                self.session_file.write_text(session_markdown(self.started, self.model, self.results,
                                                              self.sections), encoding="utf-8")
                print(f"  So sánh lưu tại {self.session_file.relative_to(ROOT)}", flush=True)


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
    capture = ContextCapture(main.lookup_context)
    with patch.object(llm_client.httpx2, "post", recorder), patch.object(main, "lookup_context", capture):
        model = env.get("LLM_MODEL") if args.llm == "deepseek" else "mock"
        Worker(jobs, names, recorder, model, capture).start()
        server = ThreadingHTTPServer((args.bind, args.port), make_handler(jobs, set(), threading.Lock()))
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
