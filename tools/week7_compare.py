"""Build comparison.md for a week 7 with/without context pair.

The "what the model saw" tables come from build_messages() with the same alert and
enrichment result as the run, i.e. the exact user message the LLM receives.

Values are shown only where they cannot identify a person or host: EventCode and
rule_id as is, Image/ParentImage reduced to the file name. Every other field is
reported as present/missing with its length.
"""

import json
from pathlib import PureWindowsPath

from llm_client import build_messages

SHOW_VALUE = {"EventCode", "rule_id"}
SHOW_BASENAME = {"Image", "ParentImage", "SourceImage", "TargetImage"}
PAYLOAD_ROWS = ("Image", "CommandLine", "ParentImage", "ParentCommandLine", "User", "EventCode")


def model_input(alert, enrichment) -> dict:
    """The user message the model receives, parsed back from JSON."""
    return json.loads(build_messages(alert, enrichment)[1]["content"])


def describe(name: str, value) -> str:
    if value is None:
        return "không có"
    text = str(value)
    if name in SHOW_VALUE:
        return f"`{text}`"
    if name in SHOW_BASENAME:
        base = PureWindowsPath(text).name if "\\" in text else text
        return f"`{base}`"
    return f"có ({len(text)} ký tự)"


def _report_diff(without: dict, with_ctx: dict) -> list[str]:
    lines = ["| | Không ngữ cảnh | Có ngữ cảnh |", "|---|---|---|"]
    for key in ("event_key", "severity", "verdict", "source"):
        a, b = without.get(key), with_ctx.get(key)
        mark = "" if a == b else " **(khác)**"
        shown_a = f"`{a[:14]}…`" if key == "event_key" else f"`{a}`"
        shown_b = f"`{b[:14]}…`" if key == "event_key" else f"`{b}`"
        lines.append(f"| `{key}` | {shown_a} | {shown_b}{mark} |")

    def ev(report):
        out = []
        for e in report["evidence"]:
            origin = f"enrichment `{e['ref']}`" if e.get("source") == "enrichment" else "payload"
            out.append(f"`{e['field']}` ({origin})")
        return ", ".join(out) or "không có"

    lines.append(f"| Bằng chứng | {ev(without)} | {ev(with_ctx)} |")
    info = with_ctx.get("enrichment")
    lines.append(f"| Khối `enrichment` | không có | "
                 + (f"`status={info['status']}`, `rows_used={info['rows_used']}`" if info else "không có") + " |")
    extra = with_ctx["summary"][len(without["summary"]):].strip() if with_ctx["summary"].startswith(
        without["summary"]) else with_ctx["summary"]
    lines.append(f"| Summary | giống nhau phần đầu | thêm: \"{extra}\" |" if extra else "| Summary | giống nhau | giống nhau |")
    return lines


def _payload_table(input_off: dict, input_on: dict) -> list[str]:
    lines = ["| Field trong `context` (payload) | Không ngữ cảnh | Có ngữ cảnh |", "|---|---|---|"]
    for name in PAYLOAD_ROWS:
        lines.append(f"| `{name}` | {describe(name, input_off['context'].get(name))} | "
                     f"{describe(name, input_on['context'].get(name))} |")
    return lines


def _enrichment_table(input_on: dict) -> list[str]:
    rows = input_on["enrichment"].get("rows", [])
    if not rows:
        return [f"Model không nhận dòng ngữ cảnh nào (`status = {input_on['enrichment']['status']}`)."]
    names = []
    for r in rows:
        names += [n for n in r["fields"] if n not in names]
    head = "| Dòng | EventCode | Quan hệ | " + " | ".join(f"`{n}`" for n in names) + " |"
    lines = [head, "|" + "---|" * (3 + len(names))]
    for r in rows:
        cells = [describe(n, r["fields"].get(n)) for n in names]
        lines.append(f"| `{r['id']}` | `{r['event_code']}` | `{r['relation']}` | " + " | ".join(cells) + " |")
    return lines


def _gained(input_off: dict, input_on: dict) -> list[str]:
    ctx = input_off["context"]
    rows = input_on["enrichment"].get("rows", [])
    process = next((r for r in rows if r["relation"] == "process"), None)
    out = []
    if process:
        for name in ("Image", "ParentImage", "ParentCommandLine", "CommandLine", "User", "IntegrityLevel"):
            payload_value = ctx.get(name)
            if name in process["fields"]:
                before = "không có" if payload_value is None else describe(name, payload_value)
                out.append(f"- `{name}` của tiến trình: payload {before} → `{process['id']}` "
                           f"{describe(name, process['fields'][name])}.")
    if process and str(ctx.get("EventCode")) == "4104":
        out.append("- Với sự kiện 4104, `CommandLine` của payload là nội dung script block (do `PS-001.spl` gán), "
                   "không phải dòng lệnh của tiến trình; `ctx-1` mới là dòng lệnh thật của tiến trình PowerShell.")
    others = [r for r in rows if r is not process]
    if others:
        kinds = ", ".join(sorted({f"`{r['relation']}`" for r in others}))
        out.append(f"- Thêm {len(others)} sự kiện liên quan ({kinds}) mà payload không có.")
    return out or ["- Không có thông tin mới (enrichment không trả dòng nào)."]


def build_comparison(title: str, without: dict, with_ctx: dict, input_off: dict, input_on: dict,
                     trace_on: dict, notes: list[str]) -> str:
    parts = [
        f"# {title}", "",
        "Tự sinh bởi script xuất demo. Không sửa tay; chạy lại script để cập nhật.", "",
        *notes, "",
        "## 1. Báo cáo triage", "",
        *_report_diff(without, with_ctx), "",
        "## 2. Model nhận được gì", "",
        "Lấy từ chính message `user` gửi cho LLM (`build_messages`) ở mỗi lượt. Giá trị chỉ hiện với "
        "`EventCode`, `rule_id`; đường dẫn tiến trình chỉ hiện tên file; các field khác chỉ ghi có/không và độ dài.", "",
        "### 2.1. Payload cảnh báo (giống nhau ở hai lượt)", "",
        *_payload_table(input_off, input_on), "",
        f"### 2.2. Khối `enrichment`", "",
        f"- Không ngữ cảnh: `{json.dumps(input_off['enrichment'])}`",
        f"- Có ngữ cảnh: `status = {input_on['enrichment']['status']}`, "
        f"{len(input_on['enrichment'].get('rows', []))} dòng", "",
        *_enrichment_table(input_on), "",
        "## 3. Ngữ cảnh bổ sung được gì", "",
        *_gained(input_off, input_on), "",
        "## 4. Truy vết", "",
        f"- REST: {'có gọi' if trace_on.get('rest_called') else 'không gọi'} "
        f"({trace_on.get('rest_source') or '-'}), `status = {trace_on.get('status')}`.",
        "- Ánh xạ `ctx-n` về dòng Splunk gốc:",
        *[f"  - `{m['id']}` → `index={m['index']}`, `_time={m['_time']}`, `_cd={m['_cd']}`"
          for m in trace_on.get("ctx_mapping", [])],
        "",
        "Verdict giữ nguyên là đúng kỳ vọng: mock LLM không đánh giá nội dung. Giá trị của ngữ cảnh "
        "đối với kết luận sẽ được đo bằng ablation B/B- trên model thật ở tuần 8.", "",
    ]
    return "\n".join(parts)
