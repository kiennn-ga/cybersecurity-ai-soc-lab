# So sánh trước và sau khi bổ sung ngữ cảnh (offline, Splunk giả lập)

Tự sinh bởi script xuất demo. Không sửa tay; chạy lại script để cập nhật.

- Cảnh báo: fixture tổng hợp PS-001/4104 (`ai-service/tests/fixtures/week7/`).
- Splunk: phản hồi `oneshot` giả lập, dữ liệu tổng hợp. LLM: mock. Prompt: `week7-v3`.
- Tái lập: `python -B tools/export_week7_demo.py`.

## 1. Báo cáo triage

| | Không ngữ cảnh | Có ngữ cảnh |
|---|---|---|
| `event_key` | `v1:81509deea58…` | `v1:81509deea58…` |
| `severity` | `low` | `low` |
| `verdict` | `needs_context` | `needs_context` |
| `source` | `llm-mock` | `llm-mock` |
| Bằng chứng | `EventCode` (payload) | `EventCode` (payload), `Image` (enrichment `ctx-1`) |
| Khối `enrichment` | không có | `status=ok`, `rows_used=2` |
| Summary | giống nhau phần đầu | thêm: "Splunk returned 2 related event(s) for review." |

## 2. Model nhận được gì

Lấy từ chính message `user` gửi cho LLM (`build_messages`) ở mỗi lượt. Giá trị chỉ hiện với `EventCode`, `rule_id`; đường dẫn tiến trình chỉ hiện tên file; các field khác chỉ ghi có/không và độ dài.

### 2.1. Payload cảnh báo (giống nhau ở hai lượt)

| Field trong `context` (payload) | Không ngữ cảnh | Có ngữ cảnh |
|---|---|---|
| `Image` | không có | không có |
| `CommandLine` | có (25 ký tự) | có (25 ký tự) |
| `ParentImage` | không có | không có |
| `ParentCommandLine` | không có | không có |
| `User` | có (12 ký tự) | có (12 ký tự) |
| `EventCode` | `4104` | `4104` |

### 2.2. Khối `enrichment`

- Không ngữ cảnh: `{"status": "disabled"}`
- Có ngữ cảnh: `status = ok`, 2 dòng

| Dòng | EventCode | Quan hệ | `Image` | `CommandLine` | `ParentImage` | `ParentCommandLine` | `User` | `IntegrityLevel` |
|---|---|---|---|---|---|---|---|---|
| `ctx-1` | `1` | `process` | `powershell.exe` | có (63 ký tự) | `explorer.exe` | có (23 ký tự) | có (20 ký tự) | có (4 ký tự) |
| `ctx-2` | `1` | `child_process` | `whoami.exe` | có (15 ký tự) | `powershell.exe` | có (63 ký tự) | có (20 ký tự) | có (4 ký tự) |

## 3. Ngữ cảnh bổ sung được gì

- `Image` của tiến trình: payload không có → `ctx-1` `powershell.exe`.
- `ParentImage` của tiến trình: payload không có → `ctx-1` `explorer.exe`.
- `ParentCommandLine` của tiến trình: payload không có → `ctx-1` có (23 ký tự).
- `CommandLine` của tiến trình: payload có (25 ký tự) → `ctx-1` có (63 ký tự).
- `User` của tiến trình: payload có (12 ký tự) → `ctx-1` có (20 ký tự).
- `IntegrityLevel` của tiến trình: payload không có → `ctx-1` có (4 ký tự).
- Với sự kiện 4104, `CommandLine` của payload là nội dung script block (do `PS-001.spl` gán), không phải dòng lệnh của tiến trình; `ctx-1` mới là dòng lệnh thật của tiến trình PowerShell.
- Thêm 1 sự kiện liên quan (`child_process`) mà payload không có.

## 4. Truy vết

- REST: có gọi (simulated), `status = ok`.
- Ánh xạ `ctx-n` về dòng Splunk gốc:
  - `ctx-1` → `index=windows_sysmon`, `_time=1799999999.800`, `_cd=16:1001`
  - `ctx-2` → `index=windows_sysmon`, `_time=1800000000.400`, `_cd=16:1009`

Verdict giữ nguyên là đúng kỳ vọng: mock LLM không đánh giá nội dung. Giá trị của ngữ cảnh đối với kết luận sẽ được đo bằng ablation B/B- trên model thật ở tuần 8.
