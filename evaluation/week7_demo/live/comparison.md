# So sánh trước và sau khi bổ sung ngữ cảnh (alert lab thật, Splunk thật)

Tự sinh bởi script xuất demo. Không sửa tay; chạy lại script để cập nhật.

- Cảnh báo: PS-001/4104 trên lab, `event_key v1:adc76f185b4…`, máy `host-aa0293a5ea`.
- Splunk thật 10.6.0.5, tài khoản `soc_triage_reader`, TLS ghim chứng chỉ. LLM: mock. Prompt: `week7-v3`. Ghi lúc 2026-12-01T20:23:12+00:00.
- Độ trễ REST lượt này: 578 ms. Đối chiếu độc lập: 2/2 dòng khớp.
- Tái lập: `python -B tools/run_week7_live_demo.py --alert v1:adc76f185b4116c91b0ff7b9c06beb53b0208f91c43b947ab11887fa437d80d6`.

## 1. Báo cáo triage

| | Không ngữ cảnh | Có ngữ cảnh |
|---|---|---|
| `event_key` | `v1:adc76f185b4…` | `v1:adc76f185b4…` |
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
| `Image` | `powershell.exe (Event 4104)` | `powershell.exe (Event 4104)` |
| `CommandLine` | có (223 ký tự) | có (223 ký tự) |
| `ParentImage` | không có | không có |
| `ParentCommandLine` | không có | không có |
| `User` | có (51 ký tự) | có (51 ký tự) |
| `EventCode` | `4104` | `4104` |

### 2.2. Khối `enrichment`

- Không ngữ cảnh: `{"status": "disabled"}`
- Có ngữ cảnh: `status = ok`, 2 dòng

| Dòng | EventCode | Quan hệ | `Image` | `CommandLine` | `ParentImage` | `ParentCommandLine` | `User` | `IntegrityLevel` |
|---|---|---|---|---|---|---|---|---|
| `ctx-1` | `1` | `process` | `powershell.exe` | có (512 ký tự) | `powershell.exe` | có (59 ký tự) | có (17 ký tự) | có (4 ký tự) |
| `ctx-2` | `1` | `child_process` | `conhost.exe` | có (55 ký tự) | `powershell.exe` | có (512 ký tự) | có (17 ký tự) | có (4 ký tự) |

## 3. Ngữ cảnh bổ sung được gì

- `Image` của tiến trình: payload `powershell.exe (Event 4104)` → `ctx-1` `powershell.exe`.
- `ParentImage` của tiến trình: payload không có → `ctx-1` `powershell.exe`.
- `ParentCommandLine` của tiến trình: payload không có → `ctx-1` có (59 ký tự).
- `CommandLine` của tiến trình: payload có (223 ký tự) → `ctx-1` có (512 ký tự).
- `User` của tiến trình: payload có (51 ký tự) → `ctx-1` có (17 ký tự).
- `IntegrityLevel` của tiến trình: payload không có → `ctx-1` có (4 ký tự).
- Với sự kiện 4104, `CommandLine` của payload là nội dung script block (do `PS-001.spl` gán), không phải dòng lệnh của tiến trình; `ctx-1` mới là dòng lệnh thật của tiến trình PowerShell.
- Thêm 1 sự kiện liên quan (`child_process`) mà payload không có.

## 4. Truy vết

- REST: có gọi (splunk_live), `status = ok`.
- Ánh xạ `ctx-n` về dòng Splunk gốc:
  - `ctx-1` → `index=windows_sysmon`, `_time=1795377154.889`, `_cd=16:322871`
  - `ctx-2` → `index=windows_sysmon`, `_time=1795377154.924`, `_cd=16:322955`

Verdict giữ nguyên là đúng kỳ vọng: mock LLM không đánh giá nội dung. Giá trị của ngữ cảnh đối với kết luận sẽ được đo bằng ablation B/B- trên model thật ở tuần 8.
