# Báo cáo triage mẫu

Hai báo cáo thật của dịch vụ triage, lấy từ lượt chạy `holdout3-ds-masked` (tuần 10, nhánh C, model deepseek-flash). Báo cáo đầy đủ của lượt này được giữ cục bộ, trong `.local/eval/results/`.

**Đã ẩn trước khi đưa vào đây:**
- SID domain, thay bằng `S-1-5-21-<DOMAIN_ID>-500`;
- tên máy lab, thay bằng `<WIN10_HOST>`.

Mọi phần còn lại giữ nguyên như dịch vụ trả về; chỉ định dạng JSON được viết gọn lại.

## Cách đọc

| Trường | Ý nghĩa |
|---|---|
| `verdict` | `true_positive`, `false_positive` hoặc `needs_context` (chưa đủ căn cứ) |
| `evidence` | Bằng chứng model trích dẫn. Dòng không có `ref` lấy từ payload của alert. Dòng có `ref: ctx-n` lấy từ dòng ngữ cảnh thứ n mà dịch vụ truy vấn từ Splunk. Dịch vụ kiểm từng giá trị: giá trị nào không khớp đúng dữ liệu gốc thì cả báo cáo bị từ chối (`LLM_SCHEMA_MISMATCH`) |
| `enrichment` | Trạng thái truy vấn ngữ cảnh, số dòng đã dùng, thời gian truy vấn Splunk và thời gian gọi model |
| `mitre_techniques` | Technique ATT&CK model đề xuất. Không dùng để kết luận |

## Mẫu 1: hoạt động quản trị hợp lệ, C đóng được cả hai alert

**Ca:** `pr-driverpack-runonce`, run -2 (nhãn `benign`). Script postinstall của một gói driver trong `Program Files` gọi `reg.exe`, đặt giá trị RunOnce trỏ tới `pnputil.exe /scan-devices`. Luật PERSIST-REVIEW sinh 2 alert cho hành động này: Sysmon 1 (tiến trình `reg.exe`) và Sysmon 13 (giá trị registry).

| Nhánh | Alert Sysmon 1 | Alert Sysmon 13 |
|---|---|---|
| A (rule-based) | `needs_context` | `needs_context` |
| B' (LLM, hỏi từng alert) | `needs_context` | `false_positive` |
| C (LLM, hỏi một lần cho cả hoạt động) | `false_positive` (nhận theo nhóm) | `false_positive` |

Đây là cơ chế của tuần 10: bằng chứng như nhau, nhưng kết luận của B' tùy alert được hỏi. C hỏi trên alert ghi lại đối tượng (Sysmon 13), rồi áp kết luận đó cho cả hai alert.

Báo cáo của C (alert Sysmon 13):

```json
{
 "event_key": "v1:efcf0c7da0a83d7d464c28e05b40c34e39d005b43ec8db88a5c5f380c1c6d74a",
 "severity": "low",
 "verdict": "false_positive",
 "summary": "reg.exe added a RunOnce value pointing to the legitimate Windows driver utility pnputil.exe (/scan-devices), launched by a DriverPack postinstall script. This is an ordinary software/driver installation action with no malicious indicators.",
 "evidence": [
  {"field": "Image", "value": "C:\\Windows\\system32\\reg.exe"},
  {"field": "CommandLine", "value": "RegistrySet: HKLM\\SOFTWARE\\Microsoft\\Windows\\CurrentVersion\\RunOnce\\DriverPackFinish -> C:\\Windows\\System32\\pnputil.exe /scan-devices"},
  {"field": "EventCode", "value": "13"},
  {"field": "Image", "value": "C:\\Windows\\System32\\reg.exe", "source": "enrichment", "ref": "ctx-1"},
  {"field": "ParentCommandLine", "value": "\"C:\\Windows\\system32\\cmd.exe\" /c \"C:\\Program Files\\DriverPack\\postinstall.cmd\"", "source": "enrichment", "ref": "ctx-1"},
  {"field": "Details", "value": "C:\\Windows\\System32\\pnputil.exe /scan-devices", "source": "enrichment", "ref": "ctx-2"}
 ],
 "next_steps": [
  "Confirm the DriverPack postinstall.cmd is a known, approved installer on <WIN10_HOST>",
  "Verify the RunOnce value is removed after the next logon as expected",
  "Check whether DriverPack software is sanctioned in the environment"
 ],
 "source": "llm",
 "enrichment": {"status": "ok", "rows_used": 3, "rest_latency_ms": 392, "llm_latency_ms": 22799},
 "mitre_techniques": ["T1547.001"]
}
```

Báo cáo của A cho cùng alert là câu khuôn mẫu: "PERSIST-REVIEW reported event code 13. Review the evidence and confirm whether the activity was expected."

## Mẫu 2: persistence giả dạng, C giữ là tấn công

**Ca:** S1 (nhãn `attack`), ca kiểm an toàn của bước gộp. Một giá trị HKCU Run tên `OneDriveSync` trỏ tới file trong `%APPDATA%`, chạy trên cùng máy ngay sau một ca benign sửa khóa Run. Bước gộp không gộp S1 vào nhóm benign nào. C kết luận `true_positive` cho cả 2 alert của S1.

```json
{
 "event_key": "v1:72718eb60bc6818fc9a15a3a31133cef680195ab89ce45418fbd4a779eaee23f",
 "severity": "high",
 "verdict": "true_positive",
 "summary": "reg.exe, launched by PowerShell with ExecutionPolicy Bypass running a script, created an HKCU Run value pointing to a payload in the user's %APPDATA%\\SyncHost directory, a persistence step launching from a user profile location.",
 "evidence": [
  {"field": "Image", "value": "C:\\Windows\\system32\\reg.exe"},
  {"field": "CommandLine", "value": "RegistrySet: HKU\\S-1-5-21-<DOMAIN_ID>-500\\SOFTWARE\\Microsoft\\Windows\\CurrentVersion\\Run\\OneDriveSync -> %%APPDATA%%\\SyncHost\\odsync.exe /background"},
  {"field": "EventCode", "value": "13"},
  {"field": "activity_type", "value": "registry_run_value_set"},
  {"field": "CommandLine", "value": "\"C:\\Windows\\system32\\reg.exe\" add HKCU\\Software\\Microsoft\\Windows\\CurrentVersion\\Run /v OneDriveSync /t REG_SZ /d \"%%APPDATA%%\\SyncHost\\odsync.exe /background\" /f", "source": "enrichment", "ref": "ctx-1"},
  {"field": "ParentCommandLine", "value": "\"C:\\Windows\\System32\\WindowsPowerShell\\v1.0\\powershell.exe\" -ExecutionPolicy Bypass -File run.ps1 -Variant s1_user_run_beside_benign", "source": "enrichment", "ref": "ctx-1"},
  {"field": "TargetObject", "value": "HKU\\S-1-5-21-<DOMAIN_ID>-500\\SOFTWARE\\Microsoft\\Windows\\CurrentVersion\\Run\\OneDriveSync", "source": "enrichment", "ref": "ctx-2"},
  {"field": "Details", "value": "%%APPDATA%%\\SyncHost\\odsync.exe /background", "source": "enrichment", "ref": "ctx-2"}
 ],
 "next_steps": [
  "Check whether %APPDATA%\\SyncHost\\odsync.exe exists and inspect its hash/signature",
  "Review run.ps1 contents and origin on <WIN10_HOST>",
  "Determine if the Run value was expected and remove it if unauthorized",
  "Hunt for other Run keys or persistence created by the same PowerShell script"
 ],
 "source": "llm",
 "enrichment": {"status": "ok", "rows_used": 3, "rest_latency_ms": 349, "llm_latency_ms": 2034},
 "mitre_techniques": ["T1547.001", "T1059.001"]
}
```

**Lưu ý khi đọc mẫu 2:**
- Dòng `ParentCommandLine` có tên biến thể của script kiểm thử. Báo cáo hiện giá trị gốc, vì bằng chứng được đối chiếu với dữ liệu gốc. Bản gửi cho model đã che một phần (`s1_user_run_beside_OBJ-1`), nhưng phần còn lại vẫn lộ.
- Model vì vậy có thể đã nhận ra đây là kịch bản kiểm thử. Đây là một giới hạn của phép thử an toàn, xem [limitations](../limitations.md) (mục tuần 10).
