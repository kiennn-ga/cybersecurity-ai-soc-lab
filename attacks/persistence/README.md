# Persistence (T1053.005, T1547.001)

## Benign và ứng viên tuần 4

Rule gốc persistence.spl được giữ nguyên. Mẫu benign 04/11/2026 có 2 Registry Run events của Edge AutoLaunch; raw Image/TargetObject/Details đã xác nhận, file hiện tại có chữ ký Valid/Microsoft Corporation. persistence_candidate.spl thêm ngoại lệ hẹp kết hợp cả ba field, chỉ cho EventCode 13; replay Splunk đã giữ hai mẫu attack 1/1 và giảm Edge benign 2 → 0. Xem splunk-config/queries/persistence_regression_compare.spl và docs/evaluation.md.

Cửa sổ benign cũ không có 4698, nhưng mẫu mới ngày 05/11/2026 02:45:23 có local 4698 và 1 event trong Splunk. Replay đủ bốn mẫu xác nhận task benign input/original/candidate=1/1/1: vẫn còn FP vì rule bắt mọi 4698. Variant scheduled_task và benign/scheduled_tasks.ps1 dùng Register-ScheduledTask, không mặc định sinh schtasks.exe; nếu task đã tồn tại cần kiểm update/4702 trước khi tạo lại. Không whitelist tên task lab; cleanup task/audit đã xác nhận trên WIN10-CLIENT theo output ngày 05/11/2026. Ảnh week3 vẫn là bằng chứng task/registry attack cũ, không tự chứng minh hồi quy bản ứng viên.

- **Mục tiêu:** Sinh telemetry cho hai kỹ thuật persistence phổ biến: scheduled task và registry run key.
- **Máy chạy:** Trực tiếp trên VM (`WIN10-CLIENT` hoặc `DC-SERVER`).
- **MITRE:** T1547.001 (Registry Run Keys), T1053.005 (Scheduled Task)
- **Điều kiện trước:** Snapshot `clean-baseline`; Audit "Other Object Access Events" bật (cho 4698) nếu muốn có Security log, không chỉ Sysmon.

## Kiến trúc

`run.ps1` là điểm vào duy nhất, giống `powershell/run.ps1`: dot-source guard, nạp hàm từ `variants\`, dispatch theo `-Variant`.

## Cách chạy

```powershell
cd C:\path\to\cybersecurity-ai-soc-lab\attacks\persistence
powershell -ExecutionPolicy Bypass -File run.ps1 -Variant all
powershell -ExecutionPolicy Bypass -File run.ps1 -Variant registry_run_key
powershell -ExecutionPolicy Bypass -File run.ps1 -Variant scheduled_task
```

## Dấu vết kỳ vọng (tách theo biến thể)

### registry_run_key
| Nguồn | EID | Trường | Giá trị mong đợi |
|---|---|---|---|
| Sysmon | 13 | TargetObject | `...\CurrentVersion\Run\LabT1547Marker` |
| Sysmon | 13 | Details | `cmd.exe /c echo T1547.001 marker` |

### scheduled_task
| Nguồn | EID | Trường | Giá trị mong đợi |
|---|---|---|---|
| Sysmon | 1 | CommandLine | Liên quan `schtasks.exe` hoặc Register-ScheduledTask |
| Security | 4698 | TaskName | `LabT1053Marker` (cần bật audit "Other Object Access Events") |

## Dấu vết quan sát được

(Điền sau khi chạy thật + đối chiếu Splunk, kèm `_time`)

- [ ] registry_run_key: EID 13 — thời điểm _____
- [ ] scheduled_task: EID 1 + Security 4698 — thời điểm _____

Index/Host: `windows_sysmon`, `windows_security` / `WIN10-CLIENT` hoặc `DC-SERVER`.

## Dọn dẹp

```powershell
Remove-ItemProperty -Path "HKCU:\Software\Microsoft\Windows\CurrentVersion\Run" -Name "LabT1547Marker" -ErrorAction SilentlyContinue
Unregister-ScheduledTask -TaskName "LabT1053Marker" -Confirm:$false -ErrorAction SilentlyContinue
```
Đầy đủ: khôi phục snapshot `clean-baseline`.

## Lưu ý Defender

Hai biến thể này không bị AMSI chặn (không có script nội dung đáng ngờ), nhưng Defender có thể gắn cờ registry Run key lạ nếu bật real-time protection. Ghi lại vào `lab/defender-config.md` nếu có.

## Dấu vết quan sát được (Validation Results)

- **Thời gian kiểm thử:** 2026-10-18T02:52:00Z
- **Biến thể đã kiểm thử thành công:**
  1. `scheduled_task.ps1` (T1053.005)
  2. `registry_run_key.ps1` (T1547.001)
- **Sự kiện ghi nhận trên Splunk:**
  - `Security EventCode=4698`: Bắt được sự kiện tạo scheduled task `\LabT1053Marker`.
  - `Sysmon EventCode=13`: Bắt được thao tác ghi giá trị vào Registry Run Key (`HKU\...\Software\Microsoft\Windows\CurrentVersion\Run\LabT1547Marker`).
- **Minh chứng Splunk:** Xem ảnh `docs/images/week3/rule2_persistence.png`.
