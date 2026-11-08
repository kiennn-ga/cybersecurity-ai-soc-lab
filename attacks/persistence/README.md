# Persistence (T1053.005, T1547.001)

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
