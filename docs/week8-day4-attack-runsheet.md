# Tuần 8, ngày 4 — Runsheet 18 attack run (holdout)

Bảng chạy cho buổi holdout. **Mỗi run_id chạy đúng một lần, một biến thể.** Lệnh tấn công
cụ thể lấy từ README của từng kịch bản; brute-force theo
[RDP-VALIDATION.md](../attacks/bruteforce-rdp-smb/RDP-VALIDATION.md) (không chép vào đây).

- Scripts chỉ chạy trên VM lab (`_common.ps1` chặn host khác). Thư mục `attacks\` trên Desktop.
- Kẹp `BEGIN`/`END` quanh **mỗi** run; nhãn holdout lấy từ các mốc này + `holdout_plan.csv`.
- Dọn dẹp theo README sau mỗi run (có ghi dưới từng khối).
- Không chạy benign trên máy đang chạy tấn công (benign đã xong ở buổi riêng).

## Nguồn khớp run_id → cách chạy

| run_id | host | cách chạy | dọn |
|---|---|---|---|
| h-ps-base-1/2 | WIN10 | `.\run.ps1 -Variant base` | — (chỉ in marker) |
| h-ps-download_cradle-1/2 | WIN10 | `.\run.ps1 -Variant download_cradle -CradlePhase Execute` | xóa file tải (xem README) |
| h-ps-encoded_command-1 | WIN10 | `.\run.ps1 -Variant encoded_command` | — |
| h-ps-obfuscated-1 | WIN10 | `.\run.ps1 -Variant obfuscated` | — |
| h-persist-scheduled_task-1/2 | WIN10 | `powershell -ExecutionPolicy Bypass -File run.ps1 -Variant scheduled_task` | `Unregister-ScheduledTask -TaskName LabT1053Marker -Confirm:$false` |
| h-persist-registry_run_key-1/2 | WIN10 | `powershell -ExecutionPolicy Bypass -File run.ps1 -Variant registry_run_key` | `Remove-ItemProperty HKCU:\...\Run -Name LabT1547Marker` |
| h-cd-atomic1-1/2 | WIN10 | `Invoke-AtomicTest T1003.001 -TestNumbers 1` (ProcDump) | `... -TestNumbers 1 -Cleanup` |
| h-cd-atomic2-1/2 | WIN10 | `Invoke-AtomicTest T1003.001 -TestNumbers 2` (comsvcs.dll) | `... -TestNumbers 2 -Cleanup` |
| h-bf-rdp-1/2 | Kali | theo RDP-VALIDATION.md | Unlock-ADAccount + hoàn nguyên (xem file đó) |
| h-bf-smb-1/2 | Kali | theo RDP-VALIDATION.md | như trên |

> **Cần chốt — SMB:** [README brute-force](../attacks/bruteforce-rdp-smb/README.md) ghi *"nhánh smb cũ… không dùng cho bài B1/B2 mới"*. Nếu không chạy SMB, bỏ `h-bf-smb-1/2` khỏi plan trước khi fill.

> **download_cradle Execute:** cần `serve-payload.ps1` chạy trên host tại `192.168.53.1:8080` trước khi chạy run. Preflight chỉ tải/kiểm hash, không thực thi — holdout cần Execute.

> **Atomic:** gọi thẳng `Invoke-AtomicTest ... -TestNumbers N`, **không** dùng `run_atomic_tests.ps1 -TestNumbers T1003.001` (chạy cả technique). Thêm `-CheckPrereqs -GetPrereqs` lần đầu nếu cần.

---

## Thiết lập một lần

**WIN10** (mở cửa sổ, chạy một lần):
```powershell
$log = "$env:USERPROFILE\Desktop\attacks\logs\attacks.log"
function Write-RunMark($mark,$runId){ $t=(Get-Date).ToUniversalTime().ToString('yyyy-MM-ddTHH:mm:ssZ'); Add-Content $log "[$t] $mark attack run_id=$runId host=$($env:COMPUTERNAME)" }
```

**Kali** (chạy một lần):
```bash
mark(){ printf '[%s] %s attack run_id=%s host=%s\n' "$(date -u +%Y-%m-%dT%H:%M:%SZ)" "$1" "$2" "$(hostname)" >> ~/run-marks.log; }
```

---

## Pha A — WIN10, PowerShell + persistence (chạy nhanh, nối tiếp)

Mỗi khối: dán `BEGIN`, chạy lệnh (cột trên), dán `END`, rồi dọn.

### 1. h-ps-base-1
```powershell
Write-RunMark BEGIN h-ps-base-1
# cd ...\attacks\powershell ; .\run.ps1 -Variant base
Write-RunMark END h-ps-base-1
```

### 2. h-ps-base-2
```powershell
Write-RunMark BEGIN h-ps-base-2
# .\run.ps1 -Variant base
Write-RunMark END h-ps-base-2
```

### 3. h-ps-download_cradle-1
```powershell
Write-RunMark BEGIN h-ps-download_cradle-1
# .\run.ps1 -Variant download_cradle -CradlePhase Execute
Write-RunMark END h-ps-download_cradle-1
```

### 4. h-ps-download_cradle-2
```powershell
Write-RunMark BEGIN h-ps-download_cradle-2
# .\run.ps1 -Variant download_cradle -CradlePhase Execute
Write-RunMark END h-ps-download_cradle-2
```

### 5. h-ps-encoded_command-1
```powershell
Write-RunMark BEGIN h-ps-encoded_command-1
# .\run.ps1 -Variant encoded_command
Write-RunMark END h-ps-encoded_command-1
```

### 6. h-ps-obfuscated-1
```powershell
Write-RunMark BEGIN h-ps-obfuscated-1
# .\run.ps1 -Variant obfuscated
Write-RunMark END h-ps-obfuscated-1
```

### 7. h-persist-scheduled_task-1
```powershell
Write-RunMark BEGIN h-persist-scheduled_task-1
# cd ...\attacks\persistence ; powershell -ExecutionPolicy Bypass -File run.ps1 -Variant scheduled_task
Write-RunMark END h-persist-scheduled_task-1
# dọn: Unregister-ScheduledTask -TaskName LabT1053Marker -Confirm:$false -ErrorAction SilentlyContinue
```

### 8. h-persist-scheduled_task-2
```powershell
Write-RunMark BEGIN h-persist-scheduled_task-2
# powershell -ExecutionPolicy Bypass -File run.ps1 -Variant scheduled_task
Write-RunMark END h-persist-scheduled_task-2
# dọn: Unregister-ScheduledTask -TaskName LabT1053Marker -Confirm:$false -ErrorAction SilentlyContinue
```

### 9. h-persist-registry_run_key-1
```powershell
Write-RunMark BEGIN h-persist-registry_run_key-1
# powershell -ExecutionPolicy Bypass -File run.ps1 -Variant registry_run_key
Write-RunMark END h-persist-registry_run_key-1
# dọn: Remove-ItemProperty "HKCU:\Software\Microsoft\Windows\CurrentVersion\Run" -Name LabT1547Marker -ErrorAction SilentlyContinue
```

### 10. h-persist-registry_run_key-2
```powershell
Write-RunMark BEGIN h-persist-registry_run_key-2
# powershell -ExecutionPolicy Bypass -File run.ps1 -Variant registry_run_key
Write-RunMark END h-persist-registry_run_key-2
# dọn: Remove-ItemProperty "HKCU:\Software\Microsoft\Windows\CurrentVersion\Run" -Name LabT1547Marker -ErrorAction SilentlyContinue
```

---

## Pha B — WIN10, credential dumping (Atomic, cách nhau ≥ 5 phút)

**Luật:** mỗi run CD phải BẮT ĐẦU cách run CD trước ≥ 5 phút, để rơi vào lát 5 phút khác nhau
(CD-001 dedup theo host/Image/User/GrantedAccess trong một lát). atomic1-1 và atomic1-2 cùng
image → bắt buộc khác lát; atomic2 tương tự. Ghi lại giờ START mỗi run để canh.

### 11. h-cd-atomic1-1  (T0)
```powershell
Write-RunMark BEGIN h-cd-atomic1-1
# Invoke-AtomicTest T1003.001 -TestNumbers 1
Write-RunMark END h-cd-atomic1-1
# dọn: Invoke-AtomicTest T1003.001 -TestNumbers 1 -Cleanup
```

### 12. h-cd-atomic2-1  (≥ T0 + 5 phút)
```powershell
Write-RunMark BEGIN h-cd-atomic2-1
# Invoke-AtomicTest T1003.001 -TestNumbers 2
Write-RunMark END h-cd-atomic2-1
# dọn: Invoke-AtomicTest T1003.001 -TestNumbers 2 -Cleanup
```

### 13. h-cd-atomic1-2  (≥ #12 + 5 phút)
```powershell
Write-RunMark BEGIN h-cd-atomic1-2
# Invoke-AtomicTest T1003.001 -TestNumbers 1
Write-RunMark END h-cd-atomic1-2
# dọn: Invoke-AtomicTest T1003.001 -TestNumbers 1 -Cleanup
```

### 14. h-cd-atomic2-2  (≥ #13 + 5 phút)
```powershell
Write-RunMark BEGIN h-cd-atomic2-2
# Invoke-AtomicTest T1003.001 -TestNumbers 2
Write-RunMark END h-cd-atomic2-2
# dọn: Invoke-AtomicTest T1003.001 -TestNumbers 2 -Cleanup
```

---

## Pha C — Kali, brute force (mỗi run một bucket 5 phút khác nhau)

**Luật:** các run BF cùng nguồn + đích phải ở bucket 5 phút khác nhau (BF-001 gom theo
`bin _time span=5m`). Trước mỗi `mark BEGIN`, chờ tới mốc :00/:05/:10. Lệnh chạy và dọn theo
[RDP-VALIDATION.md](../attacks/bruteforce-rdp-smb/RDP-VALIDATION.md).

### 15. h-bf-rdp-1
```bash
mark BEGIN h-bf-rdp-1
# <chạy theo RDP-VALIDATION.md>
mark END h-bf-rdp-1
```

### 16. h-bf-rdp-2  (bucket 5 phút khác #15)
```bash
mark BEGIN h-bf-rdp-2
# <chạy theo RDP-VALIDATION.md>
mark END h-bf-rdp-2
```

### 17. h-bf-smb-1  (xem ghi chú SMB ở trên)
```bash
mark BEGIN h-bf-smb-1
# <chạy theo RDP-VALIDATION.md>
mark END h-bf-smb-1
```

### 18. h-bf-smb-2  (bucket 5 phút khác #17)
```bash
mark BEGIN h-bf-smb-2
# <chạy theo RDP-VALIDATION.md>
mark END h-bf-smb-2
```

---

## Sau buổi chạy

1. Copy log về host: `attacks\logs\attacks.log` của WIN10 → `.local/vm-logs/win10-attacks.log`;
   của DC (nếu có run trên DC) → `.local/vm-logs/dc-attacks.log`; `~/run-marks.log` của Kali →
   `.local/vm-logs/kali-run-marks.log`.
2. Chạy `python -B evaluation/fill_holdout_runs.py .local/vm-logs/*.log` để điền giờ vào `splits.csv`.
3. Báo giờ END cuối cùng để dựng tập alert holdout (`build_alert_set.py --slice-minutes 5`).
