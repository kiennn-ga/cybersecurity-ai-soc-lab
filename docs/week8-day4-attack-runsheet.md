# Tuần 8, ngày 4 — Runsheet 16 attack run (holdout)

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
| h-ps-base-2/3 | WIN10 | `.\run.ps1 -Variant base` | — (chỉ in marker) |
| h-ps-download_cradle-1/2 | WIN10 | `.\run.ps1 -Variant download_cradle -CradlePhase Execute` | xóa file tải (xem README) |
| h-ps-encoded_command-1 | WIN10 | `.\run.ps1 -Variant encoded_command` | — |
| h-ps-obfuscated-1 | WIN10 | `.\run.ps1 -Variant obfuscated` | — |
| h-persist-scheduled_task-1/2 | WIN10 | `powershell -ExecutionPolicy Bypass -File run.ps1 -Variant scheduled_task` | `Unregister-ScheduledTask -TaskName LabT1053Marker -Confirm:$false` |
| h-persist-registry_run_key-1/2 | WIN10 | `powershell -ExecutionPolicy Bypass -File run.ps1 -Variant registry_run_key` | `Remove-ItemProperty HKCU:\...\Run -Name LabT1547Marker` |
| h-cd-atomic1-1/2 | WIN10 | `Invoke-AtomicTest T1003.001 -TestNumbers 1` (ProcDump) | `... -TestNumbers 1 -Cleanup` |
| h-cd-atomic2-1/2 | WIN10 | `Invoke-AtomicTest T1003.001 -TestNumbers 2` (comsvcs.dll) | `... -TestNumbers 2 -Cleanup` |
| h-bf-rdp-1/2 | Ubuntu (máy Linux tấn công / WSL) | theo RDP-VALIDATION.md | Unlock-ADAccount + hoàn nguyên (xem file đó) |

> **SMB đã bỏ** (2026-12-05): [README brute-force](../attacks/bruteforce-rdp-smb/README.md) ghi *"nhánh smb cũ… không dùng cho bài B1/B2 mới"*. `h-bf-smb-1/2` đã gỡ khỏi plan → còn 16 attack run; BF chỉ còn RDP.

> **download_cradle Execute:** cần `serve-payload.ps1` chạy trên host tại `192.168.53.1:8080` trước khi chạy run. Preflight chỉ tải/kiểm hash, không thực thi — holdout cần Execute.

> **Atomic:** gọi thẳng `Invoke-AtomicTest ... -TestNumbers N`, **không** dùng `run_atomic_tests.ps1 -TestNumbers T1003.001` (chạy cả technique). Thêm `-CheckPrereqs -GetPrereqs` lần đầu nếu cần.

---

## Thiết lập một lần

**WIN10** (mở cửa sổ, chạy một lần):
```powershell
$log = "$env:USERPROFILE\Desktop\attacks\logs\attacks.log"
function Write-RunMark($mark,$runId){ $t=(Get-Date).ToUniversalTime().ToString('yyyy-MM-ddTHH:mm:ssZ'); Add-Content $log "[$t] $mark attack run_id=$runId host=$($env:COMPUTERNAME)" }
```

**Ubuntu** (máy Linux tấn công — chạy một lần; NetExec `nxc rdp`, Python thuần, không cần Kali):
```bash
mark(){ printf '[%s] %s attack run_id=%s host=%s\n' "$(date -u +%Y-%m-%dT%H:%M:%SZ)" "$1" "$2" "$(hostname)" >> ~/run-marks.log; }
```

**WIN10 — trước Pha B** (nạp module Atomic; sửa lỗi `$IsLinux`, tải prereq ProcDump — chạy một lần):
```powershell
$env:PSModulePath = "C:\AtomicRedTeam;$env:PSModulePath"
$global:IsWindows=$true; $global:IsLinux=$false; $global:IsMacOS=$false
Import-Module invoke-atomicredteam -Force
Invoke-AtomicTest T1003.001 -TestNumbers 1,2 -CheckPrereqs -GetPrereqs   # lần đầu, để tải ProcDump
```
Không có bước này, cả 4 run CD fail ngay ở import.

---

## Pha A — WIN10, PowerShell + persistence (chạy nhanh, nối tiếp)

Mỗi khối: dán `BEGIN`, chạy lệnh (cột trên), dán `END`, rồi dọn.

> **Không cần giãn 5 phút ở Pha A.** `powershell_suspicious.spl` (PS-001) và `persistence.spl`
> không có `bin span=5m`/`dedup`/`stats` — chúng bắn theo **từng event**. Nên hai run giống nhau
> chạy sát nhau (base-2/base-3, scheduled_task-1/2, registry_run_key-1/2) vẫn cho hai alert riêng,
> không bị gộp. Chỉ Pha B (CD) và Pha C (BF) mới cần giãn theo lát 5 phút.

> **Dọn giữa cặp `scheduled_task` là bắt buộc, không chỉ vệ sinh.** Alert scheduled_task của
> PERSIST-REVIEW đến từ Security 4698 (task tạo mới). `scheduled_task` dùng `Register-ScheduledTask`;
> nếu không `Unregister-ScheduledTask -TaskName LabT1053Marker` sau #7 **trước khi** chạy #8, lệnh tạo
> lại task trùng tên có thể fail → không sinh 4698 → **mất alert run #8**. Đã có dòng `dọn` trong mỗi
> khối — chạy đúng nó. Registry (#9/#10) ít rủi ro hơn (Sysmon 13 là thao tác ghi, bắn lại được).

### 1. h-ps-base-3  (thay cho h-ps-base-1 đã void — xem holdout_deviations.csv)
```powershell
Write-RunMark BEGIN h-ps-base-3
# cd ...\attacks\powershell ; .\run.ps1 -Variant base
Write-RunMark END h-ps-base-3
```
> **KHÔNG** chạy lại `h-ps-base-1`: id này đã void (lần Atomic full technique 21:26–21:37Z) và đã có mốc trong attacks.log. Dùng `h-ps-base-3`.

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

**Luật:** mỗi run CD phải BẮT ĐẦU cách run CD trước ≥ 5 phút, để rơi vào lát 5 phút khác nhau.
CD-001 có `| dedup EventCode host Image User GrantedAccess`; `build_alert_set --slice-minutes 5` chạy
**mỗi lát là một search riêng**, nên dedup chỉ gộp **trong một lát**. atomic1-1 và atomic1-2 cùng
`Image` (procdump.exe), cùng host/User/GrantedAccess → nếu cùng lát sẽ bị gộp mất một nhãn; khác lát
thì giữ cả hai. atomic2 (comsvcs → rundll32) tương tự. Ghi lại giờ START mỗi run để canh.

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

## Pha C — Ubuntu (máy Linux), brute force RDP (mỗi run một bucket 5 phút khác nhau)

**Luật:** BF-001 = `bin _time span=5m | stats ... | where failed_events>=5`, nhận logon_type 3 **hoặc** 10,
mã lỗi `0xc000006a` (sai mật khẩu). Nên **mỗi run phải sinh ≥ 5 lần 4625 (sai mật khẩu) gọn trong một
bucket 5 phút**, và hai run cùng nguồn+đích phải ở **bucket khác nhau** (nếu không `stats ... BY _time`
gộp thành một dòng). Trước mỗi `mark BEGIN`, chờ tới mốc :00/:05/:10 rồi chạy nhanh để không tràn
bucket. Lệnh chạy và dọn theo [RDP-VALIDATION.md](../attacks/bruteforce-rdp-smb/RDP-VALIDATION.md)
— kiểm số lần thử ở đó phải ≥ 5. (SMB đã bỏ — xem ghi chú trên.)

> **Đích = DC-SERVER (192.168.53.10), không phải WIN10.** `holdout_plan.csv` đăng ký BF nhắm DC và
> benign BF holdout cũng ghi 4625 trên DC → cùng host/cùng index để so A/B/B- không bị nhiễu. RDP-VALIDATION.md
> nêu ví dụ nhắm WIN10 (192.168.53.20) vì là tài liệu B1/B2 cũ; cho holdout đổi `TARGET_IP=192.168.53.10`.
> Kiểm trên **DC**: 3389 reachable từ Ubuntu, audit "Logon failure" đang bật (để có 4625). WIN10 **không**
> cần bật RDP cho pha này.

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

---

## Sau buổi chạy

1. Copy log về host (16 run đều ở WIN10/Ubuntu): `attacks\logs\attacks.log` của WIN10 →
   `.local/vm-logs/win10-attacks.log`; `~/run-marks.log` của Ubuntu → `.local/vm-logs/ubuntu-run-marks.log`.
2. Chạy `python -B evaluation/fill_holdout_runs.py .local/vm-logs/*.log` để điền giờ vào `splits.csv`.
   Trước đó gửi tôi dòng `BEGIN ... run_id=h-ps-base-1` để chốt giây chính xác trong deviation (exclude).
3. Báo giờ END cuối cùng để dựng tập alert holdout (`build_alert_set.py --slice-minutes 5`); cửa sổ
   base-1 21:26–21:37Z bị loại khỏi tập.
