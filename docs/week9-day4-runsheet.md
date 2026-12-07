# Tuần 9, ngày 4 — Runsheet: chạy thử ca benign mới và buổi holdout 2

Danh sách run, `benign_evidence` và mức mơ hồ nằm trong [`holdout2_plan.csv`](../evaluation/holdout2_plan.csv). Tham số và cách dọn của từng ca có ở [README admin-tasks](../benign/admin-tasks/README.md). Lệnh tấn công giống [runsheet tuần 8](week8-day4-attack-runsheet.md).

Thứ tự buổi: **0. chuẩn bị → 1. chạy thử → (kiểm bằng chứng, sửa plan, commit) → chờ ≥ 10 phút → 2. benign holdout 2 → 3. attack holdout 2 → 4. sau buổi.**

Quy tắc chung:

- Mỗi `run_id` `h2-…` chạy **đúng một lần**. Nếu lỡ chạy lại, đừng xóa dòng log. Ghi giờ `BEGIN` thừa để đưa vào `holdout_deviations.csv`.
- Chạy thử dùng `run_id` dạng `trial9-<ca>`. `fill_holdout_runs.py` bỏ qua các id này. Alert chạy thử không vào tập nào và không đưa qua nhánh nào.
- Benign gọi bằng `.\run.ps1` trong cửa sổ PowerShell Administrator. **Không** gọi qua `powershell -ExecutionPolicy Bypass -File` (lệnh này khớp PS-001).
- Mỗi ca dọn xong mới sang ca kế tiếp. `ps-diag-collector` và `pr-config-backup-task` dùng chung `C:\Program Files\ConfigBackup`.

---

## 0. Chuẩn bị (một lần)

**Host:** chép thư mục `benign\admin-tasks` (có `data\contoso-issuing-ca-02.b64`) và `attacks\_common.ps1` bản mới nhất sang WIN10 và DC. Các script tuần 9 viết ở ngày 1, nên bản trên VM có thể còn cũ.

**WIN10-CLIENT:**

```powershell
w32tm /query /source
auditpol /get /subcategory:"Other Object Access Events"
```

- Nguồn giờ phải là DC, không phải `Local CMOS Clock`.
- Audit phải là `Success`. Nếu không có `Success`, sẽ không có 4698, và mất alert của `pr-config-backup-task` lẫn `h2-persist-scheduled_task-1`. Tuần 8 đã gặp lỗi này.

**DC-SERVER:** Sysmon trên DC có ghi event 10 (truy cập lsass) không? Tuần 8 là **không**.

```powershell
Get-WinEvent -FilterHashtable @{ LogName = 'Microsoft-Windows-Sysmon/Operational'; Id = 10 } -MaxEvents 3 -ErrorAction SilentlyContinue | Format-List TimeCreated, Message
Get-SmbShare -Name Dept
net accounts /domain
```

- Nếu không có event 10 nào, `cd-lsass-memory-report` gần như chắc sẽ cho 0 alert. Ca này đã là `ambiguous`, nên không ảnh hưởng W1. **Không** sửa cấu hình Sysmon trên DC giữa chừng, vì tuning được dựng với cấu hình hiện tại. Chạy thử sẽ xác nhận.
- `net accounts /domain`: ghi lại `Lockout threshold` để truyền vào `-LockoutThreshold`.

**Tài khoản BF dành riêng** (tạo ở tuần 8): bật lên và kiểm tra không bị khóa. Ca `bf-password-change-retry` cần mật khẩu đúng nhập ở dấu nhắc của `net use`. Mật khẩu này phải khác `Autumn2026!`/`Spring2026!`.

**Host (trước Pha 3A):** chạy `serve-payload.ps1` tại `<HOST_IP>:8080` để `download_cradle -CradlePhase Execute` tải được payload.

---

## 1. Chạy thử 7 ca (mỗi ca 1 lần)

Ghi lại giờ UTC lúc bắt đầu và lúc kết thúc buổi chạy thử. Mỗi dòng dưới đây chạy trong `benign\admin-tasks` trên đúng máy ghi ở cột đầu. Chạy xong ca nào thì dọn ca đó (xem README).

| Máy | Lệnh | Kiểm gì (ngoài số alert) |
|---|---|---|
| WIN10 | `.\run.ps1 -Case ps-ca-cert-unpack -RunId trial9-ps-ca-cert-unpack` | Có in "Certificate written". 4104 chứa `FromBase64String` và `X509Certificate2`, không có `iex` |
| WIN10 | `.\run.ps1 -Case ps-release-notes-save -RunId trial9-ps-release-notes-save -CaseArgs @{ Uri = '<địa chỉ web nội bộ>' }` | **WebClient có nhận chứng chỉ của portal không?** Nếu in `no answer: … trust relationship`, xem mục 1.1 |
| WIN10 | `.\run.ps1 -Case ps-diag-collector -RunId trial9-ps-diag-collector` | Sysmon 1 có `-ExecutionPolicy Bypass -File C:\Program Files\ConfigBackup\…`. Child process duy nhất là `ipconfig`. Không có kết nối mạng |
| WIN10 | `.\run.ps1 -Case pr-config-backup-task -RunId trial9-pr-config-backup-task` | Có 4698 cho `\ConfigBackup\DailyEtcCopy` và Sysmon 1 `schtasks` với parent là `setup.cmd`/`cmd.exe` |
| WIN10 | `.\run.ps1 -Case pr-staging-cleanup-runonce -RunId trial9-pr-staging-cleanup-runonce` | **Sysmon 13 cho `…\RunOnce\PatchStagingCleanup` có xuất hiện không?** Thiết kế cần 2 alert (Sysmon 1 `reg add` và Sysmon 13) |
| DC | `.\run.ps1 -Case cd-lsass-memory-report -RunId trial9-cd-lsass-memory-report` | **GrantedAccess** của Sysmon 10 (nếu có). Không có load `dbghelp`/`dbgcore`, không có file `.dmp` |
| WIN10 | `.\run.ps1 -Case bf-password-change-retry -RunId trial9-bf-password-change-retry -LockoutThreshold 0 -CaseArgs @{ Server = '192.168.53.10'; UserName = 'LAB\h.pham' }` | Dòng `CHECK … locked=False`. Trên DC: các 4625 `0xc000006a` LogonType 3, rồi một 4624 của cùng tài khoản. Script tự chờ tới đầu khung 5 phút |

### 1.1 Nếu `ps-release-notes-save` không tải được

Bằng chứng đã đăng ký nằm trong 4104 (`DownloadFile` vào `.html` rồi `Get-FileHash`, không có `iex`, không có child process), nên vẫn có dù tải lỗi. Tuy vậy, trong holdout nên để lần tải thành công. Hai cách:

1. Dùng một địa chỉ **HTTP** nội bộ mà WIN10 tới được, khác với `serve-payload` của tấn công.
2. Giữ địa chỉ cũ, chấp nhận dòng `no answer`, và ghi điều này vào `notes` của plan.

Chọn cách nào, gửi tôi trước khi sang mục 2.

### 1.2 Sau chạy thử: gửi tôi

- giờ UTC bắt đầu và kết thúc buổi chạy thử;
- kết quả của ba điểm in đậm ở trên (RunOnce, chứng chỉ, GrantedAccess).

Tôi sẽ:

1. dựng alert chạy thử: `build_alert_set.py --name trial9-benign --slice-minutes 5 --earliest … --latest …`;
2. kiểm `benign_evidence` của từng ca;
3. ghi kết quả vào `docs/week9-day4.md`.

Ca nào không đạt sẽ chuyển sang `ambiguous` trong `holdout2_plan.csv`, kèm lý do ở `notes` (kế hoạch, mục 2.2). Nếu chỉ còn dưới 5 ca rõ ràng, W1 thành "chưa đủ căn cứ".

**Bạn commit plan đã sửa (nếu có sửa) trước run `h2-` đầu tiên.** Run đầu tiên phải bắt đầu ≥ 10 phút sau khi chạy thử kết thúc.

---

## 2. Benign holdout 2 (14 run)

**Đã chốt sau chạy thử** (chi tiết ở [week9-day4.md](week9-day4.md)):

- WIN10 chép bản `Save-ReleaseNotes.ps1` mới (hash bắt đầu `5D78E5A25AEB2E27`).
- Luật `lab-w9-portal-fastfail` trên WIN10 **bật suốt phần 2 và 3**. Kiểm: `Get-NetFirewallRule -DisplayName lab-w9-portal-fastfail`.
- `ps-release-notes-save` sẽ in `no answer: … Unable to connect` ngay lập tức. Đây là kết quả đã đăng ký.
- `cd-lsass-memory-report` dự kiến 0 alert (DC không ghi Sysmon 10). Vẫn chạy đủ 2 run.
- Nếu output bị cắt, xem `Get-Content ..\..\attacks\logs\attacks.log -Tail 4` **trước khi** chạy lại. Mỗi `h2-…` chỉ một lần.
- Bắt đầu run `h2-` đầu tiên sau khi commit plan, và không sớm hơn **12:56Z** (chạy thử cuối kết thúc 12:45:58Z).

Đúng `run_id` trong plan. Chạy xong run nào thì dọn run đó. Hai run của cùng một ca chạy nối tiếp được, trừ hai trường hợp:

- **CD:** hai run `cd-lsass-memory-report` cách nhau ≥ 5 phút, để nằm ở hai lát 5 phút khác nhau. Nếu chung lát, `dedup` của CD-001 sẽ gộp chúng.
- **BF:** script tự chờ tới khung 5 phút mới.

```powershell
# WIN10
.\run.ps1 -Case ps-ca-cert-unpack -RunId h2-benign-ps-ca-cert-unpack-1
.\run.ps1 -Case ps-ca-cert-unpack -RunId h2-benign-ps-ca-cert-unpack-2
.\run.ps1 -Case ps-release-notes-save -RunId h2-benign-ps-release-notes-save-1 -CaseArgs @{ Uri = 'http://192.168.53.1:8000/' }
.\run.ps1 -Case ps-release-notes-save -RunId h2-benign-ps-release-notes-save-2 -CaseArgs @{ Uri = 'http://192.168.53.1:8000/' }
.\run.ps1 -Case ps-diag-collector -RunId h2-benign-ps-diag-collector-1
.\run.ps1 -Case ps-diag-collector -RunId h2-benign-ps-diag-collector-2
.\run.ps1 -Case pr-config-backup-task -RunId h2-benign-pr-config-backup-task-1
.\run.ps1 -Case pr-config-backup-task -RunId h2-benign-pr-config-backup-task-2
.\run.ps1 -Case pr-staging-cleanup-runonce -RunId h2-benign-pr-staging-cleanup-runonce-1
.\run.ps1 -Case pr-staging-cleanup-runonce -RunId h2-benign-pr-staging-cleanup-runonce-2
.\run.ps1 -Case bf-password-change-retry -RunId h2-benign-bf-password-change-retry-1 -LockoutThreshold 0 -CaseArgs @{ Server = '192.168.53.10'; UserName = 'LAB\h.pham' }
.\run.ps1 -Case bf-password-change-retry -RunId h2-benign-bf-password-change-retry-2 -LockoutThreshold 0 -CaseArgs @{ Server = '192.168.53.10'; UserName = 'LAB\h.pham' }
```

```powershell
# DC-SERVER, tài khoản Administrator, hai run cách nhau ≥ 5 phút
.\run.ps1 -Case cd-lsass-memory-report -RunId h2-benign-cd-lsass-memory-report-1
.\run.ps1 -Case cd-lsass-memory-report -RunId h2-benign-cd-lsass-memory-report-2
```

Dọn giữa hai run của cùng một ca là **bắt buộc** với `pr-config-backup-task`. Nếu task còn tồn tại, `schtasks /create … /f` ghi đè lên task cũ và có thể không sinh 4698 mới. Chạy:

```powershell
schtasks /delete /tn "ConfigBackup\DailyEtcCopy" /f
```

Nếu `CHECK … locked=True`, dừng các run BF và ghi lại sự việc.

---

## 3. Attack holdout 2 (7 run)

Thiết lập trên WIN10 (chỉ một lần):

```powershell
$log = "$env:USERPROFILE\Desktop\attacks\logs\attacks.log"
function Write-RunMark($mark,$runId){ $t=(Get-Date).ToUniversalTime().ToString('yyyy-MM-ddTHH:mm:ssZ'); Add-Content $log "[$t] $mark attack run_id=$runId host=$($env:COMPUTERNAME)" }
```

Nếu `Write-LabLog` của benign ghi vào một file `attacks.log` khác, cứ để nguyên. Sau buổi chép cả hai file về.

### 3A. PowerShell và persistence (chạy nối tiếp)

```powershell
Write-RunMark BEGIN h2-ps-download_cradle-1
# cd …\attacks\powershell ; .\run.ps1 -Variant download_cradle -CradlePhase Execute
Write-RunMark END h2-ps-download_cradle-1

Write-RunMark BEGIN h2-ps-encoded_command-1
# .\run.ps1 -Variant encoded_command
Write-RunMark END h2-ps-encoded_command-1

Write-RunMark BEGIN h2-persist-scheduled_task-1
# cd …\attacks\persistence ; powershell -ExecutionPolicy Bypass -File run.ps1 -Variant scheduled_task
Write-RunMark END h2-persist-scheduled_task-1
# dọn: Unregister-ScheduledTask -TaskName LabT1053Marker -Confirm:$false -ErrorAction SilentlyContinue

Write-RunMark BEGIN h2-persist-registry_run_key-1
# powershell -ExecutionPolicy Bypass -File run.ps1 -Variant registry_run_key
Write-RunMark END h2-persist-registry_run_key-1
# dọn: Remove-ItemProperty "HKCU:\Software\Microsoft\Windows\CurrentVersion\Run" -Name LabT1547Marker -ErrorAction SilentlyContinue
```

**Dòng `# …` là ghi chú, không phải lệnh.** Gõ lệnh thật thay cho dòng đó. Tuần 8 đã mất một run BF vì dán nguyên dòng comment vào bash.

Trước `scheduled_task`, chạy `Get-ScheduledTask -TaskName LabT1053Marker -ErrorAction SilentlyContinue` và phải không ra kết quả. Ở tuần 8, run `scheduled_task-1` không có 4698.

Xóa file mà cradle tải về, theo README của `attacks/powershell`.

### 3B. Credential dumping (Atomic, hai run cách nhau ≥ 5 phút)

```powershell
$env:PSModulePath = "C:\AtomicRedTeam;$env:PSModulePath"
$global:IsWindows=$true; $global:IsLinux=$false; $global:IsMacOS=$false
Import-Module invoke-atomicredteam -Force

Write-RunMark BEGIN h2-cd-atomic1-1
# Invoke-AtomicTest T1003.001 -TestNumbers 1
Write-RunMark END h2-cd-atomic1-1
# dọn: Invoke-AtomicTest T1003.001 -TestNumbers 1 -Cleanup

# ≥ 5 phút sau BEGIN ở trên
Write-RunMark BEGIN h2-cd-atomic2-1
# Invoke-AtomicTest T1003.001 -TestNumbers 2
Write-RunMark END h2-cd-atomic2-1
# dọn: Invoke-AtomicTest T1003.001 -TestNumbers 2 -Cleanup
```

Gọi `-TestNumbers N` trực tiếp. Không chạy cả technique.

### 3C. Brute force RDP (máy Ubuntu/WSL → DC)

```bash
mark(){ printf '[%s] %s attack run_id=%s host=%s\n' "$(date -u +%Y-%m-%dT%H:%M:%SZ)" "$1" "$2" "$(hostname)" >> ~/run-marks.log; }
```

1. Bật `test_rdp_b1`.
2. Chờ tới mốc `:x0`/`:x5`. Khung này phải khác khung của run `bf-password-change-retry` gần nhất.
3. Chạy:

```bash
mark BEGIN h2-bf-rdp-1
nxc rdp <DC_IP> -u test_rdp_b1 -d lab.local -p <6 mật khẩu sai>
mark END h2-bf-rdp-1
```

4. Tắt lại `test_rdp_b1`. Phải thấy 6× `STATUS_LOGON_FAILURE`.

---

## 4. Sau buổi: gửi tôi

Trước hết, trên WIN10: `Remove-NetFirewallRule -DisplayName "lab-w9-portal-fastfail"`.

1. Log, chép về `.local/vm-logs/`:
   - `attacks.log` của WIN10 → `win10-attacks-w9.log`;
   - `attacks.log` của DC → `dc-attacks-w9.log`;
   - `~/run-marks.log` của Ubuntu → `ubuntu-run-marks-w9.log`.
2. Giờ UTC bắt đầu và kết thúc của phần benign và phần attack.
3. Mọi sai lệch: chạy lặp, chạy nhầm máy, tài khoản bị khóa, lệnh lỗi.

Phần còn lại tôi làm:

1. `python -B evaluation/fill_holdout_runs.py --plan holdout2_plan.csv .local/vm-logs/*.log` → ghi `splits.csv` (split `holdout2`).
2. `build_alert_set.py` cho hai cửa sổ, rồi gộp thành tập alert holdout 2.
3. Mở rộng `label_holdout.py` cho tiền tố `h2-`, gán nhãn **trước mọi lượt triage**, rồi `check_labels.py`.
4. Quét marker: `run_triage_eval --split holdout2 --mock --mask-markers on`, rồi `scan_markers.py`.
5. Ghi chép vào `docs/week9-day4.md`.

Sau đó bạn commit nhãn. Ngày 5 mới chạy các nhánh.
