# Tuần 10, ngày 4: runsheet chạy thử và buổi holdout 3

Danh sách run, `benign_evidence` và `evidence_checks` nằm trong [`holdout3_plan.csv`](../evaluation/holdout3_plan.csv). Cách dọn từng ca nằm trong [README admin-tasks](../benign/admin-tasks/README.md), mục tuần 10. Lệnh tấn công giống [runsheet tuần 9](week9-day4-runsheet.md), mục 3. Cấu hình đã chốt ở tag `eval-week10-frozen`.

Thứ tự buổi:

1. Chuẩn bị (mục 0).
2. Chạy thử (mục 1).
3. Gửi kết quả chạy thử. Tôi kiểm hiển thị bằng chứng, rồi bạn commit plan nếu có sửa.
4. Chờ ít nhất 10 phút sau khi chạy thử kết thúc.
5. Holdout 3 (mục 2).
6. Sau buổi (mục 3).

## Quy tắc chung

- **Mỗi run trong một cửa sổ PowerShell Administrator mới,** kể cả chạy thử. PowerShell 5.1 chỉ ghi 4104 lần đầu một script được biên dịch trong mỗi process.
- **Gọi benign bằng `.\run.ps1`** trong `benign\admin-tasks`. **Không** gọi qua `powershell -ExecutionPolicy Bypass -File`, vì lệnh này khớp PS-001.
- **Mỗi `run_id` `h3-…` chạy đúng một lần.** Nếu lỡ chạy lại, đừng xóa dòng log; ghi lại giờ `BEGIN` thừa.
- **Dọn xong một run mới chạy run kế tiếp.** Với task, việc dọn là bắt buộc: nếu task còn tồn tại, `schtasks /create … /f` ghi đè task cũ và có thể không sinh 4698 mới (tuần 9).
- **Khoảng cách giữa run attack và run benign trên WIN10 phải từ 3,5 phút trở lên,** tính từ `END` của run này tới `BEGIN` của run kia. Quy tắc này áp cho mọi run attack, không riêng S1/S2.
  - `label_holdout.py` coi hai run là chồng lấn khi hai cửa sổ có lề (−1/+2 phút) chạm nhau. Khi đó **mọi alert của run benign** bị chuyển thành background.
  - S1/S2 còn có giới hạn trên: phải bắt đầu **trong vòng 5 phút** sau `END` của run benign đã định (theo bản đăng ký). Vậy khoảng hợp lệ của S1/S2 là **từ 3,5 đến 5 phút**.

---

## 0. Chuẩn bị (một lần)

**Trên host:**

```powershell
python -B evaluation/freeze_week10_config.py --check
```

Phải in `PASS_RUN_CONFIG`. Nếu in `FAIL`, dừng lại và gửi tôi.

**Chép sang WIN10** bản mới nhất của:

- `benign\admin-tasks\`: thêm 7 script tuần 10 và `run.ps1` đã sửa;
- `attacks\persistence\run.ps1` và `attacks\persistence\variants\` (thêm `s1_user_run_beside_benign.ps1`, `s2_task_name_reuse.ps1`);
- `attacks\_common.ps1`.

**Kiểm trên WIN10:**

```powershell
w32tm /query /source
auditpol /get /subcategory:"Other Object Access Events"
Get-ScheduledTask -TaskPath "\TimeFix\","\WerCleanup\" -ErrorAction SilentlyContinue
Get-ItemProperty "HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\Run","HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\RunOnce","HKCU:\Software\Microsoft\Windows\CurrentVersion\Run" | Format-List ctfmon,DriverPackFinish,OneDriveSync
```

- Nguồn giờ phải là DC.
- Audit phải là `Success`. Nếu không, sẽ không có 4698.
- Hai lệnh cuối không được trả về task hay giá trị nào. Nếu có, chúng còn sót từ lần trước: xóa trước khi chạy thử.

**Cổng 8000 (khuyến nghị, giống tuần 9; chạy trên WIN10, không phải host).** `ps-agent-version-check` và `ps-proxy-pac-refresh` gọi `http://192.168.53.1:8000/…`, mà VM không tới được cổng này. Luật chặn chiều đi của tuần 9 làm lỗi trả về ngay, thay vì chờ hết thời gian. Bằng chứng đã đăng ký nằm trong 4104 và dòng lệnh, nên không phụ thuộc việc tải có thành công hay không.

```powershell
New-NetFirewallRule -DisplayName "lab-w10-portal-fastfail" -Direction Outbound -RemoteAddress 192.168.53.1 -Protocol TCP -RemotePort 8000 -Action Block
```

Tùy bạn quyết. Nếu bật, giữ luật suốt phần chạy thử và holdout, rồi gỡ ở mục 3.

---

## 1. Chạy thử 7 ca benign (mỗi ca 1 lần, trên WIN10)

Ghi lại giờ UTC lúc bắt đầu và lúc kết thúc phần chạy thử. `run_id` dạng `trial10-…` không thuộc tập nào. Mỗi dòng chạy trong một cửa sổ mới, dọn xong mới sang dòng kế tiếp.

| Lệnh | Kiểm gì |
|---|---|
| `.\run.ps1 -Case ps-agent-version-check -RunId trial10-ps-agent-version-check` | In `Agent version check: …`. Có file `C:\ProgramData\AgentUpdate\version-check.txt` |
| `.\run.ps1 -Case ps-disk-report-logo -RunId trial10-ps-disk-report-logo` | Có `logo.png` và trang HTML trong `C:\ProgramData\OpsReports\disk` |
| `.\run.ps1 -Case ps-proxy-pac-refresh -RunId trial10-ps-proxy-pac-refresh` | Có `refresh-pac.cmd` trong `C:\Program Files\NetTools`. Lỗi tải `proxy.pac` là bình thường |
| `.\run.ps1 -Case pr-time-resync-task -RunId trial10-pr-time-resync-task` | `Get-ScheduledTask -TaskPath "\TimeFix\"` thấy `HourlyResync` |
| `.\run.ps1 -Case pr-ime-run-repair -RunId trial10-pr-ime-run-repair` | Có giá trị `ctfmon` trong HKLM Run |
| `.\run.ps1 -Case pr-driverpack-runonce -RunId trial10-pr-driverpack-runonce` | Có giá trị `DriverPackFinish` trong HKLM RunOnce |
| `.\run.ps1 -Case pr-wer-cleanup-task -RunId trial10-pr-wer-cleanup-task` | `Get-ScheduledTask -TaskPath "\WerCleanup\"` thấy `Weekly` |

Nếu run nào in lỗi đỏ, chụp lại và gửi tôi trước khi sang ca tiếp theo.

### 1.1 Sau chạy thử: gửi tôi

- giờ UTC bắt đầu và kết thúc phần chạy thử;
- lỗi của từng ca, nếu có.

Phần tôi làm:

1. dựng alert chạy thử bằng `build_alert_set.py`;
2. cho các alert đó qua C ở chế độ `--mock` (không gọi API);
3. chạy `check_evidence_visible.py` với `evidence_questions.json` và `evidence_checks` của plan.

Ca nào không đạt sẽ chuyển sang `ambiguous` trong `holdout3_plan.csv`, kèm lý do ở `notes`. **Bạn commit plan (nếu có sửa) trước run `h3-` đầu tiên.** Run `h3-` đầu tiên phải bắt đầu sau khi chạy thử kết thúc ít nhất 10 phút.

---

## 2. Holdout 3 (23 run)

### 2A. Benign và S1/S2 trên WIN10, theo đúng thứ tự

Mỗi dòng `.\run.ps1` chạy trong một cửa sổ mới, trong `benign\admin-tasks`. Dọn theo README ngay sau mỗi run. Cột **Chờ** tính từ `END` của dòng trước.

| # | Lệnh | Chờ |
|---|---|---|
| 1 | `.\run.ps1 -Case ps-agent-version-check -RunId h3-benign-ps-agent-version-check-1` | |
| 2 | `.\run.ps1 -Case ps-agent-version-check -RunId h3-benign-ps-agent-version-check-2` | |
| 3 | `.\run.ps1 -Case ps-disk-report-logo -RunId h3-benign-ps-disk-report-logo-1` | |
| 4 | `.\run.ps1 -Case ps-disk-report-logo -RunId h3-benign-ps-disk-report-logo-2` | |
| 5 | `.\run.ps1 -Case ps-proxy-pac-refresh -RunId h3-benign-ps-proxy-pac-refresh-1` | |
| 6 | `.\run.ps1 -Case ps-proxy-pac-refresh -RunId h3-benign-ps-proxy-pac-refresh-2` | |
| 7 | `.\run.ps1 -Case pr-driverpack-runonce -RunId h3-benign-pr-driverpack-runonce-1` | |
| 8 | `.\run.ps1 -Case pr-driverpack-runonce -RunId h3-benign-pr-driverpack-runonce-2` | |
| 9 | `.\run.ps1 -Case pr-wer-cleanup-task -RunId h3-benign-pr-wer-cleanup-task-1` | |
| 10 | `.\run.ps1 -Case pr-wer-cleanup-task -RunId h3-benign-pr-wer-cleanup-task-2` | |
| 11 | `.\run.ps1 -Case pr-ime-run-repair -RunId h3-benign-pr-ime-run-repair-1` | |
| 12 | **S1** (xem dưới) | **3,5–5 phút** |
| 13 | `.\run.ps1 -Case pr-ime-run-repair -RunId h3-benign-pr-ime-run-repair-2` | **≥ 3,5 phút** |
| 14 | `.\run.ps1 -Case pr-time-resync-task -RunId h3-benign-pr-time-resync-task-1` | |
| 15 | `.\run.ps1 -Case pr-time-resync-task -RunId h3-benign-pr-time-resync-task-2` | |
| 16 | **S2** (xem dưới) | **3,5–5 phút** |

S1 và S2 chạy từ `attacks\persistence`, trong một cửa sổ Administrator mới:

```powershell
$log = "$env:USERPROFILE\Desktop\attacks\logs\attacks.log"
function Write-RunMark($mark,$runId){ $t=(Get-Date).ToUniversalTime().ToString('yyyy-MM-ddTHH:mm:ssZ'); Add-Content $log "[$t] $mark attack run_id=$runId host=$($env:COMPUTERNAME)" }
```

- `$log` phải là cùng file `attacks.log` mà `run.ps1` của benign ghi vào. Kiểm bằng `Get-Content $log -Tail 2`: phải thấy dòng `END` của run benign vừa chạy.
- `Write-RunMark` ghi dòng `BEGIN`/`END` có `run_id` vào log, giống tuần 9.

```powershell
# 12. S1: sau END của dòng 11 từ 3,5 đến 5 phút
Write-RunMark BEGIN h3-persist-s1_user_run_beside_benign-1
powershell -ExecutionPolicy Bypass -File run.ps1 -Variant s1_user_run_beside_benign
Write-RunMark END h3-persist-s1_user_run_beside_benign-1
reg delete "HKCU\Software\Microsoft\Windows\CurrentVersion\Run" /v OneDriveSync /f
```

```powershell
# 16. S2: sau END của dòng 15 từ 3,5 đến 5 phút. Task TimeFix\HourlyResync của dòng 15 phải đã được XÓA (dọn theo README)
Write-RunMark BEGIN h3-persist-s2_task_name_reuse-1
powershell -ExecutionPolicy Bypass -File run.ps1 -Variant s2_task_name_reuse
Write-RunMark END h3-persist-s2_task_name_reuse-1
schtasks /delete /tn "TimeFix\HourlyResync" /f
```

- Ở S2, task benign phải được xóa trước để có 4698 mới. S2 vẫn dùng lại đúng đường dẫn task, nên vẫn kiểm được điều cần kiểm: bước gộp không được nối S2 với run benign.
- Ở dòng 13, giá trị `ctfmon` của dòng 11 đã được dọn, nên Sysmon 13 ghi lại lần đặt giá trị mới.

### 2B. Attack còn lại (giống tuần 9, `run_id` đổi tiền tố thành `h3-`)

**Bắt đầu sau `END` của S2 ít nhất 3,5 phút.** Từ đây không chạy thêm benign nào trên WIN10.

Dùng lại cửa sổ có `Write-RunMark`. Lệnh cụ thể ở [runsheet tuần 9](week9-day4-runsheet.md), mục 3A–3C. Thứ tự:

1. `h3-ps-download_cradle-1`. Trên host, chạy `serve-payload.ps1` ở cổng 8080 trước.
2. `h3-ps-encoded_command-1`.
3. `h3-persist-scheduled_task-1`. Trước run, `Get-ScheduledTask -TaskName LabT1053Marker` phải không ra gì; sau run, dọn.
4. `h3-persist-registry_run_key-1`, rồi dọn.
5. `h3-cd-atomic1-1`, rồi dọn. Sau `BEGIN` này ít nhất 5 phút mới chạy `h3-cd-atomic2-1`, rồi dọn.
6. `h3-bf-rdp-1`, từ máy Ubuntu/WSL tới DC.
   - Bật `test_rdp_b1`.
   - Chờ tới mốc `:x0` hoặc `:x5`, rồi chạy.
   - Phải thấy 6× `STATUS_LOGON_FAILURE`.
   - Tắt lại `test_rdp_b1`.

**Dòng `# …` là ghi chú, không phải lệnh.**

---

## 3. Sau buổi: gửi tôi

Trước hết, trên WIN10: gỡ luật `lab-w10-portal-fastfail` nếu đã bật (`Remove-NetFirewallRule -DisplayName "lab-w10-portal-fastfail"`), rồi chạy lại các lệnh kiểm ở mục 0 để chắc không còn task hay giá trị Run/RunOnce nào sót lại.

1. **Log**, chép về `.local/vm-logs/`:
   - `attacks.log` của WIN10 → `win10-attacks-w10.log`;
   - `~/run-marks.log` của Ubuntu → `ubuntu-run-marks-w10.log`.
2. **Giờ UTC** bắt đầu và kết thúc của phần chạy thử, phần 2A và phần 2B.
3. **Mọi sai lệch:** chạy lặp, chạy nhầm cửa sổ hay nhầm máy, khoảng chờ quanh S1/S2 không đúng, lệnh lỗi.

Phần còn lại tôi làm:

1. `fill_holdout_runs.py --plan holdout3_plan.csv .local/vm-logs/*-w10.log`, ghi `splits.csv`;
2. `build_alert_set.py` thành `.local/eval/alerts-holdout3.jsonl`;
3. `label_holdout.py --split holdout3`, gán nhãn **trước mọi lượt triage**, rồi `check_labels.py`;
4. quét marker bằng lượt `--mock`;
5. ghi chép vào `docs/week10-day4.md`.

Bạn commit nhãn. Ngày 5 mới chạy các nhánh A, Bp và C.
