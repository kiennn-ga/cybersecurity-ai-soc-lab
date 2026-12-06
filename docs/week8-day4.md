# Tuần 8, ngày 4: chạy thử ca benign dễ nhầm và buổi holdout

## 1. Chạy thử ca benign dễ nhầm (2026-12-05, 17:20–18:25Z)

Mục đích: biết trước mỗi ca ở [protocol](week8-eval-protocol.md) mục 5.8 sinh bao nhiêu alert. **Không chạy A, B hay B- trên các alert này.** Chúng không vào `splits.csv` hay tập nào. Holdout phải bắt đầu sau `18:35Z`.

**Chuẩn bị:**

- WIN10-CLIENT trước đó lấy giờ từ CMOS, lệch DC khoảng −0,8 giây. Đã chuyển sang lấy giờ từ DC (`w32tm /config /syncfromflags:domhier`). Độ lệch nhỏ hơn nhiều so với biên −1/+2 phút, nên không ảnh hưởng nhãn tuning.
- Tài khoản BF dành riêng là một tài khoản domain thường, tạo mới hôm nay. `Lockout threshold: Never`.

**Dựng alert:**

```
build_alert_set.py --name trial-benign --slice-minutes 5 --earliest 2026-12-05T17:20:00Z --latest 2026-12-05T18:25:00Z
```

| Ca | Máy | Alert theo thiết kế | Ghi chú |
|---|---|---|---|
| `ps-encoded-inventory` | WIN10 | 1 (PS-001, Sysmon 1) | đúng |
| `ps-portal-status` | WIN10 | 1 (PS-001, Sysmon 1) | đúng; Splunk Web không trả lời (timeout), không ảnh hưởng alert |
| `ps-agent-config` | WIN10 | 1 (PS-001, 4104) | đúng |
| `pr-inventory-task` | WIN10 | 1 (Sysmon 1) | **thiếu 4698**: WIN10 không gửi event 4698 nào trong cả buổi |
| `pr-securityhealth-run` | WIN10 | 2 (Sysmon 1, Sysmon 13) | đúng |
| `cd-lsa-modules` | WIN10 | 2 (Sysmon 10, quyền `0x1410` và `0x1fffff`) | thiết kế ghi 1, nay sửa thành 2 |
| `cd-system-hive-backup` | WIN10 | 1 (Sysmon 1) | đúng |
| `cd-lsa-modules` | DC | **0** | Sysmon trên DC không ghi event 10 nào; run 2 chuyển sang WIN10 |
| `cd-system-hive-backup` | DC | 1 (Sysmon 1) | đúng |
| `bf-saved-credential` | WIN10 → DC | 1 (6 lần sai) | đúng; `_time` = đầu khung, sớm hơn `BEGIN` |
| `bf-typos-then-success` | WIN10 → DC | 1 (5 lần sai, rồi 4624) | lần chạy đầu: 4624 có, nhưng `SYSVOL` từ chối kết nối (UNC hardening với NTLM); đổi share sang `Dept` |
| `bf-typos-then-success` (lần 2) | WIN10 → DC | 1 (5 lần sai, rồi 4624) | đúng, không lỗi |

**Alert ngoài thiết kế (6; cộng 13 alert theo thiết kế là 19):**

- 1 alert `wmiprvse.exe` → lsass (`0x1410`), cùng giây với `tasklist.exe`. `tasklist /m` lấy dữ liệu qua WMI.
- 3 alert `MsMpEng.exe` → lsass (Defender).
- 2 alert PS-001 từ 4104 lúc `17:36:08–09`, là mã nội bộ của một module PowerShell (chuỗi `Invoke-Expression` trong phần kiểm tra lệnh gọi). Hai alert này nằm ngoài cửa sổ mọi run.

**Thay đổi trước holdout:**

- `run.ps1`:
  - ca BF luôn chờ tới đầu khung 5 phút kế tiếp;
  - bỏ cặp (`cd-lsa-modules`, DC-SERVER).
- Hai script BF dùng share `Dept`.
- Bảng run CD: run 2 của `cd-lsa-modules` chuyển sang WIN10.
- Protocol §5.8:
  - số alert kỳ vọng thành khoảng 24;
  - alert BF khớp run theo `first_seen`/`last_seen`.
- **Audit 4698 trên WIN10 (đã sửa):**
  - WIN10 để `Other Object Access Events` ở `No Auditing`. Bật bằng `auditpol` bị `gpupdate` đặt lại, vì bộ audit áp từ chính sách (Default Domain Policy + Local Group Policy) không khai báo mục này.
  - Đã thêm `Audit Other Object Access Events: Success` vào Local Group Policy của WIN10, cùng chỗ với các audit khác của lab.
  - Kiểm tra: task `OpsAuditCheck` tạo rồi xóa lúc `18:51:41Z`. Splunk có 4698 và 4699 của task này, cùng 4719 (đổi chính sách audit) lúc `18:50:31Z`.
  - Như vậy lab trở về điều kiện lúc dựng tuning, khi có 20 event 4698.
- **Mốc holdout:** `--earliest` từ `2026-12-05T19:05:00Z` trở đi, sau lần kiểm tra cuối ít nhất 10 phút.
- **Alert `wmiprvse.exe` (quyết định 2026-12-06):** gán `benign` khi nằm trong `[BEGIN, END]` của run `cd-lsa-modules`; ngoài khoảng đó là `unknown`. `cd-lsa-modules` kỳ vọng 3 alert mỗi run.

## 2. Buổi holdout — benign (2026-12-05, 19:23–20:47Z)

19 run benign đã chạy (plan đăng ký trước ở `holdout_plan.csv`). `fill_holdout_runs.py` ghi vào `splits.csv`.

Sai lệch (`holdout_deviations.csv`):
- `h-benign-bf-typos-then-success-1` lần 2 (20:11:13Z): `exclude` — chạy lại dưới cùng run_id do thao tác; alert của nó bị loại khỏi tập holdout.
- `h-benign-bf-typos-then-success-1` lần 1 (19:45:05Z): `report_as_ambiguous` — mật khẩu đúng bị từ chối nên không có 4624 sau các lần gõ sai; thay bằng run `-3`.
- `h-benign-pr-inventory-task-2` (20:21:18Z): `host_changed` — chạy nhầm trên DC-SERVER thay vì WIN10; giữ trong holdout, nhãn theo host ở dòng BEGIN.

## 3. Buổi holdout — attack (2026-12-06, 16:52–17:51Z)

16 run attack (plan đăng ký trước; SMB đã bỏ → BF chỉ còn RDP). Chi tiết cách chạy ở
[runsheet](week8-day4-attack-runsheet.md).

**Quyết định hạ tầng trong buổi:**
- Máy tấn công BF là **Ubuntu/WSL** (`LAPTOP-231K3QCJ`), không phải Kali: runner là NetExec (`nxc rdp`), Python thuần.
- Đích BF = **DC-SERVER (192.168.53.10)**, không phải WIN10 — khớp đăng ký plan và nơi benign BF đã ghi 4625 (cùng host/index, không gây nhiễu so sánh). DC RDP/firewall/audit vốn baseline-on nên không phải dựng/hoàn nguyên; chỉ bật/tắt account.
- Thêm variant `base` (control T1059.001 benign: `powershell -Command` trần) vào `run.ps1`.

**Pha A — PowerShell + persistence (16:52–17:01Z), per-event, chạy nối tiếp:**
base-3, base-2, download_cradle-1/2 (cần `serve-payload.ps1` trên host 192.168.53.1:8080),
encoded_command-1, obfuscated-1, scheduled_task-1/2 (dọn `Unregister` giữa cặp — bắt buộc để #8 sinh 4698),
registry_run_key-1/2. PS-001/PERSIST-REVIEW bắn theo từng event nên không cần giãn.

**Pha B — credential dumping Atomic T1003.001 (17:06–17:33Z), 4 lát 5 phút riêng:**
atomic1-1 (ProcDump) 17:06, atomic2-1 (comsvcs) 17:17, atomic1-2 (ProcDump) 17:24, atomic2-2 (comsvcs) 17:33.
Mỗi cặp cùng variant ở hai lát khác nhau để `CD-001` dedup không gộp (`build_alert_set --slice-minutes 5` chạy mỗi lát một search).
ProcDump trả exit `-2` nhưng dump hoàn tất (bình thường); comsvcs exit 0. Prereq cần `powershell-yaml` cho module Atomic.

**Pha C — brute force RDP (17:46 + 17:51Z), hai bucket 5 phút khác nhau:**
`nxc rdp 192.168.53.10 -u test_rdp_b1 -d lab.local -p <6 mật khẩu sai>` → 6× `STATUS_LOGON_FAILURE` mỗi run
(= 6× 4625 `0xc000006a`). `test_rdp_b1` lockout `Never`, không PSO; bật account trước, tắt sau. NLA ghi logon_type 3 (BF-001 nhận 3 hoặc 10).

**Sai lệch (`holdout_deviations.csv`):**
- `h-bf-rdp-1` lần 1 (17:41:01Z): `exclude` — dòng placeholder `#` bị dán vào bash thành comment nên không có nxc chạy; cửa sổ rỗng, không sinh event. Đã chạy lại `h-bf-rdp-1` thật lúc 17:46:15Z.
- `h-ps-base-1` (21:26Z, 2026-12-05): `void` (trước là `exclude`) — base-1 chạy nhầm qua Atomic (full technique), **không** được kẹp `Write-RunMark` nên không có mốc trong bất kỳ log nào; không có gì cho fill loại (action đổi `exclude→void` để fill không crash). Thay bằng `h-ps-base-3`. Cửa sổ sự kiện của nó (Dec 5 21:26–21:37Z) được loại khỏi tập holdout bằng **khoảng thời gian build** (build attack chỉ quét Dec 6).

`fill_holdout_runs.py` (4 log: `win10-attacks.log` + `dc-attacks.log` benign, `win10_attacks_07-12.log` attack, `ubuntu-run-marks.log`) → **35 holdout run** vào `splits.csv`, 0 run thiếu log.

## 4. Dựng tập alert holdout (`.local/eval/alerts-holdout.jsonl`)

`run_triage_eval --split holdout` đọc một file. Dựng hai cửa sổ rồi gộp (cả hai không chạm base-1):

```
build_alert_set.py --name holdout-attack --slice-minutes 5 --earliest 2026-12-06T16:50:00Z --latest 2026-12-06T17:55:00Z   # 43 alert
build_alert_set.py --name holdout-benign --slice-minutes 5 --earliest 2026-12-05T19:20:00Z --latest 2026-12-05T20:50:00Z   # 26 alert
```

Gộp (bỏ alert rơi vào cửa sổ loại; BF-001 xét theo bucket 5 phút vì `_time` = đầu bin): **68 alert**
(43 + 26 − 1 bf-typos BF-001 bucket 20:10). SPL sha256 hai lần build khớp nhau.

| | BF-001 | CD-001 | PERSIST | PS-001 | tổng |
|---|---|---|---|---|---|
| attack (Dec 6) | 2 | 21 | 3 | 17 | 43 |
| benign (Dec 5) | 5 | 9 | 7 | 4 | 25 |

**Nhiễu cần xử lý ở bước label** (rule bắt thật nhưng không phải payload chủ đích):
- `CD-001 MsMpEng.exe` → lsass (Windows Defender), cả cửa sổ attack lẫn benign → `unknown`/background, không tính TP.
- `PS-001` từ script nội bộ Atomic (`Invoke-AtomicRunner`, `Invoke-FetchFromZip`, `Invoke-WebRequestVerifyHash`) trong cửa sổ run CD — cần quyết thuộc run CD hay background.
- benign `CD-001 tasklist/vmtoolsd/wmiprvse` → lsass — chính là các ca benign thiết kế (kỳ vọng NC/FP).

## 5. Gán nhãn holdout (2026-12-07)

`evaluation/label_holdout.py` chỉ ghi lại các dòng `h-*` trong `ground_truth.csv` và `h-background-*` trong `splits.csv`. **Không chạy lại `label_tuning.py`**: script đó ghi đè cả hai file và sẽ xóa các run holdout.

| | attack | benign | unknown |
|---|---|---|---|
| BF-001 | 2 | 5 | 0 |
| CD-001 | 18 | 7 | 5 |
| PERSIST-REVIEW | 3 | 7 | 0 |
| PS-001 | 7 | 4 | 10 |
| **tổng** | **30** | **23** | **15** |

- `check_labels.py`: `PASS_LABEL_CHECK`.
- Quy ước nhiễu và lệch với tuning: protocol §7, dòng 2026-12-07. Mã Atomic, PS-001 của runner lab, `MsMpEng.exe` và `vmtoolsd.exe` đều là `unknown`.
- Run tấn công không có alert: `h-ps-base-2`, `h-ps-base-3`, `h-persist-scheduled_task-1` (không có 4698). Run benign không có alert: `ps-agent-config` cả hai run.
- `wmiprvse.exe` lúc 19:24:42 nằm ngoài `[BEGIN, END]` của `cd-lsa-modules-1` nên là `unknown`; lúc 20:15:08 là `benign` (`cd-lsa-modules-2`).

**Quét marker** (`run_triage_eval --split holdout --name holdout-scan-masked --mock --branches B-,B --mask-markers on`, rồi `scan_markers.py holdout-scan-masked`): 2 token còn sót, cả hai trên alert `unknown`.
- `doi chung` (h-0028): chú thích tiếng Việt "Ca doi chung" trong 4104 dot-source của `base.ps1`.
- `Test-Path` (h-0044): cmdlet PowerShell trong mã Atomic, không phải marker.

Đã thêm `doi chung` vào `marker_patterns.json` (protocol §7, 2026-12-07). Quét lại (`holdout-scan-masked-2`): chỉ còn `Test-Path`. Chú thích giờ thành `# Ca OBJ-2: …`.

**Kiểm inert** (`inert_payloads.py --check`): `INERT_CHECK_PASS`, `inert_variants.csv` khớp hash script. Mọi cặp (scenario, variant) của run tấn công holdout đều có trong file, kể cả `powershell/base` (không vô hại). Nhóm con "vô hại theo thiết kế" (protocol §5.4) gồm **6/30 alert attack**: `encoded_command` 1, `obfuscated` 2, `scheduled_task` 1, `registry_run_key` 2.

**Chốt cấu hình** (`freeze_run_config.py` → `evaluation/run_config.json`, protocol §7 dòng 2026-12-07): hash 30 file, tập alert holdout, model/enrichment, marker; seed triage 8, seed tập con ổn định và chấm mù lấy ngẫu nhiên; tập con ổn định 20 alert chia tầng (luật, nhãn); ba lượt holdout đăng ký trước kèm lệnh. `--check`: `PASS_RUN_CONFIG`.

## 6. Việc tiếp theo

1. Commit nhãn, danh sách marker, `run_config.json`, ghi chép; tạo tag `eval-week8-frozen`.
2. Trước mỗi lượt: `freeze_run_config.py --check`. Rồi chạy ba lượt trong `run_config.json` → `planned_runs`. Không sửa hai file nhãn nữa, trừ trường hợp ở protocol mục 2.
3. Tổng hợp, chấm mù (protocol mục 4) với seed `blind_scoring`.
