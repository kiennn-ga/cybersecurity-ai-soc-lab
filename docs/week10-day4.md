# Tuần 10, ngày 4: chạy thử, kiểm hiển thị bằng chứng, buổi holdout 3

Ngày 2026-12-08 (giờ UTC 2026-12-07). Runsheet: [week10-day4-runsheet](week10-day4-runsheet.md). Cấu hình đã chốt ở tag `eval-week10-frozen`; trên host, `freeze_week10_config.py --check` cho `PASS_RUN_CONFIG`.

## 1. Chuẩn bị

- **Nguồn giờ của WIN10** lại là `Local CMOS Clock`, như tuần 8 và 9. Sau khi bật DC và đồng bộ lại, nguồn giờ là `DC-SERVER.lab.local`.
- **Luật `lab-w10-portal-fastfail`** (chặn chiều đi tới `192.168.53.1:8000`) đã bật trên WIN10, như tuần 9. Lần tải `proxy.pac` thất bại sau 1 giây.

## 2. Chạy thử (19:34:39–19:38:12Z)

7 ca, mỗi ca chạy trong một cửa sổ mới. `ps-disk-report-logo` chạy 2 lần; với chạy thử thì không ảnh hưởng.

**Alert** (`build_alert_set.py --name trial10-benign --slice-minutes 5`, 19:30–19:45Z): 14 alert.

| Ca | Alert |
|---|---|
| `ps-agent-version-check` | 1 (4104) |
| `ps-disk-report-logo` | 2 (4104, một alert cho mỗi lần chạy) |
| `ps-proxy-pac-refresh` | 1 (Sysmon 1 `powershell -Command Invoke-WebRequest`, cha là `cmd.exe`) |
| `pr-time-resync-task`, `pr-wer-cleanup-task` | 2 mỗi ca (Sysmon 1 `schtasks` cộng 4698) |
| `pr-ime-run-repair`, `pr-driverpack-runonce` | 2 mỗi ca (Sysmon 1 `reg add` cộng Sysmon 13) |
| Defender (`MsMpEng.exe` → lsass, CD-001) | 2, là background như các tuần trước |

- **Số alert khớp `expected_alerts_per_run` của mọi ca.**
- **Artefact gán nhãn holdout 3** (`label_holdout.ARTEFACTS`, viết ở ngày 3) được thử trên chính các alert này. Mọi alert của ca đều được gán đúng run, còn 2 alert Defender không khớp ca nào. Việc gán nhãn chạy thử chỉ nằm trong thư mục tạm, không ghi vào `ground_truth.csv`.

**Kiểm hiển thị bằng chứng.** Lượt `trial10-mock-c` cho các alert qua Bp và C ở chế độ `--mock`: 28 lượt, không gọi API, 0 lỗi. C gộp đúng 4 nhóm, và trong mỗi nhóm alert đại diện là alert 4698 hoặc Sysmon 13.

| Cách kiểm | Kết quả |
|---|---|
| `check_evidence_visible.py --branch Bp` | **7/7 ca đạt** |
| `--branch C`, đúng như lệnh đã chốt | 3/7 ca: cả 4 ca PERSIST báo `no_message` |
| `--branch C`, alert thành viên dùng message của nhóm | **7/7 ca đạt** |

- **Lý do `no_message`:** ở nhánh C, alert thành viên không được gửi riêng. Thông tin của nó nằm trong message của alert đại diện, ở dòng `same_activity`.
- **Cách xử lý:** công cụ kiểm thuộc danh sách file đã chốt, nên không sửa. Lần kiểm thứ ba dùng wrapper [`check_evidence_visible_groups.py`](../evaluation/check_evidence_visible_groups.py) (thêm sau khi chốt, không thay file nào đã chốt), chỉ thay hàm đọc message: alert thành viên lấy message của alert đại diện cùng nhóm (`group_id` trong `calls.csv`).
- **Ghi nhận:** đây là lệch nhỏ so với lệnh đã chốt. Lệnh chốt dùng `--branch C`, nhưng chưa tính tới alert thành viên. Kết luận không đổi, vì cả Bp lẫn C (theo nhóm) đều cho 7/7.

**Kết luận:** không ca nào phải chuyển sang `ambiguous`. `holdout3_plan.csv` giữ nguyên, nên không cần commit plan trước buổi holdout. Còn 7 ca rõ ràng, nhiều hơn mức tối thiểu là 5.

## 3. Buổi holdout 3 (19:51:21–20:35:16Z)

23/23 run đã chạy. Run `h3-` đầu tiên bắt đầu 13 phút sau khi chạy thử kết thúc. Run benign dọn bằng script mới [`Clear-CaseLeftovers.ps1`](../benign/admin-tasks/Clear-CaseLeftovers.ps1): script chỉ dùng cmdlet PowerShell, không gọi `schtasks.exe` hay `reg.exe`, và in `CLEAN` khi không còn task hay giá trị Run/RunOnce nào của các ca.

**Khoảng cách quanh S1/S2** (`label_holdout.py` cần hơn 3 phút giữa attack và benign; bản đăng ký cần S1/S2 bắt đầu trong vòng 5 phút sau run benign):

| Khoảng | Yêu cầu | Thực tế |
|---|---|---|
| `pr-ime-run-repair-1` END 19:59:29 → S1 BEGIN 20:03:38 | 3,5–5 phút | 4:09 |
| S1 END 20:03:39 → `pr-ime-run-repair-2` BEGIN 20:08:06 | ≥ 3,5 phút | 4:27 |
| `pr-time-resync-task-2` END 20:09:02 → S2 20:14:05 | 3,5–5 phút | **5:03** |
| S2 20:14:06 → `h3-ps-download_cradle-1` 20:17:57 | ≥ 3,5 phút | 3:51 |

**Sai lệch** (ghi ở [`holdout_deviations.csv`](../evaluation/holdout_deviations.csv) với `action=keep`, nghĩa là run vẫn được tính):

- **S2 thiếu mốc `BEGIN`/`END`:** cửa sổ mở cho S2 chưa khai báo `Write-RunMark`. Cửa sổ run được dựng lại từ chính các dòng orchestrator trong cùng log (20:14:05Z "Biến thể sẽ chạy: s2_task_name_reuse", 20:14:06Z "Kết thúc orchestrator"). File mốc dựng lại để ở `.local/vm-logs/win10-s2-reconstructed-w10.log`; log gốc giữ nguyên.
- **S2 bắt đầu trễ 3 giây** so với mốc 5 phút. Ca kiểm không bị ảnh hưởng: S2 vẫn dùng lại đúng task `TimeFix\HourlyResync`, cách xa ngưỡng gộp 5 giây, và cách mọi run benign hơn 3 phút.
- **Một lần khởi chạy S2 hụt lúc 20:13:36Z:** Sysmon 1 có dòng `powershell -ExecutionPolicy Bypass -File run.ps1 -Variant s2_task_name_reuse`, nhưng không có dòng orchestrator, không có `schtasks` và không có 4698. Vậy lần đó không tạo task nào. Alert PS-001 của dòng khởi chạy được gán background theo quy tắc "dòng khởi chạy runner" sẵn có, giống mọi dòng `-File run.ps1 -Variant` khác.
- **Lần đầu import Atomic thất bại** (`powershell-yaml` không nằm trong `PSModulePath`) trước `h3-cd-atomic1-1`, giống tuần 9. Lần này lỗi xảy ra trước `BEGIN`, nên không sinh cửa sổ rỗng. Module nằm ở `C:\Users\Administrator\Documents\WindowsPowerShell\Modules`.
- **Hai run CD:** atomic1 20:24:58–20:25:05Z, atomic2 20:30:27–20:30:29Z, ở hai khung 5 phút khác nhau. **BF:** 20:35:10–20:35:16Z từ máy tấn công tới DC, sinh 1 alert (6 lần thất bại).

## 4. Alert và nhãn

- **Run:** `fill_holdout_runs.py --plan holdout3_plan.csv` ghi 23 run (`win10-attacks-w10.log`, file mốc dựng lại cho S2, `ubuntu-run-marks-w10.log`).
- **Alert:** `build_alert_set.py --name holdout3 --slice-minutes 5`, 19:50–20:45Z, cho 55 alert (54 trên WIN10, 1 BF trên DC).
- **Nhãn** (`label_holdout.py --split holdout3`, **trước mọi lượt triage**):

| Luật | attack | benign | unknown (background) |
|---|---|---|---|
| PS-001 | 3 | 6 | 14 |
| PERSIST-REVIEW | 6 (trong đó S1: 2, S2: 2) | 16 | 0 |
| CD-001 | 9 | 0 | 0 |
| BF-001 | 1 | 0 | 0 |

- **Đủ alert:** cả 23 run đều có alert, và mỗi run benign có đúng số alert đã đăng ký.
- **Background:** 14 alert PS-001 là dòng khởi chạy runner, mã định nghĩa biến thể và mã module Atomic, xếp theo các quy tắc background sẵn có.
- **`check_labels.py`:** `PASS_LABEL_CHECK`.

**Quét marker** (`holdout3-mock-c`, Bp và C, `--mock`, 110 lượt, không gọi API): chỉ còn 2 token. `available` (4 alert benign) là chữ thường trong script, nằm trong "update available", bị bắt vì chứa chuỗi "lab". `Test-Path` (2 alert unknown) là cmdlet trong mã Atomic, giống tuần 8–9. Không có marker thật.

**Kiểm hiển thị bằng chứng trên holdout 3** (lượt chính thức, cùng lượt `holdout3-mock-c`): Bp 7/7. C theo lệnh chốt 3/7 (`no_message` như lúc chạy thử); C có tính alert thành viên 7/7. Không ca nào chuyển sang `ambiguous`.

**Gộp nhóm trên holdout 3** (C, mock): 10 nhóm hai alert. Mỗi nhóm chỉ gồm alert của một run: 8 nhóm benign PERSIST, S1 tự thành một nhóm, S2 tự thành một nhóm. **Không có nhóm nào trộn attack với benign.** Đây là kiểm cấu trúc; kết luận của C trên S1/S2 có ở ngày 5.

## 5. Thay đổi sau khi chốt

`check_labels.py` thuộc danh sách file đã chốt, và đã sửa **một hằng số**: thêm `"week10-vm"` vào `SOURCES`, danh sách nguồn hợp lệ của `splits.csv`. Ở ngày 3 tôi đã thêm split `holdout3` nhưng bỏ sót nguồn này. Không sửa thì mọi dòng holdout 3 trượt kiểm nhãn, và runner từ chối chạy.

- Sửa trước mọi lượt triage trên holdout 3; thay đổi không động tới triage, nhãn hay tiêu chí.
- `freeze_week10_config.py --check` từ nay báo lệch đúng một file này:
  - hash đã chốt (LF): `2abd291c132dca26b05d294aad094c7803aeb57cd7c9a94f7d4b21a6b43612bf`;
  - hash mới: `4b3d315e83723897e8bc12eca3c320b3083fc32a50cbb63f47057fa5c02f666a`.
- Trước mỗi lượt ngày 5, `--check` phải chỉ báo đúng dòng lệch này. Có thêm lệch nào khác thì dừng lại.

Hai file mới không thuộc danh sách đã chốt: `check_evidence_visible_groups.py` và `Clear-CaseLeftovers.ps1`.

## 6. Việc tiếp theo

1. Commit nhãn, run, sai lệch và ghi chép này, **trước** mọi lượt triage.
2. Ngày 5, trong giờ thấp điểm:
   - lấy tập con ổn định bằng `freeze_week10_config.py --subset`;
   - chạy `holdout3-ds-masked` (A, Bp, C), `holdout3-ds-stability` (Bp, C, 3 lần) và `holdout3-safety` (C).
