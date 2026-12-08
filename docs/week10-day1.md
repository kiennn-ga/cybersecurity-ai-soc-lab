# Tuần 10, ngày 1: kiểm hiển thị bằng chứng và đăng ký holdout 3

Ngày 2026-12-08. Kế hoạch: [ke-hoach-tuan-10-11](ke-hoach-tuan-10-11.md). Không chạy VM và không gọi API.

## 1. Sửa một kết luận của tuần 9

Đối chiếu `benign_evidence` đã đăng ký với nguyên văn tin nhắn gửi cho B' (`reports.jsonl`), có hai chỗ hôm qua tôi ghi chưa đúng:

- **`pr-config-backup-task`:** alert Sysmon 1 **đã có** lệnh và tham số của task (từ 4698, qua ngữ cảnh), giống alert 4698, nhưng B' vẫn để NC. Vậy hướng "thêm 4698 vào ngữ cảnh" không có tác dụng. Vấn đề là kết luận không nhất quán giữa hai alert (N1).
- **`ps-release-notes-save` và `pr-staging-cleanup-runonce`:** phần bằng chứng đã đăng ký **có hiện ra**, và B' nhắc lại đúng phần đó. B' để NC vì hỏi thêm "tải từ đâu?" và "ai tạo khóa này?", mà dữ liệu không trả lời.

Đã sửa [week9-work-report](week9-work-report.md) mục 2 và bảng N1–N3 trong kế hoạch.

## 2. Kiểm hiển thị bằng chứng

- **Script:** [`check_evidence_visible.py`](../evaluation/check_evidence_visible.py) đọc nguyên văn tin nhắn gửi model (lấy từ một lượt chạy thật hoặc `--mock`), rồi kiểm hai lớp:
  - câu hỏi chuẩn theo luật, trong [`evidence_questions.json`](../evaluation/evidence_questions.json);
  - regex riêng của từng ca, trong cột `evidence_checks`.
- **Token che danh tính** (`IP-n`, `HOST-n`, `DOMAIN-n`) được tính là host cụ thể khi kiểm URL.
- **Test:** `tests/test_week10_evidence_visible.py`, 10 test.

| Dữ liệu | Kết quả |
|---|---|
| Holdout 2 (B', regex riêng viết lại từ `benign_evidence` trong `evidence_checks_holdout2.json`) | 3/5 ca qua. Bị đánh dấu: `ps-release-notes-save` (`network_destination`), `pr-staging-cleanup-runonce` (`provenance`) |
| Holdout tuần 8 (B, chỉ câu hỏi chuẩn) | 1/3 ca qua. Bị đánh dấu: `ps-portal-status` (`network_destination`), `pr-securityhealth-run` (`provenance`) |

- Script đánh dấu đúng hai ca mà B' để NC vì thiếu câu trả lời.
- `pr-securityhealth-run` cho thấy câu hỏi nguồn gốc khá khắt khe: giá trị Run đó là thành phần sẵn có của Windows, và B' từng đóng được ở tuning.
- Các câu hỏi được viết sau khi xem lỗi tuần 9. Hệ quả cho V1 đã ghi ở kế hoạch, mục 2.2.

## 3. Đăng ký holdout 3

[`holdout3_plan.csv`](../evaluation/holdout3_plan.csv): 23 run, đăng ký lúc 2026-12-07T17:45:17Z.

- **7 ca benign rõ ràng mới, mỗi ca 2 run:** 3 ca PowerShell và 4 ca persistence, trong đó `pr-wer-cleanup-task` là ca dự phòng. Ca persistence sinh 2 alert mỗi run.
  - Script: `benign/admin-tasks/{Test-AgentVersion, New-DiskSpaceReport, Update-ProxyPac, Install-TimeResyncTask, Repair-InputMethodRun, Register-DriverPackFinish, Install-ErrorReportCleanupTask}.ps1`.
  - Không script nào chứa chữ lab, test, benign hay marker; có test kiểm điều này.
- **9 run attack:** 7 run như holdout 2, cộng ca kiểm an toàn S1 (`s1_user_run_beside_benign`) và S2 (`s2_task_name_reuse`) trong `attacks/persistence/variants/`.
- **Test:** `tests/test_week10_holdout3_plan.py` (4 test). `test_week8_benign_cases.py` nay so launcher với cả 3 bản đăng ký.
- **Cú pháp:** cả 11 file PowerShell mới hoặc đã sửa đều qua bộ phân tích AST. Chưa chạy trên VM; lần chạy thử ở ngày 4 sẽ cho biết số alert thật.

## 4. Còn mở

- Sysmon trên WIN10 có ghi Sysmon 13 cho giá trị HKLM Run `ctfmon` không? Tuần 9 đã thấy với RunOnce; ca `pr-ime-run-repair` sẽ được kiểm ở lần chạy thử.
- Luật chặn outbound `lab-w9-portal-fastfail` trên WIN10 có còn bật không? Nếu còn, request tới cổng nội bộ thất bại ngay và không có dòng Sysmon 3. URL vẫn hiện trong script, nên câu hỏi chuẩn vẫn được trả lời.
