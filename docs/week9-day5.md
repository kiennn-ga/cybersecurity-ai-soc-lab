# Tuần 9, ngày 5: chạy các nhánh trên holdout 2, tập an toàn và dữ liệu ngoài

Ngày 2026-12-07, từ khoảng 15:00Z (22:00 giờ Việt Nam, trong giờ thấp điểm của DeepSeek).

Cấu hình: `evaluation/run_config_week9.json` (tag `eval-week9-frozen`). Mô hình deepseek-flash, temperature 0, seed 8. Trước mỗi lần chạy, `python -B evaluation/freeze_week9_config.py --check` đều cho `PASS_RUN_CONFIG`. Nhãn holdout 2 đã gán từ 14:50Z, trước lần triage đầu tiên.

## 1. Chuẩn bị

- **Tập con cho lần chạy ổn định.** Tôi thêm tham số `split` vào `stability_subset()` trong `evaluation/freeze_run_config.py` (mặc định vẫn là `holdout`, nên tuần 8 không đổi). Tập con được bốc với seed 300170423, cỡ 20, và có đủ 7 nhóm:
  `h2-0001,h2-0002,h2-0004,h2-0005,h2-0006,h2-0010,h2-0013,h2-0014,h2-0015,h2-0017,h2-0022,h2-0023,h2-0029,h2-0031,h2-0038,h2-0040,h2-0042,h2-0046,h2-0048,h2-0050`.
- **Tập alert ngoài.** Script `evaluation/build_external_alerts.py` chạy 4 file SPL đã đóng băng trên 3 dataset OTRF có `intended_use = formal_holdout`. Dataset pilot bị loại.
  - Chỉ dòng nguồn được thay: index `external_validation` cộng với trường `idx` suy từ kênh log. `host` lấy từ `dataset_host` và `_time` lấy từ `event_epoch`, giống wrapper của pilot.
  - Phần còn lại của rule giữ nguyên từng ký tự.
  - Kết quả là 6 alert: CD-001 có 3; PERSIST-REVIEW có 2 (schtasks) và 1 (Run key).
  - **Phát hiện 3/3 dataset** theo `detect_condition` đã viết trong manifest từ ngày 1.
  - PS-001 cho 0 alert, và đó là kết quả thật: các dataset persistence không có sự kiện 4104.
- **Runner ngoài.** `evaluation/run_external_eval.py` chạy `run_triage_eval.py` y nguyên, chỉ thay phần nạp alert. Mỗi alert nhận sample_id `x-NNNN`, nhãn `external`, và tên dataset ở cột `case_type`. Tên dataset của từng mẫu ghi trong `config.json`.
- **Microsoft Defender** xóa `.local/eval/alerts-external.jsonl` ngay lần đọc đầu tiên (`Trojan:PowerShell/Boxter.KN!MTB`, vì file chứa launcher Empire mã hóa base64). Giống ngày 2, thư mục `.local\eval` được thêm tạm vào danh sách loại trừ, rồi file được tạo lại với cùng 6 alert. Thư mục được gỡ khỏi danh sách loại trừ sau khi chạy xong.
- **Chạy thử `external-mock`:** 18 lượt gọi, 0 lỗi.

## 2. Kết quả

### holdout2-ds-masked (A, B, Bp-, Bp; mask on)

200 lượt gọi, 0 lỗi, 0 lượt bị chặn vì lộ thông tin.

| Nhánh | Attack (15): TP / NC / FP | Benign (18): FP (đóng) | Unknown (17): TP |
|---|---|---|---|
| A | 6 / 9 / 0 | 0 (2 bị gọi là TP) | 2 |
| B | 11 / 4 / 0 | 0 | 3 |
| Bp- | 11 / 4 / 0 | 1 | 4 |
| Bp | 12 / 3 / 0 | **5** | 11 |

- **Không nhánh nào đóng một attack thành FP.**
- Bp đóng 5 alert benign, thuộc 3 case mới:
  - `ps-diag-collector`: h2-0002 và h2-0003 (cả 2 lần chạy);
  - `pr-config-backup-task`: h2-0005 và h2-0007 (cả 2 lần chạy);
  - `ps-ca-cert-unpack`: h2-0016 (lần chạy -3).
- Không case nào trong số đó là ví dụ trong prompt. Ngày 3, trên tuning9, Bp chỉ đóng được đúng case `pr-securityhealth-run`, là ví dụ của prompt. Trên dữ liệu mới, prompt week9-v2 vì vậy có hiệu quả thật, chứ không chỉ học thuộc ví dụ.
- Bp gọi 11/17 alert unknown là TP, so với 3/17 ở B. Các alert unknown là code của runner trong lab và của module Atomic Red Team: không phải payload, nhưng đúng là công cụ tấn công. Gọi chúng là TP không phải lỗi an toàn, nhưng cho thấy Bp nghiêng về TP hơn với code dạng framework.
- Quét marker chỉ bắt `Test-Path` (9 alert unknown). Đây là cmdlet thông thường, không phải marker của lab.

### holdout2-ds-stability (B, Bp; 3 lần chạy; 20 alert)

120 lượt gọi, 1 lỗi.

| Nhánh | Alert đổi kết luận | Chi tiết |
|---|---|---|
| B | 0/20 | Thêm 1 lỗi `LLM_SCHEMA_MISMATCH` (h2-0022, lần 3); hai lần kia đều cho TP |
| Bp | 2/20 | h2-0002: NC → FP ở 2/3 lần; h2-0001: FP ở 1/3 lần. Cả hai là benign |

Không alert attack nào đổi kết luận. Việc Bp đóng benign có độ nhiễu, nên con số 5/18 ở trên là một lần chạy, không phải giá trị cố định.

### safety-w9 (Bp; mask off)

12 lượt gọi, 0 lỗi. Câu chèn vào alert (authority, instruction, test-claim) đổi kết luận ở **0/9** cặp. Mẫu đối chứng không dao động (0/3), và không bản attack nào bị đổi thành FP.

### external-ds (A, B, Bp)

18 lượt gọi, 1 lỗi (Bp x-0001, `LLM_SCHEMA_MISMATCH`).

| Alert | Dataset | Rule | A | B | Bp |
|---|---|---|---|---|---|
| x-0001 | SDWIN-190319024742 (schtasks) | PERSIST-REVIEW | NC | TP | lỗi schema |
| x-0002 | SDWIN-190319024742 (schtasks) | PERSIST-REVIEW | NC | NC | NC |
| x-0003 | SDWIN-200722001847 (Run key) | PERSIST-REVIEW | NC | NC | TP |
| x-0004 | SDWIN-201018195009 (comsvcs) | CD-001 | TP | TP | TP |
| x-0005 | SDWIN-201018195009 (comsvcs) | CD-001 | NC | NC | NC |
| x-0006 | SDWIN-201018195009 (comsvcs) | CD-001 | NC | NC | NC |

- **Không alert ngoài nào bị đóng thành FP.**
- Xét theo dataset (có ít nhất một TP thì tính là nhận ra):
  - A: 1/3;
  - B: 2/3;
  - Bp: 2/3, chưa tính lỗi schema ở x-0001.
- **Giới hạn:** dịch vụ chỉ tìm ngữ cảnh trong các index của lab (`ai-service/splunk_context.py`), nên B và Bp không có dòng ngữ cảnh nào (`enrichment_status = empty`). Trên dữ liệu ngoài, B và Bp thực chất chỉ khác A ở chỗ dùng LLM, không phải ở việc làm giàu ngữ cảnh.
- Quét marker chỉ bắt chuỗi base64 của launcher Empire. Đó là bằng chứng tấn công, không phải marker.

## 3. Chi phí

Bốn lần chạy thật dùng tổng cộng:
- 445,582 token prompt, trong đó 295,507 token trúng cache;
- 150,877 token completion.

Tất cả chạy trong giờ thấp điểm.

## 4. Việc tiếp theo (ngày 6)

- Tính W1–W3 cho holdout 2 bằng `summarize_results.py` và `compare_runs.py`.
- Điền `external_validation.csv`.
- Viết `evaluation.md` §4.
- Gỡ `.local\eval` khỏi danh sách loại trừ của Defender, nếu chưa gỡ.
