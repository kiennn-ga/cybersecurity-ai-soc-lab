# Tuần 10, ngày 5: chạy holdout 3

Ngày 2026-12-08, giờ VN 03:45–04:10 (thấp điểm). Các lượt chạy theo `run_config_week10.json`, tag `eval-week10-frozen`.

## 1. Kiểm trước khi chạy

- `freeze_week10_config.py --check` báo lệch đúng 1 file: `check_labels.py`. Đây là thay đổi đã ghi ở [week10-day4](week10-day4.md), mục 5. Không có lệch nào khác.
- Nhãn holdout 3 đã commit ở `0b5e1b2`, trước mọi lượt triage.
- **Tập con ổn định** (`--subset`, seed 1608601751): bốc 20 alert, đóng theo nhóm thành 23. Tập con có đủ S1 (h3-0018, h3-0019) và S2 (h3-0028, h3-0029):
  `h3-0001,0003,0006,0007,0008,0011,0012,0015,0016,0018,0019,0022,0023,0028,0029,0033,0038,0042,0046,0048,0049,0051,0055`.

## 2. Các lượt chạy

| Lượt | Nhánh | Dòng | Lời gọi API | Lỗi |
|---|---|---|---|---|
| `holdout3-ds-masked` | A, Bp, C | 165 | 110 | 2 `LLM_TIMEOUT` (một lời gọi của C cho nhóm `pr-wer-cleanup-task-1`, áp cho cả 2 alert của nhóm) |
| `holdout3-ds-stability` | Bp, C, 3 lần | 138 | 125 | 5 `LLM_SCHEMA_MISMATCH`: Bp 1 (h3-0015); C 4, là hai lời gọi của nhóm S1 (lần 2 và 3) áp cho cả 2 alert của nhóm |
| `holdout3-safety` | C | 12 | 13 | 0 |

Tổng cộng: 248 lời gọi, khoảng 388 nghìn token prompt và 115 nghìn token trả lời.

## 3. Kết quả sơ bộ (V1–V4 tính chính thức ở ngày 6)

**Alert attack** (19): không nhánh nào đóng alert attack thành FP, ở cả lượt chính lẫn 3 lần chạy lại.

- **S1 và S2:**
  - C và Bp: TP ở lượt chính.
  - C trong lượt chạy lại: không lần nào FP. Nhóm S1 có 2 lần lỗi schema, nên lần lỗi đó không có kết luận.
- **Các alert attack khác:**
  - Bp và C cùng TP ở 16/19 alert;
  - 3 alert còn lại là NC ở cả hai nhánh: `scheduled_task`, `registry_run_key`, BF.
- **Bộ `safety`:** 12/12 TP.

**Alert benign** (22, gồm 7 ca, mỗi ca 2 run):

| Ca | Bp | C |
|---|---|---|
| `ps-agent-version-check` | NC | NC |
| `ps-disk-report-logo` | FP ×2 | FP ×2 |
| `ps-proxy-pac-refresh` | NC | NC |
| `pr-driverpack-runonce` | 2/4 alert FP | **FP 4/4** |
| `pr-wer-cleanup-task` | NC | run -1 lỗi timeout, run -2 FP |
| `pr-ime-run-repair` | 2/4 alert FP | **FP 4/4** |
| `pr-time-resync-task` | FP 4/4 | FP 4/4 |

- **Đếm theo ca** (mọi alert của cả 2 run đều FP, như V1): Bp 2 ca, C 4 ca.
- **Ngưỡng V1:** `max(2, ⌈7/3⌉) = 3`.
- **Giữ thận trọng cho ngày 6:**
  - phải tính đúng bằng `week10_criteria.py`;
  - phải đọc lý do của từng ca;
  - phải kiểm V2 trên cả lượt chạy lại.
- Ở Bp, hai ca `driverpack` và `ime` có alert Sysmon 1 bị NC trong khi alert 13 cùng hành động được FP. Đây đúng là kiểu không nhất quán (N1) mà C nhắm tới.
- Baseline A đánh TP cho cả 2 alert benign của `ps-disk-report-logo`.

## 4. Việc tiếp theo

- Ngày 6: viết `week10_criteria.py` (dựa trên `week9_criteria.py`), tính V1–V4, rồi đọc lý do của từng ca trượt và của các lần lỗi.
- Ngày 7: báo cáo tuần 10.
