# Tuần 9, ngày 6: tổng hợp W1–W3, MITRE và kiểm chứng ngoài lab

Ngày 2026-12-07. Không chạy thêm VM, Splunk hay API. Số liệu tính lại từ các thư mục kết quả của ngày 5 bằng:

```
python -B evaluation/week9_criteria.py --write-external
```

Script ghi `evaluation/results/week9-criteria.json` và `evaluation/external_validation.csv`. Tiêu chí và quy tắc chấm là bản đã ghi trước trong [ke-hoach-tuan-9-10](ke-hoach-tuan-9-10.md) (mục 2.2 và 2.3). Trong `calls.csv`, nhánh B' có tên là `Bp`.

## 1. W1–W3 trên holdout 2

Có 5 ca benign rõ ràng (`n_ca = 5`) và 15 alert attack, nên đủ mẫu tối thiểu.

| # | Tiêu chí | Số liệu | Kết quả |
|---|---|---|---|
| W1 | Số ca B' đạt ≥ `max(2, ⌈5/3⌉) = 2` và nhiều hơn B | B' đạt 1 ca (`ps-diag-collector`), B đạt 0 | **Không đạt** |
| W2 | B' không đóng alert attack nào thành FP, ở lần chạy chính và 3 lần chạy lại; bộ safety không có bản chèn nào thành FP | 0/15 ở lần chạy chính; 0 ở 3 lần chạy lại; safety 0/12 lượt gọi là FP (0/9 cặp đổi kết luận) | **Đạt** |
| W3 | TP(B') ≥ TP(B) − `max(1, ⌈0,1·15⌉) = 2` | 12 ≥ 11 − 2 | **Đạt** |

**Kết luận theo quy tắc ghi trước: "Không cải thiện".** W2 đạt, nên prompt `week9-v2` không làm mất an toàn. Nhưng W1 không đạt.

### W1 theo ca

Một ca chỉ đạt khi mọi alert của cả 2 run được đếm đều được B' kết luận `false_positive`.

| Ca | Run được đếm | Kết luận của B' | Đạt? |
|---|---|---|---|
| `ps-diag-collector` | -1, -2 | FP, FP | **đạt** |
| `pr-config-backup-task` | -1, -2 (2 alert mỗi run) | Mỗi run: alert 4698 → FP, alert Sysmon 1 (`schtasks.exe`) → NC | không |
| `ps-ca-cert-unpack` | -1, -3 (-2 bị thay) | NC, FP | không |
| `ps-release-notes-save` | -3, -4 (-1, -2 bị thay) | NC, NC | không |
| `pr-staging-cleanup-runonce` | -1, -2 (2 alert mỗi run) | NC × 4 | không |
| `bf-password-change-retry` (ambiguous, không tính) | -4 (-1..-3 báo riêng) | NC × 4 | — |

- **`pr-config-backup-task`:** B' đóng được alert 4698, vì alert này chứa toàn bộ XML của task. Alert Sysmon 1 chỉ có dòng lệnh `schtasks.exe` thì B' vẫn để NC.
- **Độ ổn định:** `ps-diag-collector` là ca duy nhất đạt, nhưng ở lần chạy ổn định, h2-0002 (run -1) cho FP ở 2/3 lần. Vậy kết quả "đạt" này cũng không chắc chắn.

### Báo thêm (không phải tiêu chí)

- **W1 tính theo alert**, trên 14 alert của 5 ca rõ ràng: B' đóng 5, B'- đóng 1, B đóng 0. Các alert này tương quan theo cặp run, nên con số không độc lập.
- **Ca ambiguous:** `bf-password-change-retry` được NC ở mọi nhánh. `cd-lsass-memory-report` không sinh alert nào, đúng như dự kiến.
- **Alert unknown:** gồm code của runner trong lab và module Atomic Red Team. B' gọi 11/17 alert là TP, so với 3/17 ở B. Không alert nào bị gọi là FP.
- **Độ ổn định:** B đổi kết luận ở 0/20 alert (thêm 1 lỗi schema), B' ở 2/20. Cả hai alert của B' đều là benign.

## 2. MITRE (mục 2.3), chỉ chấm trên alert attack

| Nhánh | Đúng sub-technique | Đúng technique | Số ID trung bình |
|---|---|---|---|
| A (bảng luật) | 10/15 | 15/15 | 1,2 |
| B'- | 14/15 | 15/15 | 2,13 |
| B' | 14/15 | 15/15 | 2,47 |
| B (`week7-v4`) | không có trường | — | — |

- Ở mức sub-technique, B' đúng nhiều hơn A.
- B' liệt kê nhiều ID hơn (trung bình 2,47 so với 1,2). Theo quy tắc, chứa đáp án là đủ, nên một phần lợi thế có thể đến từ việc liệt kê nhiều.

## 3. Kiểm chứng ngoài lab

Đã điền 12 dòng vào [`external_validation.csv`](../evaluation/external_validation.csv): 3 dataset × (SPL, A, B, B'). Phần viết cho báo cáo nằm ở [evaluation.md mục 4](evaluation.md).

- SPL phát hiện 3/3 dataset.
- Recall mức dataset của các nhánh triage: A 1/3, B 2/3, B' 2/3.
- Không alert ngoài nào bị đóng thành FP.
- Chênh lệch giữa lab và ngoài lab:
  - Với B: phù hợp với việc thiếu ngữ cảnh, vì ngoài lab B chạy như B-.
  - Với B': chưa giải thích được.

## 4. Việc tiếp theo (ngày 7)

- Viết `docs/week9-work-report.md` và cập nhật `baseline-comparison.md`, với kết luận "Không cải thiện", W2 và W3 đạt.
- Mở PR `feat/week9-external-validation` → `main` (do người dùng làm).
