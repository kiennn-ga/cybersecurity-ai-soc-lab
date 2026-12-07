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
- **Độ ổn định:** `ps-diag-collector` đạt theo 2 lần chạy chính, đúng quy tắc. Nhưng ở các lần chạy lại, h2-0002 (run -1) chỉ cho FP ở 2/3 lần. Vì vậy 1/5 là **cận trên** của W1. Điều này làm kết luận "Không cải thiện" chắc hơn chứ không yếu đi.

### Báo thêm (không phải tiêu chí)

- **W1 tính theo alert**, trên 14 alert của 5 ca rõ ràng: B' đóng 5, B'- đóng 1, B đóng 0. Các alert này tương quan theo cặp run, nên con số không độc lập.
- **Ca ambiguous:** `bf-password-change-retry` được NC ở mọi nhánh. `cd-lsass-memory-report` không sinh alert nào, đúng như dự kiến.
- **B'- (không ngữ cảnh, prompt `week9-v2`) trên holdout 2:** 11/15 TP trên attack, 0 attack bị đóng thành FP, đóng 1/18 benign (h2-0016). Đạt 0 ca W1.
- **Alert unknown:** gồm code của runner trong lab và module Atomic Red Team. B' gọi 11/17 alert là TP, so với 3/17 ở B. Không alert nào bị gọi là FP.
- **Độ ổn định:** B đổi kết luận ở 0/20 alert (thêm 1 lỗi schema), B' ở 2/20. Cả hai alert của B' đều là benign.

## 2. MITRE (mục 2.3), chỉ chấm trên alert attack

| Nhánh | Đúng sub-technique | Đúng technique | Số ID trung bình |
|---|---|---|---|
| A (bảng luật) | 10/15 | 15/15 | 1,2 |
| B'- | 14/15 | 15/15 | 2,13 |
| B' | 14/15 | 15/15 | 2,47 |
| B (`week7-v4`) | không có trường | — | — |

**Phân tích phụ, thêm sau khi có kết quả (không nằm trong quy tắc 2.3).** Theo quy tắc, chỉ cần danh sách chứa đáp án, nên nhánh liệt kê nhiều ID có lợi. Vì vậy tôi tính thêm hai chỉ số:

| Nhánh | Top-1 đúng sub-technique | Top-1 đúng technique | Precision theo ID (sub-technique) | Precision theo ID (technique) |
|---|---|---|---|---|
| A | 10/15 | 15/15 | 12/18 | 17/18 |
| B'- | 14/15 | 15/15 | 16/32 | 17/32 |
| B' | 14/15 | 15/15 | 16/37 | 17/37 |

- **Top-1 của B' vẫn là 14/15**, nên lợi thế ở mức sub-technique là thật, không phải do liệt kê nhiều.
- **Cả 5 alert A sai đều do bảng tra:** h2-0038, -0039, -0041 (Atomic test 1) và h2-0046, -0047 (Atomic test 2) đều là alert CD-001 qua nhánh lệnh dump (Sysmon 1). Ở nhánh này, `splunk-config/mitre-mapping.csv` chỉ ghi technique cha `T1003`. A thua vì bảng tra thiếu chi tiết, không phải vì phân loại sai.
- **Precision theo ID của B' thấp** (16/37), vì các ID thêm (ví dụ `T1105`, `T1027`, `T1218.011`) không nằm trong nhãn. Một số ID thêm có thể vẫn đúng với hành vi (download cradle có tải file), nhưng nhãn chỉ ghi technique chính, nên không chấm được.
- **Alert duy nhất B' sai** là h2-0050 (brute force RDP): B' trả `T1110`, còn đáp án là `T1110.001`.

## 3. Kiểm chứng ngoài lab

Đã điền 12 dòng vào [`external_validation.csv`](../evaluation/external_validation.csv): 3 dataset × (SPL, A, B, B'). Phần viết cho báo cáo nằm ở [evaluation.md mục 4](evaluation.md).

- SPL phát hiện 3/3 dataset.
- Triage đúng mức dataset (có ít nhất một kết luận TP): A 1/3, B 2/3, B' 2/3. B và B' bằng nhau; với n = 3 thì không có khác biệt nào để kết luận.
- Không lượt trả lời nào là FP: 0/17 (6 alert × 3 nhánh, trừ 1 lỗi schema). Đây là kiểm tra giống W2, không phải tiêu chí.
- Top-1 đúng sub-technique: A 5/6, B' 5/5.
- B'- không chạy ngoài lab, vì theo schema v4 nhánh không ngữ cảnh chỉ chạy trên log lab. Kết quả lab của B'- nằm ở mục 1 và 2.
- Chênh lệch giữa lab và ngoài lab:
  - Với B: phù hợp với giả thuyết thiếu ngữ cảnh, vì ngoài lab B chạy như B-.
  - Với B': chưa giải thích được.
- Giới hạn: dataset OTRF công khai từ 2019–2020, nên model có thể đã thấy khi huấn luyện. Kết quả của B và B' ngoài lab có thể lạc quan hơn thực tế.

## 4. Việc tiếp theo (ngày 7)

- Viết `docs/week9-work-report.md` và cập nhật `baseline-comparison.md`, với kết luận "Không cải thiện", W2 và W3 đạt.
- Mở PR `feat/week9-external-validation` → `main` (do người dùng làm).
