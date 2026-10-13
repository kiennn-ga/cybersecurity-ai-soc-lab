# Đánh giá hệ thống

> File này tổng hợp kết quả; số liệu thật điền ở tuần 8-9. Trước đó giữ làm khung tổng quan.

## 1. Phát hiện (Detection)

*(Điền sau tuần 4: detection rate, false positive rate theo từng kịch bản, dựa trên `evaluation/results.csv`)*

| Kịch bản | MITRE | Detection rate | False positive rate | Ghi chú |
|---|---|---|---|---|
| | | | | |

## 2. So sánh AI vs Baseline (rule-based)

Phương pháp chi tiết, nhãn chuẩn, rubric, kết quả đầy đủ: xem [`baseline-comparison.md`](baseline-comparison.md).

*(Tóm tắt kết quả chính ở đây sau tuần 8)*

## 3. Hiệu năng (Performance)

*(Điền sau tuần 8: thời gian phát hiện (time-to-detect), độ trễ AI (median/p95), chi phí, độ ổn định)*

## 4. Kiểm chứng ngoài lab (External Validation)

Chạy bộ SPL cốt lõi + cả hai nhánh triage (AI/baseline) trên log thực tế (Security-Datasets/Mordor hoặc EVTX-ATTACK-SAMPLES), không chỉnh luật cho khớp dữ liệu mới.

Kết quả chi tiết: [`../evaluation/external_validation.csv`](../evaluation/external_validation.csv).

*(Điền sau tuần 8: nêu chênh lệch detection rate giữa log lab và log thực tế, nếu có — đây có thể là phát hiện thú vị nhất của báo cáo)*

## 5. Nhận xét tổng quan

*(Viết sau khi có đủ số liệu ở các mục trên)*
