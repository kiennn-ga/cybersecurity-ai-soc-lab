# Kết quả nghiệm thu tuần 5

[CSV nghiệm thu](../evaluation/week5_acceptance.csv) dẫn tới [báo cáo đã làm sạch](../evaluation/week5_reports/week5_acceptance_public.json). Báo cáo ghi số liệu và phạm vi từng ca. SHA-256 dùng để nhận diện các bản review trong kho evidence nội bộ.

Bốn ca log VM trên saved search thử trong `soc_lab` tạo 5 dòng kết quả và 5 POST được chấp nhận. BEN-01 bao phủ một run PowerShell benign gồm 15 event nguồn, với 0 dòng kết quả, 0 action và 0 POST mới. ERR-01 xác nhận Splunk ghi nhận lỗi action khi receiver trả HTTP 404. Các saved search thử đã được tắt sau khi kiểm.

[Fixture payload](../ai-service/tests/fixtures/payloads/README.md) chứa năm mẫu đã làm sạch cho bốn rule. Từ thư mục gốc, chạy `python -m unittest tests.test_webhook_echo tests.test_splunk_app` để kiểm payload và gói app.

APP-01 còn phần quyền chạy scheduler của core search mặc định. SCH-01 còn phần recovery/grace. LATERAL-01, rà lịch sử B2-01, protocol và holdout của EVAL-01, cùng đối chiếu cấu hình cho FREEZE-01 vẫn mở. Cổng tag `spl-frozen-v1` chờ nghiệm thu và review.
