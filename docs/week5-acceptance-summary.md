# Kết quả nghiệm thu tuần 5

[CSV nghiệm thu](../evaluation/week5_acceptance.csv) dẫn tới [báo cáo đã làm sạch](../evaluation/week5_reports/week5_acceptance_public.json). Báo cáo ghi số liệu và phạm vi từng ca. SHA-256 dùng để nhận diện các bản review trong kho evidence nội bộ.

Bốn ca log VM trên saved search thử trong `soc_lab` tạo 5 dòng kết quả và 5 POST được chấp nhận. BEN-01 bao phủ một run PowerShell benign gồm 15 event nguồn, với 0 dòng kết quả, 0 action và 0 POST mới. ERR-01 xác nhận Splunk ghi nhận lỗi action khi receiver trả HTTP 404. Các saved search thử đã được tắt sau khi kiểm.

Phân bổ E2E: PS-001 có 2 dòng/2 POST; PERSIST-REVIEW, CD-001 và BF-001 mỗi ca có 1 dòng/1 POST. Tổng 5 kết quả đến từ 4 ca.

[Fixture payload](../ai-service/tests/fixtures/payloads/README.md) chứa năm mẫu đã làm sạch cho bốn rule. Từ thư mục gốc, chạy `python -m unittest tests.test_webhook_echo tests.test_splunk_app` để kiểm payload và gói app.

## APP-01

APP-01 đã đóng. Bốn core PS-001, PERSIST-REVIEW, CD-001 và BF-001 thực thi dưới `splunk-system-user`. Các job đều DONE, quét 0 sự kiện, trả 0 kết quả và phát sinh 0 POST. Đối chiếu cuối về cấu hình, ACL, role và index đã đạt. Phạm vi nghiệm thu là danh tính và quyền thực thi. Báo cáo gốc và các local override được giữ cục bộ để rà cấu hình cuối.

## Phạm vi chốt gọn cho bản demo cá nhân

Giữ bốn core và các kết quả E2E đã có; không mở thêm vòng native SCH trong bước chốt tài liệu này. Chưa có kết quả nghiệm thu đầy đủ late visibility/recovery bucket; các thử nghiệm và artifact lỗi vẫn giữ cục bộ. Không đưa số test offline thành claim scheduler/detection đã đạt.

Lượt continuation cuối dừng tại audit index rỗng: Splunk trả HTTP 400, `Invalid latest_time: latest_time must be after earliest_time` với cặp mốc 0/4102444800 của script. Lượt này chưa tới ingest fixture, tạo search riêng hay bật scheduler. Đây là lỗi của công cụ nghiệm thu, không là kết luận rule phát hiện sai. Giữ lỗi trong backlog và giữ nguyên index/reservation/evidence cục bộ; không mở recovery mới để chốt demo.

`SERVICE-001`/lateral movement nằm ngoài phạm vi bản đầu vì runner/cleanup chưa nghiệm thu; cấu hình saved search mặc định hiện chỉ chứa bốn core nói trên. B2-01 giữ nguyên chênh lệch lịch sử 23/20/20 và giới hạn chưa giải thích, không chạy lại lockout. [Protocol EVAL ngắn](baseline-comparison.md) đã được ghi; việc chọn/khóa holdout và đánh giá AI/baseline vẫn chưa thực hiện.

FREEZE-01 còn review cấu hình hiệu lực, rollback, dữ liệu công khai và hướng dẫn dựng demo. Ghi nhận giới hạn không chuyển các mục chưa kiểm chứng thành Đạt. PR giữ Draft; chưa merge hay tạo `spl-frozen-v1` trong bước chốt gọn.

Hướng dẫn trình bày demo và kiểm tra cuối có phạm vi: [demo guide](week5-demo-guide.md). Hướng dẫn này không thay nghiệm thu cài mới hoặc kết luận toàn repo đã sạch dữ liệu nhạy cảm.
