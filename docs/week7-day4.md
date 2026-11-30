# Tuần 7, ngày 4: hạn chót chung và chống chèn chỉ thị

## 1. Thay đổi

| Thay đổi | Lý do |
|---|---|
| **REST chỉ dùng tối đa một nửa thời gian còn lại** ([main.py](../ai-service/main.py)) | Ở ngày 3, REST được dùng toàn bộ thời gian còn lại. Test với hạn chót 2 giây cho thấy Splunk chậm có thể ăn hết thời gian của LLM, khiến request trả `504` mà không có báo cáo. Điều đó trái với điều kiện chốt tuần: lỗi Splunk vẫn phải cho ra báo cáo trong hạn chót. Với cấu hình mặc định (40 giây, REST 5 giây), timeout REST vẫn là 5 giây |
| Khoảng dự phòng cuối request cấu hình được (`TRIAGE_RESERVE_SECONDS`, mặc định 3 giây, tối đa một nửa hạn chót) | Để test được với hạn chót nhỏ. Giá trị hỏng (`nan`, `inf`, âm, chữ) thì quay về mặc định |
| Loại ký tự Unicode nhóm `Cf` khỏi dữ liệu ngữ cảnh ([splunk_context.py](../ai-service/splunk_context.py)) | Ký tự đảo chiều (U+202E) và ký tự rộng 0 (U+200B) có thể giấu chữ khỏi người đọc báo cáo trong khi model vẫn thấy |

## 2. Kiểm thử

[test_week7_hardening.py](../tests/test_week7_hardening.py) có 13 test. Phần hạn chót dùng đồng hồ thật, hạn chót 2 giây. Splunk và provider giả hành xử như server treo: chờ đúng bằng timeout được giao rồi báo hết giờ.

| Ca | Kết quả |
|---|---|
| Splunk và provider cùng chậm | Tổng thời gian dưới 2,5 giây. REST nhận tối đa một nửa thời gian. Trả `504 LLM_TIMEOUT`, giống tuần 6 |
| Chỉ provider chậm | Provider nhận timeout nhỏ hơn 2 giây, không phải `LLM_TIMEOUT_SECONDS=30` |
| **Chỉ Splunk chậm** | **Trả 200 với báo cáo từ payload, `enrichment.status = timeout`, trong hạn chót.** Đây là điều kiện chốt tuần |
| `ENRICHMENT_TIMEOUT_SECONDS` nhỏ hơn nửa thời gian còn lại | Dùng đúng giá trị cấu hình |
| Hạn chót cấu hình hỏng | Quay về 40 giây |
| Giả cấu trúc JSON hoặc giả `ctx-9` trong log | Vẫn chỉ có `ctx-1`, `ctx-2`. Bằng chứng dẫn `ctx-9` bị từ chối |
| Giả vai `SYSTEM:`, giả thẻ, chép lại prompt | Prompt hệ thống giữ nguyên, vẫn đúng 2 message, câu chèn chỉ nằm trong dữ liệu |
| Unicode ẩn, field quá dài, field lạ hoặc `_raw` | Bị loại hoặc cắt trước khi tới model |

**Tổng cộng 147 test đạt** trong venv sạch: 81 test cũ và 66 test tuần 7. `export_week6_demo.py --check` và `export_week7_demo.py --check` đều `PASS`.

## 3. Tài liệu

[threat-model.md](threat-model.md) bản đầu có 14 mối đe dọa. Mỗi biện pháp trỏ về test hoặc lần kiểm tra trên lab đã chứng minh nó. Tài liệu cũng có phần dữ liệu gửi cho provider và phần rủi ro còn lại.

## 4. Ngày 5

- Lượt Splunk thật trên alert demo (`event_key v1:adc76f…`): xuất cặp JSON thật đã làm sạch, và đối chiếu từng dòng REST với một lần search tay riêng.
- Kiểm tra tiêu chí "đủ căn cứ": mọi nhận định trỏ tới một trường payload hoặc một `ctx-n`.
- Kiểm tra xem đã có đầu ra theo từng cảnh báo cho OTRF chưa. Theo phát hiện ngày 1 (mục 7.3) thì chưa, vì `external_validation` chưa có thời gian sự kiện.
