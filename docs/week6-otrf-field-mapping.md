# Ánh xạ trường pilot OTRF vào triage tuần 6

Đã rà chỉ đọc bản JSONL chuẩn hóa của pilot `SDWIN-190518202151` (T1003.001). SHA‑256 của cache khớp báo cáo chuẩn hóa. Bảng dưới đây đếm trường có giá trị trên toàn bộ **272 bản ghi Sysmon Event 10** trong cache, trước khi lọc và gom nhóm theo SPL. [Báo cáo chuẩn hóa](../evaluation/pilot_reports/SDWIN-190518202151.json)

| Trường triage | Nguồn và cách ánh xạ | Kết quả trên 272 bản ghi |
|---|---|---|
| `EventCode`, `TargetImage`, `GrantedAccess` | Adapter chuẩn hóa `EventID` thành `EventCode` dạng số. Hai trường còn lại giữ tên. Khi xuất payload theo quy ước của app, biểu diễn `EventCode` dưới dạng chuỗi. | Đủ **272/272** cho cả ba trường ngữ cảnh bắt buộc của CD-001. |
| `Image` | Dùng `SourceImage` của Event 10 làm ảnh tiến trình nguồn, như wrapper pilot đang làm. | `Image` gốc **0/272**. `SourceImage` **272/272**. |
| `host`, `_time` | Dùng `dataset_host` từ `Hostname` nguồn và `event_epoch` từ timestamp đã chuẩn hóa. | Hai trường nguồn đều **272/272**. |
| `User` | Lấy từ `User` hoặc `SourceUser`. Giữ `null` nếu thiếu. Danh tính trên envelope của collector không xác định được tác nhân. | Cả hai trường nguồn đều **0/272**. |
| `CommandLine`, `ParentImage`, `ParentCommandLine` | Giữ `null` cho telemetry gốc bị thiếu. Wrapper pilot có thể dựng mô tả truy cập từ đích và mask cho cột `CommandLine`, nên nếu dùng mô tả đó cần ghi rõ nguồn gốc. | Cả ba trường đều **0/272** trong cache. |
| `signal` | Sinh ở bước SPL từ ngữ cảnh truy cập, sau đó xuất cùng cảnh báo. | Báo cáo pilot lưu `signal` theo nhóm, chưa đóng gói từng alert. |
| `rule_id`, `event_key` | Hai trường bắt buộc do bước tạo cảnh báo cung cấp. Cần áp dụng quy tắc định danh tại bước đó trước khi gửi webhook vào triage. | Cả hai trường đều **0/272** trong cache. Báo cáo pilot tổng hợp cũng chưa có hai trường này. |

Kết quả phù hợp để thiết kế ánh xạ CD-001. Điểm còn thiếu để gọi API bằng dữ liệu pilot là **đầu ra theo từng cảnh báo có `rule_id` và `event_key`**. Khi bổ sung, cần giữ dấu vết định danh theo từng bản ghi. Số đếm hoặc danh sách mask trong dòng tổng hợp không đủ để tạo lại khóa của từng cảnh báo. [Wrapper pilot](../splunk-config/queries/external_pilot_credential.spl) · [Schema triage](../ai-service/schemas.py)

Báo cáo Splunk đã lưu có **1 dòng ưu tiên và 2 dòng review** sau lọc và dedup. Đây là số liệu lịch sử của pilot ở cấp kịch bản. Tuần 6 chỉ đọc cache và đối chiếu trường. Chưa chạy lại SPL hay gọi triage bằng pilot, chưa đánh giá DR/FPR hoặc chất lượng LLM. Dataset đã xem thuộc tập phát triển. [Kết quả pilot](../evaluation/pilot_reports/SDWIN-190518202151-splunk-pilot.json) · [Protocol đánh giá](baseline-comparison.md)
