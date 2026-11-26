# Kế hoạch tuần 6 — Triage cảnh báo SOC

**Phạm vi:** Project I cá nhân, một sinh viên. Kế hoạch trải trong **một tuần**, gồm năm ngày làm việc và hai ngày dự phòng, có thể sắp xếp theo lịch học.

**Mục tiêu:** Từ một payload webhook đã làm sạch của tuần 5, tạo báo cáo triage JSON bằng hai nhánh dùng chung schema: baseline theo luật và LLM qua FastAPI. Demo chạy được với LLM giả và fixture có sẵn.

## Phạm vi và thứ tự làm

| Ngày | Việc làm | Kết quả cần có |
|---|---|---|
| 1 | Đọc 5 fixture tuần 5. Chốt trường bắt buộc, enum, trường ngữ cảnh có thể `null` và trường then chốt theo từng `rule_id`. | Có ánh xạ payload vào schema Pydantic và bảng xử lý trường thiếu. |
| 2 | Viết `baseline_triage.py` với luật dễ giải thích. | Baseline chạy offline trên 5 fixture và trả JSON hợp lệ. |
| 3 | Tạo endpoint FastAPI `POST /triage` và nối LLM giả qua `llm_client.py`. | Hai chế độ nhận cùng đầu vào và trả cùng schema. |
| 4 | Viết prompt SOC Tier-1, thêm cấu hình model qua biến môi trường và xử lý các lỗi theo hợp đồng bên dưới. | Các nhánh lỗi trả đúng mã HTTP và thân JSON. |
| 5 | Viết test offline. Lưu cặp JSON từ cùng fixture, đọc lại hai `summary` để đối chiếu với `evidence` và viết hướng dẫn demo. | Test đạt và có thể tái lập demo offline. |
| 6–7 | Chạy lại từ đầu theo hướng dẫn, sửa lỗi và chốt báo cáo. Nếu demo đã đạt và có khóa API cùng ngân sách, thử tối đa 1–2 lần với fixture đã làm sạch. | Bản bàn giao ghi rõ test đã chạy và kết quả nào dùng LLM giả hoặc thật. |

## Thiết kế tối thiểu

### Đầu vào và đầu ra

`rule_id` và `event_key` là trường bắt buộc, dùng để chọn luật và đối chiếu hai nhánh. Thiếu một trong hai trả HTTP 422 với mã `INVALID_PAYLOAD`. Các trường ngữ cảnh như `Image`, `CommandLine`, `ParentImage`, `ParentCommandLine`, `User`, `host` và `_time` được phép `null`. Payload hợp lệ nhưng thiếu trường then chốt để triage trả `verdict = needs_context`. Demo gọi dịch vụ trực tiếp bằng fixture, còn receiver tuần 5 hoạt động độc lập.

| Trường đầu ra | Hợp đồng chung |
|---|---|
| `event_key` | Khóa lấy từ payload để đối chiếu hai nhánh. |
| `severity` | `low`, `medium`, `high`, `critical`. |
| `verdict` | `true_positive`, `false_positive`, `needs_context`. |
| `summary` | Tóm tắt ngắn, mỗi nhận định có căn cứ trong payload. |
| `evidence` | Danh sách cặp `{field, value}` trích từ payload. |
| `next_steps` | Danh sách bước đề xuất cho người phân tích. |
| `source` | `baseline`, `llm-mock` hoặc `llm`, theo nhánh thực tế. |

### Hợp đồng lỗi

Chế độ `llm` trả lỗi có cấu trúc khi gặp sự cố. Người gọi có thể chọn `baseline` trong một lượt riêng. Thân lỗi có các trường `error.code`, `error.message` và `error.mode`. Đăng ký handler cho `RequestValidationError` để lỗi 422 của FastAPI dùng cùng cấu trúc.

| Mã lỗi | HTTP | Trường hợp |
|---|---:|---|
| `INVALID_PAYLOAD` | 422 | Đầu vào sai schema. |
| `LLM_UNAVAILABLE` | 503 | Thiếu khóa API khi gọi model thật hoặc API không hoạt động. |
| `LLM_TIMEOUT` | 504 | LLM vượt thời gian chờ. |
| `LLM_BAD_JSON` | 502 | Phản hồi LLM sai cú pháp JSON. |
| `LLM_SCHEMA_MISMATCH` | 502 | JSON hợp lệ nhưng sai schema đầu ra. |

### Kiểm thử offline

- Chạy cả 5 fixture qua baseline và kiểm schema. Đưa một fixture qua cả hai chế độ để kiểm cùng `event_key` và đúng `source`.
- Kiểm đủ năm mã lỗi, gồm cả HTTP status và thân JSON. Dùng LLM giả để mô phỏng lỗi, không cần mạng hay khóa API.
- Đặt chuỗi chèn chỉ thị trong một fixture tổng hợp. Test mock kiểm chuỗi vẫn nằm ở phần dữ liệu và phần chỉ thị của prompt giữ nguyên. Khả năng chống chèn chỉ thị của model thật để đánh giá sau.
- Với cả hai nhánh, kiểm từng mục `evidence` có trường thật và giá trị khớp đầu vào. Đọc lại hai `summary` demo để đối chiếu từng nhận định với bằng chứng và ghi kết quả vào báo cáo.
- Lượt gọi API thật chỉ dùng fixture đã làm sạch. Khóa API và cấu hình model lấy từ biến môi trường.

## Điều kiện chốt tuần

1. Có hướng dẫn từ repo đến một lượt demo offline bằng fixture. Hai JSON từ cùng đầu vào đều hợp lệ, có cùng `event_key` và `source` tương ứng.
2. Test schema, baseline, nhánh lỗi LLM và kiểm chứng `evidence` đạt. Ghi cách chạy, số test thực tế và kết quả đọc lại hai `summary`.
3. Ghi rõ fixture tuần 5 là dữ liệu phát triển đã xem. Để đánh giá A/B, chọn holdout riêng và khóa theo [protocol đánh giá](baseline-comparison.md) trước khi đo. Cặp JSON minh họa chỉ chứng minh hai nhánh chạy được.

Trong kế hoạch 10 tuần, tuần 6 còn có chuẩn hóa field và chạy SPL sơ bộ trên 2–3 dataset ngoài lab. Với phạm vi cá nhân, phần này là **mở rộng tối đa một giờ** nếu demo đã đạt. Chỉ rà mapping trên pilot OTRF đã có và ghi trường thiếu hoặc khác tên. Đánh giá ngoài lab chính thức dành cho giai đoạn sau khi chốt manifest, snapshot luật và holdout. Nếu hết giờ, ưu tiên baseline, schema chung và demo qua LLM giả. Enrichment qua Splunk REST, đánh giá hiệu quả AI và triển khai tự động nằm ngoài phạm vi tuần này.

## Đầu ra bàn giao bắt buộc

| Đầu ra | Tên hoặc vị trí dự kiến | Tiêu chí nghiệm thu |
|---|---|---|
| Schema triage dùng chung | `ai-service/schemas.py` | Pydantic kiểm tra trường bắt buộc, trường ngữ cảnh nullable và hợp đồng đầu ra, gồm enum và `source`. |
| Baseline theo luật | `ai-service/baseline_triage.py` | Chạy offline trên cả 5 fixture tuần 5, trả kết quả hợp lệ và dùng `needs_context` khi thiếu căn cứ. |
| Dịch vụ triage | `ai-service/main.py` | FastAPI có `POST /triage` với hai chế độ `baseline` và `llm`. Cùng một fixture gọi được qua cả hai chế độ. |
| Prompt và bộ gọi LLM | `ai-service/llm_client.py` và prompt SOC Tier-1 | Dùng LLM giả cho demo offline. Model được cấu hình qua biến môi trường. Timeout và phản hồi sai schema trả lỗi có cấu trúc. |
| Bộ kiểm thử offline | `tests/test_week6_triage.py` | Bao phủ các mục kiểm thử offline bên trên. Ghi số test đạt thực tế sau khi chạy. |
| Hai JSON minh họa | `evaluation/week6_demo/baseline.json` và `evaluation/week6_demo/llm-mock.json` | Cùng một fixture, cùng schema, có thể đối chiếu kết quả theo `event_key`. Ghi rõ đầu ra LLM đến từ mock. |
| Hướng dẫn chạy và báo cáo ngắn | `docs/week6-demo-guide.md` và `docs/week6-work-report.md` | Có lệnh cài phụ thuộc, chạy dịch vụ, gửi fixture và chạy test. Báo cáo ghi kết quả, giới hạn và trạng thái holdout. |

**Đầu ra tùy chọn:** một JSON có `source = llm` từ lượt gọi API thật bằng fixture đã làm sạch, ghi chú mapping field trên pilot OTRF, hoặc retry/cache nếu còn giờ sau khi demo và test đã đạt. Kết quả tuần 5 làm đầu vào theo [báo cáo công việc](week5-work-report.md).

Trước khi chốt, kiểm tra hai liên kết tới báo cáo tuần 5 và protocol đánh giá. Ghi nhận trong kế hoạch 10 tuần rằng phần SPL ngoài lab được dời sang giai đoạn sau.
