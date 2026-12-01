# Tuần 7, ngày 3: nối ngữ cảnh Splunk vào `POST /triage`

## 1. Luồng xử lý `mode=llm`

1. Kiểm tra payload như tuần 6 (`TriageInput.from_webhook`).
2. Tính một hạn chót chung: `TRIAGE_DEADLINE_SECONDS`, mặc định 40 giây, tính từ lúc nhận request.
3. Gọi `fetch_context` với dòng webhook gốc và thời gian còn lại trừ 3 giây dự phòng. Khi `ENRICHMENT_ENABLED=false`, bước này trả `disabled` mà không gọi REST.
4. Gọi LLM (mock hoặc provider). Timeout của provider là mức nhỏ hơn giữa `LLM_TIMEOUT_SECONDS` và thời gian còn lại. Nếu đã hết giờ trước khi gọi, trả `504 LLM_TIMEOUT`, giống hành vi lỗi LLM của tuần 6.
5. Nếu enrichment không ở trạng thái `disabled`, gắn khối `enrichment` vào báo cáo: `status`, `reason`, `rows_used`, `rest_latency_ms`, `llm_latency_ms`.

Nhánh baseline (A) chỉ dùng payload và **không bao giờ** gọi Splunk. Lỗi Splunk không bao giờ trở thành mã lỗi `LLM_*`. Lỗi đó chỉ là một `enrichment.status`.

## 2. Thay đổi hợp đồng

| Thành phần | Thay đổi | Giữ tương thích tuần 6 thế nào |
|---|---|---|
| `Evidence` | Thêm `source: "enrichment"` và `ref: "ctx-n"`, cả hai tùy chọn | Khi chưa đặt, hai field bị bỏ khỏi JSON |
| `TriageOutput` | Thêm `enrichment: EnrichmentInfo`, tùy chọn | Bị bỏ khỏi JSON khi enrichment tắt |
| Đầu vào LLM | Thêm khối `enrichment` gồm `status`, và `rows` chỉ khi `ok` | `context` giữ nguyên. `ScriptBlockId` không được thêm vào `context` |
| Prompt | `PROMPT_VERSION = week7-v1`, mô tả `enrichment`, `ctx-n` và cách dẫn bằng chứng | Dùng chung cho cả hai lượt bật/tắt |
| Bộ kiểm tra bằng chứng | Bằng chứng enrichment chỉ hợp lệ khi `status = ok`, `ref` có trong `rows`, `field` có trong dòng đó và `value` khớp giá trị **đã cắt**. Bằng chứng payload không được có `ref` | Nhánh payload giữ nguyên logic |
| Mock LLM | Khi `status = ok`, dẫn thêm `Image` của `ctx-1` và ghi số dòng ngữ cảnh vào summary | Khi tắt, đầu ra giữ đúng như tuần 6 |
| Field do service đặt | `event_key`, `source`, `enrichment` đều do service ghi đè. Model không giả mạo được | Giống cách tuần 6 xử lý `event_key` và `source` |

**Kiểm chứng hồi quy:**

- `tools/export_week6_demo.py --check` vẫn báo `unchanged` cho cả hai file tuần 6.
- Lượt tắt enrichment trên fixture tuần 7 cho phản hồi **giống hệt** `evaluation/week6_demo/llm-mock.json`. Có test riêng cho điều này.

## 3. Fixture và demo

- [Fixture tuần 7](../ai-service/tests/fixtures/week7/README.md) là payload PS-001 có `ScriptBlockId` tổng hợp, kèm một phản hồi `oneshot` giả lập. Fixture tuần 5 không bị sửa.
- `python -B tools/export_week7_demo.py` xuất [without_context.json](../evaluation/week7_demo/without_context.json), [with_context.json](../evaluation/week7_demo/with_context.json) và [trace.json](../evaluation/week7_demo/trace.json). Tham số `--check` so sánh mọi thứ trừ các field `*_latency_ms`.

| Lượt | Gọi REST | `status` | Bằng chứng |
|---|---|---|---|
| Không ngữ cảnh | 0 lần | `disabled` (không có khối `enrichment`) | `EventCode` |
| Có ngữ cảnh (REST giả lập) | 1 lần | `ok`, 2 dòng | `EventCode` và `Image` từ `ctx-1` |

`trace.json` ghi nguồn REST là `simulated` và ánh xạ `ctx-n` về `index`, `_time`, `_cd`. Lượt Splunk thật làm vào ngày 5.

## 4. Kiểm thử

[test_week7_enrichment.py](../tests/test_week7_enrichment.py) có 24 test. Splunk được thay bằng transport giả có đếm số lần gọi. Ở các ca cần xem đầu vào của model, provider được thay bằng bản giả có ghi lại request.

| Ca | Phải chứng minh | Test |
|---|---|---|
| Tắt | 0 lần gọi REST. Phản hồi giống tuần 6. Đầu vào LLM chỉ có `{"status": "disabled"}` | `test_disabled_…`, `test_model_input_when_disabled` |
| Bật | 1 lần gọi với đúng máy, index, cửa sổ và giới hạn dòng. Đầu vào LLM có `ctx-1`, `ctx-2`. Bằng chứng `ctx-n` hợp lệ được chấp nhận, ref không tồn tại bị từ chối | `test_rest_is_called_once_…`, `test_model_input_contains_rows_…`, `test_valid_…`, `test_unknown_row_id_…` |
| Lỗi | Timeout, HTTP 503, kết quả rỗng và cấu hình hỏng đều trả 200 với báo cáo từ payload và đúng `status`. Đầu vào LLM không có `rows`. Provider timeout vẫn là `504 LLM_TIMEOUT` | `FailureTests`, `test_model_input_has_no_rows_…`, `test_provider_timeout_…` |

Các ca bằng chứng khác:

- field không có trong dòng;
- value lệch;
- value chưa cắt so với value đã cắt;
- `status` khác `ok`;
- bằng chứng payload mang `ref`;
- dùng giá trị của dòng enrichment để thay cho field payload;
- model giả mạo khối `enrichment`;
- câu giống chỉ thị nằm trong dòng ngữ cảnh: prompt hệ thống giữ nguyên, câu đó chỉ nằm trong phần dữ liệu.

**Kiểm tra đột biến.** Thử sửa bộ kiểm tra bằng chứng thành "luôn chấp nhận" trong một bản sao tạm thì 4 test thất bại. Các test này bắt được lỗi thật.

**Tổng cộng 134 test đạt** trong venv sạch chỉ cài `requirements.txt`: 81 test cũ, 29 test ngày 2, 24 test ngày 3.

## 5. Ngày 4

Phần lớn việc của ngày 4 đã làm sớm ở ngày 2–3: lọc trường, cắt độ dài, kiểm tra bằng chứng, test chỉ thị chèn. Còn lại:

- Test hạn chót chung: đặt `TRIAGE_DEADLINE_SECONDS` nhỏ, cho REST giả và provider giả đều chậm, rồi đo tổng thời gian.
- Rà các chuỗi chỉ thị chèn khác, gồm chuỗi giả cấu trúc JSON và chuỗi giả `ctx-n`.
- Bắt đầu `docs/threat-model.md` từ các ghi chú ngày 1–3.
