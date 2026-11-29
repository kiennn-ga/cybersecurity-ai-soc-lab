# Tuần 6, ngày 1 — Hợp đồng dữ liệu triage

Bộ fixture tuần 5 có năm payload. Cả năm đặt dữ liệu cảnh báo trong `result`. Bộ chuyển đổi lấy `result.rule_id` và `result.event_key` làm định danh bắt buộc. Thiếu khóa, giá trị `null`, chuỗi rỗng, `N/A` hoặc sai kiểu đều gây lỗi Pydantic. Endpoint ngày 3 sẽ ánh xạ lỗi này sang HTTP 422 và `INVALID_PAYLOAD`.

| Fixture | Rule | Trường then chốt cho baseline |
|---|---|---|
| `ps-001-1.json`, `ps-001-4104.json` | PS-001 | `EventCode`, `CommandLine` |
| `persist-review-4698.json` | PERSIST-REVIEW | `EventCode`, `activity_type` |
| `cd-001-10.json` | CD-001 | `EventCode`, `TargetImage`, `GrantedAccess` |
| `bf-001-4625.json` | BF-001 | `EventCode`, `src_ip`, `failed_events` |

Trường ngữ cảnh vắng mặt, `null`, chuỗi rỗng, `N/A`, `-`, `unknown` hoặc chuỗi `"null"` được quy về `null`. Khi nhận diện các chuỗi này, bỏ qua hoa thường và khoảng trắng ngoài. Các giá trị khác giữ nguyên kiểu và nội dung để đối chiếu `evidence`. `Image` và trường tiến trình cha có thể thiếu trong cả năm mẫu nên không dùng làm điều kiện chung. Baseline ngày 2 kiểm tra `supports_rule()` trước, rồi dùng `missing_context()` cho rule đã biết. Rule lạ hoặc thiếu trường then chốt đều trả `needs_context`.

Đầu ra chung có `event_key`, `severity`, `verdict`, `summary`, `evidence`, `next_steps` và `source`. Các mức severity là `low`, `medium`, `high`, `critical`. Verdict gồm `true_positive`, `false_positive` và `needs_context`. Nguồn gồm `baseline`, `llm-mock` và `llm`.
