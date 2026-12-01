# Fixture tuần 7

Dữ liệu tổng hợp cho phần bổ sung ngữ cảnh Splunk. Không chứa log thật.

- `ps-001-4104-enrichment.json` là bản sao của [`payloads/ps-001-4104.json`](../payloads/ps-001-4104.json), đổi `run_id` và thêm `ScriptBlockId` tổng hợp. Fixture tuần 5 cố ý bỏ định danh tiến trình, nên không sửa trực tiếp file đó. `event_key` giữ nguyên để đối chiếu với demo tuần 6.
- `splunk-context-ps-001.json` là phản hồi giả lập của `POST /services/search/jobs` (`oneshot`). Cấu trúc theo lần chạy thật trên lab ngày 2: một dòng `process` là chính tiến trình PowerShell, một dòng `child_process`. Mọi giá trị đường dẫn, lệnh, user và thời điểm đều là giá trị tổng hợp.
