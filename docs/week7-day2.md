# Tuần 7, ngày 2: bộ gọi Splunk REST

Ngày 2 viết [splunk_context.py](../ai-service/splunk_context.py) và bộ test offline [test_week7_splunk_context.py](../tests/test_week7_splunk_context.py). Module chưa được nối vào `POST /triage`. Việc nối là của ngày 3.

## 1. Cách hoạt động

`fetch_context(rule_id, row, cfg)` nhận dòng kết quả webhook của một cảnh báo, gửi tối đa **một** search `oneshot` và luôn trả về `EnrichmentResult` có `status`. Với các lỗi đã lường trước, hàm không ném exception.

| Bước | Chi tiết |
|---|---|
| Kiểm tra đầu vào | `host` khớp `^[A-Za-z0-9][A-Za-z0-9._-]{0,63}$`. `_time` là epoch. `ScriptBlockId` và `SourceProcessGUID` là GUID. `EventCode` khớp mẫu truy vấn. Sai bất kỳ điều kiện nào thì `invalid_input` và không gọi REST |
| Dựng truy vấn | Mẫu tách theo `rule_id`: PS-001 hoàn chỉnh, CD-001 bản nháp. Thời gian truyền qua `earliest_time`/`latest_time`. Index phải nằm trong `ENRICHMENT_INDEXES` |
| Gọi REST | `POST /services/search/jobs` với `exec_mode=oneshot`. Timeout là mức nhỏ hơn giữa `ENRICHMENT_TIMEOUT_SECONDS` và thời gian còn lại. Truyền thêm `max_time` để Splunk tự dừng search. Không retry |
| Lọc kết quả | Chỉ giữ field trong allowlist theo từng EventCode. Không lấy `_raw`. Bỏ ký tự điều khiển, cắt mỗi field còn 512 ký tự |
| Gán ID | Giữ 30 dòng gần `_time` nhất, rồi gán `ctx-n` theo `_time` tăng dần, sau đó theo `_cd`, rồi index. `trace` ánh xạ `ctx-n` về `index`, `_time`, `_cd` |

## 2. Truy vấn PS-001

Truy vấn dùng một lần gọi REST, có subsearch bên trong:

1. Subsearch tìm sự kiện 4104 cùng máy, cùng `ScriptBlockId`, trong ±2 giây, rồi lấy `ProcessID` (bỏ dấu nháy). Không tìm thấy thì trả `-1`, nên truy vấn ngoài không khớp gì. Không bao giờ rơi về lấy cả cửa sổ thời gian.
2. Truy vấn ngoài lấy Sysmon 1, 3, 10, 11 cùng máy trong ±5 phút và gắn quan hệ với tiến trình:
   - `process`: chính tiến trình. Phải là `powershell.exe`/`pwsh.exe` và được tạo trước alert, để chống trường hợp PID bị dùng lại.
   - `child_process`: tiến trình con có cha là PowerShell.
   - `process_access`: Sysmon 10 có nguồn là PowerShell.
   - `process_io`: Sysmon 3 hoặc 11 của chính tiến trình đó.

**Kết quả trên alert demo** (`event_key v1:adc76f…`, tài khoản `soc_triage_reader`, ghim chứng chỉ): `status = ok`, 2 dòng, khoảng 300 ms.

- `ctx-1` là chính tiến trình `powershell.exe`, có CommandLine, tiến trình cha, User và IntegrityLevel.
- `ctx-2` là một tiến trình con.

Payload 4104 gốc không có các thông tin này.

Lần chạy thử đầu chỉ nhận được `Image` và `ParentImage`. Nguyên nhân là `oneshot` không có `| fields` sẽ chỉ trả field mặc định kèm `_raw`. Đã thêm danh sách field tường minh và `| fields - _raw`.

## 3. TLS: ghim chứng chỉ

Chứng chỉ quản trị của Splunk là chứng chỉ mặc định:

- `CN=SplunkServerDefaultCert`, không có SAN;
- do `SplunkCommonCA` cấp. CA này giống nhau trên mọi bản cài Splunk, nên tin CA này gần như không chứng minh được gì.

Quyết định cho tuần 7 là **ghim đúng chứng chỉ của server**:

- `tools/week7_pin_splunk_cert.py` xuất chứng chỉ ra `.local/splunk-mgmt.pem`. Thư mục này nằm trong `.gitignore`. SHA-256 hiện tại là `1507bbc6…027615`.
- Dịch vụ dùng file này làm điểm tin cậy duy nhất (`VERIFY_X509_PARTIAL_CHAIN`) và tắt kiểm tra hostname (`SPLUNK_TLS_CHECK_HOSTNAME=false`), vì chứng chỉ không có SAN.
- Đã kiểm tra: kết nối bằng chứng chỉ ghim thì thành công. Kết nối bằng kho CA hệ thống, hoặc bật kiểm tra hostname, đều bị từ chối và trả `rest_error`.

Giới hạn: đây là "tin ở lần đầu" (trust on first use). Lần lấy chứng chỉ phải chạy trên máy lab với container cục bộ. Phương án đầy đủ là tự tạo CA và cấp chứng chỉ có SAN cho `127.0.0.1` và `splunk`. Phương án này cần sửa `server.conf` và restart Splunk, nên chuyển thành việc cải tiến. Mục này cần ghi vào `docs/threat-model.md`.

## 4. Kiểm thử

29 test mới, không cần Splunk thật:

| Nhóm | Nội dung |
|---|---|
| Dựng truy vấn | Thời gian nằm trong tham số REST. Đúng máy, index, `ScriptBlockId`, giới hạn dòng, `fields - _raw`. Có điều kiện chống PID bị dùng lại. Bản nháp CD-001 theo GUID |
| Kiểm tra đầu vào | `host` chứa ký tự SPL độc hại (`x" OR index=* "`, `x \| delete`, …), `_time` sai, `ScriptBlockId` sai, thiếu `host`, rule chưa có mẫu, sai EventCode, index ngoài allowlist. Mọi ca đều **không gọi REST** |
| Kết quả | Tắt thì không gọi REST. Thứ tự `ctx-n`. Chỉ giữ field trong allowlist. Bỏ EventCode lạ. Cắt độ dài, bỏ ký tự điều khiển. Giới hạn 30 dòng. Câu giống chỉ thị trong log được giữ nguyên làm dữ liệu. Kết quả rỗng |
| Lỗi | Timeout, HTTP 401/403/500/503, lỗi kết nối, JSON hỏng, thiếu thông tin đăng nhập, timeout lấy theo thời gian còn lại, hết thời gian thì không gọi, lỗi cấu hình TLS |

Toàn bộ test đã commit cộng test mới: **110 test đạt** trên máy (Windows, `.venv-week6`).

## 5. Chuyển sang ngày 3

- Payload webhook phải mang `ScriptBlockId` (PS-001) hoặc `SourceProcessGUID` (CD-001). `TriageInput` hiện bỏ các field này. Ngày 3 truyền dòng webhook gốc cho `fetch_context`, không thêm vào `alert.context`.
- Fixture `ps-001-4104.json` cần thêm `ScriptBlockId` tổng hợp.
- Thêm `SPLUNK_REST_URL`, `SPLUNK_CA_FILE`, `SPLUNK_TLS_CHECK_HOSTNAME` vào `.env` khi chạy lượt thật.
- Chưa làm bản nháp truy vấn cho luật thứ ba. PERSIST-REVIEW và BF-001 chuyển sang tuần 8, đúng như kế hoạch.
