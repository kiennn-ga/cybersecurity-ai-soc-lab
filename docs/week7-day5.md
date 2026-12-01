# Tuần 7, ngày 5: lượt Splunk thật

## 1. Cách chạy

```bash
python -B tools/run_week7_live_demo.py
```

[run_week7_live_demo.py](../tools/run_week7_live_demo.py) chỉ đọc. Script dùng tài khoản `soc_triage_reader` và chứng chỉ đã ghim, đi qua đúng luồng `POST /triage` và **không** thay phần Splunk. Chỉ LLM vẫn là mock offline. Các bước:

1. Chạy `PS-001.spl` để dựng lại dòng webhook của alert demo (`event_key v1:adc76f…`). `_time` lấy theo hợp đồng tuần 5 (`soc_time_text`).
2. Gọi triage hai lượt: `ENRICHMENT_ENABLED=false`, rồi `true`.
3. **Đối chiếu độc lập.** Với mỗi `ctx-n`, đọc lại đúng sự kiện đó theo `index`, `_time` và `_cd`. Đây là đường tra khác hẳn truy vấn nối theo PID của dịch vụ. Sau đó so từng field với giá trị model đã thấy, sau khi làm sạch và cắt độ dài.
4. Kiểm tra tiêu chí "đủ căn cứ" bằng chính bộ kiểm tra bằng chứng của dịch vụ.
5. Ghi file đã làm sạch. Script từ chối ghi nếu tên máy, user hoặc CommandLine thật xuất hiện trong output.

## 2. Kết quả

Kết quả lưu tại [evaluation/week7_demo/live/](../evaluation/week7_demo/live/): `without_context.json`, `with_context.json`, `trace.json`.

| | Không ngữ cảnh | Có ngữ cảnh |
|---|---|---|
| Gọi REST | Không | Có, 1 lần, Splunk thật (`rest_source = splunk_live`) |
| `status` | `disabled` | `ok`, 2 dòng |
| Ngữ cảnh | – | `ctx-1` là chính tiến trình `powershell.exe` (`process`). `ctx-2` là một tiến trình con (`child_process`). Mỗi dòng có Image, CommandLine, ParentImage, ParentCommandLine, User, IntegrityLevel |
| Bằng chứng | `EventCode` (payload) | `EventCode` (payload) và `Image` từ `ctx-1` (enrichment) |
| Verdict | `needs_context` | `needs_context` |

Hai lượt cùng `event_key`, cùng prompt `week7-v1`, cùng mock. Verdict giữ nguyên là đúng kỳ vọng, vì mock không đánh giá nội dung. Khác biệt kiểm chứng được nằm ở đầu vào triage và ở bằng chứng `ctx-1`.

**Đối chiếu độc lập: 2/2 dòng khớp.** Mỗi `_cd` tìm ra đúng 1 sự kiện, đúng EventCode, và cả 6 field khớp với giá trị model đã thấy.

**Tiêu chí "đủ căn cứ": đạt ở cả hai lượt.**

- Mọi bằng chứng trỏ tới một field payload, hoặc tới một `ctx-n` có thật với đúng field và giá trị.
- Con số "2 related event(s)" trong summary khớp với `rows_used`.

**Cấu hình ghi trong `trace.json`:** Splunk 10.6.0.5, tài khoản `soc_triage_reader`, TLS ghim chứng chỉ (SHA-256 `1507bbc6…027615`), cửa sổ ±300 giây, 30 dòng, 512 ký tự, timeout REST 5 giây, hạn chót 40 giây.

**Kiểm tra rò rỉ:** tên máy, user và CommandLine thật của alert không có trong file nào. `trace.json` chỉ lưu tên field, độ dài và kết quả khớp. Bản đầu từng lưu hash rút gọn của giá trị; mình đã bỏ, vì với giá trị ngắn như tên user, hash có thể bị dò ngược bằng cách đoán thử.

**Đối chiếu thủ công (tùy chọn).** Trong Splunk Web, chạy search sau với khoảng thời gian bao quanh `_time` ghi trong `trace.json`:

```
index=windows_sysmon _cd="16:322871" OR _cd="16:322955"
```

## 3. Độ trễ REST

| Lượt | Độ trễ REST |
|---|---|
| Ngày 2 (Splunk đã chạy lâu) | khoảng 300 ms |
| Ngày 5, lần 1, ngay sau khi Splunk khởi động | 3.021 ms |
| Ngày 5, lần 2 đến 5 | 3.384, 2.460, 1.304, 670 ms |

Ngay sau khi Splunk khởi động, độ trễ REST lên khoảng 3,4 giây, gần mức timeout 5 giây, rồi giảm dần khi Splunk đã "ấm". Hệ quả:

- Ngay sau khi bật lab, lượt có ngữ cảnh có thể rơi vào `status = timeout`. Dịch vụ vẫn trả báo cáo từ payload, đúng thiết kế.
- **Tuần 8:** trước khi đo độ trễ hoặc chạy ablation, chạy vài search khởi động. Báo cáo độ trễ phải ghi trạng thái lạnh hay ấm. Nếu thấy nhiều timeout thì cân nhắc tăng `ENRICHMENT_TIMEOUT_SECONDS`, vì hạn chót chung 40 giây vẫn còn dư.

## 4. Đầu ra theo từng cảnh báo cho OTRF

**Chưa có.** Theo [phát hiện ngày 1](week7-day1.md) (mục 7.3), cả 6.026 sự kiện trong `external_validation` có cùng `_time`. Chưa thể dựng alert CD-001 theo từng sự kiện kèm thời gian gốc. Việc thử OTRF ở ngày 6 vì vậy bị chặn và chuyển sang tuần 8.

## 5. Kiểm thử

Ngày 5 không thêm code dịch vụ. Bộ test giữ nguyên **147 test đạt**. Demo offline `export_week7_demo.py --check` vẫn `PASS`.

## 6. Quyết định cho ngày 6

Phần chính của tuần đã đạt:

- demo bật/tắt trên alert thật;
- chỉ ra được ngữ cảnh đến từ đâu và đi vào báo cáo ở đâu;
- có test chứng minh lỗi Splunk vẫn cho báo cáo trong hạn chót.

Ngày 6 làm **ưu tiên 1**: một lượt model thật (Gemini, gói miễn phí) trên **fixture tổng hợp**, không dùng log thật (xem [threat-model](threat-model.md), mục 3). OTRF chuyển sang tuần 8 với lý do ở mục 4.
