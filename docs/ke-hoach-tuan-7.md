# Kế hoạch tuần 7

**Bổ sung ngữ cảnh Splunk cho triage cảnh báo SOC**

Tuần 6 đã có dịch vụ triage (FastAPI) với hai nhánh baseline và LLM, dùng chung schema, kèm 35 test đạt. Tuần 7 thêm một bước: trước khi triage, dịch vụ hỏi Splunk các sự kiện liên quan trên cùng máy quanh thời điểm cảnh báo, rồi đưa chúng vào báo cáo dưới dạng bằng chứng có nguồn gốc.

Phạm vi phù hợp với Project I cá nhân: **một rule (PS-001/4104), một cảnh báo mẫu, một luồng demo bật/tắt chạy lại được**. Kết quả và giới hạn tuần 6 nằm trong [báo cáo tuần 6](week6-work-report.md).

**Đối chiếu với bản định hướng 10 tuần v4.** Hàng tuần 7 trong bản v4 yêu cầu:

- ngữ cảnh qua REST, có chờ lập chỉ mục và dự phòng khi lỗi;
- bộ làm sạch chống prompt injection, có test;
- tham số hóa index và dùng thời gian sự kiện để truy vấn chạy được cả trên `external_validation`;
- cờ bật/tắt enrichment;
- phát lại alert ngoài lab qua hai nhánh ở mức sơ bộ;
- `docs/threat-model.md` bản đầu.

Tuần 6 còn nợ hai việc của bản v4: một lượt gọi model thật và việc đưa cảnh báo ngoài lab vào API. Cả hai là đầu vào của tuần 8, nên tuần này ưu tiên chúng ngay sau phần chính (ngày 6).

**Mục tiêu tuần.** Chạy cùng một cảnh báo hai lượt, không có và có ngữ cảnh Splunk, rồi chỉ ra được:

1. ngữ cảnh lấy từ đâu và đi vào báo cáo ở chỗ nào;
2. khi Splunk lỗi, rỗng hoặc timeout, dịch vụ vẫn trả báo cáo từ payload gốc;
3. dữ liệu từ log không thể sửa câu truy vấn SPL hay prompt hệ thống.

Đo xem ngữ cảnh giúp triage tốt hơn bao nhiêu là việc của tuần 8 (ablation), không thuộc tuần này.

---

## 1. Thiết kế

### 1.1. Vì sao cần ngữ cảnh với PS-001/4104

Event 4104 chỉ ghi nội dung script block. Payload hiện tại vì vậy thiếu thông tin tiến trình: SPL gán `Image = "powershell.exe (Event 4104)"`, còn `ParentImage` và `ParentCommandLine` là `N/A`. Truy vấn Splunk bổ sung đúng phần payload còn thiếu:

| Nguồn | Event | Thông tin thêm |
|---|---|---|
| Sysmon | 1 (tạo tiến trình) | Image, CommandLine, ParentImage, ParentCommandLine, User thật của tiến trình PowerShell |
| Sysmon | 3 (kết nối mạng) | Đích kết nối, ví dụ khi có tải file (T1105) |
| Sysmon | 11 (tạo file) | File được ghi xuống đĩa |

Nhờ vậy, ở tuần 8, hai lượt có và không có ngữ cảnh khác nhau thật, chứ không chỉ lặp lại payload.

### 1.2. Truy vấn an toàn

- **Phạm vi hẹp.** Lấy sự kiện cùng `host`, trong cửa sổ `_time ± 5 phút`, tối đa 30 dòng. Nếu nhiều hơn thì giữ 30 dòng gần `_time` nhất. Mốc thời gian là thời điểm sự kiện, không dùng `now`.
- **Chống SPL injection.**
  - `host` phải khớp `^[A-Za-z0-9][A-Za-z0-9._-]{0,63}$`. Không khớp thì bỏ qua truy vấn và ghi `status = invalid_input`.
  - `_time` phải là số epoch, chấp nhận cả phần thập phân.
  - Thời gian truyền qua tham số REST `earliest_time`/`latest_time`, không nối vào chuỗi SPL.
  - Index chỉ lấy từ allowlist trong cấu hình.
- **Quyền tối thiểu.** Dùng một user Splunk riêng có role chỉ được `search` trên `windows_sysmon` và `windows_powershell`. Không dùng `admin`.
- **TLS.** Splunk Docker dùng chứng chỉ tự ký. Mặc định bật kiểm tra bằng file CA của lab (`SPLUNK_CA_FILE`). Nếu không làm kịp thì ghi rủi ro vào `docs/threat-model.md`, không âm thầm tắt kiểm tra.
- **Giới hạn thời gian.** Timeout REST 5 giây, không retry. Timeout LLM giữ như tuần 6. Tổng hai giá trị phải nhỏ hơn 40 giây. Chờ log được lập chỉ mục là việc của bên gọi, nằm ngoài request.

### 1.3. Hợp đồng dữ liệu

`alert.context` giữ nguyên payload gốc. Ngữ cảnh Splunk nằm trong khối riêng của đầu vào LLM:

```
enrichment:
  status: ok | disabled | invalid_input | empty | timeout | rest_error
  rows:
    - id: ctx-1          # gán theo _time tăng dần, chỉ có nghĩa trong một request
      time: <_time>
      event_code: <EventCode>
      fields: {Image: ..., CommandLine: ..., ParentImage: ...}   # chỉ trường trong allowlist, mỗi trường tối đa 512 ký tự
```

**Thay đổi schema đầu ra.** Chỉ thêm field tùy chọn, mặc định bỏ khỏi JSON khi rỗng:

- `Evidence.source` (`"enrichment"`) và `Evidence.ref` (`"ctx-n"`). Bằng chứng từ payload giữ nguyên định dạng tuần 6.
- `TriageOutput.enrichment`: `{status, rows_used, rest_latency_ms}`.

Khi tắt enrichment, JSON phản hồi phải giống hệt tuần 6, vì [test_week6_triage.py](../tests/test_week6_triage.py) so sánh nguyên văn.

**Kiểm tra bằng chứng enrichment.** Mở rộng bộ kiểm tra trong [llm_client.py](../ai-service/llm_client.py) (khoảng dòng 119–125). Bằng chứng enrichment chỉ hợp lệ khi:

1. `status = ok`;
2. `ref` có trong `rows`;
3. `field` có trong `fields` của dòng đó;
4. `value` khớp giá trị đã cắt độ dài, tức đúng thứ LLM đã nhìn thấy.

Bằng chứng sai bị xử lý giống bằng chứng payload sai ở tuần 6, tức trả `LLM_SCHEMA_MISMATCH`.

**Prompt.** Viết một phiên bản `SOC_TIER1_PROMPT` mới, mô tả khối `enrichment` và cách dẫn `ctx-n`. **Dùng cùng prompt cho cả hai lượt** để khác biệt chỉ đến từ dữ liệu.

**Mock LLM.** Khi `status = ok`, mock dẫn thêm một bằng chứng cố định từ `ctx-1`. Như vậy cặp JSON demo có khác biệt kiểm chứng được mà không cần model thật.

### 1.4. Các luật còn lại

Tuần này làm hoàn chỉnh PS-001. Truy vấn được tách theo `rule_id` để thêm luật mới chỉ cần thêm một mẫu.

- **CD-001 (Sysmon 10):** bản nháp truy vấn, vì đây là luật dùng cho thử ngoài lab với OTRF. Index lấy từ allowlist, gồm cả `external_validation`.
- **PERSIST-REVIEW và BF-001 (4625):** chỉ ghi bảng trường ngữ cảnh cần lấy và index nguồn. Mẫu truy vấn chuyển sang đầu tuần 8.

---

## 2. Lịch làm việc

| Ngày | Việc | Kết quả cuối ngày |
|---|---|---|
| **1** | Kiểm tra lab: Splunk chạy, có log 4104 và Sysmon 1. Chạy tay `PS-001.spl` trên dữ liệu cũ để lấy một alert thật, không chờ scheduler.<br>Tạo user/role chỉ đọc.<br>Chốt mục 1.2–1.3 và cập nhật `.env.example` (bỏ `admin`, timeout 5 giây, thêm `SPLUNK_CA_FILE`, `ENRICHMENT_ENABLED`). | Ghi chú ngắn: lab có hay chưa có dữ liệu và quyền. Nếu chưa có thì cả tuần làm offline và ghi rõ. |
| **2** | Viết `ai-service/splunk_context.py`: kiểm tra đầu vào, dựng truy vấn, gọi REST, lọc trường, cắt độ dài, chọn 30 dòng gần nhất.<br>Test bằng REST giả: có dòng, rỗng, timeout, lỗi HTTP, `host` độc hại, index ngoài allowlist.<br>Bản nháp mẫu truy vấn CD-001. | Module chạy offline, test đạt. |
| **3** | Nối vào `POST /triage` với cờ bật/tắt. Gán `ctx-n`. Thêm field tùy chọn vào schema. Sửa prompt và mock.<br>Chạy cặp bật/tắt trên fixture. | Cặp JSON offline. Test tuần 6 vẫn đạt. |
| **4** | Mở rộng bộ kiểm tra bằng chứng và test: ref hợp lệ, ref không tồn tại, field sai, value lệch, status khác `ok`.<br>Test chỉ thị chèn: log tổng hợp chứa câu giống chỉ thị, xác nhận prompt hệ thống và cấu trúc message giữ nguyên. | Bộ test tuần 7 hoàn chỉnh. |
| **5** | Lượt Splunk thật trên alert của ngày 1. Đối chiếu các dòng REST trả về với một lần search tay trên Splunk Web.<br>Xuất cặp JSON đã làm sạch và file minh chứng. | Cặp JSON thật, hoặc ghi "chưa xác nhận" kèm lý do. |
| **6** | Sửa lỗi còn tồn, chạy lại toàn bộ test.<br>**Ưu tiên 1, nợ từ tuần 6:** một lượt model thật (Gemini gói miễn phí) trên fixture đã làm sạch. Thêm provider qua cấu hình, kiểm tra JSON đúng schema, ghi model, cấu hình và độ trễ.<br>**Ưu tiên 2:** một cảnh báo CD-001 từ OTRF trong `external_validation`, chạy qua baseline và nhánh LLM có/không enrichment, dùng thời gian sự kiện. Chỉ làm khi đã có đầu ra theo từng cảnh báo (`rule_id`, `event_key`). | Kết quả ghi là thử sơ bộ, chưa tính vào số liệu cuối. Việc chưa làm ghi lý do và chuyển tuần 8. |
| **7** | Viết `docs/threat-model.md`, `docs/week7-demo-guide.md`, `docs/week7-work-report.md`. Cập nhật README: sơ đồ luồng và phần tóm tắt dự án.<br>Chạy lại demo từ hướng dẫn. | Bộ tài liệu tuần 7. |

**Nếu trễ, cắt theo thứ tự:**

1. Cảnh báo OTRF ở ngày 6.
2. Bản nháp truy vấn CD-001.
3. TLS kiểm tra bằng CA (chuyển thành rủi ro ghi nhận).
4. Lượt model thật.
5. Lượt Splunk thật (bàn giao bản offline, ghi rõ).

Mỗi mục bị cắt phải ghi vào báo cáo là phần tuần 8 phải làm trước khi chạy đánh giá.

**Không cắt:** test REST lỗi/timeout, test `host` độc hại, test chỉ thị chèn, test kiểm tra bằng chứng và cặp JSON bật/tắt.

---

## 3. Đầu ra và tiêu chí nghiệm thu

| Đầu ra | Vị trí | Đạt khi |
|---|---|---|
| Bộ gọi ngữ cảnh | `ai-service/splunk_context.py` | Bật/tắt được qua cấu hình, index theo allowlist, có giới hạn dòng, độ dài và thời gian. |
| Kiểm thử | `tests/test_week7_enrichment.py` | Đủ các ca ở mục 3.1. Test tuần 6 vẫn đạt. |
| Cặp JSON demo | `evaluation/week7_demo/without_context.json`, `with_context.json` | Cùng `event_key`. Lượt bật có ít nhất một bằng chứng `ctx-n` hợp lệ. |
| File minh chứng | `evaluation/week7_demo/trace.json` | Mỗi lượt ghi: REST thật hay giả, `status`, số dòng, độ trễ REST, ánh xạ `ctx-n` về dòng Splunk gốc. |
| Mô hình mối đe dọa | `docs/threat-model.md` | Một trang: SPL injection, chèn chỉ thị qua log, quyền Splunk, dữ liệu gửi cho provider LLM. |
| Hướng dẫn và báo cáo | `docs/week7-demo-guide.md`, `docs/week7-work-report.md` | Có lệnh chạy, số test đạt thực tế, ghi rõ REST thật hay giả lập. |

### 3.1. Ba ca bắt buộc

Mỗi ca dùng REST giả có bộ đếm số lần gọi và ghi lại đầu vào LLM.

| Ca | Phải chứng minh |
|---|---|
| **Tắt** | REST không được gọi. Phản hồi giống hệt tuần 6. |
| **Bật** | REST được gọi một lần với đúng host, index và cửa sổ thời gian. Đầu vào LLM có các dòng `ctx-n`. Bằng chứng `ctx-n` hợp lệ được chấp nhận, ref không tồn tại bị từ chối. |
| **Lỗi** | Cả timeout và lỗi HTTP vẫn cho báo cáo từ payload, với `enrichment.status` đúng loại lỗi. Đầu vào LLM không có `rows`. |

Nếu cả hai lượt cùng trả `needs_context` thì vẫn đạt. Tuần này kiểm chứng tích hợp và khả năng chịu lỗi, chưa đo chất lượng.

---

## 4. Đáp ứng môn Project I và dùng cho CV

**Với môn học.** Cuối tuần 7 cần có: sản phẩm chạy được qua lệnh trong demo guide, test tự động, báo cáo nêu rõ phần đã làm và phần chưa làm. Mọi số liệu trong báo cáo lấy từ lần chạy thật. Lượt nào dùng mock hoặc REST giả lập đều phải ghi rõ.

**Với CV.** Tuần 7 tạo ra phần đáng kể nhất của dự án: nối SIEM với LLM có kiểm soát. Ghi vào README để người đọc hiểu nhanh trong khoảng 1 phút:

- Sơ đồ luồng: Splunk alert → webhook → FastAPI triage → Splunk REST lấy ngữ cảnh → baseline/LLM → báo cáo JSON có bằng chứng truy được nguồn.
- Ba điểm kỹ thuật: chống SPL injection, cách ly dữ liệu log khỏi prompt hệ thống, mọi bằng chứng LLM đưa ra đều bị kiểm tra ngược về dữ liệu gốc.
- Con số thực tế: số test đạt, số ca lỗi được xử lý, độ trễ REST đo được.

Gợi ý một dòng trên CV, chỉ dùng sau khi tuần 7 đạt và điền số thật:

> Xây dựng lab SOC với Splunk và Sysmon. Phát triển dịch vụ triage cảnh báo (Python, FastAPI) có bổ sung ngữ cảnh qua Splunk REST API. Kiểm tra bằng chứng do LLM trả về, chống SPL injection và chèn chỉ thị. Bao phủ bằng `<N>` test tự động.

Không ghi lên CV các nội dung chưa kiểm chứng, như độ chính xác triage hay model thật, cho tới khi tuần 8 có số liệu.

---

## 5. Chuyển sang tuần 8

Theo bản v4, tuần 8 là tuần nặng nhất: tự động hóa khoảng 10 lượt mỗi kịch bản, chấm mù, chạy ngoài lab chính thức, ablation B/B-. Vì vậy mọi phần tuần 7 chưa xong cần được liệt kê cụ thể trong báo cáo tuần 7, kèm ước lượng công sức.

- Mẫu truy vấn ngữ cảnh cho PERSIST-REVIEW và BF-001 theo bảng ở mục 1.4, cùng CD-001 nếu bản nháp bị cắt.
- Ablation có/không ngữ cảnh trên bộ alert của bốn kịch bản, đo trung vị và p95 độ trễ REST/LLM.
- Chọn model chính và khóa tập holdout trước khi đánh giá. Xem [quy trình gán nhãn và tách dữ liệu](baseline-comparison.md).
- Thử ngoài lab với CD-001 trên OTRF khi đã có đầu ra theo từng cảnh báo. Xem [ánh xạ OTRF tuần 6](week6-otrf-field-mapping.md).
