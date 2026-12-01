# Báo cáo công việc tuần 7

**Đề tài** · Xây dựng phòng lab SOC với Splunk và hỗ trợ phân tích cảnh báo

Tuần 7 thêm bước **lấy ngữ cảnh từ Splunk** vào dịch vụ triage của tuần 6. Khi nhận một cảnh báo, dịch vụ hỏi Splunk các sự kiện liên quan trên cùng máy, đưa chúng vào đầu vào của LLM dưới dạng các dòng có mã `ctx-n`, rồi kiểm tra mọi bằng chứng mà LLM dẫn ra phải khớp đúng với payload hoặc với một dòng đó. Khi Splunk lỗi, chậm hoặc không có dữ liệu, dịch vụ vẫn trả báo cáo từ payload gốc trong hạn chót chung.

**Kết quả bàn giao.**

- Demo bật/tắt chạy được trên **một cảnh báo lab thật với Splunk thật**. Đối chiếu độc lập cho thấy **2/2 dòng ngữ cảnh khớp** với dữ liệu gốc.
- **85 test tuần 7** và **35 test tuần 6** đều đạt trong môi trường ảo mới (Python 3.14, Windows).
- Toàn bộ bộ test đã commit tự chạy trên GitHub Actions ở mỗi lần push.
- Có thêm lượt thử với hai model thật (DeepSeek, Gemini) trên dữ liệu tổng hợp.

Tuần 7 kiểm chứng **tích hợp và khả năng chịu lỗi**, chưa đo ngữ cảnh giúp triage đúng hơn bao nhiêu. Việc đo đó dành cho ablation tuần 8.

## Vị trí của tuần 7 trong hệ thống

```text
Cảnh báo (webhook) → POST /triage?mode=llm
                       ├─ kiểm tra host/_time/ScriptBlockId ─→ Splunk REST (oneshot, tài khoản chỉ đọc, TLS ghim)
                       │                                         └─ ≤30 dòng ngữ cảnh, lọc field, cắt 512 ký tự → ctx-1…ctx-n
                       ├─ LLM (mock / DeepSeek / Gemini) nhận: payload + enrichment{status, rows}
                       └─ kiểm tra từng bằng chứng: khớp payload, hoặc khớp đúng dòng ctx-n
Splunk lỗi/chậm/rỗng → enrichment.status = timeout | rest_error | empty, báo cáo vẫn từ payload.
Nhánh baseline (A) không gọi Splunk.
```

## 1. Nhiệm vụ, cơ chế và kết quả

### 1.1. Xác nhận lab và tài khoản chỉ đọc (ngày 1)

**Mục đích.** Kiểm tra lab có đủ dữ liệu cho enrichment trước khi viết code, và tạo một tài khoản Splunk có quyền tối thiểu cho dịch vụ.

**Kết quả.**

- Lab có 5.336 sự kiện PowerShell 4104 và 32.504 sự kiện Sysmon 1. Chạy tay `PS-001.spl` trên dữ liệu cũ ra 5 cảnh báo hợp lệ.
- License Trial sắp hết hạn (2026-12-04) đã được thay bằng Developer License, hạn tới 2027-05-30.
- Tài khoản `soc_triage_reader` chỉ có capability `search`, chỉ đọc 3 index, và mỗi search quét tối đa 1 giờ.

**Phát hiện.** Splunk 10.6 tự gán cho mọi role mới 5 capability mặc định, trong đó `run_collect` cho phép **ghi** vào index. Script tạo role chỉ xin `search`, nhưng role vẫn có quyền ghi. Ghi đè bằng file cấu hình không có tác dụng ngay. Phải sửa qua endpoint `authorization/roles`, rồi **kiểm tra lại bằng chính tài khoản đó**. [Ghi chép ngày 1](week7-day1.md)

### 1.2. Truy vấn ngữ cảnh theo tiến trình (ngày 1–2)

**Mục đích.** Lấy đúng thông tin mà payload 4104 còn thiếu. Sự kiện 4104 chỉ ghi nội dung script block. `Image` trong payload là nhãn do SPL gán, còn tiến trình cha và dòng lệnh của tiến trình đều không có.

**Cơ chế.** Lọc theo máy và ±5 phút ra 81–303 sự kiện Sysmon 1 mỗi cảnh báo, phần lớn không liên quan. Thay vào đó, dịch vụ nối theo tiến trình trong **một lần gọi REST**:

1. Từ `ScriptBlockId`, lấy `ProcessID` của sự kiện 4104.
2. Lấy Sysmon 1 của chính tiến trình PowerShell đó, cùng tiến trình con, Sysmon 10, 3 và 11 của nó.

PID bị dùng lại trong lab: cùng PID 3568 khớp cả `powershell.exe` và `splunk-admon.exe` trong 10 phút. Vì vậy truy vấn bắt buộc tiến trình phải là PowerShell và được tạo trước thời điểm cảnh báo. Mẫu truy vấn tách theo `rule_id`: PS-001 hoàn chỉnh, CD-001 là bản nháp (nối theo GUID).

**Kết quả trên cảnh báo demo.** Truy vấn trả 2 dòng: `ctx-1` là chính tiến trình `powershell.exe` (dòng lệnh, tiến trình cha, user, mức toàn vẹn), `ctx-2` là một tiến trình con. Thời gian khoảng 300 ms khi Splunk đã chạy lâu. [So sánh trước/sau](../evaluation/week7_demo/live/comparison.md)

### 1.3. Nối vào `POST /triage` và hợp đồng bằng chứng (ngày 3)

**Mục đích.** Đưa ngữ cảnh vào triage mà không làm thay đổi hành vi tuần 6, và để mọi bằng chứng truy được về nguồn.

**Cơ chế.**

- Schema chỉ thêm field tùy chọn: `Evidence.source`/`ref` và khối `TriageOutput.enrichment`. Field trống thì không xuất hiện trong JSON.
- Bằng chứng enrichment chỉ hợp lệ khi `status = ok`, `ref` tồn tại, `field` có trong dòng đó, và `value` khớp đúng giá trị **đã cắt** mà model đã thấy. Model không ghi đè được `event_key`, `source` hay `enrichment`.
- Prompt mới dùng chung cho cả hai lượt bật và tắt.

**Kết quả.**

- Khi tắt enrichment, phản hồi **giống hệt** báo cáo tuần 6, có test riêng kiểm tra.
- Ba ca bắt buộc của kế hoạch (tắt / bật / lỗi) đều có test với REST giả có đếm số lần gọi.
- Kiểm tra đột biến: sửa bộ kiểm tra thành "luôn chấp nhận" thì 4 test thất bại. [Ghi chép ngày 3](week7-day3.md)

### 1.4. Hạn chót chung và chống chèn chỉ thị (ngày 4)

**Cơ chế.**

- Mỗi request có hạn chót 40 giây. REST dùng tối đa **một nửa** thời gian còn lại và không retry. LLM dùng phần còn lại.
- Dữ liệu từ log luôn nằm trong message `user` dạng JSON. Trước khi tới model, dữ liệu bị loại ký tự điều khiển, loại ký tự Unicode ẩn (đảo chiều, rộng 0) và cắt độ dài.

**Phát hiện.** Ở bản ngày 3, REST được dùng toàn bộ thời gian còn lại. Test với hạn chót 2 giây cho thấy Splunk chậm có thể ăn hết thời gian của LLM và làm mất báo cáo, trái với điều kiện chốt tuần. Đã sửa thành "tối đa một nửa".

**Kết quả.** 13 test dùng đồng hồ thật, với Splunk và provider giả hành xử như server treo. Ca quan trọng nhất là "chỉ Splunk chậm": vẫn trả 200, báo cáo từ payload, `status = timeout`, nằm trong hạn chót. [Ghi chép ngày 4](week7-day4.md) · [Mô hình mối đe dọa](threat-model.md)

### 1.5. Lượt Splunk thật (ngày 5)

**Cơ chế.** `run_week7_live_demo.py` đi qua đúng luồng `POST /triage` với Splunk thật, tài khoản chỉ đọc và chứng chỉ ghim. Mỗi dòng `ctx-n` được đọc lại bằng một đường tra khác (`index` + `_time` + `_cd`). Script từ chối ghi file nếu tên máy, user hoặc CommandLine thật lọt vào output.

**Kết quả.**

| | Không ngữ cảnh | Có ngữ cảnh |
|---|---|---|
| Gọi REST | 0 lần | 1 lần, Splunk thật |
| Ngữ cảnh | – | 2 dòng (`process`, `child_process`) |
| Bằng chứng | `EventCode` | `EventCode` và `Image` từ `ctx-1` |
| Đối chiếu độc lập | – | 2/2 dòng, 6/6 field mỗi dòng khớp |

Ngay sau khi Splunk khởi động, độ trễ REST lên khoảng 3,0–3,4 giây ở vài lượt đầu, rồi giảm dần còn khoảng 0,6 giây. [Ghi chép ngày 5](week7-day5.md)

### 1.6. Thử model thật (ngày 6)

**Phạm vi.** Thử tích hợp sơ bộ, không tính vào số liệu cuối. Chỉ dùng fixture tổng hợp, Splunk giả lập, không gửi log lab ra ngoài.

**Kết quả với prompt `week7-v3`:**

| Model | Không ngữ cảnh | Có ngữ cảnh |
|---|---|---|
| `deepseek-flash`, không thinking, model chính cho tuần 8 | 3/3 đạt, `needs_context` | 3/3 đạt, `needs_context`, dẫn 6–7 bằng chứng `ctx-n` |
| `gemini-3.1-flash-lite`, gói miễn phí | 2/2 đạt, `false_positive` | 2/2 đạt, `true_positive` |

**Phát hiện.**

1. **Model thật trộn nguồn bằng chứng, và bộ kiểm tra chặn được.**
   - Gemini gán một giá trị của `ctx-1` vào payload (3/3 lần, prompt v1).
   - DeepSeek dẫn `rule_id` làm bằng chứng (prompt v2).

   Cả hai trường hợp đều bị từ chối trước khi tới người phân tích. Phương án là sửa prompt, giữ nguyên độ chặt của bộ kiểm tra.
2. **Verdict nhạy với model và câu chữ prompt.** Trên cùng dữ liệu, DeepSeek luôn thận trọng, còn Gemini đổi kết luận khi có ngữ cảnh. Gemini cũng đổi verdict giữa v2 và v3, dù phần sửa chỉ nói về bằng chứng. Fixture không có nhãn, nên chưa nói được model nào đúng.
3. Gói miễn phí của Gemini gặp 503 (quá tải) và timeout. DeepSeek trả phí chạy ổn định, 1,7–2,9 giây mỗi lượt, tổng chi phí dưới 0,01 USD.

[Ghi chép ngày 6](week7-day6.md)

## 2. Đối chiếu với tiêu chí nghiệm thu của kế hoạch

| Đầu ra ([kế hoạch](ke-hoach-tuan-7.md), mục 3) | Trạng thái |
|---|---|
| Bộ gọi ngữ cảnh `splunk_context.py` | **Đạt.** Bật/tắt qua cấu hình, index theo allowlist, giới hạn dòng, độ dài và thời gian, mẫu theo `rule_id` |
| Kiểm thử offline | **Đạt.** 85 test tuần 7: bật/tắt, có kết quả, rỗng, timeout, thiếu trường, lỗi REST, `host` chứa ký tự SPL độc hại, nhiều `rule_id`, chỉ thị chèn, bằng chứng hợp lệ và không hợp lệ, hạn chót chung. Test tuần 6 vẫn đạt |
| Cặp JSON minh họa | **Đạt**, có hai cặp: [offline](../evaluation/week7_demo/) và [lab thật](../evaluation/week7_demo/live/). Cùng `event_key`, mọi bằng chứng trỏ tới payload hoặc một `ctx-n` |
| File minh chứng | **Đạt.** `trace.json` ghi có gọi REST không, nguồn thật hay giả lập, `status`, độ trễ, ánh xạ `ctx-n` về dòng Splunk. Bản lab thật có thêm kết quả đối chiếu độc lập |
| `docs/threat-model.md` | **Đạt (bản đầu).** 14 mối đe dọa, mỗi biện pháp trỏ về test hoặc lần kiểm tra trên lab, kèm phần rủi ro còn lại |
| Hướng dẫn và báo cáo | **Đạt.** [week7-demo-guide.md](week7-demo-guide.md) đã được chạy lại trong môi trường ảo mới |

**Điều kiện chốt tuần:** đạt.

- Có demo bật/tắt trên cùng một cảnh báo thật.
- Chỉ ra được ngữ cảnh đến từ đâu (`trace.json`, `comparison.md`).
- Có test chứng minh lỗi Splunk vẫn cho báo cáo trong hạn chót (`test_slow_splunk_alone_still_yields_a_report`).

## 3. Phần chưa làm và giới hạn

- **OTRF (CD-001 ngoài lab): chưa làm.** Cả 6.026 sự kiện trong `external_validation` có cùng `_time`. Lúc nạp, thời gian gốc không được đọc, nên chưa truy vấn được theo thời gian sự kiện. Cần nạp lại trước.
- **Mẫu truy vấn cho PERSIST-REVIEW và BF-001: chưa có.** Đã có bảng trường cần lấy ([ngày 1](week7-day1.md), mục 6).
- **Chống chèn chỉ thị trên model thật: chưa đo.** Test hiện chỉ chứng minh cấu trúc message đúng.
- **Dữ liệu gửi cho provider chưa được che danh tính.** Vì vậy chưa gửi log lab cho model thật nào. DeepSeek xử lý dữ liệu ở Trung Quốc, nên bước che danh tính là điều kiện bắt buộc.
- **TLS** đang ghim chứng chỉ mặc định của Splunk, kiểu "tin ở lần đầu", không kiểm tra hostname. Chưa tự tạo CA và chứng chỉ có SAN.
- `srchMaxTime = 30 giây` của role chỉ có hiệu lực sau lần restart Splunk kế tiếp. Còn một stanza thừa trong `apps/search/local/authorize.conf` chưa dọn.
- Webhook từ Splunk tới dịch vụ chưa được xác thực.
- Prompt đã được sửa hai lần trên fixture tổng hợp. Đây là dữ liệu phát triển, không thuộc tập đánh giá.

## 4. Chuyển sang tuần 8

1. Chốt **model chính `deepseek-flash` (không thinking)** và **prompt `week7-v3`** trước khi đo. Không sửa prompt trên tập kiểm.
2. Viết bước **che danh tính** (`host`, `User`, đường dẫn người dùng trong `CommandLine`) trước khi gửi log lab cho provider.
3. Viết mẫu truy vấn ngữ cảnh cho PERSIST-REVIEW và BF-001 trước khi chạy ablation B/B- trên bốn kịch bản.
4. Nạp lại `external_validation` có trích thời gian gốc, rồi thử CD-001 qua hai nhánh.
5. Đo độ trễ: chạy vài search khởi động trước, ghi rõ Splunk đang lạnh hay ấm và giờ cao điểm hay thấp điểm. Tách số liệu REST và LLM, báo trung vị và p95. Ghi tỷ lệ 503/timeout thành chỉ số riêng.
6. Đo độ ổn định: tỷ lệ verdict đổi khi chạy lại cùng một cảnh báo. Đo riêng tỷ lệ kết luận chắc chắn khi bằng chứng mỏng.
7. Quyết định cách đếm khi một hoạt động sinh hai cảnh báo PS-001 (Sysmon 1 và 4104 cách nhau 0,4 giây).
8. Cân nhắc retry LLM khi gặp 503, nếu hạn chót còn đủ thời gian.

## 5. Tài liệu và mã

| Nội dung | Vị trí |
|---|---|
| Kế hoạch tuần 7 | [ke-hoach-tuan-7.md](ke-hoach-tuan-7.md) |
| Ghi chép từng ngày | [ngày 1](week7-day1.md) · [2](week7-day2.md) · [3](week7-day3.md) · [4](week7-day4.md) · [5](week7-day5.md) · [6](week7-day6.md) |
| Hướng dẫn demo | [week7-demo-guide.md](week7-demo-guide.md) |
| Mô hình mối đe dọa | [threat-model.md](threat-model.md) |
| Bộ gọi ngữ cảnh | [splunk_context.py](../ai-service/splunk_context.py) |
| Tích hợp triage, hạn chót | [main.py](../ai-service/main.py), [llm_client.py](../ai-service/llm_client.py), [schemas.py](../ai-service/schemas.py) |
| Kiểm thử | `tests/test_week7_*.py` (5 file, 85 test) |
| Kết quả demo | [week7_demo/](../evaluation/week7_demo/) · [week7_demo/live/](../evaluation/week7_demo/live/) · [week7_llm_trial/](../evaluation/week7_llm_trial/) |
