# Báo cáo công việc tuần 6

**Đề tài** · Xây dựng phòng lab SOC với Splunk và hỗ trợ phân tích cảnh báo

Tuần 6 xây dựng dịch vụ **triage cảnh báo SOC**, tức bước đọc cảnh báo, tổng hợp bằng chứng và đề xuất việc cần kiểm tra sau khi Splunk phát hiện sự kiện. Dịch vụ nhận payload webhook theo cấu trúc tuần 5 rồi tạo báo cáo JSON bằng hai nhánh dùng chung hợp đồng dữ liệu. Nhánh baseline áp dụng quy tắc cố định. Nhánh mô hình ngôn ngữ lớn (LLM) sử dụng bộ giả lập trong bản demo.

**Kết quả bàn giao.** Demo offline đã chạy thành công trong môi trường ảo Python 3.14 mới trên Windows, với **35/35 kiểm thử đạt**. Hai báo cáo JSON từ cùng một cảnh báo tái lập được. Phần mở rộng OTRF rà ánh xạ trường trên **272 bản ghi nguồn Sysmon Event 10** trong cache chuẩn hóa, trước khi lọc và gom nhóm cảnh báo.

## Vị trí của tuần 6 trong hệ thống

Ở tuần 5, Splunk chạy luật phát hiện trên log Windows/Sysmon và gửi cảnh báo dưới dạng webhook. Tầng triage tuần 6 tiếp nhận *dữ liệu của cảnh báo đã được tạo*, rồi giúp người phân tích quyết định nên xem bằng chứng nào và kiểm tra gì tiếp theo. Ví dụ, mã sự kiện PowerShell 4104 cho biết có bản ghi về nội dung script block. Để kết luận hoạt động có đáng ngờ hay không, người phân tích còn cần xem nội dung, người thực hiện và bối cảnh vận hành.

Trong demo tuần 6, mẫu JSON đã làm sạch được gửi trực tiếp vào FastAPI bằng TestClient. Receiver webhook và scheduler của Splunk không tham gia lượt demo này. Vì vậy, kết quả tuần 6 xác nhận phần xử lý từ **payload cảnh báo đến báo cáo triage**. Kiểm chứng đường truyền log đến webhook được ghi riêng trong báo cáo tuần 5. [Báo cáo tuần 5](week5-work-report.md)

```text
Fixture webhook → POST /triage → Kiểm tra và chuẩn hóa dữ liệu
                                  ├─ baseline → JSON theo quy tắc
                                  └─ llm      → JSON từ mock trong demo
Hai đầu ra dùng cùng hợp đồng dữ liệu và event_key.
```

## 1. Nhiệm vụ, cơ chế và kết quả

### Chuẩn hóa dữ liệu cảnh báo

**Mục đích và cơ chế.** Dùng Pydantic để chuyển phần `result` trong webhook thành đầu vào triage thống nhất. Hai trường `rule_id` và `event_key` lần lượt xác định rule và liên kết các báo cáo về cùng cảnh báo. Các trường ngữ cảnh vắng hoặc có giá trị giữ chỗ như `N/A` và `unknown` được xử lý là thiếu. Đầu ra chung có mức ưu tiên, kết luận, tóm tắt, bằng chứng, bước đề xuất và nguồn tạo báo cáo.

Quá trình chuẩn hóa có hai bước:

1. Kiểm tra `result` là object JSON, sau đó xác thực `rule_id` và `event_key` là chuỗi hợp lệ. Dịch vụ dùng lại `event_key` từ payload để nối kết quả của hai nhánh.
2. Lấy các trường ngữ cảnh mà triage hỗ trợ, chẳng hạn `EventCode`, `CommandLine` và `host`. Trường thiếu được quy về `null`. Giá trị hợp lệ giữ nguyên kiểu, kể cả số `0`. Bước này giúp kiểm tra bằng chứng mà vẫn giữ được khác biệt giữa số và chuỗi.

| Trường đầu ra | Vai trò khi phân tích |
|---|---|
| `event_key` | Đối chiếu hai báo cáo về cùng một cảnh báo. |
| `severity` | Mức ưu tiên xử lý, gồm `low`, `medium`, `high` và `critical`. |
| `verdict` | Trạng thái đánh giá, gồm `true_positive`, `false_positive` và `needs_context`. |
| `summary` | Tóm tắt cho người đọc. |
| `evidence` | Danh sách cặp `{field, value}` có thể đối chiếu với dữ liệu đầu vào. |
| `next_steps` | Những bước kiểm tra tiếp theo cho người phân tích. |
| `source` | Bản demo lưu hai giá trị `baseline` và `llm-mock`. Giá trị `llm` được dành cho nhánh gọi provider và đã được kiểm tra với phản hồi HTTP giả lập. |

**Ví dụ xử lý.** Với PS-001, nếu webhook thiếu `event_key` thì API trả `422` vì chưa thể định danh cảnh báo. Nếu hai định danh hợp lệ nhưng `CommandLine` là `unknown`, API vẫn chấp nhận cảnh báo và trả `needs_context`. Hai trường hợp cần hành động khác nhau. Trường hợp đầu cần sửa payload, còn trường hợp sau cần tìm thêm telemetry.

**Kết quả và ý nghĩa.** Cả **5 fixture đã làm sạch** đi qua schema. Payload thiếu định danh bắt buộc trả HTTP `422 INVALID_PAYLOAD`. Cảnh báo hợp lệ nhưng thiếu ngữ cảnh vẫn có thể trả `needs_context`, giúp người phân tích biết dữ liệu nào cần bổ sung. [Hợp đồng dữ liệu](week6-day1-schema.md) · [Mã schema](../ai-service/schemas.py)

### Xây baseline theo quy tắc

**Mục đích và cơ chế.** Tạo đầu ra đối chứng có thể giải thích và lặp lại khi đánh giá LLM sau này. Baseline kiểm tra trường cần thiết theo từng rule, lấy bằng chứng từ cảnh báo gốc và gán mức ưu tiên cùng bước rà soát theo bảng quy tắc.

| Rule | Ngữ cảnh cần thiết | Ưu tiên và hướng kiểm tra |
|---|---|---|
| PS-001 | `EventCode`, `CommandLine` | `medium`. Xem nội dung PowerShell và bối cảnh thực thi. |
| PERSIST-REVIEW | `EventCode`, `activity_type` | `low`. Xác minh thay đổi duy trì hiện diện có được phép hay không. |
| CD-001 | `EventCode`, `TargetImage`, `GrantedAccess` | `high`. Rà tiến trình đích và quyền truy cập được cấp. |
| BF-001 | `EventCode`, `src_ip`, `failed_events` | `medium`. Đối chiếu số lần đăng nhập thất bại với hoạt động dự kiến. |

Khi gặp rule đã biết, baseline đưa các trường bắt buộc và một số trường bổ trợ có giá trị vào `evidence`. Nếu thiếu trường, báo cáo nêu tên trường cần lấy lại. Với rule chưa được hỗ trợ, baseline hướng người dùng rà cảnh báo gốc. Toàn bộ bước này dùng dữ liệu đã nhận và bảng quy tắc trong code, nên có thể chạy offline.

**Kết quả và ý nghĩa.** Baseline xử lý được cả 5 fixture thuộc bốn rule PS-001, PERSIST-REVIEW, CD-001 và BF-001. Bản hiện tại trả `needs_context` để chuyển quyết định cho người phân tích. Mức `severity` biểu thị ưu tiên rà soát theo rule. Cách này tạo mốc đối chiếu về cấu trúc báo cáo, bằng chứng và hướng xử lý. [Mã baseline](../ai-service/baseline_triage.py)

### Tích hợp API triage và nhánh LLM

**Mục đích và cơ chế.** FastAPI cung cấp `POST /triage` với chế độ `baseline` và `llm`. Ở chế độ `llm`, dịch vụ mặc định dùng mock. Bộ gọi model thật đọc cấu hình từ biến môi trường và tách prompt hướng dẫn phân tích SOC tuyến đầu khỏi dữ liệu cảnh báo. Dịch vụ kiểm tra schema phản hồi và đối chiếu từng giá trị bằng chứng với đầu vào trước khi trả kết quả.

API dùng tham số `mode` để chọn nhánh. Khi không truyền tham số, API chọn `baseline`. Lựa chọn `mode=llm` đưa cảnh báo vào nhánh LLM, và cấu hình provider quyết định dùng mock hay gọi dịch vụ bên ngoài. Mock tạo báo cáo cố định từ dữ liệu hiện có để kiểm luồng. Khi bật model thật, ứng dụng còn đọc tên model, API key, thời gian chờ và giới hạn token từ biến môi trường.

Trong request gửi provider, **prompt** là phần chỉ dẫn cho mô hình, còn **payload** là dữ liệu cần phân tích. Hai phần được gửi trong hai message riêng. Nếu văn bản bên trong log có dạng một chỉ thị, ứng dụng vẫn đặt nó trong phần dữ liệu. Khi nhận phản hồi, ứng dụng tự gắn `event_key` và `source`, rồi dùng Pydantic để kiểm tra cấu trúc. Kết luận phân loại khi thiếu ngữ cảnh bắt buộc hoặc bằng chứng sai giá trị sẽ bị từ chối.

| Tình huống | Phản hồi của API | Ý nghĩa với bên gọi |
|---|---|---|
| Thiếu định danh, sai kiểu payload hoặc sai mode | `422 INVALID_PAYLOAD` | Kiểm tra request trước khi gửi lại. |
| Thiếu cấu hình hoặc provider gặp lỗi HTTP | `503 LLM_UNAVAILABLE` | Nhánh LLM chưa trả được báo cáo. |
| Provider vượt thời gian chờ | `504 LLM_TIMEOUT` | Xác định riêng lỗi chờ kết quả. |
| Nội dung phản hồi sai cú pháp JSON | `502 LLM_BAD_JSON` | Dữ liệu trả về không đọc được dưới dạng JSON. |
| Phản hồi sai schema hoặc bằng chứng không khớp | `502 LLM_SCHEMA_MISMATCH` | Phản hồi không đáp ứng hợp đồng triage. |

Bên gọi có thể chủ động gửi một request khác ở chế độ baseline khi nhánh LLM gặp lỗi. Cơ chế tiếp tục với payload gốc khi **Splunk REST** lỗi thuộc kế hoạch tuần 7, vì đó là bước lấy ngữ cảnh trước khi triage.

**Kết quả và ý nghĩa.** Hai chế độ nhận cùng một fixture và trả cùng schema. Kiểm thử với provider giả lập xác nhận lỗi dịch vụ, timeout, JSON hỏng và sai schema được trả bằng mã lỗi có cấu trúc. Kiểm thử cấu trúc request xác nhận chuỗi chèn chỉ thị trong log nằm ở message dữ liệu, còn message hướng dẫn giữ nguyên. [API](../ai-service/main.py) · [Prompt và bộ gọi LLM](../ai-service/llm_client.py)

Với `rule_id` lạ nhưng payload hợp lệ, test gửi cùng cảnh báo qua cả hai chế độ. Nhánh `llm` dùng mock trả HTTP `200`, `verdict = needs_context` và bước đề xuất rà thủ công, giống cách baseline chuyển ca này cho người phân tích. [Ca kiểm thử rule lạ](../tests/test_week6_triage.py#L116)

### Kiểm thử và tái lập demo

**Mục đích và cơ chế.** Chạy lại bộ kiểm thử sau khi cài phụ thuộc vào môi trường ảo mới. Script demo dùng FastAPI TestClient để gửi fixture qua cả hai chế độ, kiểm tra schema, `event_key`, `source` và các mục `evidence`. Chế độ `--check` so sánh kết quả chạy lại với hai file đã lưu.

**Kết quả và ý nghĩa.** Cả **35 test** đạt. Bảng đếm theo phương thức `test_*` của `unittest`. Các ca `subTest` được tính trong phương thức tương ứng. Lượt demo ngày 25/11/2026 dùng mẫu PowerShell PS-001/4104 đã làm sạch. Hai báo cáo có cùng `event_key` với mẫu gốc. Giá trị và kiểu dữ liệu của từng mục bằng chứng đều khớp. Lệnh `--check` trả `PASS_WEEK6_OFFLINE_DEMO` và báo cả hai file `unchanged`. [Bộ test API](../tests/test_week6_triage.py) · [Hướng dẫn tái lập](week6-demo-guide.md)

| Nhóm kiểm thử | Số test đạt | Nội dung chính |
|---|---:|---|
| Schema | 6 | Định danh hợp lệ và không hợp lệ, giá trị giữ chỗ, ngữ cảnh theo rule và 5 fixture. |
| Baseline | 8 | Báo cáo trên 5 fixture, cách xử lý rule lạ hoặc thiếu dữ liệu và tính nhất quán của bằng chứng. |
| API (`TriageApiTests`) | 11 | Cùng hợp đồng đầu ra ở hai mode, mode mặc định, payload không hợp lệ, trường dư và phương thức HTTP. |
| Provider giả lập (`LlmProviderTests`) | 10 | Thành công, timeout, lỗi dữ liệu, bằng chứng không khớp và tách dữ liệu khỏi chỉ thị. |
| **Tổng** | **35** | Chạy lại thành công trong môi trường ảo mới. |

#### Cơ chế của từng nhóm kiểm thử

Mỗi test chuẩn bị một đầu vào đã biết, gọi hàm hoặc API cần kiểm tra, rồi dùng `assert` để đối chiếu kết quả với kỳ vọng. Một tình huống lỗi vẫn có thể là test đạt. Ví dụ, khi test cố ý bỏ `event_key`, kết quả đúng là API trả `422 INVALID_PAYLOAD`.

`httpx2` là gói HTTP riêng, phát triển từ `httpx` và do Pydantic duy trì. Môi trường kiểm tra bàn giao dùng FastAPI 0.165.0, Starlette 1.10.0 và HTTPX2 2.16.2. Trong môi trường này, TestClient dùng `httpx2`, và bộ gọi provider của dự án cũng dùng gói này trực tiếp. [Tài liệu HTTPX2](https://pydantic.dev/docs/httpx2/get-started/migration/) · [Tài liệu TestClient](https://starlette.dev/testclient/)

1. **Schema.** Test gọi trực tiếp `TriageInput.from_webhook()`. Với 5 fixture hợp lệ, test kiểm tra `event_key` giữ nguyên và các trường cần thiết của từng rule đều có mặt. Với payload thiếu `rule_id` hoặc `event_key`, test chờ Pydantic báo lỗi tại đúng trường. Với `CommandLine = "unknown"`, test kiểm tra giá trị được chuẩn hóa thành `null` và `missing_context()` nêu tên trường còn thiếu. Test cũng xác nhận `failed_events = 0` được giữ. Các ca này phân biệt lỗi cấu trúc đầu vào với cảnh báo hợp lệ cần thêm dữ liệu. [Mã kiểm thử schema](../tests/test_week6_schema.py)
2. **Baseline.** Test đưa dữ liệu đã chuẩn hóa vào `baseline_triage()`, sau đó đối chiếu mức ưu tiên, kết luận, bước kiểm tra và bằng chứng. Với PS-001/4104, kết quả kỳ vọng là `medium`, `needs_context` và `source = baseline`. Từng mục `evidence` phải khớp giá trị và kiểu dữ liệu trong fixture. Test còn ghi báo cáo thành JSON rồi nạp lại để kiểm tra các trường được giữ nguyên. Với BF-001 thiếu `src_ip`, báo cáo phải chỉ rõ trường cần bổ sung và giữ các bằng chứng còn hợp lệ như `failed_events = 0`. [Mã kiểm thử baseline](../tests/test_week6_baseline.py)
3. **API.** `FastAPI TestClient` gửi request tới `POST /triage` trong tiến trình test. Test gửi cùng fixture qua hai chế độ, với nhánh LLM đặt ở chế độ mock, rồi kiểm tra HTTP `200`, schema, `event_key` và `source`. Các ca lỗi kiểm tra JSON hỏng trả `422` và gọi `GET /triage` trả `405`. Một payload hợp lệ nhưng thiếu `CommandLine` vẫn phải trả `200` với `needs_context`. Các ca này xác nhận hành vi mà bên gọi API nhìn thấy. [Mã kiểm thử API](../tests/test_week6_triage.py)
4. **Provider giả lập.** Test bật nhánh được cấu hình cho OpenAI và dùng `patch()` để thay `httpx2.post` bằng phản hồi hoặc lỗi định sẵn. Ứng dụng vẫn dựng request, đọc phản hồi và kiểm tra báo cáo. Test có thể mô phỏng timeout, JSON hỏng hoặc bằng chứng không khớp, chẳng hạn `EventCode` khác fixture phải dẫn đến `502 LLM_SCHEMA_MISMATCH`. Với phản hồi hợp lệ, test xác nhận ứng dụng tự gắn `event_key` và `source = llm`. Với ca chèn chỉ thị, test đọc request tại điểm gọi đã giả lập và kiểm tra câu đó nằm trong message dữ liệu, còn prompt hệ thống giữ nguyên. [Khai báo phụ thuộc](../ai-service/requirements.txt) · [Mã kiểm thử provider giả lập](../tests/test_week6_triage.py)

Lệnh `--check` là bước xác nhận khả năng tái lập khi bàn giao. Script gọi lại cả hai chế độ và so sánh từng báo cáo với file JSON đã lưu, không ghi file. Bước này được thực hiện riêng ngoài 35 test của `unittest`. [Script kiểm tra demo](../tools/export_week6_demo.py)

#### Đối chiếu hai báo cáo demo

| Báo cáo | Nội dung đã đối chiếu | Ý nghĩa |
|---|---|---|
| Baseline | Tóm tắt nêu PS-001 và mã 4104. Bằng chứng có `EventCode`, `CommandLine`, `host` và `User`. Kết quả là `needs_context`, ưu tiên `medium`. | Theo dõi được từ tóm tắt về các trường của cảnh báo và thấy bước rà soát do baseline đề xuất. [JSON baseline](../evaluation/week6_demo/baseline.json) |
| LLM giả lập | Tóm tắt ghi có ngữ cảnh để rà soát. Bằng chứng có mã 4104. Bước đề xuất là kiểm tra hoạt động có được mong đợi hay không. Kết quả là `needs_context`, ưu tiên `low` cố định. | Xác nhận nhánh giả lập trả đúng hợp đồng. [JSON LLM giả lập](../evaluation/week6_demo/llm-mock.json) |

Baseline lấy `medium` từ bảng ưu tiên của rule PS-001. Mock tạo báo cáo với `low` cố định cho mọi rule. Do đó, chênh lệch này chỉ thể hiện hai cách gán giá trị trong code demo. Để so sánh chất lượng triage, cần nhãn tham chiếu và kết quả từ model thật trên dữ liệu đánh giá.

### Mở rộng bằng pilot dữ liệu công khai OTRF

**Mục đích và cơ chế.** Rà dữ liệu ngoài lab để biết phần nào có thể đưa vào triage. Đối chiếu các trường trên bản cache chuẩn hóa của pilot `SDWIN-190518202151` đã xác minh SHA‑256. Phạm vi tuần 6 là đọc và rà ánh xạ trường.

**Kết quả và ý nghĩa.** Cả **272/272** bản ghi Sysmon Event 10 có đủ `EventCode`, `TargetImage` và `GrantedAccess` cho ngữ cảnh CD-001. Có thể ánh xạ `SourceImage` sang `Image`. Dữ liệu nguồn thiếu người dùng, dòng lệnh gốc và thông tin tiến trình cha. Muốn đưa pilot vào API, còn cần xuất từng cảnh báo có `rule_id` và `event_key`. Kết quả xác định các trường dùng được và phần cần bổ sung trước thử nghiệm tích hợp. [Bảng ánh xạ OTRF](week6-otrf-field-mapping.md)

`TargetImage` cho biết tiến trình đích, còn `GrantedAccess` thể hiện quyền truy cập được cấp. Hai trường này giúp rà tình huống truy cập tiến trình cùng với `EventCode`. Thiếu `User` và dòng lệnh làm hạn chế khả năng giải thích ai thực hiện và tiến trình được khởi chạy như thế nào. Dữ liệu chuẩn hóa có thể cung cấp máy nguồn và thời điểm qua `dataset_host` và `event_epoch`.

Báo cáo Splunk của pilot trước đó đếm ba dòng còn lại sau khi lọc và loại trùng. Theo tiêu chí của truy vấn, một dòng thuộc nhóm ưu tiên rà quyền truy cập tiến trình, còn hai dòng thuộc nhóm quan sát truy cập để rà thủ công. Đây là thống kê tổng hợp của pilot. Để tái sử dụng dữ liệu cho triage cần xuất từng cảnh báo kèm định danh và bằng chứng riêng. Tuần 6 chưa chạy lại SPL, chưa gửi pilot vào API và chưa đánh giá hiệu quả phát hiện với nguồn này. [Kết quả Splunk của pilot](../evaluation/pilot_reports/SDWIN-190518202151-splunk-pilot.json)

## 2. Phần để lại và giới hạn của kết quả

- **Model thật.** Đã có bộ gọi API và kiểm thử offline. Chưa chọn model theo chi phí và chưa ghi nhận lượt gọi thật, nên chưa có số liệu về chất lượng, độ trễ hay chi phí thực tế.
- **Ngữ cảnh Splunk.** Demo tuần 6 dùng fixture đã lưu. Truy vấn sự kiện liên quan qua Splunk REST để bổ sung ngữ cảnh là hạng mục của tuần 7.
- **Đánh giá chính thức.** Fixture tuần 5 và pilot OTRF đều thuộc tập phát triển đã xem. Chưa khóa tập giữ lại để đánh giá (holdout), chưa đo độ chính xác triage, tỷ lệ phát hiện hoặc tỷ lệ cảnh báo giả. Bằng chứng tuần 6 cho thấy hai nhánh chạy được và trả đầu ra kiểm chứng được. [Quy trình gán nhãn và tách dữ liệu](baseline-comparison.md)
- **Khả năng chống chèn chỉ thị.** Chưa kiểm thử model thật với log chứa chỉ thị để đo mức độ mô hình có thể bị nội dung log chi phối.

## 3. Kế hoạch tuần 7

Mục tiêu tuần 7 là thử **bổ sung ngữ cảnh cho một cảnh báo** qua Splunk REST và giữ cho demo chạy được khi Splunk thiếu dữ liệu hoặc gặp lỗi. Phạm vi đề xuất cho dự án cá nhân là bắt đầu với một rule và một fixture.

| Công việc | Cách thực hiện | Đầu ra cần có |
|---|---|---|
| Bổ sung sự kiện liên quan | Dùng truy vấn chỉ đọc theo máy nguồn và cửa sổ quanh thời điểm cảnh báo. Cho phép bật/tắt bổ sung ngữ cảnh. Dùng cùng một cảnh báo ở cả hai lượt. | Hai báo cáo JSON cùng `event_key`, một báo cáo chỉ có payload và một báo cáo có thêm ngữ cảnh, với nguồn dữ liệu được ghi rõ. |
| Kiểm thử khi thiếu dữ liệu hoặc REST lỗi | Dùng REST giả lập cho các ca có dữ liệu, kết quả rỗng và timeout. Khi REST gặp lỗi, nhánh triage tiếp tục với payload gốc và ghi trạng thái ngữ cảnh. | Bộ kiểm thử offline và hướng dẫn tái lập một lượt demo. |
| Kiểm soát dữ liệu đưa vào prompt | Chọn các trường cần thiết và giữ dữ liệu sự kiện ở phần dữ liệu của request. Dùng fixture tổng hợp để kiểm thử chuỗi chèn chỉ thị. | Test xác nhận chỉ thị của ứng dụng giữ nguyên và ghi chú ngắn về rủi ro cùng giới hạn kiểm thử. |
| Chuẩn bị đánh giá tuần 8 | Phân nhóm dữ liệu theo ca chạy, ghi nguồn và căn cứ nhãn trước khi xem đầu ra. Tiếp tục khảo sát model và chi phí. | Danh sách nguồn dự kiến cho holdout và cấu hình cần lưu khi so sánh baseline với LLM. |

### Trình tự triển khai và tiêu chí nghiệm thu

1. **Chọn cảnh báo và định nghĩa dữ liệu bổ sung.** Bắt đầu với PS-001/4104 để dùng lại demo tuần 6. Xác định các trường cần lấy từ sự kiện lân cận, chẳng hạn thời điểm, mã sự kiện và thông tin tiến trình nếu có. Cửa sổ tìm kiếm lấy theo thời điểm cảnh báo để hỗ trợ replay dữ liệu lịch sử.
2. **Nối Splunk REST ở chế độ chỉ đọc.** Tham số hóa index và giới hạn khoảng thời gian truy vấn. Lấy kết quả làm ngữ cảnh trước khi tạo báo cáo. Giữ `event_key` của cảnh báo để hai lượt bật và tắt ngữ cảnh có thể đối chiếu trực tiếp.
3. **Kiểm thử các tình huống Splunk trả kết quả khác nhau.** Ca thành công cần ghi được ngữ cảnh và nguồn của nó. Ca kết quả rỗng hoặc timeout cần ghi được trạng thái và tiếp tục phân tích payload gốc. Kiểm thử dùng phản hồi REST giả lập để tái lập offline.
4. **Chốt demo và chuẩn bị đánh giá.** Đối chiếu hai báo cáo về cùng cảnh báo, ghi cấu hình và bằng chứng kiểm thử. Chuẩn bị danh sách mẫu giữ lại theo ca chạy để đánh giá ở tuần 8. Lượt thử model thật tiếp tục hoãn đến khi chọn được model phù hợp với ngân sách.

Tuần 7 đạt phạm vi đề xuất khi có thể trình bày hai lượt trên cùng một cảnh báo, giải thích ngữ cảnh bổ sung đến từ đâu và chứng minh bằng test rằng một lỗi REST không làm mất báo cáo triage. Nếu lượt demo vẫn dùng mock, báo cáo sẽ ghi rõ nguồn của cả hai đầu ra.

## Tài liệu đi kèm

Các liên kết đến mã nguồn, hướng dẫn và JSON minh họa trỏ theo cấu trúc thư mục của repo. Khi nộp báo cáo, giữ file này trong thư mục `docs/` của bản repo đính kèm hoặc gửi đường dẫn GitHub đến báo cáo tại commit chứa các file minh chứng. Nếu repo riêng tư, người chấm cần quyền xem.
