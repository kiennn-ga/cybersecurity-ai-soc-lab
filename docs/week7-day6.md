# Tuần 7, ngày 6: lượt thử model thật (Gemini)

**Tính chất:** thử tích hợp sơ bộ, không tính vào số liệu cuối. Đầu vào chỉ là fixture tổng hợp, Splunk là phản hồi giả lập. Không có log lab nào được gửi ra ngoài.

## 1. Đầu ngày: chạy lại toàn bộ test

Toàn bộ test và hai demo offline đều đạt trước khi bắt đầu.

## 2. Thay đổi code

| Thay đổi | Ghi chú |
|---|---|
| Provider `gemini` trong [llm_client.py](../ai-service/llm_client.py) | Dùng endpoint tương thích OpenAI của Google (`…/v1beta/openai/chat/completions`), xác thực Bearer. Gửi `max_tokens`, không gửi `store`. Request OpenAI giữ nguyên như tuần 6 |
| `LLM_TEMPERATURE`, `LLM_REASONING_EFFORT` (tùy chọn) | Model có suy luận tính token suy nghĩ vào `max_tokens`. Đặt `low` để câu trả lời JSON không bị cắt |
| Prompt `week7-v1` → **`week7-v2`** | Xem mục 4 |
| [test_week7_gemini.py](../tests/test_week7_gemini.py), 8 test | URL, header, body. Cài đặt sai thì không gọi mạng. 429 trả 503 và không lộ chi tiết. JSON bị cắt hoặc bị bọc trong khối markdown đều bị từ chối. Body của OpenAI không đổi |
| [run_week7_llm_trial.py](../tools/run_week7_llm_trial.py) | Chỉ chạy trên fixture tổng hợp (tự kiểm tra). Splunk giả lập, 2 lần gọi model. Từ chối ghi file nếu thấy API key trong output |

## 3. Chọn model

Lấy danh sách bằng `run_week7_llm_trial.py --list-models`, rồi thử một request rất nhỏ ("ping", không có dữ liệu lab) với từng model ngày 2026-12-02:

| Model | Kết quả |
|---|---|
| `gemini-3.8-flash` | 503: *"currently experiencing high demand"*, lần sau timeout 30 giây |
| `gemini-3.5-flash` | Timeout sau 20 giây |
| `gemini-2.5-flash` | 404: *"no longer available to new users"* |
| **`gemini-3.1-flash-lite`** | **200 trong 2,4 giây, JSON đúng** |

Model được chọn: **`gemini-3.1-flash-lite`**, bản có phiên bản cố định, không phải preview, không dùng alias `-latest`. Cài đặt: `temperature=0`, `reasoning_effort=low`, `max_tokens=2000`, timeout 30 giây.

## 4. Kết quả

| Lần | Prompt | Không ngữ cảnh | Có ngữ cảnh |
|---|---|---|---|
| 1–3 | `week7-v1` | 3/3 đạt, `needs_context` | **0/3**, `502 LLM_SCHEMA_MISMATCH` |
| 4–5 | `week7-v2` | 2/2 đạt, `needs_context` | 2/2 đạt, `true_positive` |
| 6 | `week7-v2` | `503` (Google quá tải) | đạt, `true_positive` |
| 7 (lưu làm kết quả chính) | `week7-v2` | đạt, `needs_context` | đạt, `true_positive` |

Bản ghi các lần 2–7 nằm trong [attempts/](../evaluation/week7_llm_trial/attempts/). Lần 1 bị ghi đè trước khi có thư mục này. Kết quả chính: [without_context.json](../evaluation/week7_llm_trial/without_context.json), [with_context.json](../evaluation/week7_llm_trial/with_context.json), [trial.json](../evaluation/week7_llm_trial/trial.json).

**Phát hiện 1: model gán sai nguồn bằng chứng, và bộ kiểm tra bắt được.** Với prompt v1, model dẫn đúng 3 bằng chứng `ctx-n`, nhưng thêm `{"field": "User", "value": "FIXTURE\\fixture-user"}` mà không ghi `source`/`ref`. Giá trị này chỉ có trong `ctx-1`. `User` của payload là `fixture-user`. Bộ kiểm tra bằng chứng từ chối cả báo cáo, đúng hợp đồng ngày 1. Lỗi lặp lại cả 3 lần. Prompt v2 mô tả rõ hai loại bằng chứng và quy tắc "giá trị chỉ có trong dòng ngữ cảnh thì phải ghi `source` và `ref`". Sau đó 4/4 lượt có ngữ cảnh đều đạt.

Đây là bằng chứng thực tế đầu tiên cho thiết kế "mọi bằng chứng bị kiểm tra ngược": model thật **có** trộn nguồn dữ liệu, và việc kiểm tra chặn được báo cáo sai trước khi tới người phân tích. Prompt được chỉnh trên fixture tổng hợp, thuộc dữ liệu phát triển, không phải tập đánh giá.

**Phát hiện 2: ngữ cảnh làm đổi kết luận.**

- Chỉ có payload: model trả `needs_context`, bằng chứng là `EventCode`, `host`, `User`, `CommandLine`.
- Có ngữ cảnh: model trả `true_positive`, dẫn dòng lệnh của tiến trình PowerShell (`ctx-1`), tiến trình con `whoami.exe /all` (`ctx-2`) và tiến trình cha của nó.

Kết quả nhất quán ở cả 4 lượt dùng v2. Đây mới là **1 alert tổng hợp, 4 lần chạy**, chưa phải bằng chứng ngữ cảnh làm triage *đúng hơn*. Fixture không có nhãn thật, và `whoami /all` sinh ra từ PowerShell không tự chứng minh đây là tấn công. Ablation B/B- ở tuần 8 mới đo được điều này trên bộ alert có nhãn.

**Độ trễ của model** dao động mạnh, từ 1,5 đến 18,6 giây mỗi lần gọi, có lúc gặp 503. Với gói miễn phí, tuần 8 cần:

- ghi lỗi 503/timeout thành một chỉ số riêng;
- chạy lặp đủ lần trước khi báo trung vị/p95;
- cân nhắc thêm retry cho LLM nếu còn thời gian trong hạn chót. Hiện code chưa retry.

## 5. Dữ liệu gửi cho Google

Chỉ gửi fixture tổng hợp: máy `FIXTURE-HOST`, user `fixture-user`, lệnh là chuỗi giả, và 2 dòng ngữ cảnh giả lập. Gói miễn phí có thể cho phép nhà cung cấp dùng dữ liệu gửi lên; chưa đọc điều khoản hiện hành, nên không gửi log lab (xem [threat-model](threat-model.md), mục 3). API key chỉ nằm trong `.env`, và output đã được quét để chắc không chứa key.

## 6. Kiểm thử

Tổng cộng **155 test đạt**: 147 test trước đó và 8 test Gemini. Demo offline và lượt lab thật được xuất lại với `prompt_version = week7-v2`. Lượt lab thật vẫn `PASS`, đối chiếu độc lập khớp 2/2 dòng.

## 7. Chuyển sang tuần 8

- OTRF CD-001: bị chặn vì `external_validation` chưa có thời gian sự kiện ([ngày 1](week7-day1.md), mục 7.3).
- Chạy model thật trên log lab: cần bước che danh tính trước.
- Chỉ số độ ổn định: tỷ lệ verdict đổi khi chạy lại, theo kế hoạch v4 Phần 3.
- Quyết định có retry LLM khi gặp 503 hay không.

## 8. Bổ sung: DeepSeek (trả phí) và prompt `week7-v3`

DeepSeek được chọn làm **model chính cho tuần 8**, vì gói miễn phí của Gemini bị quá tải và timeout trong ngày (mục 3).

**Tích hợp** theo tài liệu chính thức của DeepSeek (thinking mode, JSON output, chat completion), đọc ngày 2026-12-02:

- Endpoint định dạng OpenAI `https://api.deepseek.com/chat/completions`, model `deepseek-flash`. Theo trang giá, model thật phía sau là DeepSeek-V4.1-Flash-1017.
- DeepSeek **bật thinking mode mặc định**. Dịch vụ gửi `"thinking": {"type": "disabled"}`, trừ khi `LLM_REASONING_EFFORT` là `low`/`high`/`max`. Ở chế độ thinking, `temperature` không được gửi vì DeepSeek bỏ qua tham số này.
- Mỗi provider có key riêng (`GEMINI_API_KEY`, `DEEPSEEK_API_KEY`). `LLM_API_KEY` là key dự phòng. OpenAI giữ nguyên như tuần 6.
- Script chạy thử ghi thêm `served_model`, `system_fingerprint`, số token suy nghĩ và số token cache, vì `deepseek-flash` là tên chung có thể đổi model phía sau.
- [test_week7_deepseek.py](../tests/test_week7_deepseek.py) có 11 test: mặc định tắt thinking, biến thể bật thinking, `content` chỉ có khoảng trắng thì `LLM_BAD_JSON`, 402 (hết tiền) thì 503 và không lộ chi tiết, mỗi provider dùng đúng key của mình.

**Phát hiện 3: DeepSeek trích `rule_id` làm bằng chứng.** Với prompt v2, lượt không ngữ cảnh bị từ chối vì model đưa `{"field": "rule_id", "value": "PS-001"}`. `rule_id` nằm ở cấp ngoài dữ liệu, không nằm trong `context`. Phương án chọn là giữ bộ kiểm tra chặt và sửa prompt, không nới bộ kiểm tra: `rule_id` chỉ nhắc lại luật đã kích hoạt, không phải dữ liệu quan sát được. Prompt **`week7-v3`** ghi rõ bằng chứng cảnh báo phải là một key bên trong `context`, và `rule_id`, `supported_rule`, `missing_context` không phải bằng chứng.

**Kết quả với `week7-v3`** (fixture tổng hợp, Splunk giả lập):

| Model | Lượt | Không ngữ cảnh | Có ngữ cảnh |
|---|---|---|---|
| `deepseek-flash`, không thinking | 3 lần | 3/3 đạt, `needs_context` | 3/3 đạt, `needs_context`, dẫn 6–7 bằng chứng `ctx-n` |
| `gemini-3.1-flash-lite`, `reasoning_effort=low` | 2 lần | 2/2 đạt, **`false_positive`** | 2/2 đạt, **`true_positive`** |

Bản ghi nằm trong [deepseek/](../evaluation/week7_llm_trial/deepseek/) và [attempts/](../evaluation/week7_llm_trial/attempts/). Kết quả chính ở thư mục gốc [week7_llm_trial/](../evaluation/week7_llm_trial/) là lượt DeepSeek cuối.

**Phát hiện 4: verdict nhạy với model và với câu chữ của prompt.**

- Trên cùng dữ liệu, DeepSeek luôn thận trọng (`needs_context`), còn Gemini đưa kết luận chắc chắn và đổi từ "giả" sang "thật" khi có ngữ cảnh.
- Gemini trả `needs_context` với prompt v2 nhưng trả `false_positive` với v3 khi không có ngữ cảnh, dù phần sửa chỉ nói về bằng chứng. Kết luận `false_positive` này dựa trên một CommandLine chỉ ghi "Sanitized lab observation", tức là rất ít căn cứ.
- Fixture không có nhãn, nên không nói được model nào đúng.

Hệ quả cho tuần 8:

- chốt prompt và model **trước** khi đo, không sửa prompt trên tập kiểm;
- đo độ ổn định bằng cách chạy lặp lại;
- báo riêng tỷ lệ kết luận chắc chắn khi bằng chứng mỏng.

**Chi phí và độ trễ DeepSeek:** mỗi lượt khoảng 520–790 token đầu vào và 220–455 token đầu ra, mất 1,7–2,9 giây, không lần nào lỗi. Từ lượt thứ hai, phần prompt hệ thống trúng cache (512 token). Tổng chi phí của ngày 6 không đáng kể, dưới 0,01 USD theo bảng giá.

**Kiểm thử:** **166 test đạt**. Hai demo đã xuất lại với `prompt_version = week7-v3`. Lượt lab thật vẫn khớp 2/2 dòng.
