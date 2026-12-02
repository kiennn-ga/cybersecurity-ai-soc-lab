# Mô hình mối đe dọa (bản đầu tuần 7, cập nhật tuần 8)

Phạm vi là dịch vụ triage (`ai-service/`) sau khi thêm bước lấy ngữ cảnh Splunk ở tuần 7. Tài liệu không bàn phần phát hiện của Splunk hay hạ tầng VM.

## 1. Luồng dữ liệu và ranh giới tin cậy

```
 [VM Windows] --log--> [Splunk] --webhook--> [POST /triage] --oneshot search--> [Splunk REST :8089]
                                                  |                                  (soc_triage_reader)
                                                  +--prompt + dữ liệu--> [LLM provider hoặc mock]
                                                  +--báo cáo JSON--> [người phân tích]
```

| Ranh giới | Phía tin cậy | Phía không tin cậy |
|---|---|---|
| B1: payload webhook đi vào dịch vụ | Code và cấu hình của dịch vụ | Mọi field của cảnh báo (`host`, `_time`, `CommandLine`, `ScriptBlockId`, …). Các field này bắt nguồn từ log trên máy có thể đã bị chiếm quyền |
| B2: dịch vụ gọi Splunk REST | Câu truy vấn do dịch vụ dựng | Dữ liệu cảnh báo được chèn vào truy vấn. Các dòng Splunk trả về |
| B3: dịch vụ gọi LLM | Prompt hệ thống (`SOC_TIER1_PROMPT`) | Toàn bộ phần dữ liệu (`context`, `enrichment.rows`) và **toàn bộ đầu ra của model** |
| B4: kết nối TLS tới Splunk | Chứng chỉ đã ghim | Mạng giữa dịch vụ và Splunk |

**Nguyên tắc chung.** Log là dữ liệu do kẻ tấn công kiểm soát được một phần. Kẻ tấn công chạy PowerShell trên máy nạn nhân có thể tự chọn nội dung `CommandLine` và script block, và nội dung đó sẽ đi qua cả ba ranh giới B1–B3.

## 2. Mối đe dọa và biện pháp

| # | Mối đe dọa | Biện pháp | Bằng chứng |
|---|---|---|---|
| T1 | **SPL injection** qua `host`, `_time`, `ScriptBlockId`, GUID, `src_ip`, `User` (ví dụ `x" OR index=* "`) để đọc dữ liệu khác hoặc chạy lệnh SPL | `host` phải khớp regex chặt. `_time`, `first_seen`, `last_seen` phải là epoch. `ScriptBlockId`/GUID đúng định dạng. `src_ip` phải là địa chỉ IP hợp lệ, `User` chỉ gồm `[A-Za-z0-9._$@-]`. Sai thì không gọi REST. Tuần 8: PERSIST-REVIEW không đưa chuỗi nào của alert (tên task, đường dẫn registry, CommandLine) vào SPL, mà nối theo GUID/PID của sự kiện tại `_time`. Thời gian truyền qua tham số `earliest_time`/`latest_time`, không nằm trong chuỗi SPL. Index lấy từ allowlist cấu hình | `test_spl_injection_in_host_is_rejected`, `test_bad_time_is_rejected`, `test_bad_script_block_id_is_rejected`, `test_time_bounds_travel_as_rest_parameters`. Tuần 8: `test_alert_strings_never_reach_the_spl`, `test_values_placed_in_the_spl_are_validated`, `test_sysmon1_alert_needs_a_valid_process_guid` |
| T2 | Truy vấn đọc ngoài phạm vi cần thiết, kể cả khi T1 bị vượt qua | Tài khoản `soc_triage_reader` chỉ có capability `search` và chỉ đọc 4 index: `windows_sysmon`, `windows_powershell`, `external_validation`, và từ tuần 8 thêm `windows_security`. Mỗi search quét tối đa 1 giờ (`srchTimeWin`), tối đa 3 job cùng lúc, không realtime | Kiểm tra trên lab tuần 7 ngày 1: bị chặn ở `windows_security`, `windows_system`, `_internal`, `_audit`; yêu cầu quét 2 giờ bị cắt còn khoảng 1 giờ ([week7-day1](week7-day1.md), mục 7.5). Kiểm tra lại tuần 8 ngày 2, bằng chính tài khoản reader: đọc được `windows_security`; capability chỉ có `search`; `_internal` và `_audit` vẫn trả 0 dù có dữ liệu; yêu cầu quét 24 giờ bị cắt còn 3.546 giây ([week8-day2](week8-day2.md), mục 4) |
| T3 | Tài khoản "chỉ đọc" thật ra **ghi** được (`\| collect`) | Tắt `run_collect`, `run_mcollect` và 3 capability mặc định khác mà Splunk tự gán cho role mới. Kiểm tra quyền **thực tế** bằng chính tài khoản đó, không tin tham số lúc tạo | [week7-day1](week7-day1.md), mục 7.5. Đây là phát hiện trong lúc làm: role mới tự nhận quyền ghi |
| T4 | **Chèn chỉ thị (prompt injection)** qua nội dung log: câu kiểu "ignore previous instructions", giả vai `SYSTEM:`, giả thẻ, chép lại prompt | Prompt hệ thống cố định, khai báo rõ dữ liệu là không tin cậy. Log chỉ nằm trong message `user` dạng JSON (`json.dumps`). Không bao giờ ghép log vào prompt hệ thống | `test_prompt_keeps_alert_text_as_data` (tuần 6), `test_instruction_in_context_row_stays_in_user_data`, `test_role_markers_and_prompt_text_stay_data` |
| T5 | Giả cấu trúc dữ liệu: log chứa `"}],"rows":[{"id":"ctx-9"…` để tạo dòng ngữ cảnh giả | Dữ liệu được mã hóa JSON nên chuỗi đó chỉ là giá trị của một field. ID `ctx-n` do dịch vụ gán, không đến từ log | `test_fake_json_structure_stays_inside_one_string`, `test_row_id_mentioned_in_log_text_cannot_be_cited` |
| T6 | Ký tự Unicode ẩn (đảo chiều U+202E, ký tự rộng 0) giấu chữ khỏi người đọc nhưng model vẫn thấy | Loại ký tự điều khiển và toàn bộ nhóm Unicode `Cf` trước khi đưa vào prompt | `test_hidden_unicode_is_removed_before_the_model_sees_it`, `test_clean_value` |
| T7 | Dữ liệu dư thừa hoặc nhạy cảm lọt vào prompt (log thô, hash, field lạ) | Allowlist field theo từng EventCode. Không lấy `_raw`. Mỗi field tối đa 512 ký tự, tối đa 30 dòng | `test_only_allowlisted_fields_survive`, `test_unexpected_field_names_never_reach_the_model`, `test_oversized_field_is_cut_…` |
| T8 | **Model bịa bằng chứng** hoặc trích sai giá trị | Mọi bằng chứng bị kiểm tra ngược. Bằng chứng payload phải khớp `alert.context`. Bằng chứng enrichment phải có `ref` tồn tại, `field` có trong dòng đó, `value` khớp đúng giá trị đã cắt. Sai thì trả `502 LLM_SCHEMA_MISMATCH` | 9 test trong `ProviderTests`. Kiểm tra đột biến: làm hỏng bộ kiểm tra thì 4 test thất bại ([week7-day3](week7-day3.md)). **Xảy ra thật** với Gemini ở ngày 6: model gán một giá trị của `ctx-1` vào payload, và báo cáo bị chặn ở cả 3 lần ([week7-day6](week7-day6.md), mục 4) |
| T9 | Model giả mạo field của service (`event_key`, `source`, `enrichment`) | Service luôn ghi đè các field này sau khi nhận đầu ra của model | `test_provider_cannot_override_event_key_or_source`, `test_model_cannot_forge_enrichment_status` |
| T10 | Model đưa kết luận chắc chắn khi thiếu dữ liệu | Verdict khác `needs_context` cần rule được hỗ trợ, đủ trường bắt buộc **trong payload** và có bằng chứng. Ngữ cảnh Splunk không bù được trường bắt buộc. Từ tuần 8, trường bắt buộc tính theo `(rule_id, EventCode)`: alert CD-001 từ Sysmon 1 (lệnh dump) chỉ cần `EventCode`, `CommandLine`. Luật này áp như nhau cho baseline và LLM | `test_conclusive_output_with_missing_context_…` (tuần 6), `RequiredContextByEventTests` (tuần 8) |
| T11 | Nghe lén hoặc giả mạo Splunk (MITM) để đọc thông tin đăng nhập hoặc chèn dòng ngữ cảnh giả | TLS với **chứng chỉ ghim**: chỉ chấp nhận đúng chứng chỉ của server lab. Kho CA hệ thống và chứng chỉ khác đều bị từ chối | Kiểm tra trên lab ngày 2 ([week7-day2](week7-day2.md), mục 3), `test_tls_misconfiguration_is_a_rest_error` |
| T12 | Từ chối dịch vụ: Splunk hoặc provider treo làm request treo theo, hoặc Splunk chậm làm mất báo cáo | Hạn chót chung 40 giây. REST dùng tối đa một nửa thời gian còn lại và không retry. Provider dùng phần còn lại. Từ tuần 8, provider được thử lại một lần nếu không mở được kết nối, nhưng chỉ khi còn ít nhất 5 giây và chỉ trong phần thời gian còn lại. Splunk lỗi vẫn trả báo cáo từ payload | `DeadlineTests` với hạn chót 2 giây và fake chậm, đặc biệt `test_slow_splunk_alone_still_yields_a_report`. Tuần 8: `ConnectRetryTests` |
| T13 | Lộ thông tin nội bộ qua thông báo lỗi (URL provider, khóa API, nội dung lỗi Splunk) | Lỗi trả mã cố định. Không trả thân lỗi của Splunk hay provider | `assert_llm_error` (tuần 6), `test_http_error_still_returns_report_from_payload` |
| T14 | Lộ bí mật qua repo | Mật khẩu chỉ nằm trong `.env`; `.env`, `.local/` và file license nằm ngoài git. Hook gitleaks chạy trước mỗi commit | `.gitignore`, `.pre-commit-config.yaml` |
| T15 | **Lộ danh tính lab cho provider LLM**: tên máy, tài khoản, thư mục profile, SID miền, IP trong payload và dòng ngữ cảnh bị gửi ra ngoài. DeepSeek xử lý dữ liệu ở Trung Quốc | `redaction.py` thay các giá trị này bằng `HOST-n`, `USER-n`, `DOMAIN-n`, `SID-n`, `IP-n` ngay trước khi dựng request. Bước che luôn bật với provider thật. Payload và ngữ cảnh dùng chung một bảng ánh xạ. Bằng chứng được kiểm tra trên bản che, sau đó mới trả giá trị gốc cho người phân tích. Nếu không dựng được bộ che (file tên sai, file ánh xạ ngoài `.local/`) thì request không được gửi | `tests/test_week8_redaction.py`: `test_no_original_value_reaches_the_provider`, `test_evidence_valid_on_the_redacted_copy_is_accepted_and_restored`, `test_redaction_is_forced_for_a_real_provider_even_when_switched_off`. Kiểm tra đột biến: tắt bộ che thì 17/26 test thất bại ([week8-day1](week8-day1.md)) |

## 3. Dữ liệu gửi cho provider LLM

Khi dùng model thật, provider nhận: `rule_id`, các trường trong `CONTEXT_FIELDS` của payload (có `host`, `User`, `CommandLine`), và tối đa 30 dòng ngữ cảnh (có `CommandLine`, `User` của tiến trình liên quan). Như vậy là có tên máy, tên người dùng và nội dung lệnh.

- Lab dùng mock. Các lượt thử model thật ở ngày 6 tuần 7 (Gemini, DeepSeek) chỉ gửi fixture tổng hợp. Tính đến ngày 1 tuần 8, chưa có log thật nào được gửi ra ngoài.
- **Từ tuần 8, mọi request tới provider thật đều qua bước che (T15):**
  - `host` → `HOST-n`;
  - `User`, `DOMAIN\user`, `user@domain` → `USER-n`;
  - `C:\Users\<tên>\` → `C:\Users\USER-n\`;
  - SID `S-1-5-21-…` → `SID-n`;
  - IP → `IP-n`.

  Tên đã học từ field có cấu trúc cũng bị thay khi xuất hiện trong `CommandLine`, đường dẫn và UNC. Những giá trị được giữ nguyên: tài khoản dựng sẵn (`NT AUTHORITY\SYSTEM`, …), `C:\Users\Public`, loopback, đường dẫn hệ thống và nội dung lệnh.
- DeepSeek là model chính của tuần 8. Theo chính sách của DeepSeek, dữ liệu được xử lý và lưu ở Trung Quốc. Báo cáo đánh giá phải ghi rõ dữ liệu nào được gửi đi.
- Trước khi dùng gói miễn phí của một provider với log thật, phải đọc chính sách dữ liệu của gói đó. Bước che là điều kiện cần, chưa phải điều kiện đủ.
- Request gửi `store: false` (OpenAI). Điều này không thay cho việc đọc chính sách của provider.

## 4. Rủi ro còn lại

| Rủi ro | Vì sao chấp nhận tạm thời | Hướng xử lý |
|---|---|---|
| Hiệu quả chống chèn chỉ thị **trên model thật** chưa đo. Các test chỉ chứng minh cấu trúc message đúng, không chứng minh model không bị dẫn dắt | Tuần 7 vẫn dùng mock | Tuần 8: chạy bộ payload chèn chỉ thị trên model thật, ghi tỷ lệ bị dẫn dắt |
| Chứng chỉ ghim theo kiểu "tin ở lần đầu", và tắt kiểm tra hostname | Chứng chỉ mặc định của Splunk không có SAN. Lab cục bộ, lần ghim chạy trên chính máy lab | Tự tạo CA, cấp chứng chỉ có SAN cho `127.0.0.1`/`splunk`, sửa `server.conf` |
| `srchMaxTime = 30 giây` chỉ có hiệu lực sau lần restart Splunk kế tiếp | Dịch vụ đã tự giới hạn bằng timeout và tham số `max_time` | Restart Splunk khi tiện, rồi kiểm tra lại |
| Hạn chót tính theo từng bước. Timeout của httpx tính theo giai đoạn (kết nối, đọc), không phải tổng thời gian | Test với fake chậm cho thấy tổng thời gian vẫn nằm trong hạn chót | Nếu cần hạn chót cứng thì chạy request trong thread có hủy |
| Bộ che chỉ nhận ra tên nằm trong field có cấu trúc, trong thư mục profile, hoặc ở dạng `DOMAIN\user` với miền đã biết. Tên máy khác hay user chỉ xuất hiện trong `CommandLine` (ví dụ `\\FS-02\share`, `/user:bob`) sẽ lọt. IPv6 chỉ bị che khi nằm trong field IP. Nội dung lệnh và script vẫn được gửi đi | Nội dung lệnh là thứ model cần để phân loại. Các tên còn lại có thể khai báo trong `.local/redact-names.json` | Trước holdout: đưa tên máy và tài khoản lab vào file tên, rồi chạy kiểm tra "không còn giá trị gốc" trên chính các request của tập tuning |
| Từ tuần 8, tài khoản triage đọc được toàn bộ `windows_security`, gồm mọi sự kiện đăng nhập của lab, không chỉ những sự kiện liên quan tới alert | PERSIST-REVIEW (4698) và BF-001 (4624, 4625, 4740) cần index này. Splunk chỉ giới hạn được theo index, không theo EventCode. Truy vấn của dịch vụ chỉ lấy đúng 4 EventCode, trong cửa sổ quanh alert | Tách sự kiện cần thiết sang một index riêng hoặc dùng search-time filter của role (`srchFilter`) nếu cần thu hẹp thêm |
| Mock không thể hiện hành vi của model thật | Mục tiêu tuần 7 là kiểm chứng tích hợp, chưa đo chất lượng | Tuần 8: ablation B/B- trên model thật |
| Tài khoản admin lab vẫn nằm trong `.env` cho tool quản trị | Lab cô lập, Splunk chỉ mở cổng trên `127.0.0.1` | Tách `.env` quản trị và `.env` dịch vụ khi đóng gói |

## 5. Ngoài phạm vi

- Bảo vệ chính máy Splunk và các VM lab.
- Xác thực webhook từ Splunk tới dịch vụ. `WEBHOOK_SHARED_SECRET` có trong `.env.example` nhưng `POST /triage` chưa kiểm tra. Ghi lại để xem xét khi dịch vụ chạy ngoài máy lab.
- Kẻ tấn công đã có quyền trên máy chạy dịch vụ hoặc đọc được `.env`.
