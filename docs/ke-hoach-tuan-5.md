# Kế hoạch tuần 5 Project I

**Dự án:** cybersecurity-ai-soc-lab

**Ngày lập:** 09/11/2026 — UTC+07:00

**Mục tiêu:** đóng gói Splunk App và nghiệm thu Mốc 1: sự kiện lab → saved search theo lịch → alert action → webhook nhận JSON đủ ngữ cảnh cho bốn kịch bản cốt lõi. Sau nghiệm thu mới chốt tag `spl-frozen-v1`.

Đây là kế hoạch triển khai, chưa phải kết quả đạt. Tại thời điểm lập plan, repo sạch; trạng thái kiểm thử app, lịch alert, throttle và webhook vẫn **Chưa kiểm thử**. Không suy kết quả scheduled alert từ các query thủ công tuần 4.

## 1 Phạm vi và nguyên tắc

Lấy main đã cập nhật làm mốc, tạo nhánh riêng cho tuần 5. Giữ snapshot tuần 4 để so sánh; không sửa các file đã đóng băng chỉ để phù hợp app hoặc làm giảm số dòng trên mẫu benign. Các thay đổi chuẩn hóa/payload và cấu hình vận hành phải có version riêng, cùng phép đối chiếu selection trước/sau.

Tuần 5 không triển khai LLM/FastAPI triage đầy đủ, không chạy formal evaluation ngoài lab và không gây lockout lại để lấy payload. Ưu tiên bốn kịch bản cốt lõi. Kịch bản mở rộng có thể bỏ khỏi phạm vi tag đầu nếu chưa nghiệm thu.

Nguồn đối chiếu: kế hoạch 10 tuần v4, kế hoạch tuần 5 v2 người vận hành cung cấp, [rules-v2.csv](../splunk-config/rules-v2.csv), [đánh giá tuần 4](evaluation.md), [TODO tuần 4](week4-open-items.md).

## 2 Điểm xuất phát đã xác nhận

| Hạng mục | Kết quả dùng làm mốc |
|---|---|
| PowerShell | Candidate giữ match download/encoded/obfuscated 2/1/2, benign 1 → 0 trên bốn fixture đã chọn |
| Brute force | Ngưỡng 5 failure/5 phút; B1 không có bucket, B2 có 1 bucket gồm 8 failure; ngưỡng lockout 20 là chính sách khác |
| RDP | B1 thực tế type 3/NTLM; không ép type 10 hoặc suy giao thức chỉ từ logon type |
| Persistence | Registry/task marker và task benign giữ review; ngoại lệ Edge loại 2 dòng đúng mẫu |
| Credential | Benign 57 raw → 11 dòng dedup, 3 ưu tiên/8 review; không whitelist WMI/VMware/taskmgr chỉ để giảm số |
| Pilot | OTRF 6026 events, 3 máy nguồn dataset, QC/query đã có báo cáo; không nạp lại trong tuần 5 |
| Git | Các nhánh tuần 4 đã được tích hợp vào main theo lịch sử đã kiểm; không trộn việc merge với trạng thái kiểm thử |

Những số liệu trên không là DR/FPR tổng quát. Phạm vi, phiên bản và đơn vị event/dòng/bucket phải được giữ khi so sánh.

## 3 Công việc mang sang từ tuần 4

| Mã | Hành động tuần 5 | Điều kiện và giới hạn |
|---|---|---|
| LATERAL-01 | Ưu tiên kiểm đúng runner mới, telemetry và cleanup trước đóng gói SERVICE-001 | Manual không thay runner. Nếu chưa khép, loại SERVICE-001 khỏi tag đầu và ghi phạm vi; không chặn bốn kịch bản cốt lõi |
| B2-01 | Giới hạn một phiên rà soát bằng chứng lịch sử 23 invocation/20 failure/counter | Không chạy lại lockout. Giải thích có căn cứ hoặc ghi cụ thể dữ liệu thiếu; không chặn freeze nếu giới hạn được công bố |
| EVAL-01 | Chốt protocol nhãn, đơn vị mẫu, dữ liệu đã tiếp xúc và tuning/holdout | Không tạo nhãn/commit hồi tố. Chuẩn bị trước formal evaluation; không coi file khung rỗng là hoàn tất |
| Hồ sơ bàn giao | Cập nhật devlog/checklist từ trạng thái local sang đã merge khi có căn cứ | Không ghi ngày push/merge suy đoán; giữ số liệu lịch sử |

Formal holdout chưa được chạy. Dataset pilot đã xem phải giữ exposure=pilot_reviewed, không đổi thành unreviewed.

## 4 Danh sách query đưa vào app

| Rule ID | Query nguồn trong splunk-config/queries | Vai trò tuần 5 | Webhook |
|---|---|---|---|
| PS-001 | powershell_suspicious_candidate.spl | Candidate alert cốt lõi | Có |
| BF-001 | bruteforce_threshold_candidate.spl | Candidate alert cốt lõi | Có, theo bucket |
| CD-001 | credential_dumping_alert_candidate.spl | Priority candidate cốt lõi | Có; priority không là phán quyết độc hại |
| PERSIST-REVIEW | persistence_activity_review.spl | Activity review cốt lõi | Có để triage, giữ verdict=needs_context |
| CD-REVIEW | credential_dumping_candidate.spl | Quan sát bổ sung | Mặc định review thủ công; không gửi trùng toàn bộ CD-001 |
| LOCKOUT-001 | account_lockout.spl | Review kết quả khóa | Mặc định review, không tự khẳng định tấn công |
| RDP-REVIEW | rdp_failures_review.spl | Review failure | Mặc định review, không tự nhận diện riêng RDP |
| NMAP-001 | nmap_port_scan.spl | Mở rộng tùy chọn | Chỉ bật sau kiểm lịch/bucket riêng |
| SERVICE-001 | lateral_service_execution.spl | Mở rộng có điều kiện | Chỉ bật sau LATERAL-01 |

Replay, self-test và query external pilot không được đưa vào lịch alert lab. Không dùng epoch fixture hoặc tên tài khoản test từ query replay làm điều kiện của app.

## 5 Sản phẩm dự kiến

Tên app đề xuất là `soc_lab`; chốt một tên duy nhất trước khi viết cấu hình. Các đường dẫn dưới đây là sản phẩm cần tạo, chưa xác nhận đã tồn tại.

```text
splunk-config/apps/soc_lab/
  default/app.conf
  default/savedsearches.conf
  metadata/default.meta
  README.md
  rule-manifest.csv
tools/webhook_echo.py
tools/verify_splunk_app.py
tests/test_webhook_echo.py
ai-service/tests/fixtures/payloads/
evaluation/week5_acceptance.csv
docs/week5-validation.md
```

Chỉ thêm cấu hình allowlist/props/transforms nếu phiên bản và dữ liệu thật cần; ghi rõ phạm vi áp dụng. Không ghi credential hoặc endpoint chứa secret vào app. Không sửa cấu hình Splunk đang chạy trước khi lưu bản cấu hình liên quan và có bước rollback.

`rule-manifest.csv` cần ghi rule_id, saved_search_name, role, enabled, query nguồn, detection_version, payload_schema_version và config_hash. Đây là danh mục triển khai; không tự sửa danh mục/checksum tuần 4 để che việc loại rule mở rộng.

## 6 Thiết kế cần chốt trước triển khai

### 6.1 Đầu ra và payload

Field chung: `_time`, `host`, `User`, `Image`, `CommandLine`, `ParentImage`, `ParentCommandLine`, `rule_id`, `technique`, `tier`, `schema_version`, `event_key` và `verdict` khi có. `technique` phải thống nhất kiểu dữ liệu; nếu một rule có nhiều technique, không tự biến từng ID thành một alert mới.

Giữ các field riêng trước bước table cuối: credential có TargetImage/GrantedAccess/SourceImage nếu thực sự có; persistence có TaskName/TaskContent hoặc TargetObject/Details; brute force có src_ip/domain/failed_events/first_seen/last_seen/bucket_start. Không điền SourceImage bằng giá trị suy đoán nếu nguồn không cung cấp.

Thống nhất tên User, không trộn user/TargetUserName trong hợp đồng đầu ra. Field chuỗi bắt buộc không có dữ liệu dùng N/A theo quy ước; số đếm giữ kiểu số, không đổi thành chuỗi N/A. Thời gian phải parse được và có quy ước epoch/UTC rõ; thiếu thời gian không tự thay bằng now. Với BF-001, `_time` là mốc bucket, còn first_seen/last_seen là thời gian event.

Dùng eval/coalesce/nullif để tạo field bắt buộc rõ ràng, kiểm dữ liệu rỗng. Không dựa duy nhất vào fillnull cho field hoàn toàn không có trong kết quả. Kiểm hai lớp: kết quả search và JSON receiver thực nhận; không mặc định mọi kiểu dữ liệu Splunk xuất ra giống kiểu nội bộ.

Fixture Git gồm payload thật đã làm sạch, có dấu vết nguồn/run_id và mô tả trường đã loại. Payload gốc giữ riêng ngoài Git; không lưu password, token hoặc nội dung nhạy cảm không cần thiết. Không dựng fixture tổng hợp rồi ghi là payload thật.

### 6.2 Lịch chạy và event đến muộn

Đo độ trễ ingest trong lab trước khi chọn grace/lookback. Không áp dụng một cửa sổ cho mọi rule.

Với BF-001, phải lấy đủ một bucket 5 phút đã đóng. Phương án ban đầu để kiểm: cron ở phút 2, 7, 12… và cửa sổ `[T-7 phút, T-2 phút)` được căn phút, tương ứng một bucket hoàn chỉnh với grace 2 phút khi job chạy đúng lịch. Đây là thiết kế thử, chưa phải cấu hình đã nghiệm thu; nếu job trễ/skipped phải kiểm lại thời gian thực tế dispatch và cách bù cửa sổ. Không sửa bucket/ngưỡng để khớp thời điểm chạy thử.

Event đến sau grace có thể bị bỏ sót. Chốt một trong hai cách và ghi giới hạn: chỉ xét một lần với grace đã đo; hoặc lookback nhiều bucket kèm cơ chế chống gửi trùng. Không tuyên bố nhận đủ event đến muộn vô hạn. Nếu chọn lookback, ghi cách xử lý bucket có count cập nhật sau lần gửi đầu.

Rule theo event có thể dùng cửa sổ chồng nhau để chịu ingest trễ nhưng phải có khóa ổn định chống trùng. NMAP-001 dùng bucket 1 phút, cần thiết kế riêng nếu bật.

### 6.3 Khóa định danh và throttle

- BF bucket_key: rule_id + host + src_ip + domain + User + bucket_start; không thêm failed_events nếu mục tiêu coi cùng bucket là cùng quan sát.
- Query theo event: ưu tiên định danh gốc như host/channel/EventRecordID hoặc ProcessGuid/ScriptBlockId cùng ngữ cảnh phân biệt. Chỉ dùng hash field khi xác định rõ phạm vi, va chạm và trường hợp hai event thật có nội dung giống nhau.
- Chuẩn hóa đầu vào của khóa nhất quán; không trộn chữ hoa/thường hoặc timezone tùy từng lượt.

Khóa không tự chống trùng. Phải chốt cơ chế dùng khóa: throttle ở Splunk và/hoặc ledger ở receiver. Phương án đề xuất cho echo: ledger SQLite cục bộ ngoài Git, ghi event_key và trạng thái bằng thao tác atomic, giữ qua restart; lưu bản nhận request và đánh dấu duplicate riêng. Thời gian giữ key phải dài hơn lookback/retry dự kiến và được ghi trong cấu hình.

Đếm riêng raw POST, unique event_key, duplicate và request lỗi. Kiểm receiver restart vẫn nhận biết key cũ, key khác không bị gộp. Không tuyên bố exactly-once delivery hoặc retry tự động khi chưa thiết kế/kiểm chứng. Throttle suppress đúng không đồng nghĩa payload đã tới receiver; thất bại gửi phải có dấu vết và quy trình replay có kiểm soát.

Đặt throttle theo từng rule; field dùng cho throttle phải có trong kết quả. Không dùng hash CommandLine đơn lẻ để gộp mọi host/user. Mỗi lượt kiểm tuần 8 phải cách đủ thời gian hoặc có thao tác reset trạng thái test rõ phạm vi và ghi lại; không xóa ledger âm thầm để làm đẹp số liệu.

### 6.4 Webhook echo và triển khai

Echo chỉ nhận/kiểm JSON/ghi evidence/trả status, chưa gọi LLM hoặc enrichment. Endpoint phải truy cập được từ container Splunk; kiểm URL host.docker.internal hoặc địa chỉ host phù hợp thực tế. Chỉ mở bind/firewall cần thiết cho lab; không mặc định localhost trong container là Windows host.

Kiểm allowlist webhook theo Splunk đang dùng. Cấu hình per-result, sau đó kiểm thật hai kết quả khác nhau nhận đủ hai payload. Không coi thiết lập digest_mode đơn lẻ là bằng chứng đã nhận đủ. Dùng fixture tổng hợp gắn nhãn rõ cho phép kiểm cơ chế trước, sau đó mới kiểm sự kiện lab thật.

Receiver trả 2xx sau khi ghi nhận thành công theo contract đã chọn; malformed JSON hoặc thiếu key có phản hồi xác định. Ghi correlation bằng sid/search_name/event_key nếu có; không log auth header/secret. Với receiver dừng/trả lỗi, thu log Splunk và số lần nhận thực tế, không giả định có retry.

## 7 Trình tự và lịch dự kiến

| Ngày làm việc | Công việc | Sản phẩm và cổng kiểm tra |
|---|---|---|
| 1 | Cập nhật main, tạo nhánh; chốt bốn search cốt lõi, schema, lịch/key; bắt đầu LATERAL-01 | Manifest triển khai, quyết định scope; không thay rule tuần 4 |
| 2 | Tạo app và echo; test cấu hình, JSON, nhiều kết quả | App cài được; hai kết quả nhận đủ hai payload; bản rollback |
| 3 | Kiểm lịch chạy, bucket đầy đủ/ranh giới/late ingest, duplicate, throttle và restart | Bằng chứng trường hợp thuận/nghịch, chốt config |
| 4–5 | Chạy có kiểm soát bốn kịch bản, benign và lỗi receiver; tạo fixture sạch | Payload thật và số liệu nghiệm thu; cleanup từng bài |
| 6 | So sánh cấu hình hiệu lực với repo; hoàn thiện protocol, tài liệu; commit/tag sau khi đạt | spl-frozen-v1 và snapshot phù hợp, hoặc ghi chưa đạt |
| 7 | Dự phòng; rà B2-01 có giới hạn, tổng hợp kết quả | Bảng nghiệm thu và TODO còn mở |

Lịch tính theo ngày làm việc từ khi bắt đầu, không cam kết hoàn tất chỉ vì hết ngày 6. Nếu thiếu thời gian, cắt rule mở rộng; không bỏ phép kiểm lỗi hoặc gán đạt cho ca chưa chạy.

## 8 Ma trận nghiệm thu

Tất cả ca dưới đây ban đầu là **Chưa kiểm thử**. Phép thử tổng hợp chỉ nghiệm thu cơ chế; không thay bằng chứng end-to-end thật cho bốn kịch bản.

| Mã | Phép kiểm | Điều kiện đạt |
|---|---|---|
| APP-01 | Cài app và kiểm cấu hình hiệu lực | Tên app/search/role/quyền/index đúng; không có local override không được ghi nhận |
| PAY-01 | Hai kết quả phân biệt | Nhận đủ hai payload/key đúng; không chỉ dòng đầu |
| PAY-02 | Field thiếu/rỗng và kiểu dữ liệu | Field bắt buộc có giá trị/quy ước đúng; count/time hợp lệ; không bịa process/IP/actor |
| SCH-01 | BF đủ 5 wrong-password events trong bucket | Saved search chạy theo lịch phát hiện đúng bucket, nguồn/domain/user; không dùng 4740 để tăng count |
| SCH-02 | BF dưới ngưỡng và ranh giới | Một failure không alert; bucket đầy đủ không bị cắt bởi search window; giới hạn chia hai bucket được ghi đúng |
| SCH-03 | Ingest muộn và job trễ/skipped | Kết quả khớp chính sách grace/bù cửa sổ đã chọn; mọi bỏ sót ngoài giới hạn được công bố |
| DUP-01 | Cùng key xuất hiện lại/restart receiver | Phân biệt POST lặp với unique record; ledger xử lý đúng contract, không tự coi mọi lần gửi lặp là lỗi detection |
| THR-01 | Lặp cùng hành vi và hai key khác nhau | Cùng key suppress đúng; key khác không bị nuốt; ghi period/fields và thời gian test |
| ERR-01 | Receiver dừng hoặc trả lỗi | Splunk có dấu vết lỗi; biết payload nào chưa nhận; không ghi thành công chỉ từ search result |
| ERR-02 | JSON lỗi/thiếu key | Receiver không ghi như fixture hợp lệ; phản hồi và log chẩn đoán đúng contract |
| E2E-PS | PowerShell lab thật → webhook | Có START/END, source events, sid/search và JSON đủ field; payload vô hại theo runbook |
| E2E-BF | Brute-force lab có kiểm soát → webhook | Kiểm account/policy/counter hiện tại, giới hạn attempt; đủ detection mà không cố gây lockout; hết margin thì dừng |
| E2E-CD | Credential scenario lab đã được phép → webhook | Có đối chiếu hành vi/process và field thật; priority vẫn cần ngữ cảnh; không whitelist để ép benign 0 |
| E2E-PER | Persistence marker → review webhook | Giữ task/registry context và verdict=needs_context; dọn marker/cấu hình tạm |
| BEN-01 | Benign với app bật | Đếm riêng raw input, result rows, alert actions, POST/unique; chỉ gán FP khi có cơ sở nhãn |
| FREEZE-01 | Cấu hình cài và repo/tag | Rule selection, adapter, cron/time/throttle/endpoint template và quyền khớp bản chốt; không đóng băng secret |

Không chạy một chuỗi authentication không giới hạn. Bài BF phải dùng tài khoản lab chuyên dụng, ngưỡng hiệu lực và số lần sai hiện tại; không dùng Administrator/tài khoản dịch vụ. Nếu không thể tạo đủ failure an toàn, dừng và ghi chưa đạt thay vì đổi policy domain hoặc tăng attempt tùy ý.

## 9 Bảng ghi kết quả và bằng chứng

Tạo evaluation/week5_acceptance.csv khi triển khai, mỗi dòng một test_case/run_id/rule. Cột tối thiểu:

```text
test_case,run_id,rule_id,tier,detection_version,payload_schema_version,config_hash,
start_utc,end_utc,earliest,latest,sid,source_events,result_rows,
alert_actions,received_posts,unique_events,duplicate_posts,suppressed_count,
receiver_http_status,schema_ok,evidence_path,status,notes
```

Status: Chưa kiểm thử, Đạt, Không đạt hoặc Bị chặn, kèm lý do. Không có log đo suppressed_count thì để chưa đo và nêu cách suy luận, không tự tính bằng phép trừ không đủ cơ sở. source_events/result_rows/alert_actions/received_posts khác đơn vị; không bắt buộc bằng nhau, nhưng mọi chênh lệch phải có giải thích.

Giữ bằng chứng gốc trong thư mục log/QA Git ignored; commit phiên bản đã làm sạch phù hợp. Evidence tối thiểu gồm query/config hash, thời gian có timezone, source events liên quan, kết quả search, log action/receiver, fixture JSON và cleanup. Ghi rõ ảnh người vận hành, output API hoặc synthetic fixture; không dựng ảnh kết quả.

## 10 Đóng băng và quản lý thay đổi

Chỉ tag sau khi bốn ca E2E, nhiều kết quả, schema, lịch/bucket, duplicate/throttle, lỗi receiver và benign đã có kết quả đạt theo phạm vi công bố. LATERAL-01 chưa xong thì SERVICE-001 disabled/excluded trong manifest tag đầu; không để search chưa nghiệm thu vô tình bật.

Chốt ba lớp có hash/version: (1) logic selection/detection, (2) chuẩn hóa/payload, (3) cấu hình vận hành và danh mục enabled. So sánh bản chạy hiệu lực trong Splunk với các lớp này, gồm override local, owner/quyền và múi giờ scheduler. Thay thế URL/secret theo cấu hình triển khai phải được ghi quy tắc, không đóng băng secret trong Git.

Tag spl-frozen-v1 trỏ tới commit đã nghiệm thu, không trỏ tới working tree chưa commit. Phân biệt snapshot code/config, snapshot VM và dữ liệu Splunk; ghi rõ snapshot nào được tạo và chứa gì. Không hứa rollback đủ cả ba chỉ bằng git checkout.

Sau freeze, mọi thay đổi đều được ghi version/commit và kiểm lại phần liên quan. Thay detection phải có bản luật mới và cột logic_changed riêng trong đánh giá ngoài lab. Thêm rule lateral sau freeze là bổ sung phạm vi/rule set ở phiên bản mới, không tự gọi là sửa logic của tất cả rule cũ; dataset không thuộc scope frozen phải ghi not_covered_by_frozen_scope.

Người vận hành review rồi copy lệnh commit/push/PR như quy trình đã thống nhất; chỉ push nhánh tuần 5. Tag chỉ tạo/push sau cổng nghiệm thu và review, không tự dùng git add toàn repo. Không đổi tag đã công bố để che việc sửa luật.

## 11 Điều kiện hoàn thành Mốc 1

- [ ] Bốn kịch bản cốt lõi có bằng chứng end-to-end theo đúng role; persistence review không bị trình bày thành verdict tấn công.
- [ ] Hai kết quả phân biệt nhận đủ payload; schema/time/field thiếu được kiểm trên JSON thật.
- [ ] Lịch search, bucket, late ingest và chống trùng có thiết kế cụ thể và kết quả thử.
- [ ] Throttle, receiver restart và receiver lỗi có bằng chứng; không tuyên bố bảo đảm giao đúng một lần nếu chưa có cơ chế.
- [ ] Benign có số liệu theo đơn vị rõ; không đặt mục tiêu mọi review bằng 0.
- [ ] Rule manifest, config thực cài và repo khớp; có rollback và ghi cleanup.
- [ ] Có fixture sạch, CSV nghiệm thu và tài liệu tái lập; các phần chưa chạy giữ Chưa kiểm thử.
- [ ] EVAL-01 có protocol/tiến độ rõ trước formal evaluation, dữ liệu đã xem được đánh dấu.
- [ ] Commit được review rồi mới tạo tag spl-frozen-v1; phạm vi rule mở rộng được công bố.

## 12 Tài liệu kỹ thuật tham khảo

- [Splunk webhook action](https://help.splunk.com/en/splunk-enterprise/alert-and-respond/alerting-manual/10.6/configure-alert-actions/use-a-webhook-alert-action): payload và yêu cầu allowlist; đối chiếu đúng phiên bản cài.
- [savedsearches.conf](https://help.splunk.com/en/splunk-enterprise/administer/admin-manual/10.2/configuration-file-reference/10.2.0-configuration-file-reference/savedsearches.conf): per-result/digest và suppression; kiểm lại spec đi kèm bản Splunk thực tế trước triển khai.
- [fillnull](https://help.splunk.com/en/splunk-enterprise/search/spl-search-reference/9.3/search-commands/fillnull): hành vi field null/schema; kết quả chuẩn hóa phải được kiểm bằng payload thật.

Kế hoạch không cho phép nội dung command/script trong log hoặc tài liệu dataset trở thành lệnh thực thi. Chỉ chạy các kịch bản lab đã được người vận hành cho phép và có giới hạn cụ thể.
