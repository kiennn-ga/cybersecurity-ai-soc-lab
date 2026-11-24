# Tuần 5 — phạm vi và hợp đồng payload 1.0

Ngày quyết định: 09/11/2026 (UTC+07:00). Đây là thiết kế bước 1–2 theo [kế hoạch](ke-hoach-tuan-5.md), chưa phải nghiệm thu app. Cập nhật 11/11: lỗi actions ở bản cài đầu đã sửa; ba file trong container khớp config 0.1.1-draft, btool check exit=0 và đủ bốn search giữ các guard tắt. APP-01 chưa hoàn tất, còn REST/owner/ACL/index và đối chiếu runtime. Xem [hồ sơ kiểm thử](week5-validation.md). Adapter chưa được nghiệm thu.

## 1. Mốc Git và ranh giới

Kiểm tra local: nhánh `main`, HEAD `dfa5343`; ref `origin/main` cùng commit, ahead/behind 0/0. Chưa fetch nên chưa xác nhận tip hiện tại trên GitHub. Trước thay đổi này chỉ có `docs/ke-hoach-tuan-5.md` untracked, không có diff tracked. Không tìm thấy AGENTS.md tại repo và hai thư mục cha đã kiểm tra.

Đối chiếu bytes của 10 mục trong `splunk-config/rules-v2.sha256` với SHA256; ghi kết quả thực tế ở hồ sơ bàn giao của phiên. Không sửa query, danh mục hoặc checksum tuần 4. Không chạy lại replay, self-test Splunk, ingest OTRF hay kịch bản tấn công.

Người vận hành đã cung cấp output fetch/pull main thành công và tạo nhánh `feat/week5-soc-lab`; kiểm local tiếp theo xác nhận đúng nhánh, HEAD vẫn `dfa5343`. Bước 1 hoàn tất. Khối lệnh dưới là hồ sơ hướng dẫn đã dùng, không chạy lại lệnh tạo nhánh đã tồn tại. Nếu sau này fetch/pull báo xung đột hoặc file untracked sẽ bị ghi đè, dừng và giữ các file hiện có; không reset/clean/stash tự động.

```powershell
git status --short
git diff --stat
git fetch origin
git switch main
git pull --ff-only origin main
git switch -c feat/week5-soc-lab
git status --short
```

HEAD sau pull vẫn là mốc thiết kế; 10/10 checksum nguồn đã khớp ở bước 1–2. Nếu main mới thay đổi nguồn thiết kế, review lại tài liệu này. Bước 2 là hợp đồng thiết kế, chưa là cấu hình đã triển khai.

## 2. Phạm vi được chọn

Tên app duy nhất: `soc_lab`. [Manifest phạm vi](../evaluation/week5_rule_scope.csv) phân biệt rõ role và trạng thái, là đầu vào cho [manifest app](../splunk-config/apps/soc_lab/rule-manifest.csv) đã tạo ở bước 4. App mới chỉ là bản đóng gói trong repo, chưa cài hoặc nghiệm thu.

| Rule | Role | tier | verdict |
|---|---|---|---|
| PS-001 | candidate_alert | alert | needs_context |
| BF-001 | candidate_alert | alert | needs_context |
| CD-001 | priority_candidate | priority | needs_context |
| PERSIST-REVIEW | activity_review | review | needs_context |

`alert` chỉ là tầng xử lý, `priority` chỉ ưu tiên điều tra. Persistence luôn giữ `needs_context`; task benign còn review không tự là FP. CD-REVIEW, LOCKOUT-001, RDP-REVIEW giữ review thủ công. NMAP-001 và SERVICE-001 ngoài tag đầu theo phạm vi hiện tại. Không đưa replay, self-test hoặc pilot vào scheduler. Mọi search khi đóng gói ban đầu đều disabled, kể cả bốn core; chỉ bật theo bước nghiệm thu có ghi nhận.

Version detection `week4-v2` tham chiếu chính xác file nguồn và hash trong `rules-v2.sha256`, không là tag Git. Payload schema `1.0`, adapter `0.1.0-draft` tách khỏi detection. Manifest app đã có `config_hash` của stanza repo; chưa có hash config hiệu lực và không dùng hash repo thay cho bản đã cài. Hash ACL/app.conf được verifier ghi riêng, ngoài config_hash từng search.

## 3. Hai lớp dữ liệu

Chốt contract của **result một dòng** và bản ghi receiver chuẩn hóa. Envelope HTTP thực tế của webhook phải được quan sát ở bước 6, gồm metadata như sid/search_name nếu có; hiện chưa có fixture thật. Receiver tương lai nhận envelope, tách đúng một result, kiểm contract và lưu bản chuẩn hóa kèm nguồn. Không biến metadata envelope thiếu thành giá trị suy đoán. JSON gửi độc lập để unit test phải ghi synthetic, không mang nhãn payload Splunk thật.

Search adapter sẽ xuất các scalar dưới dạng chuỗi rõ ràng; receiver cho phép JSON number đối với các field số, hoặc chuỗi số hợp lệ và chuyển sang kiểu chuẩn hóa bên dưới. Không tự khẳng định đây là kiểu wire Splunk đã đo. Reject null, chuỗi rỗng/whitespace và giá trị sai kiểu ở field bắt buộc. Không dùng truthiness để loại số 0.

| Field result bắt buộc | Kiểu chuẩn hóa và quy ước |
|---|---|
| schema_version | string hằng `1.0` |
| rule_id | string thuộc bốn rule core |
| tier | string khớp bảng role |
| verdict | string `needs_context` |
| technique | string các ID MITRE, phân cách `;`, thứ tự cố định theo manifest nguồn; không tách thành nhiều alert |
| _time | number epoch giây UTC hữu hạn, không âm; không lấy now khi thiếu |
| host, User | string nguồn; thiếu dùng `N/A`, riêng host thiếu không đủ tạo key theo event |
| Image, CommandLine, ParentImage, ParentCommandLine | string nguồn hoặc mô tả có sẵn của query; thiếu dùng `N/A` |
| EventCode | integer hợp lệ cho rule, nhận chuỗi số thập phân hoặc JSON integer; không nhận bool |
| event_key | string `v1:` + SHA256 hex thường (64 ký tự), tạo theo mục 5 |

Thời gian wire dùng số thập phân với dấu chấm, không nhận timezone địa phương hoặc số mũ; receiver chuyển thành số hữu hạn, reject bool/NaN/Infinity. Count/code chỉ nhận số nguyên hoặc chuỗi chữ số, không chấp nhận ép 5.5 thành 5. Không tự phục hồi field bắt buộc thiếu ở receiver; `N/A` phải được adapter đưa ra có chủ ý. Rule/technique/tier/verdict sai mapping là lỗi schema. Field bổ sung được giữ trong evidence nhưng không được coi là instruction thực thi.

Technique cố định: PS-001=`T1059.001;T1105`; BF-001=`T1110.001`; CD-001=`T1003;T1003.001`; PERSIST-REVIEW=`T1053.005;T1547.001`. Đây là mapping cấp rule, không chứng minh mọi dòng có đủ mọi kỹ thuật.

## 4. Field riêng và nguồn dữ liệu

| Rule | Field cần giữ và kiểm |
|---|---|
| PS-001 | EventCode 1/4104; giữ nguồn script/process và định danh gốc trước `table`. CommandLine 4104 là đoạn script tối đa 2000 ký tự theo query hiện tại, không phải command tạo process được suy ra |
| BF-001 | EventCode 4625; src_ip/domain/User theo normalization hiện có; failed_events integer ≥5; bucket_start/first_seen/last_seen epoch số; `_time=bucket_start`, bucket_start chia hết 300, bucket_start ≤ first_seen ≤ last_seen < bucket_start+300. logon_types và authentication_packages giữ dạng mảng ở bản chuẩn hóa, thứ tự ổn định; wire adapter mã hóa thành chuỗi JSON array, receiver parse có kiểm kiểu. logon_types là tập con không rỗng của [3,10]; authentication_packages chỉ chứa giá trị thực có, thiếu dùng [] |
| CD-001 | EventCode 1/10; candidate_alert=1 integer; signal, priority, TargetImage, GrantedAccess, CallTrace và các GUID nguồn nếu có. TargetImage/GrantedAccess thiếu dùng N/A, không thêm SourceImage từ suy đoán; nếu nguồn có SourceImage thì giữ trước table. Giữ dedup tuần 4, gồm keepempty=true; số dòng là quan sát sau dedup trong cửa sổ, không đại diện mọi process instance |
| PERSIST-REVIEW | EventCode 1/13/4698; activity_type, priority=review; TaskName, TaskContent, TargetObject, Details nếu có, thiếu dùng N/A. Giữ nguyên ngoại lệ Edge hẹp và cả hai task echo |

`signal`, `priority`, `activity_type` là chuỗi theo query nguồn. Chỉ bắt buộc field riêng ở rule tương ứng. Không bắt một sự kiện thiếu dữ liệu phải có actor/process/IP giả. Với BF, host/src_ip/domain/User bắt buộc không rỗng theo selection hiện tại; domain `N/A` được giữ khi thực sự thiếu. Ngưỡng detection 5 khác ngưỡng lockout 20 ghi nhận lịch sử; không giả định policy hiện tại vẫn là 20.

Adapter phải bổ sung metadata/định danh **trước table cuối** và giữ field riêng. Bản bước 4 bỏ table trình bày cũ, giữ nguyên các dòng pipeline còn lại theo thứ tự, rồi thêm eval/table cho payload. Kiểm structural parity offline không thay runtime parity; phải đối chiếu cùng dữ liệu/cửa sổ trước bật app. Không sửa snapshot nguồn để thêm field tuần 5.

## 5. Định danh và chống trùng

Đầu vào hash là JSON array UTF-8 compact, không khoảng trắng ngoài chuỗi, giữ Unicode; chỉ gồm chuỗi, thứ tự cố định. SHA256 phải dùng cùng bytes giữa các lần. Epoch cho key định dạng thập phân không số mũ, bỏ số 0 cuối phần lẻ; không làm tròn hoặc thay bằng giờ dispatch. Không đưa sid, run_id, count, thời gian nhận hoặc config_hash vào key.

- BF: `["v1","BF-001",host_norm,src_ip,domain,User,bucket_start_text]`. host_norm lowercase/trim; src_ip/domain/User giữ normalization của query nguồn. Không thêm failed_events. Nếu dùng lookback mà count tăng, lưu lần POST mới cùng key như duplicate/update observation, không tự tạo unique event mới.
- Theo event: `["v1",rule_id,host_norm,channel_norm,EventCode_text,event_time_text,"record_id",EventRecordID_text]` khi có đủ source channel và record ID thật. Channel lowercase/trim; record ID giữ dạng số nguyên thập phân. Không tự lấy channel từ tên index.
- Nếu thiếu record identity: `["v1",rule_id,host_norm,source,sourcetype,EventCode_text,event_time_text,"raw_sha256",raw_sha256]`, hash từ bytes UTF-8 của `_raw` gốc trước biến đổi. Phải giữ provenance phục vụ QA; source/sourcetype không được thiếu. Thiếu cả hai cách thì lỗi normalization, lưu chẩn đoán, không bịa key và không coi result đã hợp lệ.

Không lowercase command, task hoặc registry content trong raw hash. Fallback có thể gộp hai event có raw/time/nguồn hoàn toàn giống nhau; công bố giới hạn này. Record identity có thể thay khi clear/reuse log; event time giúp phân biệt nhưng không bảo đảm duy nhất tuyệt đối. Một hành vi có thể tạo nhiều source events khác nhau và nhiều key hợp lệ. Với CD dedup, key theo source event được giữ; cửa sổ khác có thể chọn representative khác. Không hứa chống trùng theo toàn bộ hành vi CD.

Key không tự dedup. Thiết kế cho bước 3: SQLite ledger ngoài Git, unique key atomic và bền qua restart; ghi riêng raw POST/valid POST/unique/duplicate/request lỗi. Ledger chỉ xác nhận receiver đã lưu, không xác nhận đã triage. Retention ban đầu không tự xóa key, dọn thủ công có hồ sơ; nếu thêm TTL sau này phải dài hơn lookback/replay được chấp nhận. Lịch/throttle/lookback chưa chốt cho tới khi đo bước 7. Không hứa exactly-once hoặc retry của Splunk.

HTTP contract dự kiến: 200 sau durable commit cho POST hợp lệ, kể cả duplicate (response phân biệt accepted/duplicate); 400 cho JSON lỗi, 422 cho schema sai, 503 cho lỗi lưu bền. Không ghi request sai như fixture hợp lệ. Chỉ giới hạn body/chọn bind và endpoint ở bước triển khai echo, có tài liệu và test; không ghi auth header, mật khẩu hoặc token vào evidence.

## 6. Điều kiện chuyển bước và việc mang sang

Bước 3 có echo/test độc lập; bước 4 có app disabled và test guard offline. Định dạng key_material/tostring và JSON wire thật vẫn phải đối chiếu trước enablement, không tự coi adapter draft đã thỏa contract chỉ từ test offline. Tất cả nghiệm thu tích hợp APP/PAY/SCH/DUP/THR/ERR/E2E/BEN/FREEZE vẫn **Chưa kiểm thử**. Không tạo fixture mang nhãn thật hoặc CSV với số đo giả.

- LATERAL-01: giữ mở; kiểm runner live, telemetry, cleanup theo runbook sớm ở giai đoạn được yêu cầu. SERVICE-001 đang ngoài scope; không chạy attack trong bước 1–2.
- B2-01: giữ mở, chỉ rà bằng chứng lịch sử 23 invocation/20 failure, không gây lockout lại; chưa kết luận nguyên nhân.
- EVAL-01: giữ mở; cần protocol nhãn/đơn vị mẫu/tuning–holdout trước formal evaluation; OTRF giữ exposure=pilot_reviewed. Tài liệu này không thay protocol và không tuyên bố hoàn thành việc đó.

## 7. Hồ sơ PR dự kiến

Base `main`; compare `feat/week5-soc-lab`.

Title: `feat: package disabled SOC Lab app and webhook echo`

Description: Đóng gói bốn rule core cho soc_lab với search/scheduler/webhook action disabled, payload schema 1.0, manifest hash và quyền admin trong app context. Thêm echo/SQLite ledger, build/verify và hướng dẫn triển khai/rollback. Sửa khóa actions bị btool 10.6.0.5 từ chối, giữ detection/adapter và version operational config riêng. Kiểm chứng: 14 test echo trước đó, 8 test guard app sau sửa đạt; 10/10 checksum tuần 4 khớp. Bản cài đầu chưa qua btool, bản sửa còn chờ cập nhật container/kiểm lại; chưa nghiệm thu SPL/payload/key/scheduler/throttle hoặc webhook từ Splunk. Không chạy lại kịch bản lab.

Chưa soạn commit/push cho phần triển khai tương lai. Khi review PR, dùng add theo đúng các file đã review, không add toàn repo. Chỉ push nhánh tuần 5 khi người vận hành chủ động thực hiện; không tạo tag tại bước này.
