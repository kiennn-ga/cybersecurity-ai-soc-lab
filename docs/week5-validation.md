# Tuần 5 — hồ sơ kiểm chứng

## Cập nhật 22/11/2026: native skipped và cleanup đối chứng đạt trong phạm vi tổng hợp

Review độc lập: [skip_cleanup_control_native_review.json](../evaluation/week5_reports/skip_cleanup_control_native_review.json), trạng thái `PASS_BOUNDED_NATIVE_SKIP_AND_NOTIFICATION_AWARE_CLEANUP`. SID mới `scheduler__admin__search__RMD57891c9f88c14356c_at_1795283940_1` có REST DONE/isFailed=false, một result, wait90.000321s; scheduler ghi success/result_count1/run_time90.824s. Slot N+60 ghi skipped với lý do giới hạn riêng cùng saved search, context saved-search_instance-wide/limit1; cùng SID đầu được quan sát RUNNING ngay trước/sau thời điểm skip.

Cả main và watchdog đều quan sát terminal success rồi mới cleanup; hai POST cleanup ở N+91.873663/N+92.018237, sau success N+91.650. Không dùng timeout/cancel. GET cuối xác nhận disabled1/schedule0/startup0/actions empty/webhook0, không còn job đang chạy. Lịch sử mới chụp lại sau cleanup không có ERROR/alert is invalid. Baseline vẫn giữ lỗi của phiên cũ; không sửa hoặc xóa evidence/khóa cũ. Các core guard app/admin trước và sau vẫn tắt.

Đây là một đối chứng synthetic cho nhánh self-concurrency skip và thứ tự cleanup có notification, chưa phải full SCH/APP/E2E. Không có source VM event hoặc webhook action trong bài này; không suy số POST từ result_count hay success. BF bù bucket khi skipped, grace/late-indexing, throttle, receiver lỗi, identity chạy core và các bài VM thật còn riêng. Sáu test reviewer xác nhận không thể đạt chỉ từ DONE, skip cũ, lỗi hậu xử lý mới, cleanup sớm/timeout, lookup quá ngắn hoặc core bị bật. Reviewer chỉ đọc artifact, không chạy thêm job.

Tiếp theo THR-01: `tools/preflight_week5_throttle.ps1` kiểm metadata container/network/mount, core guard tắt, spec suppression, health GET từ Splunk và hai snapshot SQLite mode=ro trong receiver. Không tạo search, bật lịch, gửi webhook POST, reset ledger hoặc restart. Kết quả chỉ là preflight để review thiết kế suppression; không nghiệm thu THR-01.

## Cập nhật 11/11/2026: cài file app và lỗi btool

Nguồn: output PowerShell người vận hành cung cấp, không phải agent trực tiếp kiểm container. Splunk 10.6.0.5 build 86587d4e3b27; CLI chạy user splunk UID/GID 41812 không còn cảnh báo quyền. App soc_lab ban đầu chưa tồn tại; soc_lab_app index cũ và các volume etc/var được giữ.

Đã có archive cấu hình etc, hash host/container khớp `44d4965a81d7470d0f4bb0485d2e9309c0ffce4859a61bb039b91523143b8dbc`, tar listing đọc được. Backup nằm ngoài repo ở thư mục C:/Users/ASUS/logs/week5-backups/preinstall-20261110T175015Z-d58d6757; không phải snapshot index/VM. Baseline btool savedsearches/indexes/alert_actions exit 0 với 42677/2348/235 dòng; btool check trước cài exit 0, không có output. Không suy giờ kiểm từ tên thư mục backup.

Gói `soc-lab-4ce2e11b048c4274b2f3693e26d1d645.tar.gz` có SHA256 `700b22c63a8e5c79504ff8ba48abf0d42dabacc0038f1375c88c70324338179d`, đã được giải nén dưới soc_lab bằng user splunk. btool check sau đó exit 1 với bốn lỗi `actions` trong savedsearches.conf, tại dòng 26/73/118/165 của bản 0.1.0. Output btool theo app context xác nhận cả bốn search vẫn disabled=1, enableSched=0, action.webhook=0, digest_mode=0. Chưa có bằng chứng restart/reload hoặc nhận app qua REST.

APP-01 từng Không đạt ở phép kiểm cấu hình trên đĩa. Repo đã sửa builder để bỏ `actions`, nâng app/operational config thành 0.1.1/0.1.1-draft, cập nhật manifest/hash. Bốn query adapter và metadata không đổi; snapshot tuần 4 tiếp tục khớp. Suite mới có regression từ lỗi btool: **8 test đạt**, 0.616s; verifier PASS_OFFLINE. Xem [báo cáo sửa lỗi](../evaluation/week5_reports/splunk_app_actions_fix_offline.json) và [evidence người vận hành](../evaluation/week5_reports/week5_app_install_precheck.json). Giữ nguyên báo cáo 7 test và bundle cũ như lịch sử, không sửa hash hồi tố.

Quan sát mới nhất từ output người vận hành: ba file đang cài đã khớp hash bản sửa 0.1.1 (savedsearches.conf=788e6a3b…, app.conf=87152d7b…, manifest=b6177048…). Archive cài ban đầu vẫn có hash 700b22c6… và ba member khớp bản 0.1.0 cũ. Không có bằng chứng xác định thao tác đã cập nhật ba file; không quy kết helper đã sửa thành công. Không cần copy lại các file này.

Người vận hành đã kiểm lại trên trạng thái hiện tại: btool check exit=0 không báo lỗi; output btool theo app context có đủ bốn stanza, mỗi stanza disabled=1, enableSched=0, action.webhook=0, alert.digest_mode=0, nguồn từ soc_lab/default/savedsearches.conf. Phần kiểm schema/guard trên đĩa đạt; chưa coi APP-01 hoàn tất vì còn REST, owner/ACL/index và override/runtime. CSV ghi Chưa kiểm thử cho toàn cổng, notes nêu rõ phần đã kiểm, giữ lỗi cũ trong lịch sử evidence. Tiếp theo đọc REST qua Splunk Web trước khi quyết định có cần reload/restart; chưa có bằng chứng đã restart hoặc bật action/search.

Hai ảnh REST tiếp theo xác nhận current-context username=admin, roles=admin. Danh sách apps/local lọc soc_lab* hoặc search có hai dòng search (10.6.0.5, disabled=0, visible=1) và soc_lab_app (version trống, disabled=0, visible=0), chưa có soc_lab. Ảnh này không chứng minh endpoint app mới đã được nạp; chuẩn bị restart container hiện có để nạp lại danh mục rồi đối chiếu REST. Chưa ghi restart thành công khi chưa nhận output. Giữ các search/action tắt, không recreate container/volume hoặc đổi quyền chỉ để làm app xuất hiện.

Ảnh mới hơn đã xác nhận REST apps/local có soc_lab version=0.1.1, disabled=0, configured=1, visible=0. Ảnh saved/searches có đủ BF-001/CD-001/PERSIST-REVIEW/PS-001; mỗi dòng disabled=1, is_scheduled=0, action.webhook=0, alert.digest_mode=0, owner=nobody, app=soc_lab, sharing=app. Như vậy app và search đã xuất hiện qua REST với guard tắt. Không suy phương thức/thời gian restart từ ảnh; chưa nhận output lệnh restart. Query trong ảnh chưa có cột perms.read/perms.write; chưa kiểm status index, query/config parity hoặc identity chạy scheduler trước enablement. Owner nobody được ghi như quan sát của object app, chưa tự gọi là orphan hoặc xác nhận lịch chạy có quyền đúng. APP-01 vẫn là cổng chưa nghiệm thu đầy đủ.

Ảnh ACL/index tiếp theo bổ sung: cả bốn search read_roles=admin, write_roles=admin, dispatchAs=owner, owner=nobody. Bốn index đều disabled=0; totalEventCount hiển thị powershell=6658, security=70574, sysmon=72183, system=8936. Đây là tổng metadata tại ảnh, không là số ingest mới, alert, hoặc bằng chứng forwarder hiện đang gửi. ACL và index enabled đã xác nhận; tài khoản/quyền thực thi scheduler cần chốt trước enablement. Không đổi owner chỉ vì thấy nobody, không gọi đây là orphan khi chưa có căn cứ. Còn đối chiếu đầy đủ file generated/config vận hành hiệu lực với repo và kiểm SPL/payload/key trước nghiệm thu tương ứng.

Output mới nhất báo MATCH cho cả tám file generated của app trong container so với repo. Ảnh REST vận hành có BF cron=2-59/5 * * * *, ba rule còn lại mỗi phút; cả bốn earliest=-7m@m, latest=-2m@m, suppress=0, fields=event_key, period=10m, endpoint=http://soc-lab-receiver.invalid:8765/webhook. Các giá trị khớp bản thử trong repo, chưa nghiệm thu lịch/grace/throttle hay delivery. Phần đối chiếu bản cài disabled đã có bằng chứng; vẫn chưa chấp nhận vận hành đầy đủ, identity scheduler/SPL/payload/key cần kiểm trước bật lịch và các cổng tương ứng. Chưa gửi POST thật từ Splunk, chưa chạy thêm kịch bản VM.

Chuẩn bị bước 6: chọn receiver echo riêng trên cùng Docker network thực tế với splunk_siem, không publish port host, ledger/evidence bind vào logs/ riêng ngoài Git; chỉ gắn nhãn synthetic. Đây là quyết định triển khai echo, không phải app AI/triage. Chưa có bằng chứng network/image Python hoặc receiver đang chạy; cần inventory trước. Dùng search thử riêng cho dữ liệu tổng hợp, bốn core search tiếp tục disabled. Không sửa endpoint mặc định .invalid trong repo chỉ để ghi môi trường cụ thể; mọi local override lab sẽ được lưu và đối chiếu riêng khi thực sự tạo.

Inventory người vận hành bổ sung: splunk_siem trên network soc-lab, driver bridge; danh sách image python:* trống và chưa có container soc_lab_echo. Chọn image selector chính thức python:3.11-slim, resolve ID sau pull rồi chạy đúng ID, alias network soc-lab-echo. Source echo bind read-only; ledger bind vào logs/week5-echo/<run_id> riêng, không publish host port. GET health từ Splunk chỉ kiểm route HTTP/server sống, chưa là webhook POST/action hoặc PAY-01. Chưa có output pull/run/health tại mốc ghi này. [Hồ sơ chuẩn bị transport](../evaluation/week5_reports/webhook_transport_setup.json).

Output sau đó xác nhận soc_lab_echo Up, listening 0.0.0.0:8765, run_id=synthetic-20261110T194746Z-681d8954, evidence_kind=synthetic. Curl GET từ splunk_siem tới http://soc-lab-echo:8765/health trả body status=alive, HTTP 200. Image ID và pull digest người vận hành báo đều là sha256:07d4824036af339fa1b6ef769cc99d9c10a141769538b52b3b597c84f7a7b535. Không suy thời gian kiểm từ run_id hoặc Up 39 seconds.

Đã chuẩn bị fixture synthetic bằng tools/webhook_transport_fixture.py dưới logs/ của run hiện tại và helper tools/test_webhook_transport.ps1. Helper kiểm ledger ban đầu rỗng, gửi đúng năm POST bằng curl từ container Splunk (A/B/repeat A/JSON lỗi/thiếu key), đối chiếu response/request ID/body hash/run_id với ledger, giữ response và summary riêng. Counts kỳ vọng: POST ghi được 5, valid 3, unique 2, duplicate 1, rejected 2; đây chưa phải kết quả đo. Không retry hoặc xóa ledger khi lỗi/rerun; helper dừng nếu đã có POST hoặc result cũ. SQLite summary phải chạy trong receiver container, không mở bind DB qua WSL/Windows khác OS khi đang chạy. Agent mới chạy chuẩn bị fixture (hai valid fixture qua validator) và kiểm cú pháp PowerShell, chưa gửi POST. Probe trực tiếp này không phải saved search/action acceptance, không đánh dấu PAY-01 hoặc ERR/DUP tích hợp đạt. Core searches vẫn tắt; bước kế tiếp sau direct probe là search/action thử riêng với hai result synthetic.

Kết quả direct probe đã có: người vận hành chạy helper và báo PASS_DIRECT_HTTP_ONLY; agent đọc báo cáo JSON đã tạo trong logs/ để đối chiếu. Script ghi start/end UTC thực 2026-11-10T19:54:04.9103268Z–2026-11-10T19:54:06.5357461Z. Baseline ledger 0; sau thử recorded_posts=5, valid_posts=3, unique_events=2, duplicate_posts=1, rejected_posts=2. A/B/repeat A trả 200 accepted/accepted/duplicate; malformed trả 400 invalid_json; missing-key trả 422 required_string:event_key. Request IDs 1–5 và body hashes/run_id đối chiếu bởi helper. [Báo cáo sạch](../evaluation/week5_reports/direct_http_synthetic.json) giữ hash báo cáo gốc. Dòng DIRECT-HTTP Đạt riêng; PAY-01, restart, throttle và E2E vẫn Chưa kiểm thử. Không chạy lại probe hoặc xóa ledger.

Đã chuẩn bị [query hai result synthetic](../evaluation/week5_probes/two_results_synthetic.spl) và README scope. Query chỉ makeresults, dùng key khác direct probe và không tự gửi HTTP; chưa chạy trên Splunk hoặc tạo saved search thử. Chưa có kết quả kiểm allow list hiện tại. Bước tiếp theo preview hai dòng và thu btool/spec webhook trước khi thêm đúng URL test và tạo dispatch có giới hạn, schedule tắt. Không áp trực tiếp khóa REST actions vào .conf.

Output btool/spec webhook bổ sung: enable_allowlist=false từ alert_webhook/default/alert_actions.conf, allowlist_entries=0; spec đi kèm xác nhận default cho Enterprise=false và cảnh báo true nhưng không có entry vẫn cho gửi mọi endpoint. Đây là trạng thái có sẵn, không phải agent tắt policy. Giữ nguyên cấu hình global cho phép thử URL nội bộ được chỉ định, không thêm allowlist file hoặc bật global restriction khi chưa cần cho đường test; không tuyên bố đã kiểm enforcement allow list. Bản before-webhook-action.txt giữ riêng trong logs/.

Đã chuẩn bị candidate REST form dưới logs/…/action-probe cho object riêng SOC Lab - SYNTHETIC-WEBHOOK-2RESULTS-4013c9d98c5d, namespace admin/search, schedule off, action webhook URL nội bộ, digest_mode=0, suppress=0. Chưa tạo object hoặc dispatch. Không có credential trong form. Dự kiến dùng dispatch trigger_actions=1 có giới hạn sau preview và kiểm config, lấy SID thật; không bật cron thử và không sửa core. Đây là chuẩn bị, chưa phải PAY-01. Preview hai dòng vẫn chờ kết quả người vận hành.

Preview mới nhất đã có ảnh Statistics=2, đúng hai key 7648aeff… và dd6e1586… của fixture action; host/command mang nhãn synthetic, epoch 1800000300 được cố ý dùng làm fixture. UI hiển thị năm 2027 không phải thời gian log VM. Không suy kiểu JSON wire hoặc SID từ ảnh; chưa có action hay POST tương ứng. Candidate create.form/query được agent kiểm lại hash, chưa gửi REST. Chuyển sang tạo object thử private admin/search qua loopback REST, schedule off; cần đối chiếu cấu hình object trước một dispatch có giới hạn. Không lưu credential vào form hoặc command line.

Người vận hành đã copy create.form vào container và gọi POST collection saved/searches bằng curl --user admin nhập ẩn; API trả HTTP 401. Không có bằng chứng tạo object thành công, chưa dispatch action. Không kết luận chắc chắn mật khẩu sai từ status này hoặc tự reset/thay auth config. Giữ response tạo thất bại riêng; dùng Web session hiện có kiểm object và chỉ một GET đọc để kiểm auth nếu người vận hành biết credential hiện tại. Không lặp POST hoặc thử nhiều mật khẩu. PAY-01 ghi Bị chặn ở prerequisite auth, không phải kết quả failure của detector/webhook; direct HTTP vẫn Đạt riêng. Không thu credential trong chat hoặc file.

Người vận hành sau đó xác nhận đã nhập sai mật khẩu; output mới nhất có lần gọi 401 rồi 201. Lần cuối báo tạo thành công qua HTTP201, không có credential được cung cấp trong chat. Gỡ trạng thái prerequisite auth bị chặn, PAY-01 trở lại Chưa kiểm thử vì object cần kiểm flag và chưa dispatch. Không suy số lần auth thất bại độc lập từ các block output được dán lại. Container response path cũ được curl dùng lại nên chưa xác nhận bản body401 đã giữ riêng; hướng dẫn lưu body201 với tên riêng. Chưa có bằng chứng REST properties của object hoặc SID/action payload; không gửi lại POST tạo object.

Ảnh REST object thử có một dòng, disabled=0, is_scheduled=0, digest_mode=0, suppress=0, owner=admin, sharing=user, endpoint nội bộ đúng; cột action.webhook trống. Agent đọc riêng các field cần thiết từ create-response-201.json trong logs/: actions rỗng, action.webhook=0. Vì vậy chưa đủ cấu hình để dispatch. Form REST ban đầu thiếu actions=webhook; tham số actions hợp lệ trên REST nhưng không được ghi vào savedsearches.conf (lỗi đóng gói cũ khác context). Đã sửa helper chuẩn bị candidate tương lai và tạo enable-webhook.form mới chỉ cập nhật tám field của object thử hiện có, thêm selector actions=webhook, giữ schedule=0/digest=0/suppress=0 và endpoint nội bộ. Giữ nguyên create.form/create-response trước đó và hash. Chưa áp update, chưa gửi action; core/global/ACL/query không đổi. [REST 10.6](https://help.splunk.com/en/splunk-enterprise/rest-api-reference/10.6/search-endpoints/search-endpoint-descriptions) mô tả actions là danh sách action cần bật.

Đã chuẩn bị helper `tools/patch_soc_lab_actions.ps1` cho bước sửa có phạm vi này. Kiểm cú pháp bằng PowerShell AST parser không có lỗi; agent chưa thực thi helper với Docker. Người vận hành chạy helper và guard preimage đã dừng ở file đầu vì file đó hiện là bản sửa, trước khi tạo backup hoặc thay file. Không chạy lại helper cho trạng thái hiện tại và không bỏ guard. Không suy btool đạt hoặc APP-01 đạt từ kết quả hash.

Các phần dưới ghi trạng thái và kết quả tại mốc đóng gói 09/11/2026; cập nhật phía trên có ưu tiên cho trạng thái hiện tại.

Cập nhật 09/11/2026 (UTC+07:00). Bước 1 đã có output người vận hành fetch/pull và tạo nhánh `feat/week5-soc-lab`; HEAD local xác nhận `dfa5343`. Bước 2 có [scope/payload](week5-scope-payload.md) và [manifest](../evaluation/week5_rule_scope.csv). Snapshot tuần 4 giữ nguyên, 10/10 checksum đã khớp.

## Bước 3: echo độc lập

Đã tạo [receiver](../tools/webhook_echo.py) dùng Python standard library và [14 test](../tests/test_webhook_echo.py). Chạy qua Python WSL, chỉ localhost, dữ liệu tổng hợp và SQLite tạm. Kết quả: `Ran 14 tests in 8.840s`, `OK`, exit code 0. Đây là lần chạy suite mới, không chạy lại bài tuần 4. [Báo cáo sạch](../evaluation/week5_reports/webhook_echo_offline.json) ghi command, hash mã/test và phạm vi evidence. Database test tạm đã được dọn, không phải fixture payload Splunk thật.

Các ca đã kiểm: bốn rule và kiểu số/mảng; persistence giữ review; hai key nhận riêng; duplicate và receiver restart; restart tiến trình sau dừng đột ngột; 12 POST đồng thời cùng key chỉ tạo một unique; JSON lỗi/UTF-8 sai/duplicate JSON key/NaN/exponent; schema thiếu/sai; BF dưới ngưỡng và sai thời gian/boundary trong payload; count cập nhật cùng key giữ cả hai observation; CD/persistence metadata; giới hạn body/content type/route; lỗi SQLite trả 503; transaction rollback không để lại evidence hoặc unique record dở dang. Ca BF chỉ kiểm validator, không kiểm selection SPL hoặc lịch search.

Không đánh dấu PAY-01, DUP-01 hay ERR-01 tích hợp là đạt từ các ca này. Chưa có saved search, alert action, POST từ container Splunk, đo ingest, lịch/throttle, fixture thật hoặc E2E. [CSV nghiệm thu](../evaluation/week5_acceptance.csv) tách riêng dòng ECHO-OFFLINE và giữ các cổng tích hợp Chưa kiểm thử.

## Tái lập

Tại root repo trong WSL:

```bash
python3 -B -m unittest discover -s tests -p 'test_webhook_echo.py' -v
```

Trong PowerShell dùng cùng suite:

```powershell
wsl --exec python3 -B -m unittest discover -s /mnt/d/project1/cybersecurity-ai-soc-lab/tests -p test_webhook_echo.py -v
```

Ví dụ chạy thủ công **receiver tổng hợp**, tại root repo trong WSL:

```bash
python3 -B tools/webhook_echo.py --bind 127.0.0.1 --port 8765 --db logs/week5-echo/evidence.sqlite3 --run-id synthetic-local-001 --evidence-kind synthetic
```

Chưa cần chạy receiver thường trực cho các bước sau trong phiên này. Nếu chạy, giữ SQLite và file WAL/SHM cạnh nhau trong `logs/` (Git ignored), không xóa để làm lại số liệu. Default bind chỉ localhost, endpoint POST `/webhook`, GET `/health` chỉ xác nhận tiến trình sống, không kiểm sức khỏe ghi đĩa. Default body limit 1 MiB; socket read timeout 10 giây. Không hỗ trợ chunked request; yêu cầu đúng một Content-Length. Đây là server lab chưa có TLS/auth; không tự mở bind/firewall để container truy cập. Địa chỉ truy cập từ Splunk phải kiểm riêng ở bước 5–6, dùng cùng hệ điều hành lưu DB xuyên suốt một phiên; không đồng thời dùng Windows và WSL mở chung DB.

Ctrl+C dừng receiver; stdout in thống kê ledger tích lũy và counter của tiến trình. Không in body, auth header hoặc URL request. Không gửi password/token vào payload; receiver chặn một số tên field secret thông dụng nhưng không thể phát hiện mọi secret nằm trong text/command/URL. Payload hợp lệ nguyên bản có thể chứa dữ liệu nhạy cảm, chỉ lưu riêng ngoài Git; fixture commit sau này phải làm sạch thủ công và ghi trường đã loại.

## Contract vận hành

- Nhận JSON result trực tiếp cho kiểm độc lập, hoặc object envelope chứa đúng một `result` object. Batch result array bị từ chối; hình thức envelope Splunk thật chưa được đo. `sid`/`search_name` nếu có được lưu correlation, không tự điền khi thiếu.
- Validator áp dụng payload 1.0, chấp nhận chuỗi số thập phân hoặc JSON number đúng loại; số bool/số mũ/NaN/Infinity không hợp lệ. Field thiếu/rỗng không được receiver tự điền. BF arrays nhận native array hoặc chuỗi JSON array; chuẩn hóa sắp xếp và loại giá trị lặp. Context bổ sung giữ trong raw evidence; normalized_json chỉ chứa các field đã kiểm. GUID/CallTrace/SourceImage có thể nằm trong raw_body dù không nằm trong normalized_json.
- Kiểm event_key về định dạng, không tái tính hash từ source event tại receiver. Adapter tương lai chịu trách nhiệm tạo key và phải kiểm QA định danh trước nghiệm thu. Key sai nhưng đúng định dạng có thể gộp nhầm; receiver độc lập không chứng minh key từ source đã đúng.
- HTTP 200 accepted/duplicate chỉ sau commit, 400 JSON lỗi, 422 schema sai, 503 storage lỗi. Còn có 404 route sai, 411 thiếu/không duy nhất Content-Length, 413 vượt body limit, 415 content type sai, 408 timeout đọc body. Không retry POST từ receiver.
- SQLite lưu bảng `requests`: received_utc, run_id, evidence_kind, status/outcome, body hash/length, raw_body hợp lệ, normalized_json, correlation_json; bảng `events` giữ unique event_key và first_request_id. Cả unique decision và request commit atomic, synchronous FULL, WAL; không có chính sách TTL hoặc xóa ledger tự động. `--evidence-kind lab` là nhãn người chạy, không tự chứng minh nguồn lab thật.
- Request không hợp lệ chỉ giữ chẩn đoán/hash/độ dài của bytes đã đọc, không giữ raw_body. Request bị chặn trước đọc body có length=0/hash của bytes rỗng, không phải hash/độ dài toàn request gốc. Request bị lỗi parser HTTP trước do_POST không nằm trong counter POST của app.
- `recorded_posts`, `valid_posts`, `unique_events`, `duplicate_posts`, `rejected_posts` là thống kê DB tích lũy mọi run_id. `process_posts_seen` là số POST vào handler của tiến trình; `process_storage_errors` đếm lỗi lưu không thể ghi DB. Khi storage lỗi, có log stdout UTC/503 để đối chiếu và không có durable request record; không coi DB là số mọi POST đã tới. Crash trước commit có thể mất counter trong bộ nhớ. Không suy alert_actions hoặc suppressed_count từ các số này.
- Mất kết nối sau commit có thể khiến client không thấy 200 dù evidence đã lưu. POST lại cùng key vẫn được ghi là duplicate. Không có cam kết exactly-once, retry từ Splunk hoặc ledger thay throttle. Restart giữ key; không có bảo đảm chống trùng theo hành vi nếu adapter chọn sai identity hoặc CD chọn representative khác giữa các cửa sổ.

## Bước 4: đóng gói app disabled

Đã tạo [app soc_lab](../splunk-config/apps/soc_lab/README.md), builder và verifier read-only. Tám file generated gồm bốn SPL có adapter, app.conf/savedsearches.conf/default.meta/manifest; template endpoint và README riêng. Tất cả search disabled=1, enableSched=0, action.webhook=0; per-result digest=0, endpoint .invalid; suppression chưa bật. Role admin, export=none; không tạo index hoặc đổi Compose/mount soc_lab_app cũ.

Verifier báo PASS_OFFLINE cho bốn core. Suite `test_splunk_app.py` cuối cùng trả `Ran 7 tests in 0.991s`, `OK`, exit 0. Lần đầu 6 test đạt; sau đó bổ sung guard chặn thay role/source và kiểm lại suite mới 7 test. Các guard kiểm disabled/action/schedule, source checksum, selection prefix, endpoint, override/file ngoài scope, review role và parser continuation/regex. Không chạy lại test echo hoặc bài tuần 4. [Báo cáo app offline](../evaluation/week5_reports/splunk_app_offline.json) lưu hash và giới hạn.

```bash
python3 -B tools/build_splunk_app.py
python3 -B tools/verify_splunk_app.py
python3 -B -m unittest discover -s tests -p 'test_splunk_app.py' -v
```

Adapter giữ nguyên dòng selection theo thứ tự, bỏ table cũ rồi thêm eval/table mới. Structural parity chưa chứng minh runtime parity hoặc các giới hạn table/extraction. Trước bật search/action phải đối chiếu nguồn có sẵn, key_material JSON compact/string/UTF-8 và hash byte-for-byte, epoch/phần lẻ, context và kiểu JSON thật. Nếu serialization Splunk không khớp contract, phải sửa adapter/version và kiểm lại trước nghiệm thu. `normalization_status=candidate` chỉ cho QA biết có đầu vào key sơ bộ, không có nghĩa schema đã đạt. Row thiếu identity/time không bị lặng lẽ loại, receiver từ chối key N/A.

Hash manifest là hash stanza repo; verifier còn hash từng file và bundle generated. Các hash này chưa bao gồm config hiệu lực, ACL/owner runtime hay local/global override. Bản test echo cũ có hash receiver trước khi thêm chú thích; báo cáo lịch sử giữ nguyên và không được đổi hash để gán kết quả cho bytes khác. Thay đổi chú thích đã được so sánh riêng: các dòng ngoài comment/blank giữ nguyên, không chạy lại test.

Giữ 16 cổng tích hợp Chưa kiểm thử; dòng APP-OFFLINE chỉ ghi kiểm packaging. Chưa có bằng chứng cài app, btool/spec local, quyền/owner/index runtime, webhook allow list, compile SPL, nhiều kết quả, lịch/ingest/throttle hoặc rollback thật.

## Bước tiếp theo và tồn đọng

Bước 5: inventory container/version/app hiện có và lưu cấu hình trước thay đổi, rồi mới cài vào app riêng và đối chiếu cấu hình hiệu lực theo [runbook app](../splunk-config/apps/soc_lab/README.md). Chưa thực hiện bước 5 trong phiên đóng gói. Không tự coi hướng dẫn backup/rollback là đã sao lưu/khôi phục thành công.

Chưa cài app, sửa Splunk, mở firewall, chạy attack, commit/push/tag. SERVICE-001 vẫn ngoài scope tag đầu; LATERAL-01 live/telemetry/cleanup giữ mở. B2-01 chỉ được rà lịch sử, không gây lockout lại. EVAL-01 chưa hoàn tất protocol; OTRF vẫn pilot_reviewed.

### Synthetic action object ready for manual dispatch
Operator REST screenshot and saved update response confirm actions=webhook, action.webhook=1, disabled=0, is_scheduled=0, digest=0 and suppression=0. The stored query matches the synthetic fixture. This is the private admin/search probe only. No dispatch/SID or receiver POST from this object has been observed; PAY-01 remains pending. Core searches remain disabled. Read-only ledger summary now exposes SID/search-name correlation and field types without printing raw payload content; helper syntax checked with Python AST.


### Synthetic manual dispatch accepted
Operator transcript reports HTTP 201 and saved response confirms SID admin__admin__search__RMD536b2b583c1adc10d_at_1794377705_1. The pre-dispatch ledger is 5 recorded / 3 valid / 2 unique / 1 duplicate / 2 rejected. Job completion, result count and webhook POST correlation remain unverified; PAY-01 is pending. Do not repeat this dispatch.


### First manual dispatch: search results without alert firing
Operator screenshots show DONE/isDone=1/isFailed=0/resultCount=2/eventCount=0. Scheduler records status=success but result_count=0, alert_actions empty, fired=0, suppressed=0 and skipped=0. Receiver counters remain 5/3/2/1/2 (recorded/valid/unique/duplicate/rejected). PAY-01 has not passed. Alert condition versus generated results is a hypothesis, not a confirmed cause; inspect this SID's search.log before changing the probe. Preserve first attempt and do not repeat unchanged dispatch.


### First dispatch condition passed
Full saved search.log shows condition=stats count AS query| search query > 0, conditionMet=1, notification to the saved search notify endpoint, and dispatch exit=0. This rules out the earlier suggestion that eventCount=0 prevented the count condition. Do not change alert_type on that basis. The discrepancy is downstream of condition evaluation; notify/action processing still requires evidence.


### Digest control: one accepted POST
Digest job admin__admin__search__RMD536b2b583c1adc10d_at_1794378730_2 completed with 2 results. Saved ledger shows request 6 accepted HTTP 200, matching SID/search name and first fixture key (record 201). Durable totals: 6 recorded / 4 valid / 3 unique / 1 duplicate / 2 rejected. Wire _time and EventCode are strings; receiver normalized them to float and int; verdict remains needs_context. This confirms action-to-receiver transport in digest mode only, not per-result acceptance. Restoration script prepared to return temporary object to digest_mode=0 without dispatch. Original per-result failure remains unresolved.


### Per-result restored; numeric _time control prepared
Operator and restoration response confirm digest_mode=0 and schedule off. Prepared a single-variable temporary-query control: change string _time assignment to numeric with the same epoch and keys; original fixture and app unchanged. This tests a hypothesis, not a confirmed cause. Script saves candidate, original-query restoration form, baseline and responses, validates returned configuration, then permits one dispatch. Expected duplicate for key A is due to the earlier digest acceptance; do not count it as suppression or loss. No execution or acceptance claimed yet.


### Numeric-time probe: no new POST, job REST unavailable
Saved dispatch response confirms SID admin__admin__search__RMD536b2b583c1adc10d_at_1794379161_3. Saved receiver snapshot remains 6 recorded / 4 valid / 3 unique / 1 duplicate / 2 rejected. Operator REST error screenshot shows 404 Not Found; job success, result count and expiry/cleanup cause are unknown. Do not count 404 as search failure or assume the numeric-time hypothesis disproven. Retrieve historical SID logs without repeating dispatch. Temporary query remains numeric-time candidate; original-query restoration form exists. Core app remains unchanged.


### Numeric-time scheduler outcome; window control prepared
Historical scheduler lines confirm condition=1/status=success but result_count=0, fired=0 and alert_actions empty for numeric-time SID. Numeric assignment alone did not yield actions; do not treat it as an app fix. A further control is prepared (not executed): include fixed synthetic timestamp 1800000300 within dispatch bounds 1800000240 to 1800000360. Query/keys/per-result mode and schedule remain unchanged; dispatch TTL 86400 is only for retention, and script captures artifacts plus ledger immediately. This is a hypothesis test, not acceptance or confirmed causality.


### Time-window control outcome
Saved info.csv confirms bounds 1800000240 to 1800000360 include fixture time 1800000300. status.csv shows DONE/done=1/resultcount=2, search.log conditionMet=1. Ledger remains 6/4/3/1/2, no new POST. Numeric-time and window controls have not resolved per-result processing; neither is a justified app fix. Stop uninstrumented trial dispatches. Inspect notifier logging level before a targeted trace, preserving/restoring the original level. Root cause and PAY-01 remain open.


### Targeted notifier trace prepared
Operator logger screenshot shows SavedSplunker=INFO, sendmodalert=INFO, AlertActionsHandler=WARN. Prepared tools/invoke_week5_notifier_trace.ps1 to GET/save original SavedSplunker level, set only that category DEBUG, perform one instrumented dispatch with the same numeric query and included timestamp window, save artifacts/logger tails/ledger, then restore and GET-verify the original level in finally. Normal path uses five interactive curl prompts, with no stored credentials. Syntax parsed only; logging mutations and instrumented dispatch have not run. If restoration fails, restore the saved original level manually before proceeding.


### Notifier trace stopped before logger changes
Operator trace invocation received HTTP 401 at initial logger-before GET. Original directory contains only ledger-before.json and dispatch.form; no successful logger read, logger mutation or dispatch occurred in that script. Second invocation stopped at the existing-evidence guard. Added explicit -RetryInitialRead recovery, requiring exactly these two pre-GET files and using a fresh notifier-trace-auth-retry directory. Prior evidence is retained; no automatic HTTP retry or changed-state retry is allowed. Recovery has not yet run.


### Notifier DEBUG trace localized zero-row processing
Trace SID admin__admin__search__RMD536b2b583c1adc10d_at_1794379993_5: condition=1; notify queued for action execution; runPerResultAlerts reports triggeredAlerts=0, triggeredActions=0, suppressed=0, results.count=0. CSV artifact has two fixture rows. Action template mentions results.srs.zst while info says SRS with compatibility CSV. This localizes the issue before action launch but does not establish a serialization or path defect; template was logged before SID assignment. Obtain full job inventory and installed forceCsvResults spec before choosing a targeted change. GET responses verify SavedSplunker restored INFO -> INFO. Receiver remains 6/4/3/1/2; PAY-01 not passed.


### Result format evidence and explicit-CSV control prepared
Operator inventory for trace job lists results.csv.gz but no results.srs.zst. Installed spec states auto already selects CSV for sendalert/results.file, so explicit true cannot yet be called a fix. Prepared a narrowly scoped auto->true control on action.webhook.forceCsvResults of the temporary private search only. Fresh GET validates current settings and saves original auto; restore-auto.form is written before update; returned settings must validate before one dispatch. Same numeric query, keys, included time window and TTL. No global/app changes, execution or acceptance claimed. Temporary true remains for review if executed, with restoration still required if rejected.


### Explicit CSV control did not resolve transport
Explicit-CSV SID admin__admin__search__RMD536b2b583c1adc10d_at_1794380295_6 has DONE/resultcount=2 and conditionMet=1; inventory still lists CSV only, info reports results_format=srs/force_compat_results=1. No new receiver POST; ledger stays 6/4/3/1/2. Explicit true is not a validated fix and must not be propagated to the app. Added -RestoreCsvAuto to restoration helper to return only the temporary field to original auto. Restoration pending. Next inspect effective limits result serialization fields/source paths read-only; root cause still open, no further uninstrumented test dispatches.


### CSV rollback verified; global serialization baseline
Saved restore-auto response confirms forceCsvResults=auto, digest_mode=false, schedule=false. Operator global-context btool shows results_serial_format=srs, results_compression_algorithm=zstd and read_final_results_from_timeliner=true, all from system/default/limits.conf. No limits mutation made. Presence of compatibility CSV without SRS is not by itself proof of a platform defect; sendalert documents CSV result artifacts. User/app-context limits still need inspection. PAY-01 now correctly records failed observed manual two-payload delivery instead of untested; scheduled path remains untested. Do not propagate experimental settings into the app.


### Context defaults confirmed; scheduler-path control prepared
Operator btool --app=search --user=admin confirms the same three system/default serialization settings. No limits changes justified by this output. Prepared a new private scheduled-path control locally only, initial disabled=1/is_scheduled=0, run_n_times=1/run_on_startup=0, same numeric query/keys/window and webhook auto. Creation helper does not enable or dispatch. run_n_times applies only until splunkd restart; after one run explicit disable/cleanup is still required. No restart while armed. New-object scheduler success would not itself prove a manual-dispatch product bug or accept core cron/ingest-delay scheduling. PAY-01 remains failed until two correlated payloads are observed.


### Scheduler control created disabled
Operator HTTP 201 and saved response confirm new synthetic scheduler object created disabled=1/is_scheduled=0, run_n_times=1/run_on_startup=0, webhook enabled but inactive, per-result, no suppression. Prepared run_week5_scheduled_probe.ps1: enable only this object, wait at most 180 seconds for scheduler record, capture evidence and finally disable schedule/object/webhook with response verification. Normal path has two interactive password prompts. Activation has not been observed. No restart while armed; if cleanup cannot be verified, disable only the exact temporary object before proceeding. No core rule schedule changed.


### PAY-01 passed on actual scheduler; cleanup verified
Scheduler SID scheduler__admin__search__RMD549326d71714bdb45_at_1794381000_7 records search_type=scheduled/status=success/digest_mode=0/result_count=2/fired=2/suppressed=0/skipped=0 and webhook action. Two stored fixture rows and two POSTs match the same SID and distinct expected keys. New requests 7/8 return HTTP 200: first duplicate because digest control already accepted key A, second accepted key B. Durable delta: 2 POST / 2 valid / 1 unique / 1 duplicate / 0 rejected. Totals 8/6/4/2/2. Wire numeric fields are strings, normalized time=float and EventCode=int; needs_context preserved. Cleanup response verifies disabled=1/is_scheduled=0/action.webhook=0/actions empty. PAY-01 updated to passed for this scheduled synthetic delivery, with manual failures retained as history. A new object and scheduler path differ, so no causal product bug or core scheduling acceptance is claimed. Full payload matrix and restart ledger gate remain open. Clean artifact report: evaluation/week5_reports/scheduled_two_result_synthetic.json.


### DUP-01 controlled receiver restart prepared
Prepared tools/test_webhook_restart.ps1. No execution yet. Expected baseline 8 recorded/6 valid/4 unique/2 duplicate/2 rejected. Script verifies original accepted direct fixture A (record 101) and hash, snapshots current receiver state/mounts/ledger, restarts only soc_lab_echo, checks changed StartedAt with same container ID/mounts and exact eight-request summary, then replays one identical JSON from splunk_siem. Expected HTTP 200 duplicate and totals 9/7/4/3/2 with old request metadata unchanged. Only health GET may be retried; POST is never retried. No search enabled/dispatched, no Splunk restart or ledger reset. This covers controlled process/container restart, not machine crash/power-loss durability or native action retries. Syntax and fixture hash checked only.


### DUP-01 passed: controlled receiver restart
Operator output and independently compared snapshots confirm all 8 request metadata rows and counts survived receiver restart. StartedAt changed from 2026-11-11T06:10:20.398621749Z to 2026-11-11T07:16:08.022673254Z and mounts match. One identical direct fixture replay matches original accepted request1 by body hash/key; new request9 is HTTP 200 duplicate. Unique stays4; totals9 recorded/7 valid/4 unique/3 duplicate/2 rejected. Test UTC 2026-11-11T07:15:56.1506555Z to 2026-11-11T07:16:11.5149600Z comes from saved runner report. No search or alert action, no Splunk restart, no ledger reset. Scope is a controlled receiver restart, not host crash or action retry guarantees. Clean report evaluation/week5_reports/receiver_restart_synthetic.json; DUP-01 CSV marked passed. PAY-02 full four-rule payload/type matrix remains open before scheduler timing acceptance.


### 2026-11-15: PAY-02 matrix prepared after operator preflight
Operator reports Splunk healthy and receiver running; full pasted ledger parses as 9 requests / 7 valid / 4 unique / 3 duplicate / 2 rejected. Prepared 9 valid payload rows covering PS1/4104, CD1/10, four persistence activities and BF4625; 12 new direct negative fixtures with expected static diagnostics and exact body hashes. All positive keys are distinct and do not collide with existing ledger keys. New fixture validator checks pass offline; no native SPL compilation or live matrix execution claimed. Creation helper now accepts -PayloadMatrix and compares decoded form fields to candidate settings across Python/.NET escaping conventions. Candidate remains local only, disabled/schedule-off intended. See evaluation/week5_probes/PAY02-protocol.md. PAY-02 stays untested; no core/global change or live POST from agent.


### PAY-02 creation recovery prepared after uncertain prior attempt
Local matrix directory has create-attempt-started.txt but no create-response.json; do not infer authentication failure or object absence. Operator has recovered their password. Prepared recover_week5_payload_matrix_create.ps1: authenticated GET exact object, adopt only if disabled/query/guards match with GET provenance; create disabled only after recorded HTTP404, once, requiring HTTP201. Preserve old marker and all recovery responses; no automatic POST retries, enable or dispatch. Syntax checked only; live lookup pending operator execution.


### PAY-02 object recovered/created disabled; positive runner ready
Saved recovery status records show GET404 then POST201, with disabled/schedule-off object SOC Lab - SYNTHETIC-PAY02-MATRIX-21b891a2b1fb; original attempt retained. Extended run_week5_scheduled_probe.ps1 -PayloadMatrix for baseline9/7/4/3/2, same one-run guard/180s wait/finally cleanup, and native wire fixture capture. Read-only checker verifies case identity, expected normalized values and types for all9, SID/search/key/hash correlation and totals18/16/13/3/2. Seven simulated checker controls passed offline; runner syntax and saved create window/TTL verified. No live activation executed. PAY-02 remains untested until positive evidence and later12 direct negative cases plus cleanup are reviewed.


### PAY-02 positives observed; cleanup authentication failure
Saved checker reports PASS_PAY02_POSITIVES_ONLY for scheduler__admin__search__RMD5207fbd296797ba3e_at_1794755040_1, nine accepted requests and nine exported native wire fixtures. Counts18/16/13/3/2 match expectation. Operator finally cleanup returned HTTP401; no successful cleanup response exists, so schedule/object/webhook disable remains unverified despite run_n_times=1. Stop further testing and do not restart Splunk. Prepared disable-only cleanup_week5_payload_matrix.ps1, exact private matrix scope, preserving every recovery attempt separately. No recovery request executed by agent. PAY-02 overall remains open: cleanup and12 negative cases pending.


### PAY-02 cleanup recovered; negative runner prepared
Cleanup recovery 63101d9cff2749cbbf5574146c1f8154 records HTTP200/verified=true; response hash and guards confirm disabled=1/is_scheduled=0/actions empty/webhook=0 for exact matrix. Original cleanup401 remains historical. Prepared test_week5_payload_negative.ps1: validates positive proof, cleanup proof and all12 fixture hashes, snapshots baseline18/16/13/3/2, sends each direct POST once, verifies HTTP422/static diagnostic/request ID/body SHA against rejected ledger rows, checks old18 request metadata unchanged and final30/16/13/3/14. No search, management API, LLM or index write. Script syntax and input hashes checked; no live negative POST yet. PAY-02 remains open pending this stage and final review.


### PAY-02 declared matrix accepted; ERR-02 closed from history
Independent artifact-only review revalidated all9 exact native wire JSON bodies with current receiver contract and compared normalized values/types, SID/case/key/body hashes, stored result rows and scheduler result_count=9/fired=9/suppressed=0/skipped=0. All12 new negative requests19-30 match expected HTTP422/static error and exact body hash; first18 request metadata unchanged. Cleanup recovery HTTP200/disabled/schedule-off/webhook-off and response hash verified. Totals30 recorded/16 valid/13 unique/3 duplicate/14 rejected. PAY-02 CSV passes declared synthetic matrix, not exhaustive fuzzing, adapter key parity, detection or BF scheduling. Combined21 POSTs comprise9 native positives plus12 direct negatives, not21 alert actions. Original cleanup401 retained. ERR-02 closed from existing requests4/5, HTTP400 invalid_json and HTTP422 missing event_key, with input hashes and rejection evidence; no replay. Clean reports payload_matrix_synthetic.json and receiver_json_errors_synthetic.json. Next read-only observation query ingest_delay_by_source.spl is prepared, not run; timing/grace/core schedule still draft.


### Initial ingest-delay screenshot: high aggregate, follow-up pending
Operator All time screenshot shows5073 events/8 groups, both DC-SERVER and WIN10-CLIENT. Visible peak p95=1211.881s/max=1216.388s;32 negative events, min=-0.807s. Numbers are screenshot observations, not exported CSV/SID-backed formal measurement. VM was just started; startup/backlog is a hypothesis, subsecond negatives do not alone prove clock failure. Do not accept20-minute grace from this sample. Prepared ingest_delay_by_arrival_minute.spl for20 completed arrival-minute cohorts, delay computed before bucketing and no recent-event filter hiding old backlog. User should retain normal operation and export a further sample. No live search, config change or SCH acceptance by agent.


### Initial ingest CSV independently reviewed - 2026-11-16
Operator supplied1794768324_13.csv, archived byte-identically at logs/week5-ingest/initial-1794768324_13/1794768324_13.csv. SHA256=69153309899b97b339910e181b177e572d1f1c1f797cb1db5f2cf679e6f47249. Eight unique index/host/sourcetype groups total5073 events and32 negative delays (0.6307904593%). Per-group peak p95=1211.881s and maximum observed max=1216.388s; minimum=-0.807s. Numeric/quantile ordering checked. Do not calculate a pooled percentile by averaging group percentiles. This matches the original screenshot aggregate, not arrival-minute data. Query/SID/bounds are not embedded in CSV; no SID inferred from filename. Archived initial sample verifies screenshot figures but cannot establish startup backlog, clock fault, steady-state or cron/grace. Next arrival-minute CSV remains pending; no test search or config mutation by agent. Detailed source rows and scope in evaluation/week5_reports/ingest_delay_initial_csv_review.json.

### Arrival-minute ingest CSV independently reviewed - 2026-11-16

Follow-up 1794769164_14.csv is now reviewed and archived byte-identically under logs/week5-ingest/arrival-1794769164_14/. SHA256=62111f2052e89bd3908d39a095621e6afd3635c333fea7fd15517986790e8356. Its 88 unique source-minute rows cover 18 observed bins, 01:41–01:58 +0700, totaling 5944 events. Counts reconcile and nonnegative quantiles are ordered. First minute: 4795 events, max=1216.388s. Last ten bins: 441 events, 361 nonnegative, 80 negative (18.14%), max nonnegative=1.551s, min=-1.470s. Peak source-minute p95=1.492s is not a pooled percentile. Large initial delay then fast later arrivals supports startup/backlog hypothesis, not causal proof. PowerShell DC and System client lack recent samples; client PowerShell has only 8 recent samples. Clock and timestamp checks remain pending, followed by representative steady-state measurement. See evaluation/week5_reports/ingest_delay_arrival_csv_review.json and evaluation/week5_probes/ingest-delay-protocol.md. No core enable, POST, config change, cron/grace choice or acceptance gate advancement.

# BF planned-skew bounds control reviewed 2026-11-20

Probe v2 observed122 seconds between nominal cron and actual dispatch, equal to configured skew122 with residual queue lateness0. It crossed the minute boundary while keeping observed bounds21:45-21:50 +0700 rather than the actual-minute countermodel21:47-21:52. One native BF result retained count5, correct source group, first/last and independently verified all-string key. GET result SID/fixture/normalization matched; final cleanup POST/GET verified all disabled guards. Review: `evaluation/week5_reports/bf_delay_v2_probe_review.json`, PASS_PLANNED_SKEW_BOUNDS_ONLY.

This accepts only the declared configured-skew control; queue-congestion delay, actual scheduler skipped behavior, suppression, real indexing delay, installed-core identity and full SCH/APP/E2E remain open. Probe had no actions or receiver calls. Do not interpret scheduler fired1 as one webhook. Original57-second insufficient observation and both sets of evidence remain preserved; neither revision should be rerun. Keep core disabled.

# BF synthetic three-job delivery reviewed 2026-11-20

The separately identified v2 probe `SOC Lab - SYNTHETIC-BF-DELIVERY-fd360e5b9c97` passes its declared bounded integration scope. Clean evidence review: `evaluation/week5_reports/bf_delivery_v2_review.json`. Native scheduler/result artifacts show three planned phases with result/fired3/4/4, suppression0/skipped0 and dispatch offsets0/1/0 seconds. All11 wire payloads match the native rows and independently hashed all-string keys/SIDs; ledger delta POST11/valid11/unique4/duplicate7/rejected0. UPDATE6 count5->6->6 retains a single key, LATE5 first appears in phase2, and the two IP groups retain distinct keys. Final cleanup is GET-verified disabled/schedule-off/startup-off/actions-empty/webhook-off.

Visibility is a makeresults fixture with explicit arrival epochs, not a real indexing measurement. This PASS does not close intentionally delayed/skipped-job acceptance, suppression, receiver-restart for these BF keys, installed-core scheduler identity, full APP operation or E2E. Do not treat the duplicate observations as automatic mutation of the first accepted event. The earlier failed 409 and phase3/4/5 attempt remain preserved; v2 fixed credential entry before anchor selection and a post-arm margin check. Do not repeat v2 or enable installed core searches. Next work remains a separate delayed/skipped-job protocol, then suppression and the outstanding real-source gates.

### THR-01 preflight reviewed; disabled candidate prepared — 2026-11-22

Captured preflight `logs/week5-throttle/preflight-edc6c9584d004e58b23ec2fe4341f2f2`
passes its read-only prerequisite review in
`evaluation/week5_reports/throttle_preflight_review.json`. Container identities,
shared network/receiver alias, durable evidence mount, health GET, installed
suppression spec and both scopes of the four disabled core guards match.
Ledger snapshots are identical: recorded45 / valid31 / unique21 / duplicate10 /
rejected14. This is a captured baseline, not a guarantee of later runtime state.

Prepared `evaluation/week5_probes/throttle/` with BF synthetic fixtures, an
independent key/result model and an initially inert query. Proposed native
suppression is per-result, `event_key`, 10m: A/B first, repeated A/B plus new C
at +60s, then all three at +720s. A increases count5→6 without changing its key.
Predicted six POSTs and ledger delta unique3/duplicate3 are expectations only;
suppressed_count must come from native evidence, not subtraction of unlike units.
Expiry has a safety margin and does not test the exact600-second boundary.

`tools/create_week5_throttle_probe.ps1` rechecks captured container identity and
only looks up/creates the exact private disabled object. It has no arm/dispatch
branch. Offline protocol/receiver tests and an isolated mocked PowerShell wrapper
test pass; the latter checks401, foreign owner, existing object, restart drift,
disabled-only POST, exclusive creation and credential handling. No native create,
compile, suppression, expiry or THR acceptance has been performed by the agent.

The subsequent Docker engine outage stopped the first creation attempt before
authentication/POST; no creation reservation exists. Fresh preflight
`preflight-02fa30a07b2d499eb648e3e8e166ac0d` was independently reviewed after
restart: same container IDs/images, byte-identical mounts/core/spec/ledger,
new StartedAt for both containers. The historical report/candidate/entry remain
unchanged. `throttle_restart_preflight_review.json` binds the new capture to
the same candidate and a separate generated disabled-only entry
`tools/create_week5_throttle_after_restart.ps1`; fresh identity checks still
apply. No native create or suppression acceptance by the agent.

The operator subsequently created the same private object via GET404/POST201 in
`logs/week5-throttle/create-eb9bab1e77f44e34b5578718bc26c7d5`. The raw form,
native response/ACL/all candidate settings, container identities and exclusive
creation reservation are reviewed by `prepare_week5_throttle_run.py` into
`throttle_creation_review.json`: disabled/schedule-off/startup-off/actions-empty/
webhook-off, per-result/event_key/10m, no suppression group, dispatchAs owner.
Prepared one native three-job runner plus independent notification-aware watchdog
and SQLite read-only wire collector. Offline fake-clock/lifecycle/ownership/401/
deadline tests and a mocked real PowerShell wrapper check preparation behavior;
native suppression/expiry and THR acceptance remain pending. No core enable,
attack/VM activity or native Run by the agent.

The first operator THR Run subsequently stopped before scheduling: native POST
arm returned HTTP400 `No Webhook URL specified` although the preceding GET held
the intended endpoint. The arm form lacked `action.webhook.param.url`. No owned
job/SID or named scheduler record was observed; all three ledger snapshots match
45/31/21/10/14 with no target requests/events. Main/watchdog GET-verified cleanup
and both core scopes remain disabled. This attempt is NOT ACCEPTED for THR-01.
Raw evidence and old reservation/source remain unchanged. The artifact-only review
`throttle_arm_url_failure_review.json` binds the failure and authorizes preparation
of one same-probe correction with URL included in the arm POST and an exact idle
query/cron preflight. `run_week5_throttle_url_fix.ps1` uses a separate one-run
reservation, fresh native GET/history/ledger guards and the original three-phase
suppression/notification-aware cleanup protocol. Offline validation passes; native
correction and suppression acceptance remain pending. No marker/ledger reset.

### THR-01 bounded native suppression accepted — 2026-11-22

The corrected run is independently reviewed in
`evaluation/week5_reports/throttle_native_review.json`, status
`PASS_BOUNDED_NATIVE_EVENT_KEY_THROTTLE_10M`. Three native cron jobs ran at
15:33/15:34/15:45 UTC under the same private admin/search probe, per-result
event_key suppression10m. Scheduler counters and receiver observations:

| Phase | Scheduler result_count before suppression | REST/disk retained rows | fired | suppressed | POST keys |
| --- | ---: | ---: | ---: | ---: | --- |
| 1 | 2 | 2 | 2 | 0 | A, B |
| 2 | 3 | 1 | 1 | 2 | C |
| 3 | 3 | 3 | 3 | 0 | A, B, C |

The phase2 job/REST/CSV resultCount1 differs from scheduler result_count3 because
only C remains in the retained results after suppression. The suppressed A/B
row values are inferred from the pinned deterministic fixture/query, not from
a recovered pre-suppression row snapshot. Six retained REST/CSV rows match all
exported wire fields/types and independently calculated key/normalization values.
Native logs directly measure suppressed2; it is not inferred as rows minus POST.
The phase2 native skipped2 field accompanies status=success/suppressed2 and is
per-result skipping; no missed cron job is observed.

Phase2 processing finishes within60.967s of the first nominal slot. Phase3
processing starts659.524s after the last preceding successful notification,
exceeding the600-second period with margin. This tests expiry, not the exact
boundary or extension of TTL by suppressed matches. Ledger delta POST6/valid6/
unique3/duplicate3/rejected0 produces51/37/24/13/14; first unique references stay
46/47/48. Main and watchdog cleanup occur after the final native success;
no forced deadline/cancel, no active owned job, both core scopes remain disabled,
and both container identities/start times remain stable. Raw failed HTTP400
attempt and both reservations remain preserved; do not replay either run.

Only the THR-01 acceptance record is updated, with scope/row-count distinctions.
Real VM E2E, installed-core execution identity and full APP/SCH remain open.
Next is step8 PowerShell source preflight in
`evaluation/week5_probes/e2e-powershell/`, followed by persistence, credential,
brute force. Receiver failure remains step9; no source VM or receiver failure
action was performed during this artifact review.
