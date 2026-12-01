# soc_lab — bản đóng gói tuần 5

Bản repo có bốn saved search cốt lõi, payload schema 1.0, adapter `0.1.1-draft`, app `0.1.2`, operational config `0.1.2-draft`. **App 0.1.2 đã cài; APP-01 đã nghiệm thu danh tính scheduler của cả bốn core.** Các ca E2E dùng saved search thử đã có bằng chứng; chưa nghiệm thu đầy đủ SCH late visibility/recovery. Bốn core mặc định giữ disabled=1, enableSched=0, action.webhook=0 và digest_mode=0. Endpoint mặc định dùng miền `.invalid`; app enabled không tự bật search. Trạng thái hiện tại: [summary tuần 5](../../../docs/week5-acceptance-summary.md).

Lịch sử sửa serializer: 15/15 key adapter cũ dùng bucket number dù gọi tostring; bản sửa `mv_to_json_array(mvappend(...),false())` cho 15/15 key đúng all-string contract. Sửa cùng serializer cho cả bucket, record-ID và raw-hash paths; selection nguồn tuần 4 giữ nguyên. Retest ad hoc có 9/9 adapter control và 35/35 full BF case/phase, gồm exact key, Unicode/escape/fallback và count tăng. Các lần kiểm bản cài và E2E sau đó được ghi riêng trong summary, không gán ngược cho retest này. Xem [key-string-repair](../../../evaluation/week5_probes/key-string-repair/README.md). Không dùng patch_soc_lab_actions.ps1 để deploy lại. Backup nguồn repo trước sửa ở logs/week5-key-repair/pre-0.1.2 không thay thế backup cấu hình live.

| Search | Role | tier/verdict |
|---|---|---|
| SOC Lab - PS-001 | candidate_alert | alert / needs_context |
| SOC Lab - BF-001 | candidate_alert | alert / needs_context |
| SOC Lab - CD-001 | priority_candidate | priority / needs_context |
| SOC Lab - PERSIST-REVIEW | activity_review | review / needs_context |

CD-REVIEW/LOCKOUT/RDP tiếp tục review thủ công, Nmap/service ngoài app này. SERVICE-001 ngoài tag đầu khi LATERAL-01 chưa có live/telemetry/cleanup. Không có replay/self-test/pilot trong scheduler. Persistence giữ cả task marker và benign để triage; review không tự là FP.

## Nguồn và tái tạo

Tại root repo trong WSL:

```bash
python3 -B tools/build_splunk_app.py
python3 -B tools/verify_splunk_app.py
python3 -B -m unittest discover -s tests -p 'test_splunk_app.py' -v
```

Builder chỉ ghi tám file generated dưới app: bốn `searches/*.spl`, app.conf, savedsearches.conf, default.meta và rule-manifest.csv. README và template không bị ghi đè. Không dùng builder với bản cài đang có local override; builder dành cho nguồn repo. Verifier read-only, đối chiếu checksum tuần 4, file generated, scope bốn search, các guard disabled/per-result, selection prefix và file ngoài dự kiến. Nó không biên dịch SPL, kiểm chức năng scheduler hoặc thấy override trên Splunk.

Lỗi đã quan sát trên btool 10.6.0.5: `actions = webhook` không hợp lệ trong savedsearches.conf. Không sao chép field REST `actions` vào file conf; dùng `action.webhook` để bật/tắt action. Regression test và verifier hiện chặn khóa `actions`. Operational config được version riêng; không đổi detection/adapter để sửa lỗi này. Manifest/hash app.conf và savedsearches.conf đã cập nhật; bốn query adapter và metadata giữ nguyên bytes.

Lịch sử: `tools/patch_soc_lab_actions.ps1` chỉ dành cho chuyển bản 0.1.0 lỗi khóa actions sang bản 0.1.1 đã biết hash. Không chạy lại helper này với candidate 0.1.2; cần quy trình backup/config comparison và rollout riêng sau regression. Không xóa app hoặc ghi đè local override để khớp hash.

Query app giữ nguyên thứ tự selection/where/stats/dedup/sort từ nguồn tuần 4, chỉ bỏ `table` trình bày cũ và thêm adapter sau pipeline. `table` mới giữ context và provenance. Bỏ table chưa chứng minh parity runtime vì có thể ảnh hưởng extraction/giới hạn kết quả; phải so trên cùng dữ liệu/cửa sổ trước bật action. Không sửa query/checksum tuần 4 để tạo app. Không coi structural parity offline là replay đạt.

`rule-manifest.csv` ghi hash nguồn, query app và config_hash từng stanza UTF-8 LF (bao gồm search và operational settings). Hash đó chưa bao gồm quyền/owner hiệu lực hay override local. Verifier xuất hash riêng của file app.conf/default.meta và bundle hash của map các file generated; chưa phải hash cấu hình đã cài. Không dùng các hash này để tuyên bố FREEZE-01 đạt.

## Payload và key còn phải kiểm thật

[Hợp đồng scope/payload](../../../docs/week5-scope-payload.md) được chuẩn bị trong repo.

Adapter chuyển field thiếu/rỗng sang N/A có chủ ý, không bịa actor/process/IP; BF giữ count và các mốc event/bucket, encode arrays thành chuỗi JSON array. Receiver chuyển count/time/array về kiểu có kiểm. Credential giữ SourceImage/TargetImage/GrantedAccess/CallTrace/GUID nếu nguồn có; không tự bịa SourceImage. Các ca E2E đã có capture riêng; năm fixture công khai là mẫu cấu trúc đã làm sạch, không phải payload VM nguyên trạng.

Key theo event ưu tiên source channel/record ID, fallback source+sourcetype+hash raw gốc. BF dùng host/source/domain/user/bucket, không thêm count. Provenance và `key_material` được giữ để QA. Không có key hợp lệ thì giữ nguyên row với event_key=N/A và normalization_status=missing_identity_or_time để thấy lỗi; receiver sẽ từ chối, không lặng lẽ bỏ row. `normalization_status=candidate` chỉ báo có đầu vào key sơ bộ, không thay validation schema.

Trước bật action phải đối chiếu `key_material` Splunk với JSON compact UTF-8 của contract (quotes, backslash, Unicode, dấu phẩy và whitespace), hash byte-for-byte, kiểu string của từng phần tử, canonical epoch và độ chính xác thời gian. Native controls mới đã xác minh bucket/record/raw paths, Unicode/escape/fraction/missing identity cho các fixture công bố; kiểm installed config, nguồn log thật và wire delivery vẫn còn mở. Không đổi expected hoặc schema chỉ để hợp thức hóa key lỗi. Không dùng printf/round để làm tròn timestamp. Các giới hạn identity/raw trùng và CD representative khác cửa sổ vẫn áp dụng.

## Lịch và throttle chỉ là giá trị thử

Event rules: cron mỗi phút, cửa sổ `-7m@m` tới `-2m@m` (overlap). BF: `2-59/5 * * * *`, cùng cửa sổ tương ứng một bucket đóng khi chạy đúng lịch. Grace hai phút chưa đo; job trễ/skipped có thể cắt hoặc bỏ bucket. Chưa có cơ chế bù tự động hay xử lý late event đầy đủ. `realtime_schedule=1`, `schedule_window=0`, `max_concurrent=1`, `allow_skew=0`, `run_on_startup=0` là cấu hình thử, không bảo đảm thời điểm dispatch.

`alert.digest_mode=0` để yêu cầu per-result; vẫn phải kiểm hai result thật nhận hai payload. `alert.suppress=0` để chưa suppress; fields=event_key/period=10m chỉ là đề xuất chưa bật và chưa đo. Không dùng ledger để khẳng định throttle hoạt động. Trước E2E phải chốt lịch/grace/lookback/throttle bằng evidence bước 7, bao gồm sửa/bù BF khi job trễ/skipped. Không hứa retry webhook hoặc exactly-once.

## Quyền, endpoint và cổng triển khai bước 5

metadata chỉ cho role admin read/write, export=none, owner ở collection savedsearches đặt nobody. Phải kiểm owner thực tế và quyền scheduler/index bằng btool/REST trên bản cài; không mặc định metadata thay thế owner search thực thi. Không tạo role/account hoặc mở rộng quyền từ repo. App hidden trong launcher; có thể tìm saved searches trong app context bằng công cụ quản trị sau khi cài.

Template endpoint tại `templates/savedsearches.conf.example`; chỉ copy override cần thiết vào bản cài sau review. Không chứa token/password. Không tự dùng localhost trong container làm Windows/WSL host. Kiểm URL thực truy cập được, receiver bind/firewall đúng phạm vi và webhook allow list theo spec bản Splunk đang chạy; không tắt allow list toàn cục.

Compose hiện mount `splunk-config/default` vào **soc_lab_app** để cung cấp index. App **soc_lab** mới không định nghĩa lại indexes/props/transforms và không thay mount cũ. Không dùng docker compose up/recreate chỉ để cài app ở bước này. Trước mọi thay đổi ở bước 5:

1. Xác nhận container/version/tình trạng hiện tại, tên app có tồn tại chưa và spec local của savedsearches/webhook/app/metadata. Không mặc định container đang chạy.
2. Sao lưu cấu hình liên quan ngoài Git: app hiện có soc_lab nếu có, cấu hình global/local webhook allow list, metadata/owner/ACL, app index cũ, mount hiện tại và btool trước thay đổi. Không đưa credential của cấu hình vào chat/báo cáo sạch.
3. So query selection trên dữ liệu có sẵn, parse key material và thử kiểu payload; lưu SID/cửa sổ/version. Chưa bật schedule/action để làm việc này. Nếu không đủ dữ liệu thì ghi thiếu, không tạo thêm attack ở bước cài đặt.
4. Khi cài mới, đặt soc_lab đúng thư mục app riêng sau khi có backup; giữ cả ba guard, kiểm btool --debug và REST effective config, owner, quyền/index, override local và timezone scheduler. APP-01 của lab hiện tại đã có bằng chứng; không suy một bản cài mới tự động đạt.
5. Rollback theo bản sao đã xác minh: giữ search disabled/action off trước; lưu evidence phát sinh; khôi phục đúng app và các override/allow list đã thay. Nếu soc_lab chưa từng tồn tại, chỉ gỡ đúng app mới sau đối chiếu đường dẫn và backup. Không xóa index, Docker volume hoặc app soc_lab_app cũ. Kiểm lại btool/REST và index sau rollback; restart/reload chỉ theo yêu cầu của cấu hình thực tế và được ghi nhận.

Đây là trình tự chuẩn bị, chưa là backup hoặc rollback đã chạy. Chưa đưa lệnh cài/gỡ với path container giả định để tránh ghi đè app hiện có; bước 5 sẽ điền đường dẫn/bản sao dựa vào inventory thật.

## Nguồn tham khảo

- [savedsearches.conf 10.6](https://help.splunk.com/en/splunk-enterprise/administer/admin-manual/10.6/configuration-file-reference/10.6.0-configuration-file-reference/savedsearches.conf): schedule, notification, suppression, digest mode; kiểm lại với btool/spec local.
- [Webhook action 10.6](https://help.splunk.com/en/splunk-enterprise/alert-and-respond/alerting-manual/10.6/configure-alert-actions/use-a-webhook-alert-action): envelope và URL allow list; tài liệu mô tả first result row nên bắt buộc kiểm nhiều kết quả thật.
- [JSON functions](https://help.splunk.com/en/splunk-enterprise/search/spl-search-reference/10.0/evaluation-functions/json-functions), [conversion functions](https://help.splunk.com/en/splunk-enterprise/search/spl-search-reference/10.0/evaluation-functions/conversion-functions), [multivalue functions](https://help.splunk.com/en/splunk-enterprise/search/spl-search-reference/9.2/evaluation-functions/multivalue-eval-functions): đối chiếu lại với bản cài thực tế, không suy compile pass từ tài liệu.
