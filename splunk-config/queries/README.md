# Truy vấn phát hiện và kiểm chứng

## Pilot ngoài lab và phép kiểm tra còn lại

- external_pilot_raw.spl: source OTRF cố định trong external_validation, earliest=0/latest=now cho dữ liệu năm 2020. QC thực tế: 6026 events/3 host, Sysmon 10=272/1=1, thiếu EventCode/epoch/host=0.
- external_pilot_credential.spl: source/channel adapter và host/_time/EventCode mapping; pipeline credential candidate giữ nguyên. Đã chạy, trả 1 dòng ưu tiên/2 review sau dedup; không là DR/FPR hoặc formal holdout. Không thêm spath khi _json đã trích field. User/SourceUser không có vẫn N/A, không suy actor từ collector. Runbook: evaluation/PILOT-OTRF.md.
- bruteforce_legacy_benign_replay.spl: pipeline bruteforce.spl nguyên trạng, kể cả tài khoản/sourcetype/alias cũ, chỉ thêm host/cửa sổ benign 04/11 21:30–21:49:30 UTC+07. **Chưa kiểm thử** do container Splunk đang dừng khi kiểm tiếp 05/11. Khi chạy, kiểm bruteforce_benign_raw.spl trước, sau đó replay; 0 dòng không chứng minh FPR chung. Không thay bằng candidate để gọi đó là kết quả v1.

Danh mục chốt cục bộ vòng lab-review v2: [rules-v2.csv](../rules-v2.csv), checksum [rules-v2.sha256](../rules-v2.sha256); bằng chứng/giới hạn: [V2-VALIDATION.md](../V2-VALIDATION.md). Rule gốc giữ nguyên; query review, candidate ưu tiên và query replay có role riêng, chưa là release/alert đã triển khai hoặc commit.

## Hai phần v2 mới — self-test và credential benign đã xác nhận

- credential_dumping_candidate.spl giữ quan sát, phân nhóm bit VM_READ/DUP_HANDLE, giữ Event 1 thiếu GrantedAccess bằng dedup keepempty=true, có thêm host/User trong khóa. Năm mask tuần 3 vẫn được ưu tiên theo kiểm tra offline. candidate_alert=0/unknown không nghĩa benign. credential_dumping_alert_candidate.spl chỉ lọc candidate_alert=1; process hệ thống không được whitelist và có thể vẫn cần điều tra.
- persistence_activity_review.spl giữ selection/ngoại lệ Edge của candidate cũ, thêm metadata và verdict=needs_context, TaskName thiếu hiển thị N/A. Hai task echo cùng được giữ để review; không tuyên bố đã loại FP bằng đổi nhãn hoặc loại tên lab.
- rules_v2_selftest.spl chứa nguyên pipeline hai query mới. Ảnh Splunk xác nhận credential_candidate PASS/15 retained/10 priority/5 review; persistence_review PASS/5 retained/0 priority/5 review. Đây là fixture tổng hợp, chưa chứng minh kết quả log thật. Năm unit test offline cũng đã đạt.
- credential_dumping_candidate_benign_replay.spl đã có ảnh: WIN10 lsass_access_observation=8 retained/0 ưu tiên/8 review (0x1000/0x1400/0x2000), lsass_memory_or_handle_access=3 retained/3 ưu tiên/0 review (0x1410: vmtoolsd/taskmgr/WmiPrvSE). Tổng vẫn giữ 11 dòng sau dedup; không phải xóa 8 events, chứng minh 3 dòng độc hại hoặc giảm FPR đã xác minh.
- credential_dumping_candidate_history_replay.spl đã có ảnh 22 dòng; phần nhìn thấy giữ năm mask cũ từ rdrleakdiag/powershell/rundll32 và Event 1 thiếu GrantedAccess, candidate_alert=1. Ảnh không hiển thị toàn bộ nên không tự gán phân bố cho mọi dòng hoặc xác nhận mọi biến thể. Không coi tên nguồn là bằng chứng attack hay ép bằng 11 dòng ảnh cũ khác phiên bản query; chi tiết ở evaluation.md.
- persistence_activity_lab_replay.spl đã có ảnh đủ bốn INPUT_PRESENT: registry marker input/review=1/1, task marker=1/1, Edge=2/0, benign task=1/1. Ba review rows có đúng activity_type, priority=review, verdict=needs_context. Không tự phân biệt ý đồ task hoặc coi việc chuyển role là giảm FP. Không tạo task lại khi pipeline không đổi.

## Đối chứng credential dumping

- credential_dumping_benign_raw.spl tìm raw Sysmon 10 tới LSASS trên WIN10-CLIENT trong cửa sổ 04/11/2026 21:30:00–21:49:30 UTC+07. Ảnh xác nhận 57 events; chưa kiểm hết nguồn hoặc phân loại toàn bộ là benign.
- credential_dumping_benign_sources.spl đã có ảnh Splunk: 57 raw events, 11 nhóm host/SourceImage/SourceUser/TargetImage/GrantedAccess, chưa dedup. Nhóm lớn nhất svchost/SYSTEM/0x1000=24, WmiPrvSE/NETWORK SERVICE/0x1410=19; bảng đầy đủ ở evaluation.md. Tên/đường dẫn/quyền không đủ xác minh tất cả đều benign.
- credential_dumping_benign_review.spl giữ nguyên pipeline credential_dumping.spl, chỉ thêm host và cửa sổ epoch ở dòng đầu. Parity pipeline đã kiểm cục bộ; ảnh replay Splunk xác nhận 11 dòng sau dedup. Chưa xác minh mọi nguồn hợp lệ, không coi đây là 11 vụ tấn công hoặc 11 scheduled alerts đã kích hoạt.
- credential_dumping.spl giữ nguyên, bắt mọi ProcessAccess tới LSASS và dedup EventCode/Image/GrantedAccess. Không so trực tiếp 57 raw events với 11 dòng sau dedup như cùng một đơn vị, không whitelist tên tiến trình đơn lẻ. Đã có ứng viên phân nhóm quyền ở mục v2 mới phía trên; hồi quy ứng viên trên Splunk Chưa kiểm thử.

## Đối chứng brute force

- bruteforce_threshold_candidate.spl không ghi đè bruteforce.spl: 4625 có mã wrong-password 0xc000006a, type 3/10, ngưỡng 5 events/bucket cố định 5 phút theo host/IP/domain/account. Chuẩn hóa hai tên field logon/substatus, casing và IPv4-mapped IPv6; không hard-code user/host/IP lab. Không bao phủ mọi failure, password spraying hoặc nguồn phân tán, không tự chứng minh RDP và có điểm mù ở ranh giới bucket. Self-test tổng hợp PASS và replay log thật đã có ảnh xác nhận; chưa đánh giá độc lập hoặc triển khai alert.
- bruteforce_threshold_selftest.spl tạo 41 bản ghi tổng hợp bằng makeresults, không truy cập index/VM, chứa nguyên pipeline candidate sau base search. Ảnh thực tế xác nhận result=PASS, detected_buckets=expected_buckets=3, min_failures=max_failures=5; User gồm case_five_type10, case_five_type3, case_normalized. Có kiểm dưới ngưỡng, aliases, terminal statuses, user/source normalization, thiếu IP, chia user và chia ranh giới phút. Không coi fixture tổng hợp là bằng chứng hiệu quả trên Windows thật.
- bruteforce_threshold_lab_replay.spl chứa nguyên pipeline candidate trong appendpipe và tổng hợp ba case log cũ B1/B2/benign. Ảnh xác nhận đủ ba INPUT_PRESENT: B1 input=1/fail=1/bucket=0; B2 input=21/fail=20/lockout=1/bucket=1/events_in_detected_buckets=8/peak=8; benign input=63/success=63/bucket=0. Không cộng dòng detection vào raw input hoặc 4740 vào failure. largest_detected_bucket chỉ tính bucket đã đạt ngưỡng, nên 0 không nghĩa không có failure. Không đổi ngưỡng để ép khớp B2; không suy độ bao phủ cả 20 fail, FPR/hiệu quả chung hoặc equate ledger invocation với event count. Cửa sổ epoch chi tiết ở evaluation.md.

Tham khảo cú pháp: [Splunk bin span](https://help.splunk.com/en/splunk-enterprise/spl-search-reference/9.0/search-commands/bin), [makeresults/streamstats để sinh dữ liệu kiểm tra](https://help.splunk.com/en/splunk-cloud-platform/spl-search-reference/10.3.2512/search-commands/streamstats). Không coi kiểm tra parity/whitespace offline là biên dịch SPL.

bruteforce_benign_raw.spl đã có ảnh Splunk: 63 raw events/5 nhóm trong cửa sổ benign cũ, tất cả 4624; không có 4625/4740. Điền N/A cho field thiếu, giữ giá trị mã lỗi/IP trong bảng để tra tiếp. Không gán mọi 4625 là sai mật khẩu, mọi 4624 là hoạt động người dùng, hoặc mọi type 3 là RDP. Rule bruteforce.spl đang hard-code test_bruteforce và Logon_Type=3, chưa có ngưỡng thống kê; không suy khả năng phân biệt tần suất sai hoặc FPR tốt từ cửa sổ không có failure. Replay trực tiếp rule gốc trong cửa sổ này chưa chạy.

## Persistence: replay đủ bốn mẫu, còn FP task benign

- persistence.spl giữ nguyên bản gốc, trả 2 event Registry Run của Edge trong benign 04/11/2026 21:30:00–21:49:30 UTC+07. Chữ ký file Edge hiện tại Valid/Microsoft Corporation; không tự chứng minh binary lịch sử.
- persistence_candidate.spl chỉ loại Registry event 13 khi Image là đúng Edge x86 ở Program Files, TargetObject là HKU SID/CurrentVersion/Run/MicrosoftEdgeAutoLaunch với suffix 32 hex và Details đúng executable đó với duy nhất --no-startup-window --win-session-start. Không loại process/task events hoặc mọi hành vi Edge. Không có kiểm chữ ký theo từng event vì Sysmon 13 không chứa nó.
- persistence_regression_compare.spl replay mẫu benign Edge và marker attack registry/task cũ. Thời gian epoch cố định: benign 04/11/2026 21:30:00–21:49:30 UTC+07; marker attack tìm 17–19/10 UTC vì timezone của ảnh cũ chưa xác minh. Base search giới hạn loại event/marker; không là alert production.
- Query hiện có thêm benign_scheduled_task trong cửa sổ 05/11/2026 02:45:00–02:46:00 UTC+07 (1793821500–1793821560); upper bound toàn search đã mở đến cuối cửa sổ này. Cần đủ bốn test_case: benign_edge_run, attack_registry_run_key, attack_scheduled_task, benign_scheduled_task. Thiếu case là thiếu bằng chứng, không coi là zero match hoặc pass. Tên fixture chỉ chọn mẫu để đo, không là ngoại lệ trong detection.
- Năm kiểm tra offline về ngoại lệ/parity đạt. Ảnh replay đủ bốn mẫu: registry attack input/original/candidate=1/1/1, task attack=1/1/1, Edge benign=2/2/0, task benign=1/1/1. Gốc/candidate vẫn bắt mọi 4698, còn một FP ở task benign. Không sửa nhánh task hoặc whitelist tên lab. Đây là fixture replay, chưa phải đánh giá độc lập. Cleanup task/audit đã xác nhận trên WIN10-CLIENT theo output ngày 05/11/2026.

## PowerShell: rule gốc và ứng viên

- powershell_suspicious.spl: giữ nguyên bản gốc đã kiểm thử, có FP với -NoProfile -Command Get-Date ngày 04/11/2026.
- powershell_suspicious_candidate.spl: chỉ bỏ điều kiện NoProfile/-nop khi đứng riêng khỏi Sysmon 1; không đổi 4104. Đã replay bốn mẫu theo ảnh người vận hành gửi 05/11/2026, giữ match ba attack (2/1/2) và benign giảm 1 → 0; không ghi đè bản gốc. Đây là dữ liệu dùng để tinh chỉnh, chưa phải đánh giá độc lập.
- powershell_regression_compare.spl: replay bốn cửa sổ WIN10 ngày 04/11/2026: download 23:34:30–23:35:15, encoded 23:43:30–23:44:15, obfuscated 23:50:30–23:51:15, benign 23:55:10–23:55:50 (UTC+07). Epoch trong query cố định cả search range và từng cửa sổ; không dùng làm alert. Nếu job time range thực tế không bao phủ đủ, chọn đúng 04/11/2026 23:34:30–23:55:50.

Chạy toàn bộ file regression_compare trong Splunk, gửi bảng gồm test_case, host, sysmon_events, ps4104_events, original_matches, candidate_matches. Thiếu một test_case là thiếu bằng chứng, không mặc định xem là zero alert. Raw counts bao gồm cả sự kiện không thuộc fixture nhưng nằm trong cửa sổ; nếu count khác ảnh cũ, kiểm tra log chi tiết trước khi kết luận.

Replay thực tế đã giữ detection cả ba mẫu attack và loại FP đã quan sát ở benign; raw counts bốn cửa sổ là Sysmon/4104: benign 4/10, download 11/7, encoded 10/8, obfuscated 10/8. Không suy FPR tổng quát bằng 0. NoProfile đứng riêng sẽ không còn cảnh báo ở ứng viên; các heuristic khác vẫn có thể FP, không nhận diện ý đồ hoặc bao phủ mọi PowerShell nguy hiểm. Nội dung đánh giá đầy đủ ở docs/evaluation.md.
