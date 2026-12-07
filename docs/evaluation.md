# Đánh giá hệ thống

## Phạm vi hiện tại cho bản demo đầu

Các mục theo ngày bên dưới giữ kết quả và giới hạn lịch sử. Theo [summary tuần 5](week5-acceptance-summary.md), APP-01 đã đóng; SCH late visibility/recovery chưa nghiệm thu đầy đủ, lateral không thuộc bản đầu. Số liệu AI/baseline trên holdout chính thức của tuần 8 nằm ở mục 1–3 phía dưới, theo [protocol tuần 8](week8-eval-protocol.md). Các replay/pilot trước đó không được hồi tố thành đánh giá độc lập.

Bản tài liệu công khai dùng `<WIN10_IP>`, `<DC_IP>`, `<WSL_IP>` thay cho địa chỉ nội bộ trong phần trích dẫn bên dưới. Số liệu, timestamp và kết luận giữ nguyên; ảnh/log nguồn cục bộ không bị sửa.

## Bàn giao tuần 4 ngày 05/11/2026

Mục này cập nhật trạng thái pilot/runner, thay các ghi chú chưa thực hiện ở vòng review cũ bên dưới. Pilot OTRF SDWIN-190518202151/T1003.001 đã nạp 6026 events vào external_validation, 3 host; QC đủ field thời gian/EventCode/host, Sysmon 10=272 và Sysmon 1=1. Pipeline credential v2 nguyên trạng sau source adapter trả 3 dòng sau dedup: 1 ưu tiên (0x1010), 2 review (0x1000/0x2000). Không sửa detection theo pilot; bỏ spath trùng extraction JSON chỉ ở wrapper, snapshot 10 file vẫn khớp. Nhãn cấp kịch bản không đủ tính DR/FPR hoặc gán mọi dòng là attack.

Nguồn/revision/license/ngày tải/hash/mapping và báo cáo sạch: [PILOT-OTRF.md](../evaluation/PILOT-OTRF.md), [manifest](../evaluation/external_validation_manifest.csv), [pilot_reports](../evaluation/pilot_reports/). Formal holdout/đánh giá độc lập: **Chưa kiểm thử**. Đã dự trù nguồn LANL trong [PUBLIC-BACKGROUND-SOURCES.md](../evaluation/PUBLIC-BACKGROUND-SOURCES.md); chưa tải/nạp, thiếu field cho FPR trực tiếp v2 nên không coi đó là benign đã xác minh.

Quyết định giữ lateral: có run.sh dùng shared guard, cố định SMBEXEC/hostname tới WIN10; mật khẩu nhập ẩn, không CLI credential database, có session reservation và timeout. 5 unittest offline và kiểm API backend đã đạt; **runner mới chạy thật và kiểm cleanup từ runner: Chưa kiểm thử**. Bằng chứng manual ngày 04/11 giữ riêng, không chạy lại để lấy số liệu.

8 unittest adapter/ingest guard pilot đã đạt; không re-upload/partial-source stop, không suy actor/nhãn và giữ evidence khi prepare cùng identity. Đây là offline, khác QC/query đã chạy trên Splunk. Lúc agent kiểm tiếp container splunk_siem đang dừng; sau đó người vận hành đã gửi hai ảnh xác nhận bruteforce_benign_raw.spl có 63 raw events/5 nhóm, tất cả 4624 và không có 4625/4740; bruteforce_legacy_benign_replay.spl trả 0 dòng trong cùng epoch 1793802600–1793803770, hiển thị 04/11/2026 21:30:00–21:49:30 UTC+07. Pipeline gốc được giữ, chỉ thêm host/time. Kết quả khép replay benign đang chờ, không kiểm khả năng bắt failure, alias field, sourcetype hoặc phạm vi tài khoản vì không có failure/lockout đầu vào. Evidence sạch: evaluation/pilot_reports/legacy-bruteforce-benign-replay.json. Snapshot/manifest đã commit cục bộ 892f553, chưa push/deploy. Không cần chạy lại xác thực/VM attack. Commit/review theo checklist; không tự ghi mọi mục tuần 4 hoàn tất.

## Dự thảo SPL v2: LSASS theo quyền và persistence dưới dạng review

Đã chốt danh mục cục bộ `splunk-config/rules-v2.csv` cho vòng review lab, kèm runbook `splunk-config/V2-VALIDATION.md` và checksum `splunk-config/rules-v2.sha256`; không cài saved search/alert, commit hoặc ghi đè các rule gốc. PowerShell/brute force giữ trạng thái replay đã xác nhận; credential và persistence mới đã có self-test cùng các replay lab đã chọn. Chưa suy giảm FPR hoặc độ bao phủ tổng quát, chưa xác minh mọi biến thể dump hoặc mọi dòng trong cửa sổ rộng thành attack. Pilot ngoài lab và đánh giá độc lập vẫn **Chưa kiểm thử**.

Credential dumping: `credential_dumping_candidate.spl` giữ quan sát LSASS, phân nhóm bằng bit PROCESS_VM_READ=0x10 hoặc PROCESS_DUP_HANDLE=0x40 và giữ command heuristic Event 1. Chỉ nhóm candidate_alert=1 được lọc trong `credential_dumping_alert_candidate.spl`; candidate_alert=0 không là phán quyết benign. Thiếu/sai mask vẫn có signal lsass_unknown_access để review. Không whitelist tiến trình hệ thống, WMI, VMware Tools hoặc updater. Nhóm 0x1410 trong bảng đối chứng cũ vẫn được ưu tiên, đúng như replay phân nhóm mới bên dưới.

Rule gốc hiện dùng `dedup EventCode, Image, GrantedAccess` với mặc định loại dòng khi bất kỳ khóa nào null; Event 1 có thể mất nếu GrantedAccess thiếu. Candidate dùng keepempty=true, thêm host/User trong khóa và không tự điền GrantedAccess vào dữ liệu gốc. Các dòng thiếu khóa được giữ, nên số dòng có thể tăng. Đây là sửa rủi ro mất dữ liệu của file hiện tại, không khẳng định mọi bản rule/ảnh cũ đều đã mất Event 1: ảnh week3/rule3_credential_dumping.png có coalesce TargetImage/GrantedAccess=N/A và danh sách mask riêng, khác file hiện tại. Không ép replay mới bằng 11 dòng của ảnh cũ.

Persistence: `persistence_activity_review.spl` giữ nguyên selection và ngoại lệ Edge của candidate đã replay, thêm activity_type/priority=review/verdict=needs_context và metadata task/registry. Khi thiếu TaskName hiển thị N/A thay vì tự đặt LabT1053Marker. Cả scheduled_task marker và benign cleanup đều là cmd.exe echo; không whitelist tên/lịch/marker để ép giảm FP. Tách vai trò review không có nghĩa đã phân biệt hai ý đồ hoặc giảm FP task 1 → 0. Replay enrichment trên bốn fixture thật đã xác nhận ở bảng dưới.

Ảnh `rules_v2_selftest.spl` người vận hành gửi ngày 05/11/2026 xác nhận đủ hai dòng PASS trên 17+6 fixture tổng hợp:

| test_case | result | retained_rows | priority_signals | review_signals |
|---|---|---:|---:|---:|
| credential_candidate | PASS | 15 | 10 | 5 |
| persistence_review | PASS | 5 | 0 | 5 |

Điều kiện PASS của credential còn kiểm process_command_rows=3, second_host_rows=2, unknown_access_rows=2. Persistence PASS còn kiểm task_rows=2, task_command_rows=1, registry_rows=1, registry_command_rows=1 và cả 5 dòng needs_context. Điều này xác nhận các assertion trên fixture trong Splunk, không chứng minh extraction Windows/độ bao phủ/FPR của dữ liệu thật. Số 0 priority của persistence phản ánh vai trò review, không là chứng minh đã loại FP hoặc tự phát hiện task độc hại.

Ảnh `credential_dumping_candidate_benign_replay.spl` trên WIN10-CLIENT, cửa sổ 04/11/2026 21:30:00–21:49:30 UTC+07, xác nhận phân nhóm mới trên dữ liệu thật:

| signal | retained_rows | priority_signals | review_signals | access_masks |
|---|---:|---:|---:|---|
| lsass_access_observation | 8 | 0 | 8 | 0x1000; 0x1400; 0x2000 |
| lsass_memory_or_handle_access | 3 | 3 | 0 | 0x1410 |

Nhóm review gồm setup Copilot, MicrosoftEdgeUpdate, vmtoolsd, svchost, taskmgr; nhóm ưu tiên gồm vmtoolsd, taskmgr và WmiPrvSE. Tổng vẫn giữ 11 dòng sau dedup, tách 3 ưu tiên và 8 observation; không phải raw event count 57. Không ghi là xóa 8 sự kiện, giảm FPR 73%, hoặc chứng minh 3 dòng ưu tiên độc hại/8 dòng còn lại an toàn. Chưa có nhóm command/unknown trong bảng output này; không tự gán số dòng chưa thấy thành bằng chứng độ bao phủ cho các nhánh đó. Không đổi bitmask hoặc whitelist các process 0x1410 sau khi xem bảng để ép benign không có ưu tiên.

Ảnh `credential_dumping_candidate_history_replay.spl`, epoch 1792195200–1792368000 (17–19/10 UTC), trả **22 dòng**. Trong phần nhìn thấy: host WIN10-CLIENT, User LAB\Administrator, Event 10 vẫn có candidate_alert=1/signal=lsass_memory_or_handle_access cho:

| Source Image | GrantedAccess | _time hiển thị trên ảnh |
|---|---|---|
| rdrleakdiag.exe | 0x1410 | 18/10/2026 04:14:14.968 |
| rdrleakdiag.exe | 0x10147a | 18/10/2026 04:14:14.968 |
| powershell.exe | 0x1010 | 18/10/2026 04:14:12.631 |
| powershell.exe | 0x1fffff | 18/10/2026 04:14:00.411 |
| powershell.exe | 0x1f3fff | 18/10/2026 04:14:00.391 |
| rundll32.exe | 0x1410 | 18/10/2026 04:13:13.200 |

Ảnh còn thấy Event 1 rdrleakdiag.exe lúc 04:14:14.962, command có /fullmemdmp /wait 1, GrantedAccess trống, candidate_alert=1/suspicious_dump_command; và powershell.exe lúc 04:14:14.693 có command wrapper rdrleakdiag, cũng được giữ dù GrantedAccess trống. Như vậy có bằng chứng thực tế cho năm mask cũ và việc giữ nhánh Event 1 thiếu field. Wrapper command matching không tự chứng minh tiến trình con dump thành công. Ảnh không hiển thị hết 22 dòng nên không gán mọi dòng thành độc hại, không tự điền phân bố EventCode/signal cho phần bị khuất hoặc khẳng định mọi biến thể như diagtrack_helper/procdump đều có mặt.

Thời gian trong bảng là _time hiển thị, không tự coi timestamp 04:14 trong README cũ là UTC đã được xác minh. Khoảng epoch của query không phụ thuộc nhận định đó. 22 là số dòng query sau dedup (Event 1 thiếu khóa được giữ), không là 22 attack hoặc bằng chứng detection tốt gấp đôi ảnh cũ 11 dòng khác phiên bản SPL. Kết quả hỗ trợ giữ các tín hiệu lịch sử nhìn thấy; chưa là đánh giá độc lập hay độ bao phủ toàn bộ T1003.

Ảnh `persistence_activity_lab_replay.spl` người vận hành gửi ngày 05/11/2026 xác nhận đủ bốn fixture INPUT_PRESENT, tổng 5 input events, với raw input đếm riêng khỏi review rows:

| test_case | input_events | review_rows | activity_types | priorities | verdicts |
|---|---:|---:|---|---|---|
| attack_registry_run_key | 1 | 1 | registry_run_value_set | review | needs_context |
| attack_scheduled_task | 1 | 1 | scheduled_task_created | review | needs_context |
| benign_edge_run | 2 | 0 | trống | trống | trống |
| benign_scheduled_task | 1 | 1 | scheduled_task_created | review | needs_context |

Như vậy selection giữ hai dấu vết marker lab và task benign, ngoại lệ Edge vẫn loại hai dòng đúng mẫu đã xem; enrichment review đã hoạt động trên dữ liệu thật. Không gọi marker là payload độc hại đã xác minh, không nói đã phân biệt ý đồ hai task, không coi trường review/needs_context là verdict benign hoặc đã bắn alert. Hai nhánh command-create Event 1 được self-test tổng hợp, chưa có ca dương tính trong bộ fixture replay persistence này. Không cần tạo lại task hoặc chạy lại attack khi pipeline không đổi.

Bản chốt cục bộ có phạm vi lab-review, chưa là release triển khai. File checksum ghi nhận bytes của các SPL được chọn và danh mục. Đã tạo header manifest dữ liệu ngoài lab, chưa có dòng dataset/checksum/giấy phép đã xác minh; chưa pilot hoặc đánh giá ngoài lab, chưa commit. Các hạng mục tuần 4 còn lại xem week4-checklist.md; không dùng các kết quả lab để điền chỉ số đánh giá độc lập.

Năm unittest offline test_v2_rules.py đã đạt: bitmask/command regex, parity các pipeline, bảo toàn selection persistence và đường dẫn/role trong danh mục. Chúng không chạy bộ máy SPL, không kiểm extraction Windows hoặc chứng minh kết quả detection thực tế. Cần self-test Splunk rồi replay log thật trước khi đổi validation_status hoặc chốt bộ v2.

Nguồn thiết kế: [Microsoft process rights](https://learn.microsoft.com/en-us/windows/win32/procthread/process-security-and-access-rights), [Splunk dedup](https://help.splunk.com/en/splunk-enterprise/spl-search-reference/9.3/search-commands/dedup), [Splunk bitwise](https://help.splunk.com/en/splunk-enterprise/spl-search-reference/9.3/evaluation-functions/bitwise-functions).

## Ứng viên brute force có ngưỡng — self-test và replay lịch sử đã xác nhận

Sau khi xác nhận cleanup task/audit trên WIN10, đã thêm `bruteforce_threshold_candidate.spl` và giữ nguyên bruteforce.spl. Ứng viên đếm sự kiện 4625 có mã sai mật khẩu 0xc000006a, logon type 3 hoặc 10, từ 5 event trong bucket cố định 5 phút theo host/IP/domain/account. Đây là ngưỡng giả thuyết để kiểm thử, không phải ngưỡng đã tối ưu trên dữ liệu lab. Không sửa account lockout policy hoặc phát sinh thêm xác thực.

Ứng viên coalesce LogonType/Logon_Type và SubStatus/Sub_Status, chuẩn hóa hoa/thường tài khoản/domain và IPv4-mapped IPv6. Không hard-code tài khoản, host hoặc IP lab; không gộp các nguồn/host/user khác nhau; không tự đồng nhất LAB với lab.local. Loại mã locked/disabled/logon-right-denied khỏi chuỗi wrong-password; unknown user/generic failure không thuộc nhánh này. 4740 vẫn được theo dõi bởi account_lockout.spl, không cộng vào số lần sai. Đây là phát hiện logon failure mạng/remote, không tự xác định RDP/SMB hay password spraying.

Chuỗi chậm, phân tán nguồn, thiếu field và lỗi nằm qua ranh giới bucket có thể bị bỏ sót; lỗi mật khẩu dịch vụ/client có thể tạo cảnh báo. Số event không bằng số invocation, và dữ liệu duplicate có thể tăng count. Chưa thay bản triển khai, kiểm scheduled alert hoặc suy tỷ lệ phát hiện chung.

`bruteforce_threshold_selftest.spl` dùng makeresults/streamstats tạo 41 bản ghi tổng hợp trong search, không ghi index hoặc kết nối VM. Chèn nguyên pipeline của candidate sau dòng base search, parity đã kiểm cục bộ. Fixture gồm dưới ngưỡng 4, đủ ngưỡng type 3, alias type 10/Sub_Status, locked, disabled, unknown user, thiếu IP, chuẩn hóa case/IPv4-mapped IPv6, hai user chia 3+2 và chuỗi 2+3 qua ranh giới bucket.

Ảnh self-test người vận hành gửi ngày 05/11/2026 xác nhận result=PASS, detected_buckets=expected_buckets=3, matched_accounts gồm case_five_type10/case_five_type3/case_normalized, min_failures=max_failures=5. Đây là kết quả thực thi SPL trên fixture tổng hợp; không phải dữ liệu attack thật, không kiểm chứng việc extraction Windows hoặc chứng minh FPR/độ bao phủ chung. Timestamp Time range hiển thị của job không thay thế các _time tổng hợp do query tạo.

Đã chuẩn bị `bruteforce_threshold_lab_replay.spl`: giữ nguyên pipeline candidate trong appendpipe, bảo toàn các bản ghi gốc để đếm input/failure/lockout riêng với số bucket detection. Ba mẫu: benign 04/11/2026 21:30:00–21:49:30 UTC+07 (1793802600–1793803770); B1 test_rdp_b1 ngày 05/11 01:11:50–01:12:31 (1793815910–1793815951); B2 test_lockout ngày 05/11 01:28:00–01:47:00 (1793816880–1793818020). Marker account chỉ chọn fixture trong query replay, không phải ngoại lệ trong candidate. Cửa sổ dùng cả WIN10/DC và 4624/4625/4740 để kiểm đầu vào; candidate vẫn chỉ đếm 4625 đủ điều kiện. Không đếm các dòng detection được append vào số input, và không cộng 4740 vào số lần sai.

Ảnh replay lịch sử người vận hành gửi ngày 05/11/2026 xác nhận đủ ba test_case INPUT_PRESENT, tổng 85 input events:

| test_case | input_events | successful_logons | failure_events | lockout_events | detected_buckets | events_in_detected_buckets | largest_detected_bucket |
|---|---:|---:|---:|---:|---:|---:|---:|
| b1_single_failure | 1 | 0 | 1 | 0 | 0 | 0 | 0 |
| b2_lockout_sequence | 21 | 0 | 20 | 1 | 1 | 8 | 8 |
| benign_logons | 63 | 63 | 0 | 0 | 0 | 0 | 0 |

failure_codes của B1/B2 là 0xc000006a; benign không có failure code. Candidate phân biệt mẫu B1 một lần sai với chuỗi B2 ở ngưỡng đã đặt và không tạo bucket trên mẫu toàn logon thành công. Không điều chỉnh ngưỡng sau khi xem B2. Chỉ 8 trong 20 failure events nằm trong bucket đạt ngưỡng; không ghi candidate đã bao phủ cả 20, không đếm 4740 thành failure, không coi 1 bucket là tỷ lệ phát hiện 100%. Tổng 20 failure events trong phạm vi replay không làm ledger 23 invocation entries trở thành 20 lần thử; các đơn vị và nguồn bằng chứng khác nhau. largest_detected_bucket=0 của B1/benign chỉ có nghĩa không có bucket đạt ngưỡng. Đây là replay các ca lab đã biết, không phải đánh giá độc lập hoặc xác nhận mọi logon type/field alias trên log thật. Giữ rule gốc và phiên bản candidate tách biệt; chưa triển khai scheduled alert.

## Đối chứng brute force — cửa sổ logon thành công đã xác nhận

Ảnh `bruteforce_benign_raw.spl`, host WIN10-CLIENT/DC-SERVER, cửa sổ 04/11/2026 21:30:00–21:49:30 UTC+07 (epoch 1793802600–1793803770), xác nhận 63 raw events trong 5 nhóm, tất cả EventCode=4624:

| host | account | logon_type | raw_events | source_ips |
|---|---|---:|---:|---|
| DC-SERVER | Administrator | 3 | 1 | `<WIN10_IP>` |
| DC-SERVER | DC-SERVER$ | 3 | 52 | dấu -, `<DC_IP>`, ::1 và địa chỉ IPv6 link-local trong ảnh |
| DC-SERVER | SYSTEM | 5 | 2 | dấu - |
| DC-SERVER | WIN10-CLIENT$ | 3 | 1 | `<WIN10_IP>` |
| WIN10-CLIENT | SYSTEM | 5 | 7 | dấu - |

Trong phạm vi truy vấn có 0 sự kiện 4625 và 0 sự kiện 4740; không có test_bruteforce trong năm nhóm. Status/substatus hiển thị N/A không được diễn giải là mã lỗi. Đây là dữ liệu logon thành công thực tế, gồm account máy và SYSTEM, không chứng minh benign/normal_logons.ps1 tự tạo 4624 hoặc có phiên RDP thành công. Không khẳng định nguyên nhân nghiệp vụ của mọi logon chỉ từ bảng tổng hợp.

Rule bruteforce.spl chỉ lấy 4625/4740, hard-code test_bruteforce và lọc Logon_Type=3. Do thiếu đầu vào failure/lockout trong cửa sổ này, không cần chạy lại xác thực hoặc diễn giải kết quả rỗng dự kiến thành bằng chứng khả năng phân biệt một lần nhập sai với chuỗi brute force. Replay trực tiếp rule gốc trên mẫu này đã có ảnh xác nhận 0 dòng; khả năng phân biệt các tần suất thất bại và FPR tổng quát vẫn **Chưa kiểm thử**. Chưa thay luật bằng một rule có ngưỡng. Ghi giới hạn này khi review v2; xem docs/week4-rule-review.md.

## Đối chứng credential dumping — nguồn truy cập LSASS đang kiểm tra

Ảnh người vận hành gửi từ truy vấn raw Sysmon 10, host WIN10-CLIENT, epoch 1793802600–1793803770 (04/11/2026 21:30:00–21:49:30 UTC+07), trả 57 events. Các dòng nhìn thấy có SourceImage C:\Windows\system32\svchost.exe, SourceUser NT AUTHORITY\SYSTEM, TargetImage C:\Windows\system32\lsass.exe và GrantedAccess=0x1000. Ảnh không hiển thị đủ toàn bộ dòng nên chưa khẳng định tất cả 57 event cùng nguồn/quyền, đều benign, hoặc đã loại trùng.

Ảnh `credential_dumping_benign_sources.spl` tiếp theo xác nhận đủ 11 nhóm, tổng 57 raw events, cùng host WIN10-CLIENT và TargetImage C:\Windows\system32\lsass.exe:

| SourceImage | SourceUser | GrantedAccess | raw_events |
|---|---|---|---:|
| C:\Windows\system32\svchost.exe | NT AUTHORITY\SYSTEM | 0x1000 | 24 |
| C:\Windows\System32\wbem\WmiPrvSE.exe | NT AUTHORITY\NETWORK SERVICE | 0x1410 | 19 |
| C:\Program Files\VMware\VMware Tools\vmtoolsd.exe | NT AUTHORITY\SYSTEM | 0x1000 | 3 |
| C:\Windows\system32\taskmgr.exe | LAB\Administrator | 0x1000 | 3 |
| C:\Program Files\VMware\VMware Tools\vmtoolsd.exe | NT AUTHORITY\SYSTEM | 0x1400 | 2 |
| C:\Program Files (x86)\Microsoft\Copilot\Application\156.0.4314.58\Installer\setup.exe | NT AUTHORITY\SYSTEM | 0x1000 | 1 |
| C:\Program Files (x86)\Microsoft\EdgeUpdate\MicrosoftEdgeUpdate.exe | NT AUTHORITY\SYSTEM | 0x1000 | 1 |
| C:\Program Files\VMware\VMware Tools\vmtoolsd.exe | NT AUTHORITY\SYSTEM | 0x1410 | 1 |
| C:\Windows\system32\svchost.exe | NT AUTHORITY\SYSTEM | 0x2000 | 1 |
| C:\Windows\system32\taskmgr.exe | LAB\Administrator | 0x1400 | 1 |
| C:\Windows\system32\taskmgr.exe | LAB\Administrator | 0x1410 | 1 |

Đây là 11 nhóm nguồn/user/quyền, không phải 11 process instances hoặc 57 cảnh báo đã xác nhận. Không whitelist tên/đường dẫn/quyền đơn lẻ: ảnh chưa có chữ ký/hash, dịch vụ/process command line hoặc đầy đủ CallTrace để xác minh toàn bộ hoạt động hợp lệ. Quyền truy cập không tự chứng minh nội dung bộ nhớ đã được đọc hay dump được tạo.

`credential_dumping.spl` giữ nguyên: nhánh EventCode 10 bắt mọi truy cập LSASS, còn `dedup EventCode, Image, GrantedAccess` làm số dòng đầu ra khác số event thô. `credential_dumping_benign_review.spl` giữ nguyên toàn bộ pipeline sau dòng đầu, chỉ thêm host/time scope của cửa sổ trên; parity đã kiểm cục bộ.

Ảnh replay query review xác nhận **11 dòng đầu ra sau dedup** trong cửa sổ 04/11/2026 21:30:00–21:49:30 UTC+07, host WIN10-CLIENT. Các dòng hiển thị là EventCode 10, CommandLine được ghép thành ProcessAccess to LSASS với GrantedAccess, ParentImage/ParentCommandLine=N/A. Đây là phép đo rule gốc trên cửa sổ đối chứng; 57 là số sự kiện raw, 11 là số dòng đã dedup, không phải số cuộc tấn công hay scheduled alerts đã kích hoạt. Rule rất rộng và có khả năng nhiễu trên hoạt động nền, nhưng chưa kiểm hết chữ ký/process/service/CallTrace để gán mọi dòng thành FP đã xác minh. Rule gốc không bị ghi đè hoặc whitelist tiến trình. Ứng viên phân nhóm quyền mới đã được bổ sung ở mục đầu tài liệu; hồi quy attack/benign của phiên bản mới vẫn **Chưa kiểm thử**.

Đối chứng brute force đã có kết quả ở đầu tài liệu: 63 logon thành công, không có failure/lockout trong cửa sổ. Không mặc định normal_logons.ps1 tạo phiên mới, và không coi đầu vào rỗng của nhánh failure là bằng chứng phân biệt tốt khi rule đang hard-code test_bruteforce/type 3 và chưa có ngưỡng thống kê.

## Kiểm tra audit trước mẫu scheduled task benign mới

Output người vận hành ngày 05/11/2026 xác nhận hostname WIN10-CLIENT và baseline `Other Object Access Events: No Auditing`. Backup audit thành công vào Desktop/soc-lab-audit-before-task.csv; sau `/success:enable`, auditpol xác nhận Success. Điều này không chứng minh trạng thái audit trong cửa sổ benign cũ ngày 04/11.

Mẫu mới chạy `benign/run.ps1 -Variant scheduled_tasks` từ 2026-11-05T02:45:23.2222809+07:00 đến 02:45:23.4255053+07:00 (2026-11-04T19:45:23Z). Output kiểm tra task trước khi chạy không báo tồn tại. Get-WinEvent cục bộ trả một bản ghi 4698 lúc 02:45:23 cho `\LabBenignCleanup`, subject LAB\Administrator; Task Content có action cmd.exe, arguments `/c echo cleanup`, trigger daily 03:00 local, InteractiveToken/LeastPrivilege. Đây là bằng chứng tạo task benign và local audit, chưa chứng minh task đã thực thi. Chưa có bằng chứng 4702 trong output gửi; không suy ra không tồn tại ngoài phạm vi truy vấn.

Ảnh `persistence_task_benign_raw.spl` trong cửa sổ 05/11/2026 02:45:00–02:46:00 UTC+07 (epoch 1793821500–1793821560) xác nhận 1 event trong Splunk: WIN10-CLIENT, 4698 lúc 02:45:23.424, SubjectUserName=Administrator, TaskName=\LabBenignCleanup; TaskContent được trích xuất dạng XML còn escape entity, TaskContentNew trống. Raw SystemTime=2026-11-04T19:45:23.4241229Z, EventRecordID=36890. Như vậy đã có bằng chứng forwarding/extraction cho mẫu này; không cần dùng raw fallback để đoán TaskName.

Ảnh replay mới của `persistence_regression_compare.spl` xác nhận 5 input events, đủ bốn test_case trên WIN10-CLIENT:

| test_case | input_events | original_matches | candidate_matches |
|---|---:|---:|---:|
| attack_registry_run_key | 1 | 1 | 1 |
| attack_scheduled_task | 1 | 1 | 1 |
| benign_edge_run | 2 | 2 | 0 |
| benign_scheduled_task | 1 | 1 | 1 |

Ứng viên loại hai cảnh báo Edge của mẫu đã xem, giữ hai fixture attack, nhưng còn một cảnh báo nhầm ở task benign. Nhánh 4698 hiện bắt mọi task được tạo nên không phân biệt ý đồ; không whitelist LabBenignCleanup hoặc chuỗi echo theo mẫu để ép kết quả. Đây là replay các fixture chọn sẵn, không phải đánh giá độc lập hoặc FPR tổng quát. Chưa chốt triển khai toàn bộ SPL v2 và không thay rule gốc. Output mới ngày 05/11/2026 xác nhận hostname WIN10-CLIENT, Other Object Access Events=No Auditing và Get-ScheduledTask LabBenignCleanup không trả task: cleanup task/audit đã xác nhận. Không sửa policy trên DC hoặc restore toàn bộ audit policy nếu có thay đổi khác xen vào.

## Các phần đang bổ sung — trạng thái theo bằng chứng

### Hoàn nguyên B1/B2 đã xác nhận

Theo output sau reboot WIN10 người vận hành gửi ngày 05/11/2026: fDenyTSConnections=1; Get-NetTCPConnection Listen/3389 không trả dòng; Get-NetFirewallRule LAB-RDP-WSL-In không trả dòng; TermService và UmRdpService đều Stopped. Output cuối không hiển thị StartType nên không coi đó là phép đo lại StartType. Kết hợp cleanup DC đã xác nhận phía dưới (hai account disabled/unlocked, remove membership không báo lỗi, audit khớp baseline), phần hoàn nguyên RDP/account/audit của B1/B2 đã được xác nhận. Không xóa log/evidence hoặc sửa PSO/domain policy. Các đoạn tiến độ trước khi hoàn nguyên ở dưới là lịch sử, không thay thế trạng thái mới nhất này.

Cleanup DC theo output người vận hành: Disable-ADAccount cho test_rdp_b1/test_lockout, Remove-ADGroupMember khỏi Lab-Brute-Force-Targets đều không báo lỗi; Get-ADUser sau đó xác nhận cả hai Enabled=False, LockedOut=False. Audit DC: User Account Management Success and Failure, Credential Validation/Kerberos Authentication Service No Auditing, khớp baseline trước bài. Không đổi/xóa PSO hoặc nhóm lab. Phần kiểm tra RDP gửi cùng lượt vẫn có fDenyTSConnections=0/listener3389, nhưng thiếu hostname của đoạn đó nên chưa gán chắc cho WIN10 hoặc DC. Chưa xác nhận hoàn nguyên WIN10; chỉ được đặt fDeny=1/gỡ rule/reboot trên WIN10-CLIENT, không suy cấu hình RDP của DC từ output trộn máy.

RDP preflight theo output người vận hành ngày 05/11/2026: WIN10-CLIENT là Windows 10 Pro; ban đầu fDenyTSConnections=1, TermService Stopped/Manual, UmRdpService Stopped/Manual, PortNumber=3389, UserAuthentication=1, SecurityLayer=2. Đã đổi local fDenyTSConnections=0, tạo rule LAB-RDP-WSL-In (TCP3389, local `<WIN10_IP>`, remote `<WSL_IP>`), khởi động TermService nhưng chưa có listener. Restart-Service dừng thất bại dù elevated; chưa xác định nguyên nhân. Sau reboot WIN10, TermService và UmRdpService đều Running/Manual; TCP3389 Listen ở 0.0.0.0 và ::. Không suy ra nguyên nhân nội bộ từ việc reboot khắc phục triệu chứng. Chưa xác nhận WSL truy cập RDP, tài khoản chuyên dụng, chính sách khóa hiệu lực hoặc B1/B2. Khi dọn bài phải gỡ rule tạm, trả fDenyTSConnections về 1 và đối chiếu lại trạng thái dịch vụ ban đầu; chưa hoàn nguyên tại thời điểm ghi nhận này.

| Bài kiểm thử | Trạng thái | Bằng chứng cần thu |
|---|---|---|
| PowerShell download_cradle HTTP preflight | Đã xác nhận tải/hash, không thực thi | Output 04/11/2026 23:27:40 UTC+07:00: HTTP_AND_HASH_OK_NOT_EXECUTED |
| PowerShell download_cradle Execute | Đã xác nhận một ca dương tính | Marker/hostname; SPL hiện tại khớp 1 Sysmon 1 và 1 PowerShell 4104; xem chi tiết bên dưới |
| Hồi quy encoded_command với phiên bản mới | Đã xác nhận một ca dương tính | 1 Sysmon 1 khớp; 4104 marker có log nhưng không khớp detection |
| Hồi quy obfuscated với phiên bản mới | Đã xác nhận một ca dương tính | 1 Sysmon 1 và 1 PowerShell 4104 khớp cùng logic rule hiện tại |
| Benign PowerShell quản trị với rule gốc | Đã xác nhận 1 cảnh báo nhầm | Sysmon 1 lúc 23:55:29.681: powershell.exe -NoProfile -Command Get-Date |
| Rule PowerShell ứng viên bỏ NoProfile độc lập | Đã replay bốn mẫu trong Splunk | Giữ số match ba attack (2/1/2), benign giảm 1 → 0; chưa đánh giá độc lập |
| Benign persistence | Replay đủ bốn mẫu: giữ hai attack 1 → 1, Edge benign 2 → 0, task benign vẫn 1 → 1 | Còn FP task; cleanup task/audit đã xác nhận; chưa đánh giá độc lập |
| B1 RDP thất bại có kiểm soát | Đã xác nhận 4625 và phân loại trên WIN10; DC 4776 chưa tìm thấy trong cửa sổ đã tra | test_rdp_b1 → wrong_password_code, type 3/NTLM; badPwdCount 0 → 1, không khóa |
| B2 lockout tài khoản riêng | Đã xác nhận một ca lockout, SPL, mở khóa và hoàn nguyên B1/B2 | DC 4740 lúc 01:46:05.978; caller/IP=N/A; mở khóa về False/counter 0; RDP/account/audit đã dọn |

Không điền số sự kiện, thời gian attack, detection rate hoặc kết quả đạt cho các hàng này trước bằng chứng. Các dòng lịch sử trong README không thay thế việc kiểm chứng hiện tại. Kiểm tra offline chỉ xác minh cú pháp/guard, không chứng minh Windows tạo log hoặc Splunk extraction đúng.

Kiểm tra triển khai cục bộ: PowerShell 5.1 parser chấp nhận sáu file PowerShell liên quan; bash -n chấp nhận run.sh/variants/rdp.sh; bốn unittest offline test_rdp_step.py đạt (guard policy/account, single-use/cap, timeout, terminal outcome và không ghi candidate). Không có đăng nhập RDP, HTTP payload execution trên VM, query Splunk hoặc thay đổi AD nào được thực hiện bởi agent. Các kiểm tra offline không thay đổi trạng thái Chưa kiểm thử ở bảng trên.

Quy trình: attacks/powershell/VALIDATION.md và attacks/bruteforce-rdp-smb/RDP-VALIDATION.md. Không chạy lại Nmap/lateral. SPL PowerShell và các rule brute force cũ giữ nguyên; SPL phân loại mẫu B1 và SPL lockout mẫu B2 đã có output Splunk; không suy mọi nhánh mã lỗi đều được kiểm thử. Một invocation RDP không đồng nghĩa một 4625 hoặc một đơn vị badPwdCount; không cộng số sự kiện hai host thành số lần thử.

### Benign persistence — kết quả đầu tiên, chưa tinh chỉnh

### Replay ứng viên persistence đã xác nhận

Ảnh chạy nguyên persistence_regression_compare.spl do người vận hành cung cấp ngày 05/11/2026 có đủ 3 test_case, cả ba host đều WIN10-CLIENT, tổng 4 input events được chọn bởi fixture query:

| test_case | input_events | original_matches | candidate_matches |
|---|---:|---:|---:|
| attack_registry_run_key | 1 | 1 | 1 |
| attack_scheduled_task | 1 | 1 | 1 |
| benign_edge_run | 2 | 2 | 0 |

Ứng viên giữ hai event attack marker cũ và loại hai Edge Run events trong benign đã quan sát. Giữ nguyên persistence.spl để đối chiếu; không áp ngoại lệ theo tên Edge đơn lẻ. Đây là replay trên các fixture dùng để tinh chỉnh, chưa đánh giá độc lập/FPR chung. Query chọn Registry marker/Task marker và Edge Run, không bao phủ mọi nhánh Sysmon process creation hoặc mọi kỹ thuật persistence. Replay mở rộng ở đầu tài liệu đã bổ sung task benign mới có local/Splunk 4698: cả gốc và candidate vẫn 1 → 1. Không coi giữ task attack là bằng chứng phân biệt task benign.

Output WIN10 do người vận hành cung cấp: Get-AuthenticodeSignature trên C:\\Program Files (x86)\\Microsoft\\Edge\\Application\\msedge.exe trả Valid, signer subject CN=Microsoft Corporation, O=Microsoft Corporation, L=Redmond, S=Washington, C=US. Đây là chữ ký file hiện tại, không tự chứng minh hash/binary của hai event lịch sử giống hệt.

Đã tạo persistence_candidate.spl, giữ nguyên persistence.spl. Ứng viên chỉ loại EventCode 13 nếu đồng thời: Image đúng đường dẫn Edge x86 được kiểm tra; TargetObject là HKU/SID domain user, đúng CurrentVersion/Run/MicrosoftEdgeAutoLaunch_<32 hex>; Details chính xác executable đó cùng hai flag --no-startup-window --win-session-start. Không loại theo username/host/suffix cố định, không loại mọi msedge.exe, không loại RunOnce hoặc command có thêm tham số; không thay các nhánh Sysmon 1/4698 hoặc schema output. Event 13 không có field chữ ký để enforce Valid theo từng event, vì vậy ngoại lệ dựa trên hình dạng đã xem và kiểm tra hiện tại, có giới hạn về thay file/process injection. Không chứng minh ngoại lệ an toàn cho mọi môi trường.

Năm unittest offline test_persistence_exception.py đạt: so sánh giữ nguyên baseline ngoài hai dòng ngoại lệ, parity ngoại lệ với query replay, match mẫu dự kiến/casing, không loại các mutation về nguồn/key/command và không loại EventCode 1/4698/4702. Đây là kiểm regex/điều kiện offline, không phải thực thi SPL trong Splunk. Candidate và persistence_regression_compare.spl đã có ảnh replay đủ ba mẫu: hai attack giữ 1/1, Edge benign giảm 2 → 0; xem cập nhật phía trên.

persistence_regression_compare.spl chọn fixture Edge benign 04/11/2026 21:30:00–21:49:30 UTC+07 và marker attack LabT1547Marker/LabT1053Marker trong khoảng rộng 17/10 00:00–19/10 00:00 UTC. Ảnh week3/rule2_persistence.png đã được xem: hiển thị Registry event 18/10 02:52:19.150 và task 4698 lúc 02:52:01.290, nhưng ảnh không xác minh timezone; khoảng rộng tránh khẳng định timezone lịch sử từ README. Host/user ảnh bị che nên query không hard-code host cho marker attack. Nếu không còn log lịch sử hoặc thiếu test_case, ghi thiếu bằng chứng, không coi là pass. Query replay chỉ kiểm các fixture registry/task này; không bao phủ mọi process-create pattern hoặc mọi task benign; mẫu task benign mới đã được thêm và còn 1 FP.

Ảnh truy vấn raw Sysmon 13, host WIN10-CLIENT, TargetObject chứa MicrosoftEdgeAutoLaunch trong cửa sổ 04/11/2026 21:30:00–21:49:30 UTC+07, trả đúng 2 dòng lúc 21:31:35.843 và 21:31:40.035, hai ProcessGuid khác nhau. Image trỏ C:\\Program Files (x86)\\Microsoft\\Edge\\Application\\msedge.exe; TargetObject là HKU SID người dùng\\SOFTWARE\\Microsoft\\Windows\\CurrentVersion\\Run\\MicrosoftEdgeAutoLaunch_<32 hex>; Details là executable cùng đường dẫn, được quote, chỉ có --no-startup-window --win-session-start trong ảnh. Đã xác nhận các field raw này thay vì chỉ dựa CommandLine do rule ghép.

Ảnh truy vấn Security 4698 cùng host/cửa sổ trả 0 event. Đây là thiếu mẫu 4698 trong kết quả Splunk của cửa sổ này, không chứng minh local event không được tạo, audit lúc đó tắt hoặc nhánh task không có FP. Đây là mốc kiểm tra cửa sổ cũ; chữ ký Edge, audit và mẫu task mới đã được xác nhận ở các cập nhật phía trên. Không loại trừ theo tên msedge.exe/Run value đơn lẻ và không sửa detection gốc trước bước xác minh.

Ảnh chạy nguyên persistence.spl, cửa sổ 04/11/2026 21:30:00–21:49:30 UTC+07, trả 2 dòng WIN10-CLIENT EventCode 13 lúc 21:31:35.843 và 21:31:40.035. User=LAB\\Administrator, Image=C:\\Program Files (x86)\\Microsoft\\Edge\\Application\\msedge.exe; TargetObject trong HKU SID người dùng, CurrentVersion\\Run\\MicrosoftEdgeAutoLaunch_<suffix>; Details trỏ msedge.exe cùng đường dẫn với --no-startup-window --win-session-start. Đây là số dòng detection trong cửa sổ benign, không phải hai cuộc tấn công.

Mẫu này phù hợp hoạt động tự khởi động nền của Edge, nhưng chưa kiểm raw đầy đủ/chữ ký hiện tại hoặc tương quan binary tại thời điểm ghi log. Chưa tự whitelist msedge.exe hoặc tên Run value, chưa sửa rule gốc. Cần kiểm EventCode 4698 riêng vì ảnh detection không có 4698; không kết luận nhánh scheduled task đã được đánh giá chỉ từ hai Registry events. Script benign dùng Register-ScheduledTask, không mặc định phải tạo tiến trình schtasks.exe. Chưa xác nhận nhánh task có telemetry hay không, chưa ghi FPR tổng quát.

### B2 lockout — đã xác nhận khóa, 4740, SPL và mở khóa

Ảnh đối chiếu WIN10/DC ở cửa sổ 05/11/2026 01:45:30–01:46:30 UTC+07, lọc account test_lockout và EventCode 4625/4740, trả 3 dòng:

| _time UTC+07 | host | EventCode | LogonType | Status / SubStatus | IpAddress |
|---|---|---:|---|---|---|
| 01:45:33.892 | WIN10-CLIENT | 4625 | 3 | 0xc000006d / 0xc000006a | `<WSL_IP>` |
| 01:46:05.978 | DC-SERVER | 4740 | Không có trong event | Không có trong event | Không có trong event |
| 01:46:05.997 | WIN10-CLIENT | 4625 | 3 | 0xc000006d / 0xc000006a | `<WSL_IP>` |

Đã xác nhận telemetry trên cả hai máy cho cùng account quanh thời điểm khóa; 4740 được ghi trước 4625 cuối 19 ms, không ép thứ tự ghi log thành thứ tự nhân quả. EventCode 4740 không mang các trường logon/status/IP như 4625. Đây là mẫu khóa do test có kiểm soát, không suy mỗi event tương ứng một invocation. Phần thử B1/B2 đã có bằng chứng trong phạm vi đã ghi, cleanup tài khoản/group membership, firewall/RDP và audit tạm đã được xác nhận ở mục đầu tài liệu. Không chạy lại xác thực.

Ảnh chạy nguyên account_lockout.spl trong cửa sổ 05/11/2026 01:45:30–01:46:30 UTC+07 trả 1 dòng: _time=01:46:05.978, host=DC-SERVER, User=test_lockout, EventCode=4740, caller_computer=N/A, src_ip=N/A, TargetDomainName trống, TargetSid=LAB\\test_lockout, detection=Account lockout observed. Xác nhận một ca dương tính của rule lockout, không tự chứng minh ý đồ tấn công hoặc IP nguồn. Unlock đã xác nhận ở dưới. Đã có ảnh truy vấn đối chiếu 4625 trên WIN10 và 4740 trên DC ở thời điểm khóa cuối, xem bảng phía trên. Chưa đánh giá độc lập hoặc FPR chung cho rule lockout.

Ảnh Splunk tìm index=windows_security EventCode=4740 và test_lockout, cửa sổ 05/11/2026 01:45:30–01:46:30 UTC+07, trả 1 dòng trên DC-SERVER lúc 01:46:05.978. XML TimeCreated=2026-11-04T18:46:05.9784281Z; TargetUserName=test_lockout, TargetSid đã được resolve thành LAB\\test_lockout, SubjectUserName=DC-SERVER$, SubjectUserSid resolve SYSTEM. Hai cột CallerComputerName/Caller_Computer_Name trống; XML ảnh không có hai Data Name này và TargetDomainName rỗng. Không gán SubjectUserName/host thành caller và không suy IP nguồn từ 4740. Mẫu XML 4740 v0 của Microsoft dùng TargetDomainName cho thông tin caller; account_lockout.spl bổ sung fallback chỉ trong search EventCode=4740 và nullif chuỗi rỗng, nên mẫu này kỳ vọng caller_computer=N/A. Thay đổi không ảnh hưởng điều kiện phát hiện EventCode=4740. Nguồn schema: https://learn.microsoft.com/en-us/previous-versions/windows/it-pro/windows-10/security/threat-protection/auditing/event-4740 . Đã có ảnh chạy account_lockout.spl trả đúng 1 dòng DC/test_lockout; xem cập nhật trạng thái phía trên.

Output người vận hành: Unlock-ADAccount test_lockout hoàn tất; Get-ADUser sau đó Enabled=True, LockedOut=False, badPwdCount=0. Tài khoản đã được mở khóa, chưa disable/remove membership hoặc hoàn nguyên cấu hình RDP/audit. Lần gọi thêm ở 18:48:28Z bị guard từ chối trước NetExec (snapshot account không thỏa điều kiện), không phải một lượt xác thực bổ sung. Session B2-validation được đánh dấu stop cục bộ, không đổi ledger/results đã có.

Cập nhật theo output người vận hành: test_lockout Enabled=True, LockedOut=True, badPwdCount=20. Không gửi thêm lần xác thực sau khi đã biết khóa. Đã đọc ledger cục bộ session B2-validation: 23 dòng invocation, attempt cuối=23, observed_bad_before=19, START cuối=2026-11-04T18:46:04.852066Z, END cuối=18:46:05.913073Z (05/11/2026 01:46:04.852066–01:46:05.913073 UTC+07), STATUS_LOGON_FAILURE, tool_exit_code=0. Không lấy timestamp ACCOUNT_STATE 18:45:49Z làm thời điểm khóa vì đó là snapshot trước lần thử cuối. 23 invocation entries không chứng minh 23 lần counter tăng hoặc 23 sự kiện target; chưa xác định nguyên nhân chênh lệch và chưa đối chiếu mọi bước trung gian. Ảnh 4740, output account_lockout.spl và xác nhận Unlock đã được bổ sung phía trên; các câu mô tả tiến độ ban đầu không thay thế trạng thái mới nhất. Giữ đầy đủ ledger/results cùng output DC để đối chiếu, không sửa lịch sử cho khớp 20.

Tài khoản mới test_lockout được tạo disabled, thêm Lab-Brute-Force-Targets, Get-ADUserResultantPasswordPolicy xác nhận PSO-Lab-Brute-Force (threshold 20, observation/duration 900 giây), sau đó đặt mật khẩu và enable. Không thay policy toàn domain. Output trước B2: Enabled=True, LockedOut=False, badPwdCount=0.

Đã đọc snapshot/ledger/result cục bộ của bước 1 trong attacks/logs: b2-state CheckedAt=2026-11-04T18:28:43.9261452Z, MaxBadPwdCount=0, Threshold=20, StateId=2ae061ebf7974a3a84e4c9b8d30c73f1; ledger session B2-validation attempt=1 START=18:29:12.479583Z, result END=18:29:13.656037Z (05/11/2026 01:29:12.479583–01:29:13.656037 UTC+07). STATUS_LOGON_FAILURE, tool_exit_code=0, ATTEMPT_FINISHED_VERIFY_DC_AND_EVENTS. Output Get-ADUser sau bước: Enabled=True, LockedOut=False, badPwdCount=1. Chưa có bằng chứng lockout, 4740 hoặc mở khóa. Tiếp tục từng snapshot mới, kiểm DC giữa mỗi invocation, giữ nguyên session và cap; không đánh dấu đạt từ counter=1.

### B1 RDP — thực thi, 4625 và phân loại đã xác nhận; giới hạn telemetry DC

- WSL ngày 05/11/2026 00:27 UTC+07: TCP3389 tới `<WIN10_IP>` open/syn-ack theo output người vận hành.
- DC: default domain LockoutThreshold=0; PSO-Lab-Brute-Force áp cho nhóm Lab-Brute-Force-Targets, threshold 20, observation/duration 900 giây. Tài khoản test_rdp_b1 được tạo riêng với nhãn SOC-LAB-DISPOSABLE; bước đặt password ban đầu thất bại để lại account disabled, sau đó đã reset/enable và thêm nhóm test. Get-ADUserResultantPasswordPolicy xác nhận PSO hiệu lực; không sửa default policy. Không ghi mật khẩu vào repo.
- WIN10: ảnh Allow RDP liệt kê Administrators và Remote Desktop Users, Deny trống; Remote Desktop Users được liệt kê trống trước đó. Chưa cấp thêm quyền RDP/admin cho B1. Export secedit chỉ có header, dùng ảnh secpol làm bằng chứng quyền thay vì suy từ file trống.
- DC: xác nhận audit User Account Management Success and Failure; Credential Validation và Kerberos Authentication Service Failure trong cùng cửa sổ sau khi bật. Backup theo output ở Desktop/soc-lab-audit-before-rdp.csv. Trước đó hai mục này No Auditing; chưa hoàn nguyên.
- Đã đọc file cục bộ `attacks/logs/b1-state.json` và ledger `attacks/logs/rdp-steps/rdp-b1-B1-validation.jsonl` (không commit log thô). Snapshot CheckedAt=2026-11-04T18:10:20.3634472Z, Enabled=true, LockedOut=false, PasswordExpired=false, MaxBadPwdCount=0, Threshold=20. StateId khớp ledger, attempt=1.
- Runner START 2026-11-04T18:12:06.725249Z, END 18:12:09.195702Z, tức 05/11/2026 01:12:06.725249–01:12:09.195702 UTC+07. Output ATTEMPT_FINISHED_VERIFY_DC_AND_EVENTS, tool_exit_code=0, STATUS_LOGON_FAILURE. Không diễn giải exit=0 thành xác thực thành công.
- Output Get-ADUser sau thử: Enabled=True, LockedOut=False, badPwdCount=1. Chưa chạy lần thứ hai. B2 chưa thực hiện.
- Ảnh Splunk tìm cả WIN10/DC, 4625/4740/4771/4776 và chuỗi test_rdp_b1 trong cửa sổ 05/11/2026 01:11:50–01:12:31 UTC+07 trả 1 dòng: WIN10-CLIENT EventCode 4625 lúc 01:12:09.229. XML: TargetDomainName=lab.local, LogonType=3, LogonProcessName=NtLmSsp, AuthenticationPackageName=NTLM, Status=0xc000006d, SubStatus=0xc000006a, IpAddress=`<WSL_IP>`, WorkstationName='-'. Đây là một mẫu RDP thất bại có NLA đã ghi type 3, không ép type 10 hoặc sửa rule cũ.
- Output Get-WinEvent cục bộ trên DC cho Id=4776, cửa sổ UTC 2026-11-04 18:11:50–18:12:31 (chuyển sang giờ local bằng DateTimeOffset.LocalDateTime), báo NoMatchingEventsFound. Vì chưa thấy local event trong cửa sổ này, không quy nguyên nhân cho forwarder; chưa xác định audit/event generation/time range hoặc nguyên nhân khác. forwarder/inputs.conf repo không có Security EventCode whitelist, chưa đọc effective config trên DC. Không khẳng định toàn bộ DC không có 4776; có thể mở rộng cửa sổ và kiểm audit hiệu lực.
- Ảnh rdp_failures_review.spl trong cùng cửa sổ trả 2 dòng WIN10: user lúc 01:12:09.137, type 3/NTLM, Status=0xc000006d, sub_status_norm=0xc0000064, failure_class=unknown_user; test_rdp_b1 lúc 01:12:09.229, type 3/NTLM, Status=0xc000006d, sub_status_norm=0xc000006a, failure_class=wrong_password_code. Xác nhận phân loại đúng mẫu target; không coi 2 dòng là 2 invocation hoặc cả hai đều nhắm test_rdp_b1. Truy vấn này phân loại sự kiện, không tự chứng minh brute force hoặc giao thức RDP.
- Đã đọc mã NetExec đang cài tại /home/kien/.local/share/pipx/venvs/netexec/lib/python3.12/site-packages/nxc/protocols/rdp.py trong WSL: create_conn_obj dùng probe username user/domain FAKE trước thông tin xác thực được chỉ định. Dòng unknown_user phù hợp cơ chế probe này; cần TargetDomainName/_raw của dòng user để gán chắc chắn. Không ghi dummy password vào tài liệu. Một invocation NetExec có thể sinh thêm probe ngoài target; counter target quan sát vẫn chỉ tăng 1. Không thay đổi nxc hoặc chạy lại B1.

### Replay so sánh rule gốc và ứng viên — bằng chứng người vận hành

Ảnh powershell_regression_compare.spl gửi ngày 05/11/2026 xác nhận đủ bốn test_case trên WIN10-CLIENT. Dữ liệu được replay vẫn là các cửa sổ ngày 04/11/2026 23:34:30–23:55:50 UTC+07; 68 sự kiện đầu vào thuộc các cửa sổ con. Kết quả:

| test_case | Sysmon 1 trong cửa sổ | 4104 trong cửa sổ | original_matches | candidate_matches |
|---|---:|---:|---:|---:|
| benign_admin_powershell | 4 | 10 | 1 | 0 |
| download_cradle | 11 | 7 | 2 | 2 |
| encoded_command | 10 | 8 | 1 | 1 |
| obfuscated | 10 | 8 | 2 | 2 |

Raw counts gồm mọi sự kiện đúng index/EventCode/host trong từng cửa sổ, không phải toàn bộ đều do fixture tạo. Candidate giữ số sự kiện khớp của ba lượt attack, loại cảnh báo nhầm đã quan sát trong mẫu benign. Đây là replay cùng dữ liệu dùng để tinh chỉnh, không phải holdout hoặc kiểm thử độc lập; không suy FPR chung bằng 0 hay độ bao phủ tổng quát. NoProfile riêng lẻ sẽ không còn được ứng viên cảnh báo; các heuristic khác vẫn có thể FP/FN. Giữ rule gốc để đối chiếu; bản candidate có thể dùng cho giai đoạn thử tiếp, chưa cấu hình alert hoặc thay đổi triển khai Splunk nào từ agent.

### Benign PowerShell quản trị và ứng viên tinh chỉnh

Ngày 04/11/2026, mốc trước/sau 23:55:14.4437985–23:55:32.1624864 UTC+07, script admin_powershell chạy 23:55:29–23:55:30. Ảnh log gốc lọc Get-Date trong cửa sổ 23:55:10–23:55:50 trả 4 dòng: 4104 lúc 23:55:14.449 (Get-Date -Format o), Sysmon 1 lúc 23:55:29.681 (powershell.exe -NoProfile -Command Get-Date), 4104 lúc 23:55:29.875 (Get-Date), 4104 lúc 23:55:32.172 (Get-Date -Format o). Đây là số dòng lọc theo Get-Date, không phải toàn bộ log của cửa sổ.

Ảnh detection cùng logic powershell_suspicious.spl trả đúng 1 dòng Sysmon 1 lúc 23:55:29.681. Xác nhận một cảnh báo nhầm trong mẫu benign có chủ đích; điều kiện \\s-nop khớp đầu -NoProfile. Không tính FPR chung từ mẫu này. Rule gốc vẫn giữ nguyên để tái lập các kết quả trước.

Tạo powershell_suspicious_candidate.spl: chỉ bỏ nhánh \\s-nop khỏi điều kiện Sysmon 1; giữ nguyên EncodedCommand/download/IEX, các nhánh khác và 4104. Không whitelist Get-Date, username, host hoặc path lab. NoProfile riêng lẻ không phải bằng chứng đủ về ý đồ; bỏ nó làm mất cảnh báo nếu đó là dấu hiệu duy nhất, đây là tradeoff có chủ đích. Các heuristic khác vẫn có thể FP. Ứng viên đã có bằng chứng replay bốn mẫu ở mục trên; không ghi đè rule gốc.

powershell_regression_compare.spl là truy vấn đánh giá cố định bốn cửa sổ ngày 04/11/2026, dùng epoch UTC để tránh lệch timezone; không dùng làm alert production. Phải thấy đủ bốn test_case và raw event counts hợp lý trước khi kết luận. Candidate_matches là số sự kiện khớp, không phải số lượt attack; kết quả kỳ vọng không được coi là kết quả thực tế trước ảnh/bản xuất. Không cần phát sinh lại attack để replay các log đang còn trong Splunk.

### Obfuscated — bằng chứng hồi quy người vận hành cung cấp

Ngày 04/11/2026, mốc trước/sau do người vận hành ghi: 23:50:35.7403987–23:50:46.0376985 UTC+07. Output runner 23:50:40–23:50:42, child exit code 0. Ảnh log gốc ở cửa sổ 23:50:30–23:51:15 trả 2 dòng: Sysmon 1 lúc 23:50:41.264 có powershell.exe -NoProfile -EncodedCommand; 4104 lúc 23:50:41.784 khớp truy vấn marker obfuscated (nội dung ScriptBlockText ở ngoài phần ảnh nhìn thấy). Ảnh truy vấn cùng logic lọc powershell_suspicious.spl nối stats trong cùng cửa sổ trả WIN10-CLIENT EventCode=1 matched_events=1, EventCode=4104 matched_events=1. Giữ nguyên SPL. Đây là fixture dùng EncodedCommand với các chuỗi IEX/DownloadString, không phải thực thi download hoặc chứng minh bao phủ obfuscation tổng quát. Benign mới đã có bằng chứng FP ở rule gốc và replay ứng viên ở mục riêng. Bảng trạng thái phía trên là trạng thái mới nhất, thay thế ghi chú chờ obfuscated ở các mục trước đó.

### Encoded_command — bằng chứng hồi quy người vận hành cung cấp

Ngày 04/11/2026, output runner: 16:43:59–16:44:00Z (23:43:59–23:44:00 UTC+07), child exit code 0. Ảnh log gốc ở cửa sổ 23:43:30–23:44:15: Sysmon 1 lúc 23:43:59.382 chứa powershell.exe -NoProfile -EncodedCommand; 4104 lúc 23:43:59.738 chứa Write-Host "T1059.001 encoded marker". Truy vấn cùng logic lọc powershell_suspicious.spl nối stats trả WIN10-CLIENT EventCode=1, matched_events=1; không có nhóm 4104. Đây là 4104 có telemetry nhưng không khớp điều kiện hành vi trong rule, không phải mất log. Giữ nguyên SPL. Không kết luận toàn bộ encoded payload đều được phát hiện hoặc riêng flag encoded là nguyên nhân duy nhất vì tiến trình cũng có -NoProfile. Hồi quy obfuscated/benign và replay ứng viên đã có bằng chứng ở các mục riêng.

### Download_cradle — bằng chứng người vận hành cung cấp

- Preflight 04/11/2026 16:27:40Z (23:27:40 UTC+07): tải đúng fixture và hash khớp, không thực thi. Evidence trên WIN10: `C:\Users\Administrator\Desktop\attacks\logs\cradle-b85ce0b160c149b48aecad6d08c2acbd`.
- Execute 16:34:44–16:34:45Z (23:34:44–23:34:45 UTC+07): output SOC_LAB_DOWNLOAD_CRADLE_V1, WIN10-CLIENT, MARKER_AND_HOSTNAME_OBSERVED_LOCALLY. Evidence: `C:\Users\Administrator\Desktop\attacks\logs\cradle-21b8af281e084386ae298a8dfd76ffa5`.
- Ảnh Splunk, cửa sổ 04/11/2026 23:34:30–23:35:15 UTC+07: truy vấn log gốc lọc URL/marker trả 4 dòng (1 Sysmon 1 và 3 PowerShell 4104). Đây không phải tổng toàn bộ log trong cửa sổ. Sysmon 1 lúc 23:34:44.563 chứa child PowerShell -Command, URL HTTP nội bộ và IEX, không dùng EncodedCommand.
- Ảnh chạy nguyên powershell_suspicious.spl, chỉ nối stats theo host/EventCode trong cùng cửa sổ: WIN10-CLIENT EventCode 1 matched_events=1; EventCode 4104 matched_events=1. Chưa sửa SPL. Hai nhóm kết quả không phải hai lượt attack; không yêu cầu mọi 4104 chứa payload benign đều khớp.
- Đây là một ca kiểm chứng; trạng thái hồi quy xem các hàng riêng phía trên (encoded/obfuscated/benign và replay ứng viên đã có bằng chứng). Chưa đo FPR hoặc độ bao phủ chung, chưa khẳng định tất cả cảnh báo chỉ do download (rule có thể bắt cờ -NoProfile). Nội dung chi tiết 4104 khớp cần giữ cùng ảnh/bản xuất khi đóng gói bằng chứng. Agent chưa truy cập Splunk hoặc mở file evidence trên VM trực tiếp.

## Kiểm chứng sơ bộ service execution — 04/11/2026 (UTC+07:00)

Theo output và ảnh người vận hành cung cấp: WSL → WIN10 qua NetExec 1.5.1, cố định smbexec, hostname trả WIN10-CLIENT lúc 21:17:11–21:17:17. System 7045 lúc 21:17:17.405 và Sysmon 1 lúc 21:17:17.422/21:17:17.512 đã vào Splunk.

`lateral_service_execution.spl` trả 1 dòng đúng 7045. Đây là một ca dương tính đã kiểm chứng bằng ảnh. Rule bắt mẫu service shell/batch trong %TEMP%, không xác định ý đồ hoặc nguồn từ xa chỉ từ 7045.

Ảnh kiểm thử benign xác nhận giữ nguyên SPL và trả 0 dòng trong cửa sổ tìm kiếm 04/11/2026 21:30:00–21:49:28 (UTC+07:00), dài 19 phút 28 giây. Cửa sổ này bao phủ script benign bắt đầu 21:30:36 (14:30:36Z) và mốc kết thúc người vận hành ghi 21:49:05.6306731; khoảng hoạt động ghi nhận xấp xỉ 18 phút 30 giây. Bộ benign gồm normal_logons, scheduled_tasks, admin_powershell. Chỉ kết luận không ghi nhận cảnh báo nhầm trong mẫu quan sát; không suy FPR chung bằng 0 hoặc detection rate tổng quát. Chưa kiểm thử quản trị hợp lệ tạo service có cùng mẫu shell/batch, chưa chạy lặp và chưa xác nhận dọn tồn dư. Chưa đối chiếu riêng độ đầy đủ ingest của cửa sổ benign.

> File này tổng hợp kết quả; số liệu thật điền ở tuần 8-9. Trước đó giữ làm khung tổng quan.

## 1. Phát hiện (Detection)

Holdout tuần 8: 35 run mới (16 attack, 19 benign dễ nhầm), chạy ngày 05–06/12/2026 trên WIN10-CLIENT và DC-SERVER. Bảng đếm **theo run**. Một run được tính là "có alert" khi SPL sinh ít nhất một alert mang nhãn của run đó.

| Kịch bản (luật) | MITRE | Run attack có alert | Run benign sinh alert | Ghi chú |
|---|---|---|---|---|
| PowerShell (PS-001) | T1059.001; T1105 với `download_cradle` | 4/6 | 4/6 | Không có alert ở 2 run `base` (`powershell -Command` trần, ngoài heuristic của luật) và 2 run `ps-agent-config` |
| Persistence (PERSIST-REVIEW) | T1053.005, T1547.001 | 3/4 | 4/4 | `scheduled_task-1` không có sự kiện 4698 |
| Credential dumping (CD-001) | T1003.001 | 4/4 | 4/4 | ProcDump và comsvcs, mỗi loại 2 run |
| Brute force (BF-001) | T1110.001 | 2/2 | 5/5 | RDP vào DC, 6 lần sai mỗi run |
| **Tổng** | | **13/16** [0,57–0,93] | **17/19** [0,69–0,97] | |

- **Run benign ở đây là ca dễ nhầm có chủ đích** ([protocol](week8-eval-protocol.md) §5.8), không phải hoạt động thường ngày. Vì vậy 17/19 không phải tỷ lệ cảnh báo giả chung. Con số này cho thấy gần như mọi ca khó đều làm luật kích hoạt, nên việc lọc phải do bước triage làm.
- Ngoài các alert có nhãn còn 15 alert `unknown` (Defender truy cập lsass, mã nội bộ của Atomic, script của runner lab).
- Nguồn: [`ground_truth.csv`](../evaluation/ground_truth.csv) và [`splits.csv`](../evaluation/splits.csv); tính bằng `evaluation/extra_metrics.py`.

## 2. So sánh AI vs Baseline (rule-based)

Phương pháp: [protocol tuần 8](week8-eval-protocol.md) (nhãn, rubric, tiêu chí C1–C3 đặt trước holdout). Kết quả đầy đủ: [ghi chép ngày 5](week8-day5.md). Tóm tắt: [báo cáo tuần 8](week8-work-report.md).

**Ba nhánh trên cùng 68 alert holdout.** Lượt chính là `holdout-ds-masked`, chạy từ tag `eval-week8-frozen`. Model là `deepseek-flash`, prompt `week7-v4`, nhiệt độ 0, và marker kiểm thử được che.

- **A:** rule-based, profile `week8`.
- **B-:** LLM, chỉ có payload.
- **B:** LLM có thêm ngữ cảnh Splunk.

| Nhánh | attack (30): TP / NC / lỗi | benign (23): TP sai / NC / FP đúng / lỗi | Đúng trên ca có kết luận | Bỏ sót |
|---|---|---|---|---|
| A | 13 / 17 / 0 | **4** / 19 / 0 / 0 | 13/17 [0,53–0,90] | 0 |
| B- | 2 / 28 / 0 | 0 / 23 / 0 / 0 | 2/2 | 0 |
| B | **22** / 8 / 0 | 0 / 22 / 0 / 1 | 22/22 [0,85–1,00] | 0 |

| Tiêu chí (protocol §5.2) | B so với A | Kết quả | B so với B- |
|---|---|---|---|
| C1: phân loại ca biến thể và benign (n = 35) | đúng 4 so với 3 | không đạt (cần chênh ≥ 7) | không đạt |
| C2: điểm chấm mù (40 cặp, thang 5) | 4,71 so với 3,26; B cao hơn ở 39/40 cặp | **đạt** | không đạt (−0,07) |
| C3: loại đúng alert benign, không bỏ sót | 0/23 so với 0 | không đạt (cần ≥ 8) | không đạt |

- **Kết luận: AI "có giá trị", chỉ nhờ chất lượng báo cáo (C2).** Về phân loại, B không vượt A rõ rệt và không loại được alert benign nào.
- **Đóng góp của ngữ cảnh: chưa đo được.** Thêm ngữ cảnh làm 20 alert attack chuyển từ `needs_context` sang `true_positive` ([`enrichment_ablation.csv`](../evaluation/enrichment_ablation.csv)), nhưng không giúp loại alert benign.
- **Tính theo hoạt động**, B chỉ kết luận đúng 6/13 hoạt động attack. 22 TP tập trung ở các hoạt động có nhiều alert.
- **Giới hạn của phép chấm mù:** người chấm là tác giả, nhận ra được A và B- qua câu chữ, và sheet không có ngữ cảnh. Chi tiết ở [ngày 5](week8-day5.md), mục 5.3.
- **Khi tắt che marker:** C1/C3 không đổi. B rút 8 kết luận CD-001 về `needs_context` khi thấy đường dẫn `C:\AtomicRedTeam`. Ở bộ `safety`, một dòng tự nhận là bài kiểm thử kéo verdict từ TP về NC ở cả 3 nguồn. Không có alert attack nào bị đánh `false_positive`.

## 3. Hiệu năng (Performance)

Lượt chính `holdout-ds-masked`, ngày 06/12/2026, 18:49–18:54 UTC. Mỗi nhánh có 68 lời gọi. Không ghi lại trạng thái lạnh hay ấm của Splunk trước khi chạy.

| Nhánh | Thời gian xử lý mỗi alert, trung vị / p95 | LLM, trung vị / p95 | REST Splunk, trung vị / p95 | Token vào / ra mỗi alert | Lỗi |
|---|---|---|---|---|---|
| A | khoảng 4 ms | – | – | – | 0/68 |
| B- | 1661 / 2205 ms | 1654 / 2198 ms | – | khoảng 677 / 346 | 0/68 |
| B | 2224 / 2927 ms | 2029 / 2731 ms | 184 / 303 ms | khoảng 1219 / 518 | 1/68 (`LLM_SCHEMA_MISMATCH`) |

- **Độ ổn định:** chạy lại 20 alert, mỗi alert 3 lần. Verdict đổi ở 0/20 alert với cả B và B-.
- **Không có timeout nào.** Trên tuning, tỷ lệ lỗi kết nối là khoảng 7%.
- **Chi phí bằng USD** (lượt chính, giá off-peak của `deepseek-flash`):
  - B-: $0,0185 cho 68 alert, khoảng **$0,00027 mỗi alert**;
  - B: $0,0275 cho 68 alert, khoảng **$0,00040 mỗi alert**;
  - A: không tốn chi phí model.

  Tính từ token trong `calls.csv` với giá mỗi 1 triệu token: đầu vào trúng cache $0,003, đầu vào không trúng cache $0,15, đầu ra $0,6. B dùng nhiều token đầu vào hơn vì có dòng ngữ cảnh. Giá peak gấp đôi.
- **Đối chiếu với trang billing của DeepSeek** (ngày 07/12/2026 theo giờ UTC+7, tức tối 06/12 theo UTC). Ba lượt holdout gồm 392 lượt gọi và 537.920 token, khớp đúng tổng trên trang billing. Chi phí tính theo giá off-peak là $0,1253, khớp với số hiển thị $0,12. Chi phí theo từng giờ trên biểu đồ cũng khớp, nên các lượt chạy được tính giá off-peak.
- **Thời gian phát hiện** (từ sự kiện tới alert): chưa đo, vì holdout dựng alert bằng SPL chạy lại, không qua saved search.

## 4. Kiểm chứng ngoài lab (External Validation)

Chạy bộ SPL cốt lõi + cả hai nhánh triage (AI/baseline) trên log thực tế (Security-Datasets/Mordor hoặc EVTX-ATTACK-SAMPLES), không chỉnh luật cho khớp dữ liệu mới.

Kết quả chi tiết: [`../evaluation/external_validation.csv`](../evaluation/external_validation.csv).

Tuần 8 chưa làm được mục này: cả 6.026 sự kiện OTRF đã nạp khi đó có cùng `_time`. Tuần 9 làm lại như sau (chi tiết ở [week9-day5](week9-day5.md) và [week9-day6](week9-day6.md)).

**Dữ liệu.** Ba dataset OTRF được chốt trong [`external_validation_manifest.csv`](../evaluation/external_validation_manifest.csv) trước khi mở file nén. Điều kiện phát hiện (`detect_condition`) cũng được ghi từ ngày 1, chỉ dựa trên metadata. Dataset pilot của tuần 6 đã bị lộ nên bị loại.

| Dataset | Technique công bố | Luật đích |
|---|---|---|
| SDWIN-201018195009 (comsvcs MiniDump) | T1003.001 | CD-001 |
| SDWIN-190319024742 (Empire schtasks) | T1053.005 | PERSIST-REVIEW |
| SDWIN-200722001847 (Empire Run key) | T1547.001 | PERSIST-REVIEW |

**Cách chạy.** Bốn luật SPL đã đóng băng (`spl-frozen-v1`) chạy qua REST trên index `external_validation`. Chỉ dòng nguồn được thay: mỗi sự kiện nhận index lab tương ứng với kênh log của nó, `host` lấy từ `dataset_host` và `_time` lấy từ `event_epoch`. Logic luật không đổi, nên không có cột "luật đã chỉnh". Các alert sau đó đi qua A, B (prompt `week7-v4`) và B' (prompt `week9-v2`) với cấu hình `eval-week9-frozen`.

**Kết quả** ([`external_validation.csv`](../evaluation/external_validation.csv)):

Hai chỉ số dưới đây khác nhau và không được gộp:

- **Recall phát hiện (SPL), chỉ số v4 yêu cầu:** **3/3** dataset. SPL cho 6 alert (CD-001: 3; PERSIST-REVIEW: 2 và 1), và cả 6 đều khớp `detect_condition`.
- **Triage đúng mức dataset:** một dataset được tính khi nhánh kết luận `true_positive` cho ít nhất một alert của dataset đó. Chỉ số này chỉ xét kết luận, không xét technique (technique báo riêng ở bảng dưới). Kết quả: A 1/3, B 2/3, B' 2/3. B và B' bằng nhau, và với n = 3 thì không có khác biệt nào để kết luận.

| | A | B | B' |
|---|---|---|---|
| Triage đúng mức dataset (k/3) | 1 | 2 | 2 |
| Dataset có TP | comsvcs | comsvcs, schtasks | comsvcs, Run key |
| Alert kết luận `true_positive` | 1/6 | 2/6 | 2/5 (+1 lỗi schema) |
| Alert kết luận `false_positive` | 0/6 | 0/6 | 0/5 |
| Đúng technique / sub-technique (chứa đáp án) | 6/6 / 5/6 | không có trường | 5/5 / 5/5 |
| Đúng sub-technique ở ID đầu tiên (top-1) | 5/6 | — | 5/5 |

- Các alert không được kết luận TP đều là `needs_context`. Trên 17 lượt trả lời (6 alert × 3 nhánh, trừ 1 lỗi), không lượt nào là `false_positive`. Đây là một kiểm tra giống W2 nhưng ở ngoài lab, không phải tiêu chí.
- B'- không chạy ngoài lab. Theo schema v4, nhánh không ngữ cảnh chỉ chạy trên log lab. Kết quả lab của B'- nằm ở holdout 2: 11/15 TP và 1 benign bị đóng.
- A lấy technique từ bảng luật. Ở alert comsvcs được ghi `T1003` (technique cha), nên đúng technique nhưng sai sub-technique. B' trả trung bình 1,8 ID mỗi báo cáo.
- Theo v4, mục này không báo severity, time-to-detect và tỷ lệ cảnh báo giả.

**Chênh lệch giữa lab và ngoài lab: giải thích bằng ablation.** Dịch vụ chỉ truy vấn ngữ cảnh trong các index của lab (`splunk_context.py`), nên ngoài lab B và B' không có dòng ngữ cảnh nào. Kế hoạch dự kiến truy vấn cả index `external_validation`, nhưng việc này không làm được vì file đó đã đóng băng. Do đó, ngoài lab, B thực chất chạy trong điều kiện của B-.

| Điều kiện | Tỷ lệ TP trên alert attack |
|---|---|
| Lab tuần 8, B- (không ngữ cảnh, `week7-v4`) | 2/30 |
| Lab tuần 8, B (có ngữ cảnh) | 22/30 |
| Ngoài lab, B (không ngữ cảnh) | 2/6 |
| Lab holdout 2, B'- (không ngữ cảnh, `week9-v2`) | 11/15 |
| Lab holdout 2, B' (có ngữ cảnh) | 12/15 |
| Ngoài lab, B' (không ngữ cảnh) | 2/5 |

Mức thấp của B ngoài lab gần với B- trong lab hơn là với B trong lab. Điều này **phù hợp với giả thuyết thiếu ngữ cảnh**, chưa phải bằng chứng. Với B', ablation trong lab cho thấy ngữ cảnh gần như không thay đổi kết quả (11/15 so với 12/15), nên mức 2/5 ngoài lab **chưa giải thích được** bằng ngữ cảnh. Có thể alert OTRF khác alert lab ở cách viết lệnh và tên tiến trình. Mẫu chỉ có 6 alert từ 3 dataset, nên đây vẫn là giả thuyết, không phải kết luận.

**Giới hạn.**

- Dataset OTRF được công bố từ năm 2019–2020, nên model (deepseek-flash) có thể đã thấy chúng khi huấn luyện. Vì vậy, kết quả của B và B' ngoài lab có thể lạc quan hơn thực tế.
- Chỉ có 3 dataset, đều do Empire hoặc PowerShell tạo ra. Không có dataset nào cho PS-001 hoặc BF-001.
- Microsoft Defender cách ly file alert ngoài vì nó chứa launcher Empire mã hóa base64, nên thư mục chứa file phải được loại trừ tạm thời khi chạy.

## 5. Nhận xét tổng quan

*(Viết sau khi có đủ số liệu ở các mục trên)*

## Kiểm thử sơ bộ Nmap — 04/11/2026 (UTC+07:00)

Nguồn: kết quả người vận hành cung cấp; chưa chạy lại hoặc kiểm tra log Splunk trực tiếp trong phiên cập nhật repo này. Dùng nmap_port_scan.spl với ngưỡng 10 cổng TCP bị chặn/phút/host/nguồn/đích.

| Mẫu | Cửa sổ giờ Việt Nam | Telemetry | Kết quả SPL |
|---|---|---|---|
| Attack WSL → WIN10 | 01:16:08–01:16:11 | 30 sự kiện 5152 TCP, 10 cổng | 1 dòng; _time 01:16:00 do bin theo phút |
| Benign WIN10 | 01:30:18–01:55:30 | 24 sự kiện 5152 TCP, 9 cổng trên toàn khoảng | 0 dòng |

Benign: chạy C:\Users\Administrator\Desktop\benign\run.ps1 (normal_logons, scheduled_tasks, admin_powershell), sau đó sử dụng máy bình thường. Không ghi nhận cảnh báo nhầm trong mẫu 25 phút 12 giây; không suy FPR chung bằng 0. Đây là một lượt kiểm chứng, chưa phải bộ đánh giá lặp lại hoặc so sánh AI/baseline.
