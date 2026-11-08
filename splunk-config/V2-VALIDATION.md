# Kiểm chứng bản dự thảo SPL v2

Danh mục được chốt cục bộ cho vòng lab-review nằm trong [rules-v2.csv](rules-v2.csv), checksum ở [rules-v2.sha256](rules-v2.sha256). Đây không là bản release/alert đã cài hoặc commit. Các file rule gốc, candidate cũ và bằng chứng giữ nguyên. PowerShell/brute force đã replay lab; hai phần mới self-test PASS. Credential benign có 11 dòng (3 ưu tiên/8 review), lịch sử 22 dòng với các mask/command cũ nhìn thấy được giữ; persistence enrichment thật đủ bốn fixture. Không coi mọi dòng lịch sử là attack hoặc mọi biến thể đều đã kiểm chứng. Pilot/đánh giá độc lập Chưa kiểm thử.

## Credential dumping

- `queries/credential_dumping_candidate.spl` giữ toàn bộ quan sát LSASS và các command pattern của rule gốc, thêm `candidate_alert`, `signal`, `priority`, `verdict`.
- `queries/credential_dumping_alert_candidate.spl` chứa nguyên query trên rồi lọc candidate_alert=1. Đây chỉ là nhóm ưu tiên điều tra, chưa phải kết luận có dump/thất thoát thông tin xác thực.
- Event 10 có quyền PROCESS_VM_READ (bit 0x10) hoặc PROCESS_DUP_HANDLE (0x40) được ưu tiên, dùng bitmask thay danh sách quyền hard-code. Năm mask trong bằng chứng tuần 3 vẫn có bit phù hợp. Process tên svchost/WMI/VMware không được whitelist; 0x1410 của các công cụ này vẫn được ưu tiên.
- Event 10 không có các bit đó ở mức observation. Mask thiếu, sai định dạng hoặc không có tiền tố hex 0x ở nhóm unknown cần review, không bị coi là benign. candidate_alert=0 không là kết luận an toàn. Raw query vẫn giữ dữ liệu để kiểm kỹ thuật khác/gián tiếp chưa được nhánh này bao phủ.
- Giữ Event 1 khớp pattern dù GrantedAccess null: `dedup ... keepempty=true`. Khóa có thêm host/user để tránh gộp tín hiệu giữa các máy/người dùng. Các Event 1 thiếu khóa được giữ từng dòng; số dòng so với rule cũ có thể tăng do sửa mất dữ liệu. Đầu ra Event 10 vẫn là bản tóm tắt theo image/user/host/access, không phải mọi process instance.

Nguồn: [Microsoft process rights](https://learn.microsoft.com/en-us/windows/win32/procthread/process-security-and-access-rights), [Splunk bitwise functions](https://help.splunk.com/en/splunk-enterprise/spl-search-reference/9.3/evaluation-functions/bitwise-functions), [dedup và keepempty](https://help.splunk.com/en/splunk-enterprise/spl-search-reference/9.3/search-commands/dedup).

## Persistence

`queries/persistence_activity_review.spl` giữ nguyên lựa chọn của persistence_candidate.spl và ngoại lệ Edge đã replay; thêm activity_type/priority/verdict cùng TaskName/TaskContent/TargetObject/Details để review. Khi thiếu TaskName hiển thị N/A thay vì tự điền tên marker lab.

Hai script scheduled task hiện tại đều tạo task chạy cmd.exe `/c echo ...`. Khác tên marker, lịch chạy hoặc tên task không tự xác định ý đồ. Bản v2 giữ cả hai ở `priority=review`, `verdict=needs_context`; không loại LabBenignCleanup theo tên và không gọi việc đổi nhãn là giảm FP 1 → 0. Bằng chứng tuần 3 xác nhận kỹ thuật tạo task được quan sát, không chứng minh payload marker là độc hại. T1053.005 ở danh mục này là mapping hành vi quan sát được, chưa là kết luận persistence độc hại. Chưa tự động tạo alert từ query review này.

## Thứ tự chạy

1. **Đã xác nhận trên Splunk:** `queries/rules_v2_selftest.spl` trả hai dòng sau theo ảnh người vận hành ngày 05/11/2026. Chỉ sinh dữ liệu tổng hợp trong search, không tạo task/đọc LSASS/ghi index hoặc truy cập VM; chưa cần chạy lại khi pipeline không đổi:

   | test_case | result thực tế | retained_rows | priority_signals | review_signals |
   |---|---|---:|---:|---:|
   | credential_candidate | PASS | 15 | 10 | 5 |
   | persistence_review | PASS | 5 | 0 | 5 |

   Credential fixture gồm năm mask cũ, query-only/limited masks, duplicate-handle, mask null/sai, command dump với GrantedAccess null, PowerShell Get-Date hợp lệ, đích không phải LSASS và cùng nguồn trên hai host. Persistence fixture giữ hai task giống echo, registry/command observations và loại đúng mẫu Edge. PASS xác minh các assertion trên fixture tổng hợp, không phải replay dữ liệu Windows. Số 0 ở priority_signals của persistence chỉ phản ánh vai trò review, không là chứng minh FP bằng 0 hoặc phát hiện attack.

2. **Đã xác nhận:** `queries/credential_dumping_candidate_benign_replay.spl`, cửa sổ 04/11/2026 21:30:00–21:49:30 UTC+07, trả lsass_access_observation=8 retained/0 ưu tiên/8 review và lsass_memory_or_handle_access=3 retained/3 ưu tiên/0 review. Nhóm ưu tiên 0x1410 gồm vmtoolsd/taskmgr/WmiPrvSE, không whitelist để ép hết ưu tiên. Đây là 11 dòng sau dedup được phân nhóm, không xóa 8 raw events hoặc chứng minh FPR/ý đồ. Muốn xem từng dòng dùng credential_dumping_candidate.spl với cùng host/cửa sổ; chưa cần chạy lại khi pipeline không đổi.
3. **Đã có bằng chứng:** `queries/credential_dumping_candidate_history_replay.spl` trong 17/10 00:00–19/10 00:00 UTC trả 22 dòng. Ảnh thấy rdrleakdiag/powershell/rundll32 với năm mask cũ đều candidate_alert=1, cùng Event 1 dump-command/wrapper được giữ khi GrantedAccess trống; xem evaluation.md. Ảnh chỉ hiện một phần nên không tự điền phân bố của toàn bộ 22 dòng hoặc xác nhận mọi biến thể. Khoảng rộng/source-name filter không tự gán mọi dòng thành attack; không ép bằng 11 dòng ảnh cũ dùng SPL khác. Không coi giờ hiển thị 04:14 là UTC chỉ vì README cũ ghi vậy. Chưa cần chạy lại query khi pipeline không đổi.
4. **Đã xác nhận:** `queries/persistence_activity_lab_replay.spl` đủ bốn INPUT_PRESENT: registry marker input/review=1/1, task marker=1/1, Edge=2/0, task benign=1/1. Ba review rows có đúng activity_type và review/needs_context. Đây là giữ telemetry và phân loại hoạt động, không tự phân biệt ý đồ marker/benign hoặc chứng minh FP bằng 0. Chưa cần chạy lại khi pipeline không đổi.
5. Output đã ghi trong evaluation.md và trạng thái trong rules-v2.csv. Checksum ghi nhận bản chọn cục bộ, chưa tự commit/deploy. Đã bổ sung runner lateral offline và hoàn thành pilot format/mapping OTRF cùng manifest; xem evaluation/PILOT-OTRF.md. Bước còn lại xem checklist bàn giao, gồm legacy benign replay chưa chạy và review/commit. Các mục chưa có bằng chứng vẫn Chưa kiểm thử; không dùng fixture đã tinh chỉnh như holdout.

## Checksum bản chốt cục bộ

rules-v2.sha256 ghi SHA256 của bytes hiện tại của các file SPL được chọn và rules-v2.csv. **WSL, tại repo:** `sha256sum -c splunk-config/rules-v2.sha256`. Checksum chỉ xác định phiên bản, không kiểm chứng SPL/độ chính xác. Nếu sửa rule, đổi line ending hoặc danh mục, cập nhật hash sau kiểm tra/replay liên quan; giữ dấu vết thay đổi. Chưa tạo git commit hoặc claim bộ này đã được triển khai trên Splunk.

## Kiểm tra cục bộ

**WSL, tại repo:** `python3 -B -m unittest discover -s tests -p 'test_v2_rules.py' -v`.

Năm kiểm tra offline xác minh mask/regex, parity pipeline với self-test/replay, bảo toàn selection persistence và tính nhất quán danh mục. Chúng không biên dịch hoặc thực thi SPL. Cần kết quả trên Splunk trước khi xác nhận những thay đổi mới.
