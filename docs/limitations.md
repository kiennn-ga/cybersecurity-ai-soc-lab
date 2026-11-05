# Giới hạn và hướng phát triển

## Trạng thái bàn giao 05/11/2026

Pilot OTRF đã QC/query trên 6026 events, không đổi detection; nhãn cấp kịch bản và actor Event 10 thiếu nên chưa có DR/FPR. Source wrapper khác source routing lab, không phải formal validation. Container dừng khi kiểm tiếp nên legacy brute-force benign replay mới chưa chạy. Nguồn LANL dự trù thiếu field/status/IP cần cho FPR v2; chưa tải/nạp. Runner lateral mới chỉ offline; không gán bằng chứng manual cho runner. Xem evaluation/PILOT-OTRF.md và docs/week4-checklist.md. Các giới hạn cũ phía dưới giữ để đối chiếu lịch sử; PowerShell candidate đã được chọn riêng với hồi quy như evaluation.md, rule gốc không thay.

> Cập nhật liên tục trong suốt project, không chỉ viết ở cuối.

## Giới hạn hạ tầng

- Lab quy mô nhỏ (2 VM), không phản ánh môi trường doanh nghiệp.
- Máy 16 GB RAM: một số VM phải tắt luân phiên theo kịch bản, không chạy đồng thời toàn bộ hạ tầng.
- *(Bổ sung khi phát sinh)*

## Giới hạn phát hiện (detection)

- Draft v2 có credential mask classifier (bit read 0x10/dup-handle 0x40) và persistence activity review, đã self-test tổng hợp PASS và credential benign thật xác nhận 3 ưu tiên/8 review; nguồn lịch sử đã replay 22 dòng với các tín hiệu cũ nhìn thấy được giữ; enrichment persistence thật đã replay đủ bốn case. Access mask cho biết quyền, không chứng minh thao tác đọc/dump; unknown mask cần điều tra thủ công. Giữ Event 1 thiếu GrantedAccess bằng keepempty=true, số dòng có thể tăng do sửa mất dữ liệu. Cả task marker và cleanup đều echo nên chưa thể xác định ý đồ từ tên/lịch/task creation. Đổi sang review không là giảm FP đã được đo hoặc bảo đảm giữ mọi phát hiện độc hại.

- Đối chứng credential dumping 04/11/2026 21:30:00–21:49:30 UTC+07: 57 raw Sysmon 10 tới LSASS và 11 dòng sau dedup của rule hiện tại. Nhánh EventCode 10 bắt mọi nguồn truy cập LSASS, không tự chứng minh dump, đọc nội dung bộ nhớ hoặc ý đồ. Chưa xác minh toàn bộ nguồn thành benign/FP; không whitelist theo tên process/quyền để ép giảm số dòng. Raw events, dòng dedup và scheduled alerts là các đơn vị khác nhau.

- Download_cradle đã xác nhận một ca dương tính qua output/ảnh 04/11/2026, hồi quy/benign và replay bản ứng viên đã có bằng chứng. B1 đã xác nhận 4625/phân loại trên WIN10 (DC 4776 chưa thấy trong cửa sổ đã kiểm), B2 đã xác nhận 4740/SPL trên DC và mở khóa; cleanup RDP/account/audit đã được xác nhận theo output sau reboot. B1 có margin và cap một invocation nhưng không bảo đảm một request = một badPwdCount nếu NLA/backend hoặc lưu lượng đồng thời tạo nhiều lần xác thực.
- Runner RDP hiện hỗ trợ một DC, snapshot ≤120 giây và threshold 1..25; nhiều DC/threshold khác phải dừng thiết kế lại, không tự đổi policy. B2 có cap 50 invocation/session và dừng giữa mỗi bước; không bảo đảm đạt lockout nếu counter reset theo observation window. NetExec raw output bị ẩn nên timeout/exit code cần đối chiếu DC/events.
- Rule PowerShell hiện có thể bắt cả admin_powershell dùng -NoProfile. Không tự loại trừ để ép benign đạt; phải đo lại trong hồi quy. SPL phân loại wrong_password_code B1 và 4740 B2 đã có bằng chứng; không suy mọi nhánh mã lỗi đều được kiểm thử.

- `nmap/` (T1046): đã dùng Security 5152 trong windows_security, không cần monitor pfirewall.log. Luật chỉ bao phủ TCP bị WFP chặn; cửa sổ phút cố định có thể bỏ sót quét chậm hoặc qua ranh giới phút. Không bao phủ toàn bộ quét được cho phép và không nhận diện riêng Nmap. Audit 5152 có thể sinh nhiều log. Benign 25 phút 12 giây không có alert không chứng minh FPR chung bằng 0. Xem attacks/nmap/README.md và docs/evaluation.md.
- `lateral-movement/`: smbexec hostname đã thành công; SPL 7045 trả 1 dòng attack và 0 dòng trong mẫu benign 04/11/2026. Chỉ bắt service shell/batch có %TEMP%; không tự xác định nguồn từ xa hoặc ý đồ. Chưa kiểm thử quản trị hợp lệ cùng mẫu hoặc đo FPR tổng quát.
- RULE-005 có điểm mù với RDP+NLA: khi NLA bật (mặc định), CredSSP che giấu lý do từ chối thật (ví dụ thiếu quyền RDP) bằng cách trả cùng mã 0xC000006A (STATUS_WRONG_PASSWORD) như trường hợp sai mật khẩu thông thường — đây là thiết kế bảo mật có chủ đích của Microsoft, chống dò tài khoản qua phản hồi khác biệt. Hệ quả: RULE-005 không thể phân biệt “đúng mật khẩu nhưng bị từ chối quyền” với “sai mật khẩu” khi đăng nhập qua RDP. Mã 0xC000015B (mục tiêu thật của luật) chỉ quan sát được qua Logon_Type=2 (đăng nhập cục bộ), đã xác nhận bằng test thật [ngày].
- *(Bổ sung khi phát sinh — ví dụ biến thể SPL nào bị bỏ sót ở tuần 8)*

## Giới hạn dịch vụ AI

- *(Điền ở tuần 6-7: độ trễ, chi phí, lỗi thường gặp của LLM)*

## Giới hạn đánh giá (evaluation)

- `ground_truth.csv` do một người gắn nhãn (chính tác giả), có thể thiên vị.
- Luật baseline (`baseline_rules.yaml`) được khóa trước khi xem kết quả AI (tag `baseline-frozen`), nhưng người viết luật biết trước toàn bộ kịch bản tấn công — baseline có lợi thế "biết đề thi" so với một hệ thống triển khai thực tế.
- Cỡ mẫu nhỏ (giới hạn bởi thời gian 10 tuần).
- *(Điền thêm ở tuần 8-9 sau khi có số liệu thật)*

## Giới hạn kiểm chứng ngoài lab (external validation)

- Dữ liệu ngoài (Mordor/EVTX-ATTACK-SAMPLES) không có đủ ngữ cảnh để enrichment (không có Splunk REST thật đứng sau), nên nhánh AI có thể hoạt động kém hơn so với trên log lab — đây là so sánh công bằng, không phải lỗi của hệ thống.
- Format field giữa các bộ dữ liệu có thể khác nhẹ so với add-on đang dùng; cần kiểm tra field mapping trước khi tin số liệu.
- *(Điền kết quả thật ở tuần 8)*

## Hướng phát triển (nếu làm tiếp)

- *(Điền ở tuần 9-10)*
