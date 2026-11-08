# Brute Force RDP/SMB — T1110

## Quy trình hiện hành

[RDP-VALIDATION.md](RDP-VALIDATION.md) là hướng dẫn chính, gồm các lệnh theo máy, điều kiện trước, log gốc/detection và hoàn nguyên.

- **B1: Đã xác nhận 4625 và SPL phân loại target trên WIN10** — ngày 05/11/2026 01:12:09.229 UTC+07, type 3/NTLM, Status 0xc000006d/SubStatus 0xc000006a, nguồn 192.168.53.1; failure_class=wrong_password_code. badPwdCount 0 → 1, không khóa. Có thêm unknown_user cho account user, phù hợp probe user/FAKE trong mã NetExec đã kiểm tra; không tính thành invocation target thứ hai. DC 4776 chưa tìm thấy ở cửa sổ cục bộ đã tra, không khẳng định lỗi forwarder. Không chạy lại B1. Chi tiết ở docs/evaluation.md.
- **B2: Đã xác nhận một ca khóa và SPL 4740** — DC ghi 4740 cho test_lockout lúc 05/11/2026 01:46:05.978 UTC+07, account_lockout.spl trả 1 dòng, caller/IP=N/A. LockedOut=True/counter 20 trước Unlock; sau Unlock=False/counter 0. Ledger có 23 invocation entries, không đồng nhất với counter/event. Đã đối chiếu WIN10/DC cuối lượt, cleanup RDP/account/audit đã xác nhận; không chạy lại thử khóa. Chi tiết ở docs/evaluation.md.
- account-state.ps1 trên DC-SERVER đọc PSO hiệu lực hoặc default domain policy, Enabled/LockedOut/badPwdCount, không tự thay cấu hình. Từ chối tài khoản không chuyên dụng/privileged và lab nhiều DC.
- run.sh tái sử dụng _common.sh, target allowlist; dispatch rdp-b1 hoặc rdp-lockout qua variants/rdp.sh tới rdp_step.py. Snapshot chỉ dùng một lần, tuổi tối đa 120 giây. Không cần password thật: candidate sai ngẫu nhiên chỉ ở bộ nhớ/argv, output raw NetExec không được ghi log.
- Không dùng Administrator/kienthanh/tài khoản dịch vụ để khóa. Không giả định test_bruteforce hiện enabled, có quyền RDP hay threshold vẫn là 20.
- run.sh all và rdp cũ bị từ chối; không còn chạy wordlist RDP hàng loạt. Nhánh smb cũ giữ nguyên để bảo toàn kịch bản trước, không dùng cho bài B1/B2 mới. Không thêm mật khẩu thật vào wordlist.txt hoặc wordlist_lockout.txt.

## Telemetry

4625 trên máy đích, 4740 và các sự kiện xác thực liên quan trên DC tùy luồng/audit. Không mặc định RDP là LogonType=10; NLA có thể ghi type 3. CallerComputerName của 4740 có thể trống/N/A và không phải trường IP. badPwdCount không replicate giữa các DC.

- Log gốc: splunk-config/queries/rdp_auth_raw.spl.
- Phân loại từng thất bại, không chứng minh RDP/brute force: rdp_failures_review.spl.
- Lockout: account_lockout.spl, không tự xác định ý đồ tấn công.
- Giữ nguyên bruteforce.spl, bruteforce_credential_leak.spl và bruteforce_compromised.spl đã có. Chúng hiện hard-code test_bruteforce và có hạn chế về logon type; không dùng để kết luận tài khoản mới không có telemetry.

## Ghi chép lịch sử tuần 3 — không thay thế bằng chứng lần này

Repo từng ghi test Hydra RDP khiến account locked, nhưng không có 4740 do User Account Management lúc đó No Auditing. Không coi đây là kiểm thử 4740 đạt. Module Hydra RDP có kết quả client mơ hồ, cần log Windows xác minh.

Repo từng dùng PrincipalContext.ValidateCredentials; đây không phải phiên RDP, không chứng minh quyền đăng nhập RDP hoặc credential đã bị lộ. NLA có thể che mã lỗi nên phải xét log gốc và effective rights.

SMB trước đây dùng NetExec thành công; không thay đổi hoặc chạy lại trong công việc này.

## Mapping / dọn dẹp

B1/B2 mô phỏng password guessing T1110.001 qua RDP. Không gán T1021.001 như một lateral movement thành công khi chỉ có đăng nhập thất bại. 4740 là trạng thái khóa, không tự chứng minh kỹ thuật tấn công.

RDP-VALIDATION.md có Unlock-ADAccount, xác nhận LockedOut=False, disable tài khoản mới tạo riêng nếu không cần, gỡ rule TCP3389 tạm và hoàn nguyên audit đã đổi. Giữ log làm bằng chứng, không xóa event logs.
