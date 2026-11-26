# Fixture payload tuần 5

Năm mẫu JSON giữ cấu trúc webhook và các loại event đã được receiver chấp nhận trong bốn ca E2E. PS-001 có hai mẫu cho Sysmon 1 và PowerShell 4104.

Mỗi payload có `run_id` dạng `fixture-week5-<rule>`. Hai payload PS-001 dùng chung run ID. Đây là mã thay thế để nhóm fixture theo ca.

Test API tuần 6 dùng `ps-001-4104.json`. Trong `result`, `rule_id` và `event_key` định danh cảnh báo. `EventCode` có giá trị `"4104"`, còn `CommandLine` chứa nội dung script block đã làm sạch. Các test sửa dữ liệu sau khi đọc fixture vào bộ nhớ.

Host, user, SID, tên search, thời điểm, event key, IP, domain, tên task, đường dẫn tiến trình và nội dung lệnh đã được thay bằng giá trị dùng riêng cho fixture. Task XML và nội dung registry được thay bằng `N/A` ở mẫu persistence. Fixture lược bỏ log thô, URL kết quả và endpoint, định danh bản ghi và tiến trình, trường `soc_*`, `key_material` và metadata dispatch `info_*`.

BF-001 giữ số lần thất bại và độ lệch thời gian trong bucket. Các mẫu kiểm hợp đồng payload của receiver. Event key trong fixture là khóa thử riêng, không dùng để kiểm tái tạo khóa từ log gốc.

Chạy `python -m unittest tests.test_webhook_echo` từ thư mục gốc repo. Test gửi các payload vào receiver cục bộ với ledger tạm và đối chiếu phản hồi.
