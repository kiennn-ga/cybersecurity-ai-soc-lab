# Việc tồn đọng tại mốc tuần 4

Cập nhật 05/11/2026. Snapshot cục bộ đã có, nhưng chưa đánh dấu tuần 4 hoàn tất vô điều kiện. Không tự chạy lại B1/B2, tạo nhãn hồi tố hoặc coi kết quả offline là kiểm tích hợp.

## LATERAL-01 xác minh runner mới và cleanup

**Trạng thái:** Mở, live Chưa kiểm thử. **Ưu tiên:** trước thay đổi/đóng gói nhánh service execution tuần 5. **Thực hiện:** người vận hành trên WSL/WIN10, agent hỗ trợ review bằng chứng.

1. Giữ rule snapshot tuần 4 và ghi phiên bản/hash backend; kiểm trạng thái hiện tại của WIN10, SMB, quyền tài khoản được phép, firewall giới hạn nguồn. Không mặc định credential/quyền admin cũ vẫn hợp lệ hoặc tự mở rộng quyền.
2. Dùng đúng attacks/lateral-movement/run.sh: offline check, sau đó một execution hostname theo runbook với session mới dành cho bài kiểm. Nhập mật khẩu ẩn, không gửi mật khẩu/output raw có secret vào báo cáo. Bài manual cũ không thay bước này.
3. Lưu START/END, outcome, hostname và tên service/batch/output nếu có. Đối chiếu WIN10 System 7045/Sysmon 1 trong đúng cửa sổ, ghi query/version. Không đổi backend hoặc tự retry khi timeout/lỗi chưa điều tra.
4. Kiểm tồn dư đúng các artifact của phiên trên WIN10; xác nhận service/file đã dọn hoặc ghi rõ từng tồn dư và xử lý có phạm vi. Hoàn nguyên rule firewall tạm nếu đã tạo. Không xóa wildcard, sửa service khác hoặc đóng phiên quản trị đang dùng.

**Đóng khi:** có bằng chứng từ đúng runner cho hostname và telemetry, cùng kiểm cleanup sau chạy và hoàn nguyên cấu hình tạm. Nếu lỗi, giữ mở và ghi lỗi; không chuyển bằng chứng manual sang runner. Không thay rule để ép bài kiểm đạt rồi gán kết quả cho snapshot cũ.

## B2-01 đối chiếu 23 invocation với 20 failure và counter

**Trạng thái:** Mở, nguyên nhân chênh lệch chưa xác định. Lockout/4740 và mở khóa đã có bằng chứng; không cần gây lockout lại để điều tra ledger.

- Nguồn cục bộ: attacks/logs/rdp-steps/rdp-lockout-B2-validation.jsonl, kết quả invocation và DC snapshot còn giữ; raw data không đưa vào Git.
- Lập bảng mỗi invocation: attempt, StateId, START/END UTC, observed_bad_before, outcome/exit code/status. Kiểm entry trùng, chưa hoàn tất, timeout hoặc thiếu result; đây là giả thuyết kiểm tra, chưa phải nguyên nhân đã kết luận.
- Từ WIN10/DC, xuất đúng cửa sổ và tài khoản test_lockout: 4625, 4740, và 4776/4771 nếu có. Ghi host/channel/EventRecordID/time và status, khử bản ghi duplicate có căn cứ; không gộp sự kiện khác host như cùng một event.
- Đối chiếu snapshot theo thời gian, tính tới observation window, giờ/ingest và việc một invocation không đảm bảo tăng counter. Không gán quan hệ 1:1 chỉ vì timestamp gần nhau; giữ 4740 riêng khỏi failure count.

**Đóng khi:** có bảng đối chiếu sạch giải thích phần chênh với bằng chứng; hoặc xác nhận bằng chứng lịch sử không đủ và ghi cụ thể entry/field thiếu cùng giới hạn không thể quy kết. Giữ nguyên các số 23/20/20 cho đến khi có căn cứ sửa; không sửa ledger cho khớp, không khẳng định retry/reset là nguyên nhân khi chưa chứng minh.

## EVAL-01 chốt nhãn chuẩn và tách dữ liệu

**Trạng thái:** Mở. Tài liệu cấu trúc mục tiêu xếp ground_truth.csv/splits.csv ở tuần 4; chưa tìm thấy hai file trong repo khi rà soát. Pilot đã xem không phải holdout unreviewed.

Trước đánh giá chính thức: quyết định sample ID, đơn vị nhãn, nguồn nhãn, tập tuning/holdout và protocol; ghi các mẫu lab/pilot đã tiếp xúc. Chỉ commit dữ liệu nhãn có căn cứ, trước kết quả formal theo protocol mới. Không tạo file rỗng để đánh dấu xong hoặc ghi đã commit trước các kết quả replay đã có. Nếu dời lịch, ghi rõ điều chỉnh trong devlog/tài liệu tiến độ.

## GIT-01 giữ mốc local và phần chưa chốt tách biệt

**Trạng thái:** Mốc local có 892f553/cb354c9; push chưa thực hiện trong phiên bàn giao. Đã ghi devlog theo phương án người vận hành cho phép. Không fetch/push từ phiên rà soát này; refs remote có sẵn không chứng minh trạng thái server hiện tại.

Working tree có thay đổi script VM, tài liệu và ảnh chưa nằm trong hai commit. Không gom git add toàn repo hoặc coi chúng thuộc baseline. Review riêng trước commit/push; khi push thực tế, ghi branch/remote và commit được xác minh. Không tự tạo tag baseline-frozen cho protocol AI tương lai chỉ từ snapshot SPL tuần 4.
