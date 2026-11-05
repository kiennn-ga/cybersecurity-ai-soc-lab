# Bàn giao tuần 4 ngày 05 tháng 11 năm 2026

Đã đồng bộ trạng thái bộ rule v2, runner lateral và pilot OTRF; giữ riêng bằng chứng manual, runner offline, synthetic self-test và replay dữ liệu thật. Không sửa logic hoặc checksum của 9 role v2 theo pilot.

**Rà soát bổ sung:** đây là snapshot bàn giao cục bộ, không phải xác nhận tuần 4 đã đóng vô điều kiện. LATERAL-01 (runner live/cleanup), B2-01 (đối chiếu ledger) và EVAL-01 (nhãn chuẩn/splits theo tài liệu cấu trúc) còn mở. Xem [TODO](week4-open-items.md), [trạng thái tuần 3/4](cau-truc-repo-muc-tieu.md), [devlog](devlog.md). Ưu tiên runner live trước đóng gói nhánh service execution tuần 5; bản manual không thay runner.

## Phạm vi snapshot bàn giao

- Danh mục rules-v2.csv, rules-v2.sha256 và các query candidate/review/replay, tài liệu kiểm chứng/MITRE.
- Pilot OTRF: adapter, helper API giới hạn source, query format wrapper, manifest/reports sạch và runbook.
- Runner lateral cố định hostname, shared guard được tái sử dụng, offline tests; chạy thật mới Chưa kiểm thử.
- Nguồn background LANL dự trù, giới hạn compatibility/nhãn; chưa tải/nạp.

Working tree đã có nhiều thay đổi từ các lượt trước. Commit bàn giao chỉ chọn danh sách file đã review cho snapshot này, không tự gom toàn bộ repo; các script VM, ảnh bằng chứng và thay đổi ngoài danh sách có thể còn trong working tree. Xem `git show --stat` và `git status --short` để phân biệt. Không stage raw/normalized dataset, credential, log hoặc cache.

## Kết quả kiểm tra

.gitattributes giữ nguyên bytes của snapshot đã đóng băng để Git không đổi CRLF/LF làm lệch SHA256 khi checkout. Không sửa nội dung rule hoặc tạo checksum mới để che khác biệt; kiểm cả bytes trong index trước commit.

End-of-file fixer cũng không tự sửa riêng nmap_port_scan.spl đã đóng băng vì file có ending dòng cuối khác các dòng trước. Các hook secret/private-key/large-file/merge-conflict/whitespace vẫn chạy; checksum snapshot kiểm riêng, không bỏ toàn bộ pre-commit.

8 test pilot và 5 test lateral offline đạt; checksum 10 file snapshot khớp. Các bài test dùng fake backend/API, không chạy attack hoặc tự chứng minh SPL đúng. Kiểm bash syntax, v2 parity và diff theo báo cáo cuối phiên. Nguồn/API metadata và báo cáo ingest/QC trước đó nằm trong evaluation/pilot_reports.

Pilot cũ đã xác nhận 6026 events/3 host; QC thiếu code/time/host=0 và query 1 ưu tiên/2 review. Không coi các con số là hiệu quả độc lập hoặc FPR. Lúc agent kiểm trực tiếp thì container dừng; sau đó người vận hành gửi hai ảnh xác nhận raw benign 63 sự kiện đều 4624 và replay v1=0 dòng trong cùng cửa sổ. Đây là bằng chứng người vận hành, không phải agent tự chạy lại search. Không có 4625/4740 để kiểm nhánh dương tính.

## Việc người vận hành chạy tiếp

Legacy replay đã có ảnh nên không cần chạy lại hoặc tạo authentication mới. Snapshot/manifest đã commit cục bộ 892f553; evidence bổ sung lưu tại evaluation/pilot_reports/legacy-bruteforce-benign-replay.json. Phần đối chứng còn chờ của bàn giao tuần 4 đã khép trong phạm vi mẫu này. Runner lateral mới live vẫn Chưa kiểm thử; đánh giá độc lập và alert deployment vẫn thuộc giai đoạn sau.

Pilot chỉ cần xem lại bằng external_pilot_raw.spl/external_pilot_credential.spl nếu cần, không ingest lại. Trước formal validation tuần 6–8 phải có snapshot/manifest đã review/commit, nguồn holdout và protocol nhãn rõ ràng. Alert deployment và đóng gói Splunk App thuộc công việc tuần 5, chưa thực hiện trong bàn giao này.
