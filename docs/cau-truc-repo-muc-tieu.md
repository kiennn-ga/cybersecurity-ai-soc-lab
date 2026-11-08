# Theo dõi cấu trúc repo và trạng thái tuần 3 4

Cập nhật 05/11/2026. Tài liệu tham chiếu đầy đủ nằm tại D:\project1\cau-truc-repo-muc-tieu.md (ngoài Git repo). Bản này lưu checkpoint trong repo, không thay các tuần tương lai bằng trạng thái đã làm. Phân biệt file local, commit local, kiểm thử và GitHub; không dùng một dấu hoàn tất cho tất cả.

| Hạng mục | Trạng thái cục bộ | Kiểm thử và việc còn lại |
|---|---|---|
| Tuần 3 SPL gốc cho PowerShell/persistence/credential/brute force | Có trong Git local | Có các bằng chứng mô tả trong evaluation; không suy mọi nhánh/biến thể đã đạt |
| Tuần 3 README query và MITRE | Có, bản cập nhật trong 892f553 | Không đồng nghĩa saved alert đã cài |
| Tuần 4 benign và replay v2 | Đã có bằng chứng | Kết quả theo từng mẫu; không là DR/FPR chung |
| Tuần 4 legacy brute-force benign replay | Bổ sung trong cb354c9 | 63 success, không failure/lockout, v1=0 dòng; không kiểm nhánh dương tính |
| Tuần 4 rules-v2.csv và rules-v2.sha256 | Snapshot trong 892f553 | 9 role, 10 hash; chưa deploy app/alert |
| Tuần 4 pilot, manifest và reports | Trong 892f553 | OTRF 6026 events, QC/query xác nhận; formal holdout Chưa kiểm thử |
| Tuần 4 quyết định lateral | Giữ, runner trong 892f553 | 5 test offline; live/cleanup Chưa kiểm thử, LATERAL-01 mở |
| Tuần 4 nhãn chuẩn và splits | Chưa có ground_truth.csv/splits.csv đã chốt | EVAL-01 mở; không làm hồi tố hoặc dùng pilot đã xem như holdout |
| Tuần 4 báo cáo/devlog/checklist | Được cập nhật ở working tree/commit bổ sung | Kiểm git log cho commit hiện tại, không gán các file chưa commit vào mốc trước |
| Tuần 4 ledger B2 | Lockout có bằng chứng | B2-01 mở, 23 invocation khác 20 failure/counter |
| GitHub/push | Phiên bàn giao chưa push | Không xác minh trạng thái remote server bằng refs cached |
| Tuần 5 app/alert/webhook | Chưa nghiệm thu | Không suy từ query thủ công; ưu tiên LATERAL-01 trước đóng gói nhánh service |

**Tuần 3:** đã có rule và bằng chứng cho các ca đã ghi, không xác nhận toàn bộ biến thể. **Tuần 4:** có snapshot bàn giao cục bộ, còn việc tồn đọng; chưa đóng vô điều kiện. Xem [TODO](week4-open-items.md), [devlog](devlog.md) và [checklist](week4-checklist.md).
