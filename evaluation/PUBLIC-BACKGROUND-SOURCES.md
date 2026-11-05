# Nguồn background công khai cho giai đoạn sau

Đã tra cứu nguồn chính thức ngày 05/11/2026. Mục tuần 4 là tìm nguồn để dự trù; chưa tải, ingest, gán nhãn benign từng event hoặc đo FPR. Không thêm checksum giả vào manifest dữ liệu đã tải.

Nguồn dự trù: [LANL Comprehensive Multi-Source Cyber-Security Events](https://csr.lanl.gov/data/cyber1/), DOI `10.17021/1179829`, bản công bố 2015, approval LA-UR-15-23810. Trang chính thức công bố miễn copyright và related rights trong phạm vi pháp luật cho phép; lưu điều kiện và citation khi tải. Không suy giấy phép từ mirror.

Auth có dữ liệu Windows/AD ẩn danh: thời gian tương đối, user/domain và computer nguồn/đích, authentication type, logon type/orientation, success/failure. Có danh sách known red-team events riêng. Đây là background trộn hoạt động, không phải benign thuần; loại known red-team không chứng minh mọi dòng còn lại an toàn.

Nguồn thiếu IP, EventCode gốc và Status/SubStatus mà rule ngưỡng cần. Không tự tạo 0xc000006a từ mọi failure, đổi computer giả danh thành IP hoặc coi thời gian tương đối là Unix epoch. Chưa phù hợp đo trực tiếp FPR của bộ v2 nguyên trạng; có thể nghiên cứu hành vi xác thực với adapter/phạm vi riêng. Chưa chọn làm formal holdout v2.

Trước tuần 6–8 cần kiểm nguồn raw Windows/Sysmon có field tương thích và cơ sở nhãn tốt hơn nếu mục tiêu vẫn là FPR của SPL v2. Ghi rõ đơn vị events/dedup rows/alerts và mẫu số. Chỉ sau khi chọn file/slice mới tải có giới hạn, ghi revision/ngày tải/SHA256 và protocol tuning/holdout trước khi xem kết quả. Không tải toàn bộ auth khoảng 7.2 GB chỉ để hoàn thành tuần 4; không gửi email/form thông tin cá nhân từ agent.

Nguồn tham khảo phụ: [LANL User-Computer Authentication Associations in Time](https://csr.lanl.gov/data/auth/), DOI `10.11578/1160076`. Chỉ time/user/computer và successful authentications; thiếu failure/status/LSASS fields. Query trả 0 trên nguồn thiếu tín hiệu không chứng minh FPR=0. Trạng thái tải/nạp/đánh giá: **Chưa kiểm thử**.
