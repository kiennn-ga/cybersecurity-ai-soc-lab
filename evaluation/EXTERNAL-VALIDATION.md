# Manifest dữ liệu ngoài lab

external_validation_manifest.csv đã có một pilot OTRF SDWIN-190518202151/T1003.001, revision và hash archive thực tế, license MIT và exposure=pilot_reviewed. Đã nạp 6026 events vào external_validation; QC/mapping và pipeline credential đã chạy, trả 1 dòng ưu tiên/2 review. Không là DR/FPR hoặc đánh giá độc lập. Xem [PILOT-OTRF.md](PILOT-OTRF.md) cho ngày tải, mapping, kết quả và giới hạn. external_validation.csv cũ là khung khác, không bị ghi đè.

Theo kế hoạch tuần 4, pilot một kỹ thuật T1003 hoặc T1110 để kiểm tra nguồn, format và mapping field; không dùng pilot để sửa rule rồi gọi nó là holdout độc lập.

Trước khi thêm một sample, xác minh nguồn chính thức, version/commit và tên sample, giấy phép cùng quyền sử dụng, nguồn nhãn và format. Tính SHA256 từ bytes file thực tế sau tải; không điền checksum suy đoán hoặc từ một file khác. Mỗi sample một dòng; technique_ids dùng dấu chấm phẩy nếu nhiều giá trị, các cột chứa dấu phẩy phải được quote theo CSV.

- intended_use: pilot hoặc formal_holdout. Chưa có tập formal_holdout ở repo.
- exposure_status: unreviewed, pilot_reviewed hoặc exposed_by_rule_change. Chỉ đánh unreviewed khi sample chưa được dùng để xem/tinh chỉnh. Nếu đổi logic detection từ pilot, ghi exposed_by_rule_change; ghi riêng thay đổi adapter/mapping để tránh đánh tráo thành sửa logic.
- rule_snapshot: phiên bản/hash đã chốt, hiện có splunk-config/rules-v2.csv và rules-v2.sha256 của vòng lab-review. Hash rule không thay cho hash dataset.
- validation_status: Chưa kiểm thử cho sample chưa có kết quả; chỉ cập nhật số liệu/trạng thái sau bằng chứng thật.

Pilot đã xác minh index external_validation live tại lượt ingest; index đã có sẵn, không sửa cấu hình index lab. Không đưa nhãn vào điều kiện detection. Giữ log gốc/dữ liệu ngoài Git theo .gitignore, chỉ theo dõi manifest, nguồn, checksum và thống kê sạch phù hợp giấy phép. Bỏ spath thừa trong wrapper JSON và map field nguồn được ghi riêng; logic detection không đổi, snapshot vẫn khớp. Kiểm tra tiếp ngày 05/11/2026 thấy container đang dừng, không coi báo cáo cũ là phép kiểm tra live mới.

Đã dự trù nguồn background công khai trong [PUBLIC-BACKGROUND-SOURCES.md](PUBLIC-BACKGROUND-SOURCES.md), chưa tải/nạp và chưa đủ cơ sở đo FPR v2. Review và commit manifest/rule snapshot trước đánh giá chính thức tuần 6–8. Formal holdout: **Chưa kiểm thử**. Chưa có commit được tạo; xem docs/week4-checklist.md.
