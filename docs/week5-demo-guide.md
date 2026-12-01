# Hướng dẫn trình bày demo

Tài liệu trình bày công khai cho người xem repo hoặc demo dự án. Mã rule và mã nghiệm thu được giải nghĩa trong [README](../README.md#thuật-ngữ-và-mã-nội-bộ).

## Nội dung trình bày

1. Giới thiệu đường log Windows/Sysmon → Splunk → receiver; nhánh AI/baseline là phần tiếp theo.
2. Trình bày bốn core PS-001, PERSIST-REVIEW, CD-001 và BF-001. Bốn ca E2E qua saved search thử cho **5 dòng kết quả và 5 POST được chấp nhận**. PS-001 trả 2 dòng, ba ca còn lại mỗi ca trả 1. Xem [kết quả tuần 5](week5-acceptance-summary.md).
   Hai dòng PS-001 trong ca đã kiểm gồm một Sysmon Event 1 (tạo tiến trình) và một PowerShell Event 4104 (script block). Truy vấn trả từng sự kiện khớp. Số dòng của mỗi ca phụ thuộc vào dữ liệu và cách truy vấn xử lý sự kiện.
3. Giải thích APP-01 đã kiểm danh tính scheduler, khác với nghiệm thu detection. Năm fixture công khai chỉ giữ cấu trúc đã làm sạch.
4. Trình bày số liệu theo từng ca. Detection rate, FPR và hiệu quả AI vẫn chưa được đánh giá trên holdout.
5. Nêu các giới hạn của bản demo. SCH còn mở cho log đến muộn và phục hồi bucket bị bỏ lỡ. Lateral nằm ngoài bản đầu, còn chênh lệch B2 chờ đối chiếu.

Dùng bằng chứng đã lưu khi trình bày demo.

## Minh họa kiểm thử offline

Từ thư mục gốc repo trong PowerShell:

```powershell
python -m unittest tests.test_webhook_echo tests.test_splunk_app
```

Hai dòng log `storage_unavailable` (HTTP 503) xuất hiện khi test cố ý mô phỏng lỗi SQLite. Kết quả đạt khi unittest in `OK` ở cuối.

Đây là kiểm thử hợp đồng receiver và gói app, không phải chạy lại E2E native. Fixture dùng receiver và ledger tạm.

## Hướng dẫn chạy hiện có

- README có hướng dẫn khởi động lại lab với volume sẵn. Dựng toàn bộ E2E từ máy mới chưa được nghiệm thu.
- Các lệnh `make up`, `make attack`, `make eval` **chưa được triển khai/chưa hỗ trợ**. Chỉ sử dụng các lệnh thực tế được ghi trong README.
