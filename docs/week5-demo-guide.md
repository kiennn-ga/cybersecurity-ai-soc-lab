# Hướng dẫn trình bày demo

Tài liệu trình bày công khai cho người xem repo hoặc demo dự án. Mã rule và mã nghiệm thu được giải nghĩa trong [README](../README.md#thuật-ngữ-và-mã-nội-bộ).

## Nội dung trình bày

1. Giới thiệu đường log Windows/Sysmon → Splunk → receiver; nhánh AI/baseline là phần tiếp theo.
2. Trình bày bốn core PS-001, PERSIST-REVIEW, CD-001, BF-001 và [kết quả tuần 5](week5-acceptance-summary.md): bốn ca E2E bằng saved search thử, tổng 5 dòng kết quả/5 POST. Ca PS-001 trả 2 dòng; ba ca còn lại mỗi ca trả 1 dòng. Vì vậy **4 ca → 2 + 1 + 1 + 1 = 5 dòng/5 POST**, không phải số liệu lệch nhau. Không gọi đó là detection rate hoặc FPR.
3. Giải thích APP-01 đã kiểm danh tính scheduler, khác với nghiệm thu detection. Năm fixture công khai chỉ giữ cấu trúc đã làm sạch.
4. Nêu ngắn các giới hạn trong README: SCH chưa hoàn tất, lateral ngoài bản đầu, B2 còn chênh lệch lịch sử, holdout/đánh giá AI chưa chạy.

Không cần chạy lại attack, lockout hoặc scheduler để trình bày những bằng chứng đã có. Không dùng log thô/reservation chứa metadata lab làm tài liệu công khai.

## Minh họa kiểm thử offline

Từ thư mục gốc repo trong PowerShell:

```powershell
python -m unittest tests.test_webhook_echo tests.test_splunk_app
```

Đây là kiểm thử hợp đồng receiver và gói app, không phải chạy lại E2E native. Fixture dùng receiver/ledger tạm và không gửi payload tới receiver lab đang chạy. Hai log `storage_unavailable`/HTTP 503 trong bộ test lỗi lưu trữ là kết quả được mô phỏng có chủ đích; xem kết luận `OK`/`FAILED` của unittest.

Không cần chạy lại các test đã đạt chỉ để trình bày kết quả có sẵn. Nếu người dùng mới tự chạy và gặp lỗi, giữ output để điều tra.

## Phạm vi có thể trình bày

- Bằng chứng E2E theo ca và danh tính scheduler đã kiểm riêng; không suy DR/FPR hoặc hiệu quả AI tổng quát.
- Lateral không thuộc bản đầu; SCH late visibility/recovery còn là hạn chế đã biết.
- README có hướng dẫn khởi động lại lab với volume sẵn. Dựng toàn bộ E2E từ máy mới chưa được nghiệm thu.
- Các lệnh `make up`, `make attack`, `make eval` **chưa được triển khai/chưa hỗ trợ**. Chỉ sử dụng các lệnh thực tế được ghi trong README.
