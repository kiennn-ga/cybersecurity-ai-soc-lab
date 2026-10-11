# Sysmon

Cấu hình Sysmon dùng cho máy Windows trong lab (Windows 10 và Windows Server).

## Nguồn và giấy phép

`sysmonconfig.xml` dựa trên **sysmon-config của SwiftOnSecurity** (bản 74, ngày 2021-07-08):
https://github.com/SwiftOnSecurity/sysmon-config

Giấy phép gốc: Creative Commons Attribution 4.0. Phần chú thích đầu file (ghi nguồn và giấy phép) được giữ nguyên theo yêu cầu ghi công.

## Thay đổi so với bản gốc

| Thay đổi | Lý do |
|---|---|
| Bật `ProcessAccess` (Event ID 10) cho `TargetImage` kết thúc bằng `\lsass.exe`, kèm chú thích `LAB MODIFICATION` | Bản gốc để trống mục này nên Event ID 10 không được ghi. Kịch bản credential dumping (T1003.001) cần sự kiện này để phát hiện truy cập vào lsass |

Mọi thay đổi khác phải được thêm vào bảng này, kèm commit riêng.

## Cài đặt và cập nhật (chạy bằng PowerShell quyền Administrator)

```powershell
# Cài mới
.\Sysmon64.exe -accepteula -i sysmonconfig.xml

# Cập nhật cấu hình khi Sysmon đã cài
.\Sysmon64.exe -c sysmonconfig.xml

# Xem cấu hình đang áp dụng
.\Sysmon64.exe -c
```

Bản Sysmon cần từ phiên bản 13 trở lên. Ghi lại **phiên bản Sysmon** đã dùng vào `lab/win10-endpoint.md` và `evaluation/runs/` để kết quả tái lập được.

## Kiểm tra sau khi cài

Trên máy Windows: Event Viewer → Applications and Services Logs → Microsoft → Windows → Sysmon → Operational.

Trên Splunk (sau khi forwarder gửi log):

```
index=win_sysmon | stats count by host, EventCode
```

Cần thấy tối thiểu Event ID 1 (ProcessCreate), 3 (NetworkConnect), 11 (FileCreate), 13 (Registry). Event ID 10 chỉ xuất hiện khi có tiến trình truy cập lsass (ví dụ khi chạy kịch bản credential dumping).

## Lưu ý

- Cấu hình này ghi nhiều sự kiện DNS (Event ID 22), có thể gây nhiều log; bỏ phần `DnsQuery` nếu thấy quá tải.
- `CheckRevocation` kiểm tra chứng chỉ bị thu hồi và cần kết nối mạng; trong lab cô lập không có Internet có thể gây chậm khi nạp driver.
- Lỗi cú pháp: Sysmon XML không dùng ký tự `&` trực tiếp (dùng `&amp;`), không hỗ trợ wildcard hay regex.
