# Splunk Universal Forwarder

Cấu hình gửi log từ hai VM Windows (WIN10-CLIENT, DC-SERVER) tới Splunk. Cả hai máy dùng chung các file dưới đây.

| File | Nội dung |
|---|---|
| `inputs.conf` | Security, System, PowerShell Operational, Sysmon Operational |
| `outputs.conf` | Địa chỉ Splunk nhận log (cổng 9997) |

## Cài đặt (mỗi VM)

1. Chép `inputs.conf` và `outputs.conf` vào `C:\Program Files\SplunkUniversalForwarder\etc\system\local\`.
2. Sửa IP trong `outputs.conf` cho khớp IP máy host trên mạng lab (mặc định `192.168.53.1`).
3. Lưu file ở dạng **UTF-8 không BOM** (Notepad++: Encoding → UTF-8).
4. Khởi động lại dịch vụ:

   ```powershell
   Restart-Service SplunkForwarder
   ```

5. **Chỉ khi thiếu log Security hoặc có lỗi "access denied" trong `splunkd.log`:** kiểm tra tài khoản chạy dịch vụ, rồi cấp quyền đọc event log nếu dịch vụ không chạy bằng LocalSystem.

   ```powershell
   Get-CimInstance Win32_Service -Filter "Name='SplunkForwarder'" | Select-Object StartName
   net localgroup "Event Log Readers" "NT SERVICE\SplunkForwarder" /add
   ```

   Trên Domain Controller, nhóm này nằm ở mức domain; nếu lệnh trên báo lỗi, ghi lại thông báo lỗi và xử lý riêng cho DC.

## Điều kiện trên Splunk

- Đã bật **Receiving** trên cổng 9997 (Settings → Forwarding and receiving → Configure receiving).
- Đã tạo 4 index: `windows_security`, `windows_system`, `windows_powershell`, `windows_sysmon`.
- Đã cài Splunk Add-on for Microsoft Windows và Splunk Add-on for Sysmon.
- Windows Firewall trên máy host cho phép vào cổng 9997.

## Kiểm tra

```
index=windows_* | stats count by index, host, sourcetype
```

Cần thấy đủ 4 index và hai host `WIN10-CLIENT`, `DC-SERVER`, mỗi tên đúng một máy. Nếu các field (`EventCode`, `CommandLine`, `Image`) không được trích xuất, kiểm tra `sourcetype` và đối chiếu tài liệu của add-on.

## Chẩn đoán khi không có log

- Trên VM: `...\SplunkUniversalForwarder\var\log\splunk\splunkd.log`, tìm `TcpOutputProc` (kết nối) hoặc `WinEventLog` (đọc kênh).
- Trên VM: `Test-NetConnection <IP host> -Port 9997`.
- Trên Splunk: `index=_internal source=*metrics.log group=tcpin_connections`.
