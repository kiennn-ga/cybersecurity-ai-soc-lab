# Atomic Red Team – danh sách test đã chọn

> Chỉ liệt kê **ID test**, không commit framework (`atomic-red-team/` đã nằm trong `.gitignore`).

| Test ID | Kỹ thuật | Dùng cho kịch bản | Trạng thái |
|---|---|---|---|
| T1003.001 | OS Credential Dumping: LSASS Memory | `attacks/credential-dumping/` | Bắt buộc (cốt lõi) |
| T1059.001 | Command and Scripting Interpreter: PowerShell | Tham khảo (đã tự viết `attacks/powershell/`, không bắt buộc chạy qua Atomic) | Tùy chọn |
| T1053.005 | Scheduled Task | Tham khảo (đã tự viết `attacks/persistence/`) | Tùy chọn |

Thêm test mới: tra cứu ID trên https://github.com/redcanaryco/atomics, kiểm tra điều kiện trước (`-GetPrereqs`) trước khi chạy, rồi thêm một dòng vào bảng trên.
