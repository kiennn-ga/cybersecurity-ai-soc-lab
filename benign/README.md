# Hoạt động bình thường (baseline)

> Đây **không phải** mô phỏng tấn công. Mục đích là sinh log của hoạt động hợp lệ, để đo **cảnh báo giả (false positive)** khi tinh chỉnh SPL ở tuần 4. Script vẫn chỉ chạy trên VM lab (dot-source `_common.ps1`), vì mọi thứ trong lab vẫn nên giữ trong phạm vi đã kiểm soát — nhưng không cần cảnh báo "lab-only" nghiêm ngặt như các thư mục tấn công, vì không có hành vi nguy hại nào được mô phỏng.

## File

| File | Mô phỏng |
|---|---|
| `normal_logons.ps1` | Đăng nhập hợp lệ, đúng giờ hành chính |
| `admin_powershell.ps1` | Lệnh PowerShell quản trị hợp lệ (cài đặt, cấu hình) — cố ý trông giống một phần kịch bản tấn công để kiểm tra luật có phân biệt được không |
| `scheduled_tasks.ps1` | Tạo scheduled task hợp lệ (ví dụ dọn dẹp, sao lưu) |

## Cách chạy

```powershell
. "$PSScriptRoot\..\attacks\_common.ps1"
. "$PSScriptRoot\normal_logons.ps1"
. "$PSScriptRoot\admin_powershell.ps1"
. "$PSScriptRoot\scheduled_tasks.ps1"
```

## Cách dùng kết quả

Chạy SPL của từng kịch bản tấn công (tuần 3) lên log sinh ra ở đây. Nếu SPL "bắt nhầm" hoạt động bình thường này → cần tinh chỉnh ngưỡng hoặc thêm điều kiện loại trừ. Ghi số liệu vào `evaluation/` khi đến tuần 8.
