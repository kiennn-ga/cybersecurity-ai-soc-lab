# Attack Scenarios – LAB ONLY

> ⚠️ **CẢNH BÁO:** Toàn bộ script trong thư mục này chỉ dùng cho **lab cô lập** của chính bạn.
> - Script bash (`_common.sh`) từ chối chạy nếu `TARGET_IP` không nằm trong danh sách đích lab (`LAB_ALLOWED_TARGETS`).
> - Script PowerShell (`_common.ps1`) từ chối chạy nếu máy hiện tại không phải VM lab (`WIN10-CLIENT`, `DC-SERVER`).
> - **KHÔNG** chạy với mục tiêu thật hoặc trên máy không thuộc lab. Xem [SECURITY.md](../SECURITY.md).

## Cấu trúc

| Thư mục | Mô tả | MITRE |
|---|---|---|
| `powershell/` | PowerShell đáng ngờ | T1059.001 |
| `persistence/` | Scheduled Task, Registry Run Key | T1053, T1547 |
| `credential-dumping/` | Truy cập bộ nhớ LSASS | T1003.001 |
| `bruteforce-rdp-smb/` | Brute force RDP/SMB | T1110 |
| `nmap/` | Quét cổng | T1046 |
| `lateral-movement/` | Lateral movement | T1021 |
| `atomic/` | Danh sách test Atomic Red Team đã chọn | — |
| `benign/` (thư mục gốc repo) | Hoạt động bình thường để đo cảnh báo giả | — |

## Thiết lập trước khi chạy

1. Khôi phục các VM về snapshot `clean-baseline` (xem `lab/snapshots.md`).
2. Nạp biến môi trường từ `.env` (mật khẩu tài khoản thử nghiệm lấy từ đây, không ghi vào script):

   ```bash
   set -a; source .env; set +a
   export TARGET_IP="<IP VM đích>"
   ```

3. Đảm bảo `LAB_ALLOWED_TARGETS` (danh sách IP đích, cách nhau bởi dấu cách) hoặc `TARGET_WIN10_IP` / `TARGET_WINSERVER_IP` đã được đặt. Chỉ IP nằm trong danh sách này mới được phép.

## Cách dùng

Script bash phải source `_common.sh`:

```bash
#!/usr/bin/env bash
source "$(dirname "$0")/../_common.sh"
banner "T1059.001 – PowerShell đáng ngờ"
# ... logic tấn công
```

Script PowerShell chạy trên VM phải dot-source `_common.ps1`:

```powershell
. "$PSScriptRoot\..\_common.ps1"
Show-LabBanner "T1003.001 – LSASS access"
# ... logic kiểm thử
```

## Log

Nhật ký chạy được ghi vào `attacks/logs/attacks.log` (đã nằm trong `.gitignore`, không commit).

## Quy ước cho mỗi kịch bản

Mỗi thư mục có `README.md` ghi: mục tiêu, MITRE technique, điều kiện trước, cách chạy, dấu vết kỳ vọng, dấu vết quan sát được (điền sau khi chạy thật), cách dọn dẹp, và lưu ý về Defender.
