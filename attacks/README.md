# Attack Scenarios – LAB ONLY

> ⚠️ **CẢNH BÁO:** Các script trong thư mục này mô phỏng kỹ thuật tấn công, chỉ dùng cho **lab cô lập** của chính bạn.
> - Script bash (`_common.sh`) từ chối chạy nếu `TARGET_IP` không nằm trong `LAB_ALLOWED_TARGETS`.
> - Script PowerShell (`_common.ps1`) từ chối chạy nếu máy hiện tại không phải VM lab (`WIN10-CLIENT`, `DC-SERVER`).
> - **KHÔNG** chạy với mục tiêu thật hoặc trên máy không thuộc lab. Xem [SECURITY.md](../SECURITY.md).
>
> Dữ liệu hoạt động bình thường (không phải tấn công), dùng để đo cảnh báo giả, nằm ở [`../benign/`](../benign/README.md) — thư mục riêng, ngang hàng với `attacks/`.

## Cấu trúc

### Kịch bản tấn công (cốt lõi)

| Thư mục | Mô tả | MITRE | Chạy ở đâu | Guard |
|---|---|---|---|---|
| `powershell/` | PowerShell đáng ngờ | T1059.001 | VM | `_common.ps1` |
| `persistence/` | Scheduled Task, Registry Run Key | T1053.005, T1547.001 | VM | `_common.ps1` |
| `credential-dumping/` | Truy cập bộ nhớ LSASS (qua Atomic Red Team) | T1003.001 | VM | `_common.ps1` |
| `bruteforce-rdp-smb/` | Brute force RDP/SMB | T1110 | Máy tấn công | `_common.sh` |

### Kịch bản mở rộng (chỉ làm nếu còn thời gian)

| Thư mục | Mô tả | MITRE | Chạy ở đâu | Guard |
|---|---|---|---|---|
| `nmap/` | Quét cổng | T1046 | Máy tấn công | `_common.sh` |
| `lateral-movement/` | Di chuyển ngang | T1021 | Tùy kỹ thuật | Xem README riêng |

### Khác

| Thư mục | Mô tả | Khi nào làm |
|---|---|---|
| `atomic/` | Danh sách Atomic Red Team test đã chọn + runner | Tuần 2 trở đi |
| `../benign/` (ở gốc repo, không nằm trong `attacks/`) | Hoạt động bình thường, đo cảnh báo giả | Tuần 4 |

## Thiết lập trước khi chạy

1. Khôi phục các VM về snapshot `clean-baseline` (xem `lab/snapshots.md`).
2. Nạp biến môi trường từ `.env` (mật khẩu tài khoản thử nghiệm lấy từ đây, không ghi vào script):

   ```bash
   set -a; source .env; set +a
   export TARGET_IP="<IP VM đích>"
   ```

3. Đảm bảo `LAB_ALLOWED_TARGETS` (hoặc `TARGET_WIN10_IP` / `TARGET_WINSERVER_IP`) đã được đặt. Chỉ IP trong danh sách này mới được phép.

## Cách dùng

Script bash phải source `_common.sh`:

```bash
#!/usr/bin/env bash
source "$(dirname "$0")/../_common.sh"
banner "T1059.001 – PowerShell đáng ngờ"
```

Script PowerShell chạy trên VM phải dot-source `_common.ps1`:

```powershell
. "$PSScriptRoot\..\_common.ps1"
Show-LabBanner "T1003.001 – LSASS access"
```

Mỗi kịch bản là một **orchestrator** (`run.ps1` / `run.sh`) nhận tham số `-Variant` / `--variant`; các file trong `variants/` chỉ định nghĩa hàm, không tự chạy, để không thể bỏ qua guard.

## Log

Nhật ký chạy ghi vào `attacks/logs/attacks.log` (đã nằm trong `.gitignore`, không commit).

## Quy ước README cho mỗi kịch bản

Mục tiêu, MITRE technique, điều kiện trước, cách chạy, dấu vết kỳ vọng (tách theo biến thể), dấu vết quan sát được (điền sau khi chạy thật), cách dọn dẹp, lưu ý về Defender.

# Cấu hình Máy Tấn Công (Attacker Machine - WSL2)

Để tiết kiệm RAM trên hệ thống host 16 GB, máy tấn công ưu tiên chạy trực tiếp trên **WSL2 (Kali Linux hoặc Ubuntu)** thay vì chạy thêm một máy ảo độc lập hoặc container nặng.

## Giới hạn tài nguyên WSL2
1. Copy file `.wslconfig.example` trong thư mục này tới `C:\Users\<Username>\.wslconfig`.
2. Mở PowerShell trên Windows Host và khởi động lại WSL:
   ```powershell
   wsl --shutdown
