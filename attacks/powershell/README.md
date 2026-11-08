# Suspicious PowerShell — T1059.001

Chạy trên WIN10-CLIENT; run.ps1 dot-source attacks/_common.ps1 rồi dispatch các hàm trong variants/. Không chạy trực tiếp file variant để kiểm thử.

## Download cradle — đã xác nhận một ca dương tính

Quy trình chính thức: [VALIDATION.md](VALIDATION.md), ghi rõ từng lệnh Windows host / WIN10 / Splunk và cleanup.

- Payload nội bộ: payloads/sample_payload.ps1, chỉ in SOC_LAB_DOWNLOAD_CRADLE_V1 và hostname.
- URL duy nhất: http://192.168.53.1:8080/sample_payload.ps1. Không Internet, không redirect/proxy.
- Windows host chạy serve-payload.ps1 foreground, chỉ phục vụ file này cho 192.168.53.20; không giả định WSL NAT tự forward cổng HTTP.
- WIN10 dùng -Variant download_cradle -CradlePhase Preflight để tải/kiểm hash, không thực thi; -CradlePhase Execute chạy child -Command rõ nội dung, tải lại/kiểm hash rồi IEX.
- Ghi START/END, URL, host, marker, hash và evidence path vào attacks/logs; child stdout/stderr và run.json lưu riêng mỗi lượt.
- Bằng chứng người vận hành ngày 04/11/2026: Preflight tải/hash đạt; Execute 23:34:44–23:34:45 UTC+07 in marker/hostname. Trong cửa sổ 23:34:30–23:35:15, powershell_suspicious.spl hiện tại khớp 1 Sysmon 1 và 1 PowerShell 4104. Chi tiết ở docs/evaluation.md. Hồi quy encoded/obfuscated và benign đã có bằng chứng cùng replay bản ứng viên; xem evaluation.md; không suy FPR hoặc độ bao phủ chung từ một ca.

## Encoded / obfuscated

Giữ nguyên hai variant đã có và SPL powershell_suspicious.spl. Lịch sử repo ghi nhận kiểm thử encoded/obfuscated; hồi quy với phiên bản mới vẫn phải chạy trong cửa sổ riêng theo VALIDATION.md. Obfuscated hiện vẫn dùng EncodedCommand, không đại diện mọi kỹ thuật làm rối.

WIN10, từ thư mục attacks/powershell:

```powershell
.\run.ps1 -Variant encoded_command
```

```powershell
.\run.ps1 -Variant obfuscated
```

all hiện chạy cradle ở chế độ Preflight mặc định; muốn Execute phải khai báo rõ. Nếu có lỗi, orchestrator ném lỗi, không ghi thành công âm thầm. Không thay execution policy/Defender toàn máy chỉ để chạy; ghi lại nếu AMSI/AV chặn.

## Telemetry / mapping

Sysmon 1 và PowerShell Operational 4104 ở windows_sysmon/windows_powershell; môi trường đã ghi nhận sourcetype XmlWinEventLog. Sysmon 3 chỉ bổ sung nếu cấu hình thu, không bắt buộc. SPL raw: powershell_cradle_raw.spl; detection: powershell_suspicious.spl. Mapping PowerShell T1059.001, tải script nội bộ T1105; không persistence/credential access.

Preflight có thể sinh dấu hiệu IEX trong 4104 vì chính mã kiểm thử được log; phải tách cửa sổ và đối chiếu marker/stdout để chứng minh payload được thực thi. Không xóa event logs hoặc lịch sử shell khi cleanup.
