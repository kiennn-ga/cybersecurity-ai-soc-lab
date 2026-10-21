# Suspicious PowerShell (T1059.001)

- **Mục tiêu:** Sinh telemetry cho detection dựa trên PowerShell ScriptBlock (EID 4104) và Sysmon process creation (EID 1).
- **Máy chạy / đích:** Chạy trực tiếp trên VM `WIN10-CLIENT`.
- **MITRE:** T1059.001 – Command and Scripting Interpreter: PowerShell
- **Điều kiện trước:**
  - Snapshot `clean-baseline` đã sẵn sàng.
  - PowerShell ScriptBlock Logging = Enabled (xem `lab/win10-endpoint.md`).
  - Guard: `run.ps1` dot-source `_common.ps1` (chỉ chạy trên `WIN10-CLIENT`/`DC-SERVER`).
  - (Cho `download_cradle`) HTTP server lab đang chạy — xem mục bên dưới.

## Kiến trúc

`run.ps1` là **điểm vào duy nhất**. Nó:
1. Dot-source `..\_common.ps1` (guard hostname).
2. Dot-source 3 file trong `variants\` để nạp hàm.
3. Dispatch theo `-Variant`.

Các file trong `variants\` chỉ **định nghĩa hàm** `Invoke-*Variant`. Chạy trực tiếp file đó **không làm gì** (chỉ load hàm vào session hiện tại), nên không thể bypass guard.

## Cách chạy

```powershell
cd C:\path\to\cybersecurity-ai-soc-lab\attacks\powershell

# Chạy cả 3 biến thể
powershell -ExecutionPolicy Bypass -File run.ps1 -Variant all

# Chạy một biến thể
powershell -ExecutionPolicy Bypass -File run.ps1 -Variant encoded_command
powershell -ExecutionPolicy Bypass -File run.ps1 -Variant download_cradle
powershell -ExecutionPolicy Bypass -File run.ps1 -Variant obfuscated

# Ghi đè URL cradle (mặc định trỏ HTTP server lab qua WSL2 NAT)
powershell -ExecutionPolicy Bypass -File run.ps1 -Variant download_cradle `
    -CradleUrl http://192.168.100.1:8080/sample_payload.ps1
```

## Nguồn giả lập cho download_cradle

**KHÔNG ra Internet.** Biến thể download cradle cần một HTTP server trong lab:

Trên WSL2 (attacker), tạo thư mục chứa payload:

```bash
mkdir -p ~/lab-http
cp /mnt/d/project1/cybersecurity-ai-soc-lab/attacks/powershell/payloads/sample_payload.ps1 ~/lab-http/
cd ~/lab-http
python3 -m http.server 8080
```

WSL2 NAT → IP Windows host nhìn từ WSL2 (mặc định `192.168.100.1`, xem `lab/network.md` để xác nhận giá trị thật trên máy bạn). Từ `WIN10-CLIENT`, URL truy cập là:
`http://192.168.100.1:8080/sample_payload.ps1`

Mở firewall Windows host cho cổng 8080 (chỉ trong lúc test):

```powershell
New-NetFirewallRule -DisplayName "Lab HTTP 8080" -Direction Inbound -Protocol TCP -LocalPort 8080 -Action Allow
```

Sau khi test xong, đóng server (Ctrl+C) và xóa firewall rule:

```powershell
Remove-NetFirewallRule -DisplayName "Lab HTTP 8080"
```

Lý do: theo `SECURITY.md`, lab cô lập — không gọi Internet trong lúc mô phỏng tấn công.

## Dấu vết kỳ vọng (tách theo biến thể)

### encoded_command
| Nguồn | EID | Trường | Giá trị mong đợi |
|---|---|---|---|
| Sysmon | 1 | CommandLine | `powershell.exe -EncodedCommand <base64>` |
| PowerShell | 4104 | ScriptBlockText | Nội dung đã giải mã (`Write-Host "T1059.001 encoded marker"`) |

### obfuscated
| Nguồn | EID | Trường | Giá trị mong đợi |
|---|---|---|---|
| PowerShell | 4104 | ScriptBlockText | Marker `T1059.001 obfuscated marker` (không dựa vào CommandLine vì đã làm rối) |
| Sysmon | 1 | CommandLine | Vẫn dùng `-EncodedCommand` nên có thể thấy base64, nhưng nội dung giải mã mới là bằng chứng chính |

### download_cradle
| Nguồn | EID | Trường | Giá trị mong đợi |
|---|---|---|---|
| PowerShell | 4104 | ScriptBlockText | `IEX`, `DownloadString`, URL `http://192.168.100.1:8080/...` |
| Sysmon | 3 | DestinationIp, DestinationPort | `192.168.100.1:8080` (hoặc IP thật của máy host trên mạng lab) |
| Sysmon | 22 | QueryName | Chỉ xuất hiện nếu URL dùng hostname thay vì IP — hiện dùng IP nên EID 22 thường vắng |

## Dấu vết quan sát được

(Điền sau khi chạy thật + đối chiếu Splunk, kèm `_time`)

- [ ] encoded_command: EID 4104 + EID 1 — thời điểm _____
- [ ] obfuscated: EID 4104 — thời điểm _____
- [ ] download_cradle: EID 4104 + Sysmon 3 tới `_____` — thời điểm _____

Index/Sourcetype/Host: `windows_powershell` / `WinEventLog:Microsoft-Windows-PowerShell/Operational` / `WIN10-CLIENT`.

## Dọn dẹp

Biến thể chỉ dùng `Start-Process ... -Wait` nên tiến trình con tự thoát; không có persistence, không có file ghi ra đĩa từ phía VM. Tuy nhiên:

Lịch sử PowerShell có thể giữ CommandLine đã chạy:

```powershell
Remove-Item (Get-PSReadlineOption).HistorySavePath -ErrorAction SilentlyContinue
```

Đầy đủ: khôi phục snapshot `clean-baseline`.

## Dấu vết quan sát được (Validation Results)

- **Thời gian kiểm thử:** 2026-10-17 / 2026-10-18
- **Biến thể đã kiểm thử thành công:**
  1. `encoded_command.ps1`
  2. `obfuscated.ps1`
  3. `download_cradle.ps1`
- **Sự kiện ghi nhận trên Splunk:**
  - `Sysmon EventCode=1` (Process Creation): Phát hiện `powershell.exe` thực thi với tham số `-NoProfile -EncodedCommand` chứa chuỗi Base64.
  - `PowerShell EventCode=4104` (Script Block Logging): Bắt trọn nội dung mã giải mã trong RAM gọi `(New-Object Net.WebClient).DownloadString(...)` và `IEX`.
- **Minh chứng Splunk:** Xem ảnh `docs/images/week3/rule1_powershell_variant.png`.

## Lưu ý Defender

`encoded_command` và `download_cradle` có thể bị AMSI/Defender chặn ở bước thực thi, tùy cấu hình Defender hiện tại của VM (xem `lab/defender-config.md` — đừng giả định trạng thái bật/tắt, kiểm tra thực tế trước khi chạy).

Nếu bị chặn: ghi lại vào `lab/defender-config.md`, vì nó ảnh hưởng trực tiếp đến detection rate khi đánh giá. Không tắt Defender toàn cục chỉ để qua kịch bản này, trừ khi đó là quyết định đã ghi rõ trong `docs/devlog.md`.

Script này chỉ tạo telemetry, không thực thi payload thật.
