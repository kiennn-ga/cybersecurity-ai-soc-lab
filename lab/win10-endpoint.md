# VM Windows 10 (WIN10-CLIENT)

> Điền cột "Trạng thái" bằng kết quả kiểm tra thật. Không đánh dấu hoàn thành nếu chưa kiểm tra.

## Thông tin máy

| Mục | Giá trị |
|---|---|
| Hostname | `WIN10-CLIENT` |
| Phiên bản Windows | `Windows 10 Pro 22H2 (OS Build 19045.6456)` |
| Ngày hết hạn bản dùng thử (nếu có) | Không có ngày hết hạn — Windows 10 Pro ở Notification mode (chưa activate) |
| Join domain | `Có; lab.local` |
| RAM / CPU cấp cho VM | `4GB/ 2vCPU` |
| Phiên bản Sysmon | `System Monitor v15.22` |
| Phiên bản Splunk Universal Forwarder | `10.0.2` |
| Cấu hình Sysmon | `sysmon/sysmonconfig.xml` |
| Cấu hình forwarder | `forwarder/inputs.conf`, `forwarder/outputs.conf` |
| Snapshot baseline | `Win10_Base_Clean1` (2026-10-08) |
| Trạng thái Defender | Real-time OFF, Tamper OFF (kiểm tra 2026-10-12) |
## Chính sách ghi log

| Nội dung cần bật | Cách kiểm tra / bật | Trạng thái |
|---|---|---|
| Audit Logon (4624/4625) | `auditpol /get /subcategory:"Logon"` | ✅ Success + Failure |
| Audit Credential Validation | `auditpol /get /subcategory:"Credential Validation"` | ✅ Success + Failure |
| Audit Process Creation (4688) | `auditpol /get /subcategory:"Process Creation"` | ✅ Success + Failure |
| Ghi dòng lệnh vào 4688 | Registry `ProcessCreationIncludeCmdLine_Enabled = 1` | ✅ Enabled (0x1) |
| Audit Other Object Access Events (4698, task scheduler) | `auditpol /get /subcategory:"Other Object Access Events"` | ✅ Success + Failure |
| PowerShell Script Block Logging (4104) | Registry `EnableScriptBlockLogging = 1` | ✅ Enabled (0x1) |

Lệnh bật mẫu (PowerShell quyền Administrator):

```powershell
auditpol /set /subcategory:"Logon" /success:enable /failure:enable
auditpol /set /subcategory:"Process Creation" /success:enable
reg add "HKLM\SOFTWARE\Microsoft\Windows\CurrentVersion\Policies\System\Audit" /v ProcessCreationIncludeCmdLine_Enabled /t REG_DWORD /d 1 /f
reg add "HKLM\SOFTWARE\Policies\Microsoft\Windows\PowerShell\ScriptBlockLogging" /v EnableScriptBlockLogging /t REG_DWORD /d 1 /f
```

Nếu máy join domain, Group Policy có thể ghi đè các thiết lập trên; ghi lại GPO nào đang áp dụng:
**Kiểm tra ngày 2026-10-12** bằng `gpresult /r`:
- Máy join domain: `LAB` (`lab.local`), logon server: `DC-SERVER.lab.local`
- **Computer Settings** — GPO đang áp dụng:
  - `Default Domain Policy`
  - `Local Group Policy`
- **User Settings** — không có GPO nào áp dụng (N/A)
- **Không có GPO tùy chỉnh** nào ghi đè Audit Policy. Các thiết lập audit hiện tại do `auditpol /set` local đảm nhiệm.
- Thời điểm áp dụng GPO gần nhất: `10/12/2026 2:20:14 AM`.

## Defender

Xem `lab/defender-config.md`.

## Kiểm tra log về Splunk

```
index=windows_* host=WIN10-CLIENT | stats count by index, EventCode
```

Cần thấy: Sysmon Event ID 1, 3, 11, 13; Security 4624, 4625, 4688; PowerShell 4104.

Kết quả kiểm tra gần nhất (ngày `12/10/2026`): `OK`
