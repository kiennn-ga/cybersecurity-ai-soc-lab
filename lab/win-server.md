# VM Windows Server (DC-SERVER)

> Điền các chỗ `<...>` bằng giá trị thật. VM này chỉ bật khi chạy kịch bản cần Domain Controller (brute force, lateral movement) để tiết kiệm RAM.

## Thông tin máy

| Mục | Giá trị |
|---|---|
| Hostname | `DC-SERVER` |
| Phiên bản Windows Server | Windows Server 2022 (build 20348) |
| Ngày hết hạn bản dùng thử (nếu có) | 01/04/2027 13:41 (Windows Server Standard Evaluation, timebased activation) |
| Vai trò | Primary Domain Controller (domain `lab.local`) |
| RAM / CPU cấp cho VM | 4 GB / 2 vCPU |
| Phiên bản Sysmon | (`v15.22`) |
| Phiên bản Splunk Universal Forwarder | `10.0.2` |
| Cấu hình Sysmon | `sysmon/sysmonconfig.xml` |
| Cấu hình forwarder | `forwarder/inputs.conf`, `forwarder/outputs.conf` |
| Snapshot baseline | `DC01_Base_Clean` (2026-10-08) |
| Trạng thái Defender | Real-time OFF, Tamper OFF (kiểm tra 2026-10-12) |
| Windows Update | Disabled |

**Không đổi hostname của Domain Controller.** Dùng tên `DC-SERVER` trong mọi truy vấn SPL.



## Tài khoản thử nghiệm

| Tài khoản | Mục đích |
|---|---|
| `test_bruteforce` | Đích của brute force (T1110), SamAccountName ≤ 20 ký tự |

## Chính sách ảnh hưởng đến kịch bản brute force

| Mục | Giá trị hiện tại |
|---|---|
| Account lockout threshold | 20 |
| Lockout duration / reset counter | 15 phút / 15 phút |
| Fine-grained password policy (PSO) áp dụng | Có — `PSO-Lab-Brute-Force` áp cho nhóm `Lab-Brute-Force-Targets` |
## Chính sách ghi log trên DC

| Nội dung cần bật | Cách kiểm tra | Trạng thái |
|---|---|---|
| Audit Logon | `auditpol /get /subcategory:"Logon"` | ✅ Success + Failure |
| Audit Credential Validation | `auditpol /get /subcategory:"Credential Validation"` | ✅ Success + Failure |
| Audit Process Creation (4688) | `auditpol /get /subcategory:"Process Creation"` | ✅ Success + Failure |
| Ghi dòng lệnh vào 4688 | Registry `ProcessCreationIncludeCmdLine_Enabled = 1` | ✅ Enabled (0x1) |
| Audit Other Object Access Events (4698) | `auditpol /get /subcategory:"Other Object Access Events"` | ✅ Success + Failure |
| PowerShell Script Block Logging (4104) | Registry `EnableScriptBlockLogging = 1` | ✅ Enabled (0x1) |

**Kiểm tra ngày 2026-10-12:** 6/6 mục đã bật.

**GPO đang áp dụng** (kiểm tra bằng `gpresult /r` ngày 2026-10-12):
- `Default Domain Controllers Policy`
- `Default Domain Policy`
- `Local Group Policy`

Không có GPO tùy chỉnh nào ghi đè audit policy. Các thiết lập do `auditpol /set` local đảm nhiệm.

## Defender

Xem `lab/defender-config.md`.

## Kiểm tra log về Splunk

```
index=windows_* host=DC-SERVER | stats count by index, EventCode
```
Kết quả kiểm tra gần nhất (ngày 12/10/2026): Đã thấy đủ 4 index với host `DC-SERVER`; có EventCode 1/3/11/13 (Sysmon), 4624/4625/4688 (Security), 4104 (PowerShell).
