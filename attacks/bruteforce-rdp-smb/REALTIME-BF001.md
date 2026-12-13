# Brute force RDP cho demo real-time (BF-001): khi nào cần thì chạy

Tài liệu này dùng khi muốn thấy alert BF-001 đi qua luồng real-time (Splunk → webhook → receiver → A và B'). **Không dùng trong video demo**: video giữ PS-001 (`docs/week11-day5-video.md`). Đây không phải bài kiểm chứng B1/B2; quy trình gốc, bảng mã lỗi 4625 và cách hoàn nguyên đầy đủ nằm ở [RDP-VALIDATION.md](RDP-VALIDATION.md). Tài liệu này chỉ chọn ra các bước cần cho một lần chạy và ghi những điều kiện riêng để BF-001 sinh alert.

## 0. Điều kiện để có alert

BF-001 sinh alert khi có **ít nhất 5 sự kiện 4625 sai mật khẩu** (Status hoặc SubStatus `0xC000006A`, logon type 3 hoặc 10) **cùng nguồn, cùng máy, cùng tài khoản, trong cùng một khung 5 phút cố định** (`bin _time span=5m`, khung bắt đầu ở phút :00, :05, :10…). 4 lần trong một khung và 1 lần ở khung sau thì không có alert.

Công cụ duy nhất được phép là `run.sh rdp-lockout` (biến thể B2): mỗi lần gọi gửi **đúng một** lần sai, mỗi lần cần một snapshot DC mới (tối đa 120 giây, dùng một lần). Vì vậy:

- Phải làm 5 bước liên tiếp trong cùng một khung 5 phút, mỗi bước khoảng 40–50 giây (xuất snapshot, copy sang WSL, chạy). Bắt đầu ngay sau mốc :00 hoặc :05.
- `rdp-b1` chỉ cho một lần sai mỗi session, không đủ. Nhánh `smb` (Hydra) là bản cũ, README ghi không dùng cho bài mới; không dùng ở đây.
- Không viết vòng lặp tự động, không đổi session ID giữa chừng để vượt giới hạn: `rdp_step.py` cố ý bắt dừng sau mỗi bước.

**Không được khóa tài khoản**: nếu tài khoản bị khóa giữa chừng, các lần sau có mã `0xC0000234` và BF-001 loại chúng ra. Cần `Threshold − MaxBadPwdCount > 5` trong snapshot đầu tiên (tốt nhất ≥ 7). Nếu không đủ, chờ hết observation window cho counter về 0 rồi đo lại; không đổi policy domain để ép.

## 1. Chuẩn bị — DC-SERVER, PowerShell quản trị

Lần chạy trước đã disable `test_lockout` và gỡ khỏi nhóm `Lab-Brute-Force-Targets`. Kiểm trạng thái trước khi đổi gì:

```powershell
Get-ADUser test_lockout -Properties Description,Enabled,LockedOut,badPwdCount,MemberOf | Select-Object SamAccountName,Description,Enabled,LockedOut,badPwdCount,MemberOf
```

```powershell
Get-ADFineGrainedPasswordPolicy -Filter * | Select-Object Name,AppliesTo,LockoutThreshold,LockoutObservationWindow
```

```powershell
Get-ADDefaultDomainPasswordPolicy | Select-Object LockoutThreshold,LockoutObservationWindow,LockoutDuration
```

- Description phải là `SOC-LAB-DISPOSABLE`; nếu khác, dừng.
- Ngưỡng khóa có hiệu lực phải trong khoảng 1–25 (`rdp_step.py` từ chối 0 và trên 25). Nếu ngưỡng mặc định của domain là 0 và PSO của lab chỉ áp qua nhóm `Lab-Brute-Force-Targets`, thêm lại tài khoản vào nhóm đó (bỏ ra lại ở bước dọn dẹp). Không sửa default domain policy.

Bật lại tài khoản và (nếu cần) thêm vào nhóm:

```powershell
Enable-ADAccount -Identity test_lockout
```

```powershell
Add-ADGroupMember -Identity 'Lab-Brute-Force-Targets' -Members 'test_lockout'
```

Kiểm audit DC vẫn ghi 4740 (User Account Management, Success), theo [RDP-VALIDATION.md](RDP-VALIDATION.md) mục 3.

## 2. Chuẩn bị — WIN10-CLIENT, PowerShell quản trị

Lần trước đã trả WIN10 về trạng thái RDP tắt (fDenyTSConnections=1, xóa rule firewall). Bật lại cho lần chạy này là thay đổi cấu hình VM, bạn tự quyết định; nhớ hoàn nguyên ở mục 6.

```powershell
Set-ItemProperty -Path 'HKLM:\SYSTEM\CurrentControlSet\Control\Terminal Server' -Name fDenyTSConnections -Value 0
```

```powershell
New-NetFirewallRule -Name 'LAB-RDP-WSL-In' -DisplayName 'LAB RDP from WSL host' -Direction Inbound -Action Allow -Protocol TCP -LocalPort 3389 -LocalAddress 192.168.53.20 -RemoteAddress 192.168.53.1 -Profile Any
```

```powershell
Get-NetTCPConnection -State Listen -LocalPort 3389 -ErrorAction SilentlyContinue
```

Nếu không có listener 3389, gửi output để xem tiếp; không tắt NLA. Audit "Logon" phải bật Failure (mục 3 của RDP-VALIDATION.md) để có 4625.

WSL, chỉ kiểm cổng:

```bash
nmap -sT -Pn -n -p 3389 --reason 192.168.53.20
```

## 3. Bật luồng real-time — máy host

Trong giờ thấp điểm nếu dùng DeepSeek (17–24, 00–08, 11–13). Terminal 1:

```powershell
python -B tools/demo_realtime_receiver.py --llm deepseek
```

Terminal 2 (hỏi mật khẩu admin Splunk):

```powershell
python -B tools/demo_realtime_splunk.py enable --rules BF-001
```

Kết quả phải có `disabled = False`, `is_scheduled = True`, `cron_schedule = * * * * *`, `action.webhook = 1`.

## 4. Năm bước sai mật khẩu

Chọn một session ID mới cho lần chạy này, ví dụ `B2-rt-20261214`; giữ nguyên cho cả 5 bước. Đợi tới ngay sau mốc :00 hoặc :05 rồi mới làm bước 1.

Mỗi bước gồm ba lệnh, làm liên tiếp trong 120 giây:

1. DC: xuất snapshot mới.

   ```powershell
   & 'C:\Users\Administrator\Desktop\attacks\bruteforce-rdp-smb\account-state.ps1' -Purpose B2 -Account test_lockout -OutFile 'C:\Users\Administrator\Desktop\b2-state.json'
   ```

2. Copy `b2-state.json` sang `D:\project1\cybersecurity-ai-soc-lab\attacks\logs\b2-state.json` bằng clipboard hoặc shared folder đã có; không sửa nội dung file.
3. WSL: một lần gọi.

   ```bash
   cd /mnt/d/project1/cybersecurity-ai-soc-lab && TARGET_IP=192.168.53.20 LAB_ALLOWED_TARGETS=192.168.53.20 TARGET_DOMAIN=lab.local TARGET_USER=test_lockout bash attacks/bruteforce-rdp-smb/run.sh rdp-lockout attacks/logs/b2-state.json B2-rt-20261214
   ```

   Kết quả mong đợi: `END {"outcome": "ATTEMPT_FINISHED_VERIFY_DC_AND_EVENTS", ...}`.

Dừng ngay, không làm bước tiếp, nếu: outcome khác `ATTEMPT_FINISHED_VERIFY_DC_AND_EVENTS` (`LOCKED_REPORTED_VERIFY_DC`, `TIMEOUT_STOP_VERIFY_DC`, `UNEXPECTED_SUCCESS_STOP`); snapshot báo `LockedOut = True`; `badPwdCount` không tăng; hoặc công cụ báo `REFUSING/STOP`.

Nếu 5 bước không gọn trong một khung 5 phút thì BF-001 không có alert; ghi lại và dừng, không làm thêm để "bù" nếu counter đã gần ngưỡng.

## 5. Xem kết quả

Receiver hiện alert BF-001 khoảng 1 phút sau lần sai thứ năm: `EventCode 4625`, CommandLine dạng `Repeated wrong-password-coded network/remote logons; events=5`. A trả kết luận theo luật; B' có ngữ cảnh Splunk của các lần đăng nhập. File so sánh nằm ở `.local/demo-realtime/so-sanh-<giờ>.md`.

Nếu không có alert, kiểm log gốc trước khi kết luận rule sai. Splunk, khoảng thời gian vừa chạy:

```
index=windows_security host=WIN10-CLIENT EventCode=4625
| eval account=coalesce(TargetUserName,Account_Name), logon_type=coalesce(LogonType,Logon_Type), sub_status=coalesce(SubStatus,Sub_Status)
| bin _time span=5m
| stats count values(Status) AS status values(sub_status) AS sub_status values(logon_type) AS logon_type by _time IpAddress account
```

Đếm số dòng `0xC000006A` trong cùng khung. Truy vấn đầy đủ: `splunk-config/queries/rdp_auth_raw.spl`, `rdp_failures_review.spl`.

## 6. Dọn dẹp (bắt buộc)

Máy host:

```powershell
python -B tools/demo_realtime_splunk.py disable --rules all
```

Mỗi luật phải về `disabled = True`, `is_scheduled = False`, `action.webhook = 0`. Dừng receiver bằng Ctrl+C.

DC-SERVER:

```powershell
Get-ADUser test_lockout -Properties Enabled,LockedOut,badPwdCount | Select-Object SamAccountName,Enabled,LockedOut,badPwdCount
```

Chỉ khi `LockedOut = True`: `Unlock-ADAccount -Identity test_lockout`. Sau đó:

```powershell
Disable-ADAccount -Identity test_lockout
```

```powershell
Remove-ADGroupMember -Identity 'Lab-Brute-Force-Targets' -Members 'test_lockout' -Confirm:$false
```

(Lệnh cuối chỉ khi đã thêm vào nhóm ở mục 1.)

WIN10-CLIENT:

```powershell
Set-ItemProperty -Path 'HKLM:\SYSTEM\CurrentControlSet\Control\Terminal Server' -Name fDenyTSConnections -Value 1
```

```powershell
Remove-NetFirewallRule -Name 'LAB-RDP-WSL-In'
```

Reboot WIN10 bình thường rồi kiểm không còn listener 3389, như mục 7 của [RDP-VALIDATION.md](RDP-VALIDATION.md). Nếu đã đổi audit, chỉ hoàn nguyên đúng subcategory đã đổi. Không xóa event log; ledger và kết quả trong `attacks/logs/rdp-steps/` giữ ngoài git.
