# B1 RDP thất bại và B2 account lockout — quy trình hiện hành

Trạng thái: **B1 đã xác nhận 4625 và phân loại wrong_password_code trên WIN10** ngày 05/11/2026, type 3/NTLM, tài khoản không khóa; DC 4776 chưa tìm thấy trong cửa sổ cục bộ đã tra. **B2 đã xác nhận khóa, SPL 4740 trả 1 dòng và mở khóa**, caller/IP=N/A; cleanup RDP/account/audit đã được xác nhận theo output sau reboot. Có thêm unknown_user phù hợp probe user/FAKE trong module RDP NetExec, không coi số 4625 là số invocation hoặc counter của target. Chi tiết bằng chứng/giới hạn ở docs/evaluation.md; không chạy lại B1. Các mốc/số lượng trong ghi chép tuần 3 không dùng làm bằng chứng cho lần này. Không dùng Administrator/kienthanh hoặc tài khoản dịch vụ để khóa. Không thay default domain policy, không tắt firewall/NLA.

## 0. Quy ước và thiết kế

Đích WIN10-CLIENT 192.168.53.20; DC-SERVER 192.168.53.10; domain lab.local. WSL source trước đây là 192.168.53.1, phải đối chiếu lần này bằng log. Copy cả thư mục attacks vào Desktop của từng VM để có `C:\Users\Administrator\Desktop\attacks\_common.ps1` và cấu trúc các thư mục con. B1 dùng duy nhất `test_rdp_b1`; B2 duy nhất `test_lockout`. Không tái dùng test_bruteforce cho lockout. Trước khi xét dùng tài khoản cũ, DC kiểm tra, không tự enable:

```powershell
Get-ADUser -Identity test_bruteforce -Properties Enabled,LockedOut,badPwdCount | Select-Object SamAccountName,Enabled,LockedOut,badPwdCount
```

Runner tái sử dụng run.sh → _common.sh → variants/rdp.sh. NetExec RDP gửi **một cặp account/candidate tổng hợp ngẫu nhiên** mỗi lần gọi, một luồng, timeout 30 giây; không cần biết/nhập mật khẩu thật. Candidate không được hard-code, không lưu file, không in output raw của công cụ vì nó có thể lộ mật khẩu. Candidate tạm tồn tại trong argv khi chạy. Mật khẩu thật chỉ dùng Read-Host -AsSecureString để tạo/reset tài khoản trên DC. Không dùng Hydra bulk wordlist hoặc output Hydra làm bằng chứng xác thực.

Mỗi bước cần snapshot DC ≤120 giây, dùng một lần. B1 tối đa **một invocation trong cả session**, và yêu cầu còn ít nhất 5 lần sai trước ngưỡng. B2 tối đa min(50, 2×threshold) invocation/session, chỉ một lần mỗi bước, đọc lại DC giữa các lần. Không đổi session ID/xóa ledger để vượt giới hạn. Một invocation **không bảo đảm đúng một badPwdCount/event**, do NLA/backend; margin B1 là thận trọng, không bảo đảm tuyệt đối nếu có lưu lượng xác thực đồng thời. Chỉ dùng tài khoản riêng không có phiên/ứng dụng khác. Nếu môi trường không thể cô lập, không chạy B1.

## 1. Tài khoản và chính sách — DC-SERVER, PowerShell quản trị

Kiểm tra có tài khoản trước khi tạo. Nếu đã tồn tại, dừng để xác nhận nó thực sự dùng riêng cho lab, không tự gắn nhãn hoặc đổi password người dùng khác:

```powershell
Get-ADUser -Filter "SamAccountName -eq 'test_rdp_b1' -or SamAccountName -eq 'test_lockout'" -Properties Description,Enabled,LockedOut,ServicePrincipalName | Select-Object SamAccountName,Description,Enabled,LockedOut,ServicePrincipalName
```

Chỉ khi chưa tồn tại, tạo mỗi tài khoản bằng password nhập kín:

```powershell
New-ADUser -Name 'test_rdp_b1' -SamAccountName 'test_rdp_b1' -UserPrincipalName 'test_rdp_b1@lab.local' -Description 'SOC-LAB-DISPOSABLE' -AccountPassword (Read-Host 'Password for disposable B1 account' -AsSecureString) -Enabled $true
```

```powershell
New-ADUser -Name 'test_lockout' -SamAccountName 'test_lockout' -UserPrincipalName 'test_lockout@lab.local' -Description 'SOC-LAB-DISPOSABLE' -AccountPassword (Read-Host 'Password for disposable B2 account' -AsSecureString) -Enabled $true
```

Không cấp admin/RDP membership cho bài thử sai password. Xác nhận chúng không dùng bởi service/task khác; script không tự chứng minh điều này. Có thể kiểm Service StartName và ScheduledTask Principal trên cả VM:

```powershell
Get-CimInstance Win32_Service | Where-Object { $_.StartName -match 'test_rdp_b1|test_lockout' } | Select-Object Name,StartName
```

```powershell
Get-ScheduledTask | Where-Object { $_.Principal.UserId -match 'test_rdp_b1|test_lockout' } | Select-Object TaskName,Principal
```

Đọc PSO hiệu lực, nếu không có thì đọc default; không giả định ngưỡng 20. account-state.ps1 thực hiện cả hai và xuất trạng thái:

```powershell
& 'C:\Users\Administrator\Desktop\attacks\bruteforce-rdp-smb\account-state.ps1' -Purpose B1 -Account test_rdp_b1 -OutFile 'C:\Users\Administrator\Desktop\b1-state.json'
```

```powershell
& 'C:\Users\Administrator\Desktop\attacks\bruteforce-rdp-smb\account-state.ps1' -Purpose B2 -Account test_lockout -OutFile 'C:\Users\Administrator\Desktop\b2-state.json'
```

Snapshot ghi Enabled, LockedOut, PasswordExpired, badPwdCount, policy source, threshold, observation window, duration và UTC. Chỉ hỗ trợ lab **một DC**; nhiều DC sẽ từ chối vì badPwdCount không replicate. Threshold 0 không khóa: dừng B2, không đổi policy toàn domain. Nếu >25 cũng dừng để thiết kế riêng. Nếu muốn áp PSO sẵn có cho nhóm test, phải kiểm tra phạm vi/hiệu lực và ghi thay đổi riêng trước; runner không làm tự động.

## 2. RDP preflight — WIN10-CLIENT, PowerShell quản trị

Chạy từng dòng, chưa gửi credential:

```powershell
Get-ComputerInfo | Select-Object WindowsProductName,WindowsEditionId
```

```powershell
Get-Service TermService | Select-Object Name,Status,StartType
```

```powershell
Get-ItemProperty 'HKLM:\SYSTEM\CurrentControlSet\Control\Terminal Server' -Name fDenyTSConnections
```

```powershell
Get-ItemProperty 'HKLM:\SYSTEM\CurrentControlSet\Control\Terminal Server\WinStations\RDP-Tcp' | Select-Object PortNumber,UserAuthentication,SecurityLayer
```

```powershell
Get-NetTCPConnection -State Listen -LocalPort 3389 -ErrorAction SilentlyContinue
```

```powershell
Get-LocalGroupMember -SID 'S-1-5-32-555'
```

Xuất quyền hiệu lực (không import/sửa), tìm cả Allow/Deny RDP. Deny có ưu tiên, cần xét nested domain groups; group Remote Desktop Users riêng lẻ chưa đủ:

```powershell
secedit /export /mergedpolicy /cfg "$env:TEMP\soc-lab-rdp-rights.inf" /areas USER_RIGHTS
```

```powershell
Select-String -Path "$env:TEMP\soc-lab-rdp-rights.inf" -Pattern 'SeRemoteInteractiveLogonRight|SeDenyRemoteInteractiveLogonRight'
```

WIN10 Home không làm RDP server được hỗ trợ. Nếu edition không hỗ trợ, RDP disabled, không có listener, trust lỗi hoặc NLA không rõ: gửi output để quyết định bước cấu hình riêng, **chưa chạy B1/B2**. Không tự bật service/RDP hoặc tắt NLA bằng runner.

Kiểm firewall hiệu lực:

```powershell
Get-NetFirewallPortFilter -PolicyStore ActiveStore | Where-Object { $_.Protocol -eq 'TCP' -and $_.LocalPort -eq '3389' } | Get-NetFirewallRule | Select-Object Name,Enabled,Direction,Action,Profile
```

Nếu RDP đã được cấu hình hợp lệ nhưng thiếu allow rule, mở riêng TCP 3389 từ IP lab đã xác nhận, không bật cả nhóm rule rộng:

```powershell
New-NetFirewallRule -Name 'LAB-RDP-WSL-In' -DisplayName 'LAB RDP from WSL host' -Direction Inbound -Action Allow -Protocol TCP -LocalPort 3389 -LocalAddress 192.168.53.20 -RemoteAddress 192.168.53.1 -Profile Any
```

WSL, chỉ TCP/connectivity; không credential:

```bash
nmap -sT -Pn -n -p 3389 --reason 192.168.53.20
```

```bash
nxc rdp --help
```

Đây chỉ kiểm cổng cho B1/B2, không chạy lại bài Nmap scan/detection đã hoàn thành.

## 3. Audit và chứng cứ — cả WIN10 và DC-SERVER

Trên từng VM, PowerShell quản trị, lưu cấu hình audit trước bài thử:

```powershell
auditpol /backup /file:"C:\Users\Administrator\Desktop\soc-lab-audit-before.csv"
```

```powershell
auditpol /get /subcategory:"Logon","User Account Management","Credential Validation","Kerberos Authentication Service"
```

Nếu Windows không nhận tên tiếng Anh, dùng `auditpol /list /subcategory:*` để tra tên đúng. 4625 cần Audit Logon failure trên đích; 4740 cần User Account Management success trên DC; 4776/4771 phụ thuộc đường NTLM/Kerberos và audit DC. Nếu chưa bật, ghi thay đổi và chỉ bật subcategory cần thiết:

WIN10:

```powershell
auditpol /set /subcategory:"Logon" /failure:enable
```

DC-SERVER:

```powershell
auditpol /set /subcategory:"User Account Management" /success:enable
```

```powershell
auditpol /set /subcategory:"Credential Validation" /failure:enable
```

```powershell
auditpol /set /subcategory:"Kerberos Authentication Service" /failure:enable
```

Không yêu cầu cả 4771 và 4776 cùng xuất hiện. Nếu policy do GPO quản lý, xác minh lại audit hiệu lực, không sửa GPO toàn domain để ép bài chạy.

## 4. B1 — một lần thất bại, không chủ đích khóa

DC: xuất lại b1-state ngay trước bước chạy (lệnh mục 1). Copy file JSON sang **WSL** tại `/mnt/d/project1/cybersecurity-ai-soc-lab/attacks/logs/b1-state.json` trong 120 giây. Nếu chưa có thư mục, WSL `mkdir -p /mnt/d/project1/cybersecurity-ai-soc-lab/attacks/logs`. Không sửa các trường để vượt guard; dùng clipboard/shared folder của VM đã có, không mở thêm share cho việc copy.

WSL — một dòng, session B1 giữ nguyên, không chạy lặp:

```bash
cd /mnt/d/project1/cybersecurity-ai-soc-lab && TARGET_IP=192.168.53.20 LAB_ALLOWED_TARGETS=192.168.53.20 TARGET_DOMAIN=lab.local TARGET_USER=test_rdp_b1 bash attacks/bruteforce-rdp-smb/run.sh rdp-b1 attacks/logs/b1-state.json B1-validation
```

Ngay sau đó DC: xuất lại snapshot B1, xem badPwdCount/LockedOut và log. Nếu bị khóa bất ngờ, dừng, ghi sai lệch và mở khóa; không ghi B1 đạt. Không chạy thêm 19 lần theo giả định ngưỡng cũ. Nếu counter gần ngưỡng trước B1, chờ observation window rồi đo lại; Unlock không bảo đảm reset counter về 0.

## 5. B2 — chủ động lockout tài khoản riêng

Ghi rõ bắt đầu session B2, threshold và counter ban đầu. DC xuất b2-state mới → copy sang `attacks/logs/b2-state.json` → WSL một lần:

```bash
cd /mnt/d/project1/cybersecurity-ai-soc-lab && TARGET_IP=192.168.53.20 LAB_ALLOWED_TARGETS=192.168.53.20 TARGET_DOMAIN=lab.local TARGET_USER=test_lockout bash attacks/bruteforce-rdp-smb/run.sh rdp-lockout attacks/logs/b2-state.json B2-validation
```

Sau **mỗi** lần, DC xuất lại trạng thái và kiểm log. Chỉ tiếp tục bằng snapshot mới nếu còn unlocked, counter tăng phù hợp, chưa hết budget và không có lỗi công cụ. Dừng ngay khi LockedOut=True, nhận locked status, timeout, unexpected success, không tăng counter hoặc budget đã hết. Không tự chạy vòng lặp, không đổi session để vượt cap. Nếu thao tác lâu hơn observation window, counter có thể reset; ghi thực tế và dừng đánh giá lại, không tăng tốc/giảm policy để ép khóa.

## 6. Log gốc rồi detection — Splunk và cả hai VM

Splunk: chọn đúng START/END, chạy `rdp_auth_raw.spl`, chưa lọc logon type, chưa lọc IP nguồn. Quan sát field thực tế và account test_rdp_b1/test_lockout. B1/B2 bằng RDP không có nghĩa mọi 4625 là type 10; NLA có thể ghi type 3. 4776/4771 thường ở DC, 4625 thường ở máy đích; không yêu cầu mỗi request đều hiện ở cả hai host. Đối chiếu thời gian, account và host, không cộng sự kiện hai host thành số lần thử.

4740: kiểm `TargetUserName` và `CallerComputerName` trong _raw; caller có thể trống/N/A hoặc tên máy, không suy ra IP nguồn. Log gốc cục bộ nếu Splunk thiếu, chạy trên cả WIN10 và DC:

```powershell
Get-WinEvent -FilterHashtable @{LogName='Security';Id=4625,4740,4771,4776;StartTime=(Get-Date).AddMinutes(-20)} -MaxEvents 100 | Select-Object TimeCreated,MachineName,Id,Message
```

Sau đó Splunk chạy `rdp_failures_review.spl` và `account_lockout.spl` ở cửa sổ riêng từng bài. File thứ nhất là phân loại từng sự kiện thất bại, không phải rule chứng minh brute-force/RDP. File thứ hai phát hiện mọi 4740, chưa chứng minh ý đồ tấn công. Hai file đã được kiểm thử trên mẫu B1 wrong_password_code và mẫu B2 4740; chưa kiểm thử mọi nhánh mã lỗi hoặc FPR tổng quát. Giữ nguyên bruteforce.spl đã kiểm thử: hiện hard-code test_bruteforce và type 3 nên có thể không bao phủ tài khoản mới/type khác; không sửa trước khi có dữ liệu và hồi quy SMB.

| Bằng chứng 4625 | Diễn giải có giới hạn |
|---|---|
| Status/SubStatus 0xC000006A | Mã sai password; NLA có thể che lý do nên không tự khẳng định password đúng/sai chỉ bằng output client |
| 0xC000015B | Thiếu quyền logon type được yêu cầu; đối chiếu rights và logon type, không tự khẳng định credential đã bị lộ |
| 0xC0000234 | Tài khoản locked khi request được xử lý; đối chiếu LockedOut và 4740 |
| 0xC0000072 | Tài khoản disabled, không phải sai password |
| Chỉ 0xC000006D | Generic failure, cần SubStatus và sự kiện DC |

4776 dùng ErrorCode/Status tùy extraction; 4771 FailureCode thuộc không gian mã Kerberos khác NTSTATUS, không áp bảng trên trực tiếp. Không sửa rule dựa trên giả định có type 10.

## 7. Khôi phục

### Baseline cụ thể đã ghi nhận trong lần chạy này

WIN10 ban đầu fDenyTSConnections=1, TermService và UmRdpService Stopped/Manual, NLA=1, SecurityLayer=2. Đã bật local RDP/tạo LAB-RDP-WSL-In cho bài thử; phải hoàn nguyên, không thay đổi NLA/TLS. Hai account test_rdp_b1/test_lockout là account mới tạo riêng; giữ object disabled để bảo toàn dấu vết và gỡ chúng khỏi nhóm test, không xóa nhóm/PSO sẵn có.

DC-SERVER, PowerShell quản trị, sau khi đã thu log và mở khóa:

```powershell
Disable-ADAccount -Identity test_rdp_b1
Disable-ADAccount -Identity test_lockout
Remove-ADGroupMember -Identity 'Lab-Brute-Force-Targets' -Members 'test_rdp_b1','test_lockout' -Confirm:$false
Get-ADUser -Filter "SamAccountName -eq 'test_rdp_b1' -or SamAccountName -eq 'test_lockout'" -Properties Enabled,LockedOut
auditpol /get /subcategory:"User Account Management","Credential Validation","Kerberos Authentication Service"
```

Baseline audit DC: User Account Management Success and Failure; Credential Validation/Kerberos Authentication Service No Auditing. Chỉ hai subcategory xác thực được bật failure cho thí nghiệm, nhưng đã quan sát tự trở lại No Auditing; chưa xác định nguyên nhân. Nếu chúng đã No Auditing thì không đổi. Nếu khác baseline, đối chiếu backup rồi hoàn nguyên đúng hai mục, không restore toàn snapshot hoặc sửa GPO domain; giữ User Account Management theo trạng thái ban đầu.

WIN10-CLIENT, PowerShell quản trị tại console VM:

```powershell
Set-ItemProperty -Path 'HKLM:\SYSTEM\CurrentControlSet\Control\Terminal Server' -Name fDenyTSConnections -Value 1
Remove-NetFirewallRule -Name 'LAB-RDP-WSL-In'
Remove-Item -LiteralPath "$env:TEMP\soc-lab-rdp-rights.inf" -ErrorAction SilentlyContinue
```

Lưu công việc trong WIN10 rồi reboot bình thường để nạp lại cấu hình (lần trước Restart-Service đã thất bại, không kill PID dịch vụ):

```powershell
Restart-Computer
```

Sau reboot, WIN10 PowerShell quản trị:

```powershell
Get-ItemProperty 'HKLM:\SYSTEM\CurrentControlSet\Control\Terminal Server' -Name fDenyTSConnections
Get-NetTCPConnection -State Listen -LocalPort 3389 -ErrorAction SilentlyContinue
Get-Service TermService,UmRdpService
```

Chỉ ghi cleanup đã xác nhận sau khi thấy fDeny=1, không còn listener 3389, rule tạm đã gỡ, trạng thái account/membership và audit được đối chiếu. Nếu service vẫn Running dù không listener, ghi trạng thái thật và kiểm tiếp; không tuyên bố đã trả về Stopped/Manual khi chưa đo. Giữ nguyên logs/ledger/result và session stop marker; không mở lại session B2 sau khi account đã unlock.

DC-SERVER sau khi lưu chứng cứ 4740 và trạng thái locked:

```powershell
Unlock-ADAccount -Identity test_lockout
```

```powershell
Get-ADUser test_lockout -Properties Enabled,LockedOut,badPwdCount | Select-Object SamAccountName,Enabled,LockedOut,badPwdCount
```

Nếu B1 bị khóa ngoài dự kiến: `Unlock-ADAccount -Identity test_rdp_b1`, ghi đây là sai lệch. Không tự reset password hoặc domain policy. Với tài khoản **mới tạo riêng trong bài**, sau khi không cần nữa có thể disable, không disable tài khoản đã tồn tại trước khi chưa đối chiếu trạng thái ban đầu:

```powershell
Disable-ADAccount -Identity test_lockout
```

```powershell
Disable-ADAccount -Identity test_rdp_b1
```

WIN10, chỉ nếu đã tạo rule ở mục 2:

```powershell
Remove-NetFirewallRule -Name 'LAB-RDP-WSL-In'
```

```powershell
Remove-Item -LiteralPath "$env:TEMP\soc-lab-rdp-rights.inf"
```

Nếu đã đổi audit, so sánh với backup; chỉ hoàn nguyên đúng subcategory đã đổi. `auditpol /restore` sẽ hoàn nguyên toàn snapshot nên chỉ dùng khi xác nhận không có thay đổi audit khác đồng thời. Không xóa event logs. Giữ ledger/state/result và ảnh sạch làm bằng chứng ngoài git; không commit log thô hoặc mật khẩu.

Nguồn: [Microsoft 4625](https://learn.microsoft.com/windows/security/threat-protection/auditing/event-4625), [Microsoft 4740](https://learn.microsoft.com/en-us/previous-versions/windows/it-pro/windows-10/security/threat-protection/auditing/event-4740), [badPwdCount không replicate](https://learn.microsoft.com/en-us/windows/win32/adschema/a-badpwdcount), [NetExec protocol help](https://www.netexec.wiki/getting-started/selecting-and-using-a-protocol).
