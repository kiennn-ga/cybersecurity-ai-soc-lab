# Lateral movement — smbexec đã kiểm thử attack và mẫu benign

## Runner tối thiểu bổ sung ngày 05/11/2026

Quyết định giữ kịch bản. run.sh source shared _common.sh và gọi smbexec_hostname.py; chỉ hỗ trợ 192.168.53.20/lab.local, kiểm tên WIN10-CLIENT, cố định SMBEXEC/hostname. Không fallback hoặc tự retry command/login. Dùng trực tiếp backend NetExec để tránh CLI lưu plaintext credential trong SQLite; mật khẩu nhập ẩn qua TTY, không argv/file/log. Evidence chỉ metadata/outcome/tên artifact nếu có; output backend/exception bị ẩn.

**WSL, tại repo**, check offline, không kết nối/xác thực:

```bash
cd /mnt/d/project1/cybersecurity-ai-soc-lab
TARGET_IP=192.168.53.20 LAB_ALLOWED_TARGETS=192.168.53.20 TARGET_DOMAIN=lab.local TARGET_USER=kienthanh bash attacks/lateral-movement/run.sh check
```

Đã xác nhận API NetExec 1.5.1+957.306bf295, backend SHA256 db3975372583935773f2cd68062d6423f7671866a9022063d88a6f0794b37a7e; 5 unittest offline đạt. API khác phải dừng thiết kế lại. Python lấy từ shebang nxc hoặc LATERAL_PYTHON đúng môi trường NetExec/Impacket; không sửa HOME.

**Chạy thật runner mới: Chưa kiểm thử**; bằng chứng manual 04/11 không xác nhận runner này. Không cần chạy lại trong bàn giao tuần 4. Khi tái lập riêng, trước tiên kiểm quyền tài khoản, SMB/firewall giới hạn nguồn và trạng thái mục tiêu; sau đó thay check bằng `execute lateral-SESSION-UNIQUE` ở lệnh trên. Một login và command, deadline 45 giây + cleanup best effort tối đa 10 giây; retries đọc output không phải retry command. Session đã có evidence bị từ chối, không đổi session để vượt lỗi chưa kiểm tra.

Evidence START/END: attacks/logs/lateral/<session>.json hoặc LAB_LOG_DIR được cấu hình. Hostname cục bộ phải đối chiếu WIN10 7045/Sysmon 1 và logon. Cleanup chưa được xác minh độc lập; timeout/lỗi phải kiểm đúng service_name/output_name/batch_name nếu có trong evidence và ImagePath 7045 trước khi dọn artifact thuộc phiên. Không xóa wildcard service/file hoặc dừng process hệ thống. Hoàn nguyên firewall chỉ nếu tạo riêng cho bài thử; giữ evidence. Các câu chưa có runner bên dưới mô tả lịch sử trước bổ sung này.

## Kết quả mới nhất — 04/11/2026, UTC+07:00

Mục này thay thế trạng thái dự kiến ở các bước chuẩn bị bên dưới. Bằng chứng: output và ảnh Splunk do người vận hành cung cấp; chưa chạy lại từ phiên agent.

- WIN10 có rule LAB-SMB-WSL-In trong ActiveStore, cho TCP 445 từ 192.168.53.1 tới 192.168.53.20; WSL xác nhận cổng open.
- NetExec 1.5.1 xác thực LAB\kienthanh và báo quyền admin. Không ghi mật khẩu vào repo.
- 21:17:11–21:17:17: chọn cố định `--exec-method smbexec -x 'hostname'`, trả WIN10-CLIENT.
- System 7045 lúc 21:17:17.405: ImagePath chứa shell, batch trong %TEMP%, chạy service dưới LocalSystem.
- Sysmon 1 lúc 21:17:17.422: services.exe → cmd.exe; lúc 21:17:17.512: HOSTNAME.EXE chạy dưới SYSTEM. Chưa xác nhận đầy đủ mọi mắt xích trung gian qua ProcessGuid.
- SPL `splunk-config/queries/lateral_service_execution.spl` trả 1 dòng đúng sự kiện 7045. Benign đã kiểm thử: 0 dòng trong cửa sổ Splunk 21:30:00–21:49:28 ngày 04/11/2026 (UTC+07:00). Script bắt đầu 21:30:36; mốc kết thúc do người vận hành ghi là 21:49:05.6306731. Chạy lặp và kiểm tra tồn dư service/file: chưa thực hiện. Chưa có runner trong repo.

Mapping kịch bản: T1021.002 (SMB/admin shares) và T1569.002 (Service Execution). Rule 7045 chỉ nhận diện mẫu service shell/batch trong %TEMP%; không tự chứng minh nguồn từ xa hoặc tài khoản khởi tạo, không nhận diện riêng NetExec. User trong output là tài khoản chạy service. Không bao phủ mọi biến thể smbexec/PsExec; đường dẫn temp dạng khác có thể bị bỏ sót và quản trị hợp lệ cùng mẫu có thể cảnh báo.

Hoàn nguyên firewall khi kết thúc bài thử, trên WIN10 PowerShell quản trị: `Remove-NetFirewallRule -Name 'LAB-SMB-WSL-In'`.

## Ghi chú chuẩn bị ban đầu (lịch sử, không phải trạng thái hiện tại)

## Phạm vi và trạng thái

Mục tiêu: WSL chạy hostname trên WIN10-CLIENT (192.168.53.20) bằng tài khoản lab được phép. Chưa xác nhận kết nối SMB sau khi bật firewall, quyền tài khoản, cơ chế thực thi hoặc log thực thi. Chưa có runner/SPL đã kiểm thử.

Đây là mô phỏng thực thi từ xa từ máy điều khiển; chưa tái hiện một chuỗi xâm nhập từ endpoint bị chiếm quyền. Đã đọc _common.sh và _common.ps1; runner WSL phải source _common.sh và dùng guard LAB_ALLOWED_TARGETS. Không lưu mật khẩu hoặc output chứa bí mật vào log.

## Bước 1 — WSL, không cung cấp credential

```bash
nxc smb 192.168.53.20
```

Banner SMB không chứng minh xác thực thành công hoặc quyền admin.

## Bước 2 — WIN10-CLIENT, PowerShell quản trị

Chạy từng dòng:

```powershell
whoami
Get-LocalGroupMember -SID 'S-1-5-32-544'
Get-Service LanmanServer | Select-Object Name,Status,StartType
Get-NetConnectionProfile | Select-Object InterfaceAlias,NetworkCategory,IPv4Connectivity
Get-NetFirewallProfile | Select-Object Name,Enabled,DefaultInboundAction
Get-NetFirewallPortFilter | Where-Object { $_.Protocol -eq 'TCP' -and $_.LocalPort -eq '445' } | Get-NetFirewallRule | Select-Object Name,DisplayName,Enabled,Direction,Action,Profile
```

Kiểm tra port filter trên chưa bao phủ rule dùng Any, dải cổng hoặc toàn bộ chính sách GPO. Chưa sửa firewall. Nếu cần mở 445, tạo rule riêng trong lab, giới hạn IP nguồn đã xác nhận và ghi lệnh hoàn nguyên; không tắt toàn bộ firewall.

## Bước 3 — DC-SERVER, PowerShell quản trị nếu xét tài khoản cũ

```powershell
Get-ADUser -Identity test_bruteforce -Properties Enabled,LockedOut | Select-Object SamAccountName,Enabled,LockedOut
```

Không mặc định tài khoản enabled hoặc có quyền admin. Nhóm admin WIN10 có thể chứa nhóm domain; cần kiểm tra thành viên thực tế trước khi chọn tài khoản. Chưa cấp quyền hoặc bật tài khoản.

## Các bước dự kiến — chưa thực hiện

Sau khi có output, kiểm tra phiên bản/help NetExec và chọn phương thức cụ thể trước khi viết runner chỉ chạy hostname. Không để tự fallback sang phương thức khác trong lượt đánh giá.

| Cơ chế thực tế | Mapping dự kiến | Log cần kiểm tra trên đích |
|---|---|---|
| SMB/admin shares + service execution | T1021.002; T1569.002 nếu thực sự dùng service | Security 4624 type 3; System 7045 nếu tạo service; Sysmon 1 theo cây tiến trình |
| WMI qua DCOM | T1047; T1021.003 khi phù hợp | Sysmon 1, cây tiến trình liên quan WmiPrvSE; không mặc định có 7045 |
| WinRM/WSMan, gồm Invoke-Command qua WSMan | T1021.006 | Sysmon 1, wsmprovhost và WinRM/PowerShell nếu được thu |

5140/5145 phụ thuộc audit và hành vi truy cập share. 4624 type 3 riêng lẻ không chứng minh thực thi từ xa.

Ghi thời gian có múi giờ, nguồn/đích, tài khoản, phương thức, mã thoát và output hostname. Kiểm tra log thô ở bốn index hiện có trước khi xây SPL. Chạy attack và đối chứng hoạt động bình thường, gồm quản trị từ xa hợp lệ; hai loại có thể cùng telemetry nên cần ngữ cảnh. Không suy FPR chung từ một mẫu. Kiểm tra và dọn service/file tạm theo phương thức thực tế.
