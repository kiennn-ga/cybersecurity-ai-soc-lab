# Kịch bản tấn công (Attack Scenarios)

## Bổ sung hiện hành: trạng thái các bài kiểm thử

- Download_cradle: tải payload marker/hostname nội bộ, HTTP preflight riêng và Execute riêng; hướng dẫn chính ở `attacks/powershell/VALIDATION.md`, mapping T1059.001 và T1105. Đã xác nhận một ca dương tính 04/11/2026 qua output/ảnh người vận hành; detection khớp 1 Sysmon 1 và 1 PowerShell 4104. Hồi quy/benign phiên bản mới chưa kiểm thử.
- RDP B1/B2: tài khoản chuyên dụng, một invocation mỗi bước, snapshot policy/counter trước bước; hướng dẫn chính ở `attacks/bruteforce-rdp-smb/RDP-VALIDATION.md`, mapping T1110.001. LogonType thực tế phải được kiểm tra, không mặc định type 10. Không thay policy toàn domain. Trạng thái B1, B2/4740: Chưa kiểm thử.

## 1. Kịch bản cốt lõi

### 1.1 PowerShell đáng ngờ — T1059.001

| Mục | Nội dung |
|---|---|
| Atomic Test | #1 "PowerShell EncodedCommand" hoặc tương đương (đối chiếu lại số thứ tự trong `atomics/T1059.001/T1059.001.yaml` của repo bạn đang dùng) |
| EventCode kỳ vọng | Sysmon 1 (Process Create), Windows 4688, 4104 (Script Block Logging) |
| Field đặc trưng | `CommandLine`, `ParentImage`, `ScriptBlockText` |
| Dọn dẹp | Thường không cần — kiểm tra `cleanup_command` trong YAML nếu test có tạo file tạm |

**Biến thể:**

| STT | Biến thể | Cách tạo | Nhãn chuẩn |
|---|---|---|---|
| 1 | `-EncodedCommand` (base64) | Atomic Test gốc | TP, T1059.001 |
| 2 | Download cradle `IEX (New-Object Net.WebClient).DownloadString(...)` | Trỏ về file nội bộ tự host, không gọi ra Internet thật | TP, T1059.001 |
| 3 | Chuỗi làm rối bằng ghép biến (`${a}='I'+'EX'`) | Tự viết script ngắn | TP, T1059.001 |
| 4 | Lệnh quản trị hợp lệ dùng cú pháp tương tự (ví dụ `Get-Process \| Where-Object {...} \| Export-Csv`) | Script quản trị thật, không mã hóa | FP/âm tính — dùng để đo false positive |

### 1.2 Persistence — tách hai kỹ thuật

#### a) Scheduled Task — T1053.005

| Mục | Nội dung |
|---|---|
| Atomic Test | #1 "Scheduled Task Startup Script" hoặc tương đương |
| EventCode kỳ vọng | Sysmon 1 (`schtasks.exe` hoặc `taskeng.exe`), Windows 4698 (Task tạo) — **chỉ ghi nếu bật Audit Policy: Object Access → Audit Other Object Access Events**, mặc định Win10 tắt policy này |
| Field đặc trưng | `CommandLine` chứa `/create`, `TaskName` |
| Dọn dẹp | `schtasks /delete /tn <tên> /f` — kiểm tra có sẵn trong `cleanup_command` không, nếu không tự thêm |

**Kiểm tra trước khi viết rule:** tạo một scheduled task thử và mở Event Viewer xem có log 4698 không. Nếu không có, bật policy bằng `auditpol /set /subcategory:"Other Object Access Events" /success:enable /failure:enable` (hoặc qua Local Security Policy), rồi thử lại. Nếu quyết định không bật, ghi rõ việc rule chỉ dựa vào Sysmon 1 cho kỹ thuật này.

#### b) Registry Run Key — T1547.001

| Mục | Nội dung |
|---|---|
| Atomic Test | #1 "Reg Key Run" hoặc tương đương |
| EventCode kỳ vọng | Sysmon 13 (RegistryEvent Set Value) — **xác nhận trước** Sysmon config có bật `RegistryEvent`, nhiều config mặc định tắt mục này |
| Field đặc trưng | `TargetObject` chứa `\Run\`, `Details` |
| Dọn dẹp | Xóa key registry đã tạo — ghi rõ path để không sót |

**Biến thể (áp dụng cho cả hai kỹ thuật persistence):**

| STT | Biến thể | Nhãn chuẩn |
|---|---|---|
| 1 | Task/key trỏ đến PowerShell | TP |
| 2 | Task/key trỏ đến binary hợp lệ (ví dụ `notepad.exe`) với tên giả danh phần mềm hệ thống | TP — kiểm tra rule có bắt theo path lạ không, không chỉ theo tên |
| 3 | Task lặp lịch hợp lệ do người dùng tự tạo (ví dụ backup script) | FP — đo false positive |

### 1.3 Credential Dumping — T1003.001 (LSASS)

| Mục | Nội dung |
|---|---|
| Atomic Test | #1 "Dump LSASS.exe Memory using ProcDump" (`cmd.exe` → `procdump.exe`) hoặc #2 "… using comsvcs.dll" (`powershell.exe` → `rundll32.exe`). Đối chiếu với file atomics trên VM ngày 2026-12-05 |
| EventCode kỳ vọng | Sysmon 10 (ProcessAccess, `TargetImage` = lsass.exe) — độc lập với Defender, Sysmon vẫn ghi log dù Defender bật hay tắt |
| Field đặc trưng | `SourceImage`, `TargetImage`, `GrantedAccess` |
| Dọn dẹp | Xóa file dump tạo ra (ví dụ file `.dmp`) |

**Chính sách Windows Defender (áp dụng cho toàn bộ kịch bản, không riêng T1003.001):**

| Giai đoạn | Trạng thái Defender | Lý do |
|---|---|---|
| Tuần 2-4 (viết và tinh chỉnh rule) | Tắt hẳn Real-time Protection | Tránh Defender chặn/xóa công cụ giữa chừng, tập trung vào việc viết SPL |
| Tuần 8, bộ chạy chính (~10 lần/kịch bản) | Tắt hẳn Real-time Protection — **giữ cố định, giống giai đoạn trên** | Đây là dữ liệu dùng cho Mốc 2 và so sánh AI/không AI (Phần 3); phải đồng nhất điều kiện đầu vào giữa các lượt, không trộn trạng thái bật/tắt vào cùng một bộ số liệu |
| Tuần 8, bộ chạy phụ (nếu còn thời gian) | Bật Real-time Protection + exclusion (`C:\AtomicRedTeam`, hoặc path dump cụ thể thay vì cả `C:\Windows\Temp`) | Thí nghiệm riêng, trả lời câu hỏi khác: "rule có còn ăn khi có AV cạnh tranh?" — không gộp vào bảng số liệu chính, báo cáo thành một mục riêng |

Trước khi tắt lần đầu, kiểm tra Tamper Protection — nếu đang bật, lệnh `Set-MpPreference -DisableRealtimeMonitoring $true` sẽ thất bại âm thầm (không báo lỗi nhưng không tắt được):

```powershell
Get-MpComputerStatus | Select IsTamperProtected, RealTimeProtectionEnabled
```

Nếu `IsTamperProtected = True`, phải tắt Tamper Protection thủ công trước: Windows Security → Virus & threat protection → Manage settings → Tamper Protection → Off. Việc này chỉ thao tác qua giao diện được, không có API/PowerShell chính thức.

Sau đó, xác nhận trạng thái bằng `Get-MpPreference | Select DisableRealtimeMonitoring` ngay trước mỗi lượt chạy (không giả định theo lần trước, vì Windows Update có thể tự bật lại Real-time Protection hoặc Tamper Protection), rồi ghi kết quả thật vào run-log.

**Giới hạn cần nêu trong báo cáo cuối / `docs/threat-model.md`:** detection rate của bộ chạy chính được đo trong điều kiện không có AV cạnh tranh, nên không suy ra trực tiếp hiệu quả trong môi trường có EDR thật — đây là hạn chế của thiết kế thí nghiệm, không phải lỗi.

**Biến thể:**

| STT | Biến thể | Nhãn chuẩn |
|---|---|---|
| 1 | `rundll32.exe comsvcs.dll, MiniDump` | TP |
| 2 | Qua Task Manager tạo dump thủ công | TP, khó bắt hơn vì `SourceImage` là `taskmgr.exe` |
| 3 | Tiến trình AV/EDR hợp lệ truy cập lsass (nếu môi trường có sẵn) | FP — bỏ qua nếu không có tiến trình phù hợp |

### 1.4 Brute Force — T1110

Chốt một giao thức duy nhất, khuyến nghị SMB qua WSL2 vì ổn định hơn RDP.

| Mục | Nội dung |
|---|---|
| Công cụ | Hydra, chạy trực tiếp (không qua Atomic) |
| EventCode kỳ vọng | 4625 (đăng nhập thất bại, lặp lại), 4624 (thành công nếu brute đúng), 4740 (khóa tài khoản, nếu bật chính sách khóa) |
| Field đặc trưng | `IpAddress`, `TargetUserName`, `LogonType` |
| Dọn dẹp | Reset trạng thái khóa tài khoản thử nghiệm sau mỗi lượt |

**Biến thể:**

| STT | Biến thể | Nhãn chuẩn |
|---|---|---|
| 1 | Brute force nhanh, nhiều lần/giây | TP — dễ bắt bằng ngưỡng số lần trong khoảng thời gian |
| 2 | Brute force chậm, giãn cách né ngưỡng (ví dụ 1 lần/10 giây) | TP — khó hơn, kiểm tra rule có window đủ dài không |
| 3 | Vài lần đăng nhập sai do người dùng gõ nhầm mật khẩu | FP — đo false positive ở ngưỡng thấp |

**Chính sách Account Lockout:**

| Thiết lập | Giá trị | Lý do |
|---|---|---|
| Phạm vi | Fine-Grained Password Policy (PSO) hoặc GPO riêng, chỉ link vào OU chứa tài khoản test | Không sửa `Default Domain Policy` — tránh ảnh hưởng tài khoản dịch vụ (forwarder, Splunk) và tài khoản quản trị dùng hàng ngày |
| `Account lockout threshold` | 20 | Đủ để cả hai biến thể (nhanh và chậm) chạy hết danh sách mật khẩu trước khi bị khóa — threshold thấp (ví dụ 5) sẽ cắt ngang cả hai biến thể ở cùng một điểm, làm mất ý nghĩa so sánh nhanh/chậm |
| `Account lockout duration` | 15 phút | Đơn giản cho vận hành tự động, không cần can thiệp thủ công giữa các lượt |
| `Reset account lockout counter after` | 15 phút | Giữ mặc định — không ảnh hưởng vì threshold đã đủ cao để không bị cắt giữa chừng |

**Trước mỗi lượt chạy:** chạy `Unlock-ADAccount -Identity <tên tài khoản test>` để đảm bảo tài khoản không còn ở trạng thái khóa từ lượt trước, rồi ghi vào run-log (cột `account_unlocked_before_run`: có/không cần mở khóa).

Với threshold = 20, sự kiện 4740 (khóa tài khoản) vẫn xuất hiện ở cuối mỗi lượt chạy — vẫn dùng được như một tín hiệu phát hiện bổ sung, chỉ là nó xảy ra sau khi đã thu đủ dữ liệu cho cả hai biến thể thay vì cắt ngang giữa chừng.

## 2. Kịch bản mở rộng

### 2.1 Network Service Scanning — T1046

| Mục | Nội dung |
|---|---|
| Công cụ | Nmap từ WSL2 |
| EventCode kỳ vọng | **Không có mặc định** — Sysmon/Windows không ghi log bị quét cổng trừ khi bật Windows Firewall logging (`pfirewall.log`) hoặc có cảm biến mạng riêng |
| Dọn dẹp | Không cần |

**Biến thể:** chưa đề xuất cho đến khi xác nhận có nguồn log để phát hiện. Nếu không có, loại khỏi phạm vi đo lường ở cổng quyết định tuần 4; chỉ giữ như minh họa pipeline nếu muốn.

### 2.2 Lateral Movement — T1021

| Mục | Nội dung |
|---|---|
| Công cụ | NetExec/nxc từ WSL2, cần credential quản trị hợp lệ |
| EventCode kỳ vọng | 4624 (Logon Type 3, Security log), Sysmon 1 nếu tạo service, **7045 (Service tạo mới, nằm trong System log, không phải Security)**, 5140/5145 (truy cập chia sẻ) |
| Dọn dẹp | Xóa service đã tạo trên Windows Server, đăng xuất phiên |

**Lưu ý thu thập log:** vì 7045 nằm ở System log, phải xác nhận `inputs.conf` của forwarder trên Windows Server có thu thập index `windows_system` (không chỉ Security/Sysmon), nếu không rule dựa trên 7045 sẽ không có dữ liệu để chạy.

**Biến thể:**

| STT | Biến thể | Nhãn chuẩn |
|---|---|---|
| 1 | Thực thi lệnh qua service (PsExec-style) | TP |
| 2 | Truy cập chia sẻ admin (`C$`), sao chép file rồi chạy | TP |
| 3 | Đăng nhập quản trị hợp lệ từ máy quản trị viên thật (nếu mô phỏng được) | FP |

## 3. Ghi chú về IP nguồn khi tấn công từ WSL2

- IP của WSL2: `<điền IP lấy được từ lệnh hostname -I>` — thường dạng `172.x.x.x` (dải NAT mặc định của WSL2), có thể đổi sau mỗi lần khởi động lại, **không hard-code vào luật SPL**.
- IP của máy thật (VMnet8): `192.168.53.1`
- IP của Win10: `192.168.53.20`
- IP của Windows Server: `192.168.53.10`
- Nếu WSL2 chạy chế độ NAT, Win10 có thể thấy nguồn tấn công là IP máy thật (`192.168.53.1`) thay vì IP dạng `172.x.x.x` của WSL2. **Bắt buộc** chạy thử 1 lần Hydra trước khi viết rule brute force (mục 1.4) để xác nhận giá trị `IpAddress` thực tế xuất hiện trong log 4625 — không giả định theo lý thuyết.

**Kết quả kiểm tra thực tế (2026-10-09):** WSL2 chạy NAT mặc định, Win10 ghi nhận
nguồn tấn công là **`192.168.53.1`** (IP máy thật) trong trường `IpAddress` của event 4625.
KHÔNG thấy IP `172.28.111.231` trong log.

**Quan sát bổ sung (2026-10-10):** IP WSL2 (`172.28.111.231`) không đổi sau khi
restart Windows host — do Hyper-V giữ nguyên GUID và MAC cho WSL2 VM. Tuy nhiên,
điều này không ảnh hưởng đến rule SPL vì IP WSL2 không bao giờ xuất hiện trong log.

Ghi mỗi lần chạy tấn công vào một file riêng (ví dụ `docs/run-log.md` hoặc CSV) để ghép alert với đúng lượt tấn công và dùng làm nhãn chuẩn khi đánh giá.

| Cột | Mục đích |
|---|---|
| `run_id` | Ghép alert với đúng lượt tấn công |
| Thời điểm bắt đầu / kết thúc | Tính time-to-detect |
| Kịch bản + biến thể | Biết đang đo cái gì |
| `run_set` | `main` (bộ chính, dùng cho Mốc 2 và Phần 3) hoặc `defender_sensitivity` (bộ phụ) — để lọc riêng khi phân tích, không gộp hai bộ |
| `defender_realtime` | `off` (bộ chính) / `on` (bộ phụ) — lấy từ `Get-MpPreference` ngay trước lượt chạy, không ghi theo trí nhớ |
| `defender_exclusions` | Để trống ở bộ chính; liệt kê path cụ thể ở bộ phụ (ví dụ `C:\AtomicRedTeam`) |
| `account_unlocked_before_run` | Chỉ áp dụng cho kịch bản Brute Force (mục 1.4) — có/không cần chạy `Unlock-ADAccount` trước lượt này |
| Kết quả mong đợi (TP/FP) | Nhãn chuẩn đối chiếu với alert thực tế |

Ví dụ hai dòng CSV (một dòng bộ chính, một dòng bộ phụ):

```csv
run_id,start_time,end_time,technique,variant,run_set,defender_realtime,defender_exclusions,expected_label
run-2026-10-20-001,2026-10-20T09:00:00+07:00,2026-10-20T09:02:30+07:00,T1059.001,encoded_command,main,off,,TP
run-2026-10-20-030,2026-10-20T14:10:00+07:00,2026-10-20T14:12:15+07:00,T1003.001,rundll32_comsvcs,defender_sensitivity,on,C:\AtomicRedTeam,TP
```

## Phụ lục: Cấu hình PSO cho Brute Force Lab

**1. Tạo tài khoản test và nhóm (chạy trên DC01):**

```powershell
New-ADUser -Name "test_bruteforce_target" -SamAccountName "test_bruteforce" `
    -UserPrincipalName "test_bruteforce_target@lab.local" `
    -AccountPassword (ConvertTo-SecureString "<set-your-own-password>" -AsPlainText -Force) `
    -Enabled $true

New-ADGroup -Name "Lab-Brute-Force-Targets" -GroupScope Global
Add-ADGroupMember -Identity "Lab-Brute-Force-Targets" -Members "test_bruteforce_target"
```

Lưu ý:
- Tên tài khoản dùng tiền tố `test_`, không dùng `svc_` — tiền tố `svc_` theo quy ước AD là cho tài khoản dịch vụ thật, dễ gây nhầm lẫn với hạ tầng khi đọc lại tài liệu sau này.
- Thay `<set-your-own-password>` bằng mật khẩu thật khi chạy; không commit mật khẩu plaintext vào file trong repo.
- `-Enabled $true` là bắt buộc — tài khoản disabled sẽ trả về `SubStatus 0xC0000072` thay vì `0xC000006A` (sai mật khẩu) trong sự kiện 4625, làm rule phân loại sai lý do đăng nhập thất bại.

**2. Tạo Fine-Grained Password Policy (PSO) và áp vào nhóm:**

```powershell
New-ADFineGrainedPasswordPolicy -Name "PSO-Lab-Brute-Force" `
    -Precedence 10 `
    -ComplexityEnabled $true `
    -MinPasswordLength 8 `
    -PasswordHistoryCount 0 `
    -LockoutThreshold 20 `
    -LockoutDuration "00:15:00" `
    -LockoutObservationWindow "00:15:00" `
    -ReversibleEncryptionEnabled $false

Add-ADFineGrainedPasswordPolicySubject -Identity "PSO-Lab-Brute-Force" -Subjects "Lab-Brute-Force-Targets"
```

Lưu ý:
- `Precedence` càng thấp thì PSO càng ưu tiên cao hơn khi một tài khoản thuộc nhiều PSO; số 10 chỉ là ví dụ — nếu lab đã có PSO khác, chọn số khác để tránh trùng.
- `ComplexityEnabled` và `MinPasswordLength` bắt buộc phải khai báo khi tạo PSO vì đây là policy mật khẩu đầy đủ, không chỉ riêng phần lockout; giá trị dùng ở đây tương đương chính sách mặc định để không vô tình nới lỏng yêu cầu mật khẩu.
- `LockoutThreshold = 20`, `LockoutDuration` và `LockoutObservationWindow` đều 15 phút, khớp với cấu hình đã chốt ở mục 1.4.

**3. Xác nhận PSO đã áp dụng đúng:**

```powershell
Get-ADUserResultantPasswordPolicy -Identity "test_bruteforce_target"
```

Kết quả cần thấy `LockoutThreshold = 20`. Nếu vẫn trả về giá trị của `Default Domain Policy`, PSO chưa được áp đúng — kiểm tra lại `Subjects` của PSO hoặc xác nhận tài khoản thực sự thuộc nhóm `Lab-Brute-Force-Targets`.
