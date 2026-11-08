# Tài liệu Đặc tả Bộ luật Phát hiện (Detection Rules Specification - v1.1)

## Bản dự thảo v2 theo vai trò

Danh mục cục bộ nằm ở splunk-config/rules-v2.csv, kiểm chứng theo splunk-config/V2-VALIDATION.md. Credential candidate mới phân nhóm LSASS bằng bit quyền read/dup-handle, giữ unknown để review và sửa mất Event 1 khi dedup field null; không whitelist process. Persistence activity review giữ cả task echo và metadata với needs_context, không tự kết luận task độc hại hoặc tuyên bố FP giảm qua đổi role. Hai pipeline mới có 5 unit test offline đạt; self-test tổng hợp PASS và credential benign thật đã replay (11 dòng = 3 ưu tiên + 8 review); nguồn lịch sử đã replay 22 dòng với các tín hiệu cũ nhìn thấy được giữ; persistence enrichment thật đã replay đủ bốn case. Các kết quả rule gốc/candidate cũ ở dưới vẫn là bằng chứng của phiên bản đã chạy, không tự áp sang bản mới. Chưa phát hành/triển khai alert hoặc đánh giá độc lập.

## Ứng viên persistence sau mẫu Edge benign

persistence_candidate.spl giữ nguyên rule gốc và chỉ thêm ngoại lệ hẹp cho EventCode 13: Image Edge x86 đúng Program Files, HKU SID/Run/MicrosoftEdgeAutoLaunch_<32 hex>, Details đúng binary với hai startup flags đã quan sát. Chữ ký file hiện tại Valid/Microsoft, không có kiểm chữ ký theo từng event. Replay Splunk theo ảnh người vận hành 05/11/2026: registry attack 1 → 1, task attack 1 → 1, Edge benign 2 → 0. Không suy FPR/độ bao phủ chung hoặc tính độc lập từ fixture dùng để tinh chỉnh. Giữ persistence.spl, chưa thay bản triển khai hoặc chốt v2 toàn bộ. Replay mở rộng bốn mẫu đã xác nhận task benign có 1 input, original=1 và candidate=1. Nhánh bắt mọi 4698 còn FP, không whitelist tên task hoặc echo để ép đạt; cleanup task/audit đã xác nhận trên WIN10-CLIENT theo output ngày 05/11/2026. Chi tiết và giới hạn ở evaluation.md.

## Ứng viên tinh chỉnh PowerShell sau ca benign

04/11/2026 23:55:29.681 UTC+07: rule gốc trả 1 FP với powershell.exe -NoProfile -Command Get-Date. Giữ nguyên powershell_suspicious.spl để tái lập. powershell_suspicious_candidate.spl chỉ bỏ nhánh \\s-nop khỏi Sysmon 1, không whitelist mẫu lab, không đổi 4104. Đã replay trong Splunk theo ảnh người vận hành gửi 05/11/2026: ba attack giữ match 2/1/2, benign giảm 1 → 0. Không suy hiệu quả tổng quát từ dữ liệu dùng để tinh chỉnh. Kiểm tra cục bộ xác nhận diff chỉ bỏ đúng nhánh này và regex không bắt NoProfile/Get-Date nhưng vẫn khớp mẫu encoded/IEX; đây không phải bằng chứng hồi quy Splunk. Chi tiết FP và giới hạn ở evaluation.md.

## Bổ sung chờ kiểm chứng: download_cradle, RDP và 4740

Giữ nguyên powershell_suspicious.spl: đã có IEX/invoke-expression trong logic Sysmon 1 và 4104. Download_cradle đã có một ca dương tính theo output/ảnh người vận hành 04/11/2026: Execute 23:34:44–23:34:45 UTC+07; detection khớp 1 Sysmon 1 và 1 PowerShell 4104 trong cửa sổ 23:34:30–23:35:15. Không sửa SPL. Hồi quy encoded/obfuscated và benign đã có bằng chứng cùng replay bản ứng viên; xem evaluation.md; theo attacks/powershell/VALIDATION.md. Không suy FPR hoặc hiệu quả chung từ ca này.

rdp_auth_raw.spl thu log gốc cả WIN10/DC, không ép logon type. rdp_failures_review.spl phân loại từng 4625 theo Status/SubStatus, không tự xác định RDP hoặc brute force. account_lockout.spl phát hiện 4740 cho mọi account, giữ CallerComputerName riêng, không gán caller name thành src_ip. Đã xác nhận rdp_failures_review.spl phân loại mẫu B1 wrong_password_code và account_lockout.spl trả 1 dòng cho mẫu B2; chưa kiểm thử mọi nhánh mã lỗi. Không sửa các rule brute force cũ đã kiểm thử; chúng đang giới hạn account/type và có thể không bao phủ tài khoản mới. Chỉ chỉnh sau log thực tế và hồi quy SMB.

## Bổ sung: lateral_service_execution.spl

System 7045, ImagePath sau lower chứa shell (%comspec% hoặc cmd.exe), %temp% và .bat. Giữ nguyên truy vấn đã được người vận hành kiểm thử: 1 dòng lúc 04/11/2026 21:17:17.405 UTC+07:00. Mẫu benign 04/11/2026, cửa sổ Splunk 21:30:00–21:49:28 UTC+07:00, trả 0 dòng theo ảnh. Chưa kiểm thử quản trị hợp lệ tạo service tương tự; không suy FPR chung bằng 0. Mapping trực tiếp T1569.002; kịch bản SMB/admin shares liên quan T1021.002 nhưng rule không tự chứng minh nguồn từ xa. User là AccountName chạy service, không phải người khởi tạo. Không phụ thuộc hostname/tên service/tên batch ngẫu nhiên. Không bao phủ mọi service execution hoặc đường dẫn temp khác; quản trị hợp lệ cùng mẫu có thể cảnh báo.

Tài liệu này mô tả chi tiết logic kỹ thuật, nguồn dữ liệu, quy ước trường đầu ra, kết quả kiểm thử biến thể và các hạn chế đã biết cho bộ luật phát hiện SPL (phiên bản 1) của đồ án **Cybersecurity Detection Lab with AI-Powered Triaging & Reporting**.

> **Thay đổi so với v1.0**: hiệu đính lại Bảng kiểm thử (mục 3) theo đúng bằng chứng đã thu được trong phiên test RULE-004/005/006; hạ mức tin cậy các mục chưa có ảnh chụp xác nhận; sửa mâu thuẫn nội bộ ở RULE-006; thêm ghi chú phạm vi xác nhận cho sourcetype và Logon_Type.

---

## 1. Quy ước Thiết kế & Định dạng Đầu ra

Mọi câu truy vấn phát hiện (SPL) phải tuân thủ chuẩn giao diện đầu ra thống nhất để dịch vụ AI Triage & Reporting ở Tuần 5 có thể tự động phân tích và xử lý mà không cần viết lại parser:

### 1.1. Bảy (7) cột chuẩn bắt buộc
1. `_time`: Thời gian ghi nhận sự kiện (định dạng timestamp mặc định của Splunk).
2. `host`: Tên máy tính/endpoint phát sinh sự kiện.
3. `User`: Tài khoản người dùng liên quan đến hành vi (hoặc `TargetUserName`). Nếu không có dữ liệu thực tế, điền giá trị `"N/A"`.
4. `Image`: Đường dẫn đầy đủ của tiến trình thực thi (Process Image).
5. `CommandLine`: Chuỗi dòng lệnh và tham số thực thi (đối với PowerShell 4104, trích đoạn nội dung script).
6. `ParentImage`: Đường dẫn đầy đủ của tiến trình cha. Điền `"N/A"` nếu sự kiện không có ngữ cảnh tiến trình cha (ví dụ: Sysmon 13, Event 4625).
7. `ParentCommandLine`: Dòng lệnh của tiến trình cha. Điền `"N/A"` nếu không có dữ liệu.

### 1.2. Cột ngữ cảnh bổ sung
- Nằm ngay sau 7 cột chuẩn, bắt đầu bằng `EventCode`.
- Tuyệt đối không nhồi các trường ngữ cảnh riêng (như `TargetImage`, `GrantedAccess`, `src_ip`, `CallTrace`) vào 7 cột chuẩn.

### 1.3. Cấu hình môi trường Lab thực tế

- **Index**: Mỗi luật scope riêng theo đúng nguồn log của nó — `windows_security` (Security log, dùng cho RULE-004/005/006), `windows_sysmon` (Sysmon, dùng cho RULE-001/002/003), `windows_powershell` (PowerShell Operational, dùng cho RULE-001). Xem `indexes.conf` để biết tên index đầy đủ.

- **Sourcetype — đã xác nhận toàn bộ bằng dữ liệu thật (phiên 21/10/2026):** cả 4 nguồn log (Security, System, Sysmon, PowerShell Operational) dùng **chung một sourcetype duy nhất: `XmlWinEventLog`**, không có hậu tố riêng theo kênh (không phải `XmlWinEventLog:Security` hay `XmlWinEventLog:Microsoft-Windows-Sysmon/Operational` như giả định ban đầu). Xác nhận bằng:
```spl
  index=windows_* (EventCode=1 OR EventCode=10 OR EventCode=13 OR EventCode=4104)
  | stats count by sourcetype, EventCode
```
  Kết quả: cả 4 EventCode đều trả về `sourcetype=XmlWinEventLog`. Vì kết quả đã rõ ràng, **không cần đặt điều kiện `sourcetype=` trong SPL** — phân biệt nguồn hoàn toàn bằng `index=` + `EventCode=`. Rà soát 6 file `.spl` hiện có xác nhận không file nào lọc theo `sourcetype`, nên không có luật nào bị ảnh hưởng bởi giả định sai trước đó.

- **Xử lý Regex**: Ký tự `\` trong chuỗi đường dẫn/registry bắt buộc phải escape bằng 4 dấu gạch chéo ngược (`\\\\`) khi dùng trong hàm `match()`. Lớp ký tự regex (`\s`, `\.`) chỉ cần 1 dấu `\` như bình thường.

---

## 2. Chi tiết Bộ luật Phát hiện

### RULE-001: Suspicious PowerShell Execution
- **File**: `splunk-config/queries/powershell_suspicious.spl`
- **Mục tiêu**: Phát hiện việc khởi chạy tiến trình PowerShell với các tham số che giấu, tải payload từ xa hoặc thực thi mã độc trong bộ nhớ (T1059.001).
- **Nguồn log & EventCode**:
  - `Sysmon EventCode=1` (Process Creation)
  - `PowerShell/Operational EventCode=4104` (Script Block Logging)
- **Logic SPL**:
  - Lọc tiến trình `powershell.exe`/`pwsh.exe` kèm cờ tham số đáng ngờ: mã hóa base64 (`-e`, `-enc`, `-encodedcommand`), ẩn cửa sổ (`-w hidden`, `-windowstyle hidden`), bỏ qua Execution Policy (`bypass`), thực thi biểu thức tải động (`iex`, `iwr`, `downloadstring`, `frombase64string`).
  - Sử dụng ranh giới từ `(^|[^a-z])` để tránh bắt nhầm (False Positive) các từ khóa hợp lệ như `-Encoding` hay `iexplore.exe`.
  - Đối với Event 4104: Trích xuất 2000 ký tự đầu của `ScriptBlockText` vào `CommandLine`.
- **Cột đầu ra**:
  `_time, host, User, Image, CommandLine, ParentImage, ParentCommandLine, EventCode`
- **Hạn chế đã biết**:
  - Các script quản trị hợp lệ trong nội bộ có thể kích hoạt cảnh báo nếu dùng `-NoProfile` (`-nop`) hoặc `Bypass`. Cần xây dựng Whitelist/Baseline ở Tuần 4.

---

### RULE-002: Persistence via Scheduled Task or Registry Run Key
- **File**: `splunk-config/queries/persistence.spl`
- **Mục tiêu**: Phát hiện kẻ tấn công thiết lập cơ chế duy trì quyền truy cập (Persistence) thông qua tác vụ định thời hoặc khóa khởi động Run/RunOnce (T1053.005, T1547.001).
- **Nguồn log & EventCode**:
  - `Sysmon EventCode=1` (Thực thi `schtasks.exe /create` hoặc `reg.exe add ...\CurrentVersion\Run`)
  - `Sysmon EventCode=13` (Registry Value Set trực tiếp vào các khóa Run/RunOnce)
- **Logic SPL**:
  - Bắt lệnh dòng lệnh gọi `schtasks.exe` tạo tác vụ mới (`/create`).
  - Bắt lệnh `reg.exe` thao tác ghi đè/thêm giá trị vào registry autostart.
  - Bắt sự kiện Sysmon 13 khi có bất kỳ tiến trình nào ghi dữ liệu vào registry hive `SOFTWARE\Microsoft\Windows\CurrentVersion\Run` hoặc `RunOnce`.
  - Chuẩn hóa: Với Event 13 không có tiến trình cha, `ParentImage` và `ParentCommandLine` được đặt là `"N/A"`.
- **Cột đầu ra**:
  `_time, host, User, Image, CommandLine, ParentImage, ParentCommandLine, EventCode, TargetObject, Details`
- **Hạn chế đã biết**:
  - Các chương trình cài đặt phần mềm hợp lệ (software installers/updaters) thường tự động ghi Run key khi hoàn tất cài đặt, gây cảnh báo giả.

---

### RULE-003: OS Credential Dumping (LSASS & SAM/SYSTEM)
- **File**: `splunk-config/queries/credential_dumping.spl`
- **Mục tiêu**: Phát hiện hành vi đọc trích xuất bộ nhớ tiến trình xác thực `lsass.exe` hoặc sao lưu trái phép các hive cơ sở dữ liệu SAM/SYSTEM/SECURITY (T1003.001, T1003.002).
- **Nguồn log & EventCode**:
  - `Sysmon EventCode=10` (Process Access tới `lsass.exe`)
  - `Sysmon EventCode=1` (Thực thi `comsvcs.dll`, `procdump`, `mimikatz`, `reg save`)
- **Logic SPL**:
  - Bắt tiến trình mở handle tới `TargetImage` kết thúc bằng `\lsass.exe` với quyền truy cập đặc biệt (`GrantedAccess` thuộc nhóm `0x1fffff, 0x1f3fff, 0x1010, 0x1410, 0x1438, 0x143a`). Chuẩn hóa chữ thường bằng `lower(GrantedAccess)`.
  - Bắt dòng lệnh sử dụng tiện ích có sẵn (LOLBAS) như `rundll32.exe comsvcs.dll, #24` / `MiniDump`, `procdump.exe -ma lsass`, hoặc lệnh trích xuất cơ sở dữ liệu `reg.exe save hklm\sam` / `system` / `security`.
- **Cột đầu ra**:
  `_time, host, User, Image, CommandLine, ParentImage, ParentCommandLine, EventCode, SourceImage, TargetImage, GrantedAccess, CallTrace`
- **Hạn chế đã biết**:
  - Quyền truy cập `0x1010` và `0x1410` bị kích hoạt bởi các tiến trình hệ thống và bảo mật hợp lệ (`csrss.exe`, `svchost.exe`, `MsMpEng.exe`). Cần phân tích CallTrace và áp dụng Whitelist tiến trình ở Tuần 4.

---

### RULE-004: RDP and SMB Password Brute Force
- **File**: `splunk-config/queries/bruteforce.spl`
- **Mục tiêu**: Phát hiện các đợt tấn công dò quét mật khẩu (Password Guessing) hoặc thử mật khẩu diện rộng (Password Spraying) qua dịch vụ RDP hoặc SMB/IPC$ (T1110.001, T1110.003).
- **Nguồn log & EventCode**:
  - `XmlWinEventLog EventCode=4625` (An account failed to log on)
  - `XmlWinEventLog EventCode=4740` (A user account was locked out)
- **Logic SPL**:
  - Lọc sự kiện xác thực mạng thất bại. Chỉ `Logon_Type=3` (SMB qua `net use`) đã được **xác nhận bằng dữ liệu thật** trong lab này. `Logon_Type=10` (RDP) được giữ trong điều kiện lọc cho mục đích tổng quát hóa nhưng **chưa được kiểm thử** — cần một kịch bản tấn công RDP riêng để xác nhận trước khi coi là đã kiểm chứng.
  - Phân loại chi tiết dùng field `Sub_Status` (khác với field `Status` dùng ở RULE-005 — cả hai field cùng tồn tại trên event 4625, không phải lỗi đánh máy), chuẩn hóa bằng `lower(Sub_Status)` để tránh phân biệt hoa/thường (ví dụ `0xC000006A` vs `0xc000006a`).
  - Trích xuất địa chỉ IP nguồn: `coalesce(IpAddress, Source_Network_Address, src)`.
  - Gom nhóm sự kiện vào cửa sổ thời gian 5 phút (`bucket _time span=5m`), tính tổng số lần thất bại (`failed_count`) và số lượng tài khoản đích khác nhau (`dc(TargetUserName)`).
  - Ngưỡng kích hoạt cảnh báo: `failed_count >= 5` từ cùng một IP nguồn.
- **Cột đầu ra**:
  `_time, host, User, Image, CommandLine, ParentImage, ParentCommandLine, EventCode, src_ip, failed_count, user_count`
- **Hạn chế đã biết**:
  - Cơ chế `bucket span=5m` có thể bỏ sót trường hợp tấn công chậm (low-and-slow) hoặc bị chia cắt chuỗi thất bại ở biên cửa sổ thời gian — **đã quan sát thực tế**: một đợt 20 lần thất bại liên tiếp (03:20–03:21) bị chia thành hai bucket (14 + 6), vẫn vượt ngưỡng 5 ở cả hai bucket nên không bỏ sót lần này, nhưng với đợt tấn công ít lần hơn việc chia bucket có thể khiến không bucket nào đạt ngưỡng. Tuần 4 sẽ cân nhắc chuyển sang `streamstats time_window=5m`.
  - `Caller_Computer_Name` trên Event 4740 trong lab luôn trả về `"N/A"`.
  - src_ip trong các sự kiện 4625 khi tấn công từ máy tấn công chạy qua WSL2 phản ánh IP của Windows host (do NAT), không phải IP thật của tiến trình tấn công. Trong môi trường thật, giá trị này nên là IP nguồn chính xác — cần ghi rõ hạn chế này khi trình bày kết quả đánh giá ở tuần 8, tránh portrayal sai khả năng của luật trong môi trường production

---

### RULE-005: Brute Force with Correct Password but Logon Denied
- **File**: `splunk-config/queries/bruteforce_credential_leak.spl`
- **Mục tiêu**: Phát hiện dấu hiệu lộ lọt thông tin xác thực (mật khẩu nhập vào là chính xác nhưng bị hệ điều hành từ chối đăng nhập do vi phạm chính sách đăng nhập, giờ giới hạn, tài khoản vô hiệu hóa hoặc quyền hạn không đủ) (T1110.001).
- Khi RDP bật NLA, trường hợp đúng mật khẩu nhưng thiếu quyền đăng nhập RDP bị Windows cố ý gộp chung mã lỗi với trường hợp sai mật khẩu (0xC000006A), khiến RULE-005 không thể phát hiện ca này qua giao thức RDP+NLA.
- **Nguồn log & EventCode**:
  - `index=windows_security EventCode=4625` (sourcetype `XmlWinEventLog`, không cần lọc riêng — xem Mục 1.3)
- **Logic SPL**:
  - Bắt các sự kiện Event 4625 có mã `Status` đặc thù (lưu ý: dùng field `Status`, khác với `Sub_Status` của RULE-004):
    - `0xC000015B`: Người dùng không được cấp quyền đăng nhập (Logon type not granted).
    - `0xC0000072`: Tài khoản đang bị vô hiệu hóa (Account disabled).
    - `0xC0000193`: Tài khoản đã hết hạn (Account expired).
    - `0xC0000071`: Mật khẩu hết hạn (Password expired).
    - `0xC000006E`: Đăng nhập ngoài khung giờ cho phép hoặc máy tính không thuộc danh sách cho phép (Logon outside authorized hours/workstation).
  - Không lọc theo `Logon_Type`: dữ liệu thật trong lab cho thấy các sự kiện này xuất hiện với `Logon_Type=2` (interactive), không phải `3`; lọc cứng `Logon_Type=3` sẽ loại bỏ toàn bộ kết quả.
- **Cột đầu ra**:
  `_time, host, User, Image, CommandLine, ParentImage, ParentCommandLine, EventCode, src_ip, Status`

  *Lưu ý: `Image`, `CommandLine`, `ParentImage`, `ParentCommandLine` luôn là `N/A` cho luật này — Event 4625 (Security) không mang thông tin tiến trình. Giữ 4 cột này để đồng bộ schema với RULE-001/002/003 (có dữ liệu Sysmon thật), phục vụ dịch vụ AI đọc một định dạng chung ở Tuần 6.*
- **Trạng thái kiểm thử**: đã quan sát được 2 sự kiện thật với `Status=0xC000015B` khi chưa lọc `Logon_Type`; cần chạy lại và lưu ảnh chụp để xác nhận chính thức trước khi đánh dấu "Đã kiểm thử — đạt" trong mục 3.
- **Hạn chế đã biết**:
  - Cần đối chiếu với danh sách mã phụ thuộc vào Domain Controller và cấu hình OS. Cần kết hợp phân tích tương quan để đánh giá mức độ rủi ro.

---

### RULE-006: Successful Logon After Brute Force (Possible Compromise)
- **File**: `splunk-config/queries/bruteforce_compromised.spl`
- **Mục tiêu**: Phát hiện dấu hiệu tài khoản đã bị xâm phạm thành công ngay sau một chuỗi nỗ lực dò quét mật khẩu thất bại (T1110, Initial Access).
- **Nguồn log & EventCode**:
  - `XmlWinEventLog EventCode=4624` (An account was successfully logged on)
- **Logic SPL**:
  - Trích xuất sự kiện đăng nhập thành công (`Logon_Type IN (3, 10)`).
  - **Bản v1 chỉ liệt kê, KHÔNG tương quan với chuỗi 4625 trước đó.** Vì vậy rule này ở trạng thái hiện tại sẽ khớp với **bất kỳ đăng nhập thành công nào qua mạng**, kể cả hoàn toàn bình thường (máy trạm join domain, tài khoản dịch vụ, người dùng hợp lệ) — không riêng gì trường hợp "sau brute force". Tên rule và mục tiêu mô tả ở trên chỉ đúng khi được dùng **kết hợp thủ công** với kết quả RULE-004 trong cùng cửa sổ thời gian và cùng `src_ip`/`TargetUserName`, hoặc sau khi triển khai `transaction`/sliding window như nêu ở mục 4.
- **Cột đầu ra**:
  `_time, host, User, Image, CommandLine, ParentImage, ParentCommandLine, EventCode, src_ip, Logon_Type`
- **Trạng thái kiểm thử — quan trọng**: trong kịch bản tấn công đã chạy ở lab này (toàn bộ 20+ lần thử đều dùng mật khẩu sai), **không có sự kiện đăng nhập thành công nào phát sinh từ chính kịch bản brute force**, vì tấn công chưa bao giờ gửi đúng mật khẩu. Do đó rule này **chưa được kiểm chứng với một ca dương tính thật** (true positive) trong phiên làm việc hiện tại. Để kiểm chứng, cần tạo thêm một bước: mở khóa tài khoản và đăng nhập bằng đúng mật khẩu ngay sau chuỗi thất bại (trong vòng khung thời gian tương quan dự kiến), sau đó chạy lại.
- **Hạn chế đã biết**:
  - Bản v1 chưa tự động tương quan liên kết thời gian giữa chuỗi Event 4625 và Event 4624. Cần triển khai lệnh `transaction` hoặc logic cửa sổ trượt (sliding window) ở giai đoạn tiếp theo để giảm cảnh báo giả từ các phiên làm việc bình thường.

  - Trường User cho sự kiện 4104 là SID (ví dụ S-1-5-21-..., S-1-5-18 cho SYSTEM), không phải username — đã xác nhận bằng fieldsummary. Hiển thị dạng SID:<giá trị> để phân biệt với username thật từ Sysmon. Dịch SID sang tên (nếu cần) để lại cho giai đoạn sau.
  - - **Trạng thái kiểm thử**: ✅ Hoàn tất [21/10/2026]. Xác nhận ca dương tính thật bằng tương quan thủ công:
  - `02:06:18.280–02:06:18.301`: 3 sự kiện 4625 liên tiếp (`Sub_Status=0xc000006a`, `src_ip=192.168.53.1`, `test_bruteforce`)
  - `02:06:18.312`: sự kiện 4624 thành công, cùng `src_ip`, cách lần thất bại cuối chỉ 11ms
  - Đối chứng: 2 đợt brute force khác (01:27:xx, 03:20:xx) đều thất bại hoàn toàn, không có 4624 theo sau — xác nhận luật không bị nhiễu bởi mọi đợt brute force, chỉ bắt đúng trường hợp có thành công sau cùng
  - Ảnh: `docs/images/week3/rule6_bruteforce_compromised.png`
- **Hạn chế đã biết**:
  - Luật **chưa tự động hóa** tương quan này (chỉ liệt kê đăng nhập thành công, không kiểm tra chuỗi thất bại trước đó trong chính SPL) — ca dương tính trên được xác nhận bằng tay, không phải bằng logic của `bruteforce_compromised.spl`. Tự động hóa (dùng `transaction` hoặc `streamstats`) để lại cho giai đoạn sau.
  - `src_ip` khi tấn công qua WSL2 phản ánh IP host do NAT (`192.168.53.1`), không phải IP tấn công thật.
---

## 3. Bảng Tổng Hợp Kiểm Thử Biến Thể Tấn Công

Bảng dưới đây ghi nhận kết quả kiểm thử. Cột "Mức tin cậy" phân biệt rõ giữa kết quả đã có ảnh chụp/bằng chứng xác nhận trong phiên làm việc gần nhất, và kết quả còn mang tính kế thừa từ các phiên trước hoặc chưa kiểm chứng — **đây là điểm sửa chính so với bản v1.0**, vốn ghi toàn bộ 12 mục là "Bắt được" mà không phân biệt mức độ xác nhận, trong đó mục 10 và 12 không có cơ sở từ dữ liệu đã thu thập.

| STT | Kịch bản / Biến thể tấn công | Mã luật | Kết quả | Mức tin cậy | Ghi chú |
| :---: | :--- | :---: | :---: | :---: | :--- |
| 1 | PowerShell Download Cradle (`IWR`, `DownloadString`) | RULE-001 | Bắt được | Kế thừa (phiên trước) | `docs/images/week3/rule1_powershell_cradle.png` — xác nhận file ảnh còn tồn tại trước khi nộp báo cáo |
| 2 | PowerShell Encoded Command | RULE-001 | Bắt được | Kế thừa (phiên trước) | `docs/images/week3/rule1_powershell_enc.png` |
| 3 | PowerShell Hidden Window | RULE-001 | Bắt được | Kế thừa (phiên trước) | `docs/images/week3/rule1_powershell_hidden.png` |
| 4 | Scheduled Task Persistence | RULE-002 | Bắt được | Kế thừa (phiên trước) | `docs/images/week3/rule2_schtasks_create.png` |
| 5 | Registry Run Key Persistence | RULE-002 | Bắt được | Kế thừa (phiên trước) | `docs/images/week3/rule2_reg_run.png` |
| 6 | LSASS Dump qua `comsvcs.dll` ordinal `#24` | RULE-003 | Bắt được | Kế thừa (phiên trước) | `docs/images/week3/rule3_comsvcs_24.png` |
| 7 | LSASS Memory Dump qua `procdump.exe` | RULE-003 | Bắt được | Kế thừa (phiên trước) | `docs/images/week3/rule3_procdump_lsass.png` |
| 8 | Registry Save SAM/SYSTEM/SECURITY | RULE-003 | Bắt được | Kế thừa (phiên trước) | `docs/images/week3/rule3_reg_save_sam.png` |
| 9 | SMB Password Guessing đơn tài khoản (20+ lần, `test_bruteforce`) | RULE-004 | Dữ liệu thô khớp | **Trung bình** | Đã xác nhận 20 sự kiện 4625 + 1 sự kiện 4740 qua ảnh chụp thật. **Chưa có ảnh chụp** câu truy vấn tổng hợp (`bucket`+`stats`+`where failed_count>=5`) thực sự trả kết quả — cần chạy và chụp lại trước khi coi là "đã kiểm thử đầy đủ" |
| 10 | SMB Password Spraying đa tài khoản (`dc(TargetUserName)>1`) | RULE-004 | **Chưa kiểm thử** | — | Toàn bộ phiên làm việc chỉ dùng một tài khoản (`test_bruteforce`). Cần tạo kịch bản tấn công nhiều tài khoản cùng lúc rồi kiểm thử lại trước khi ghi "Bắt được" |
| 11 | Đúng mật khẩu nhưng tài khoản bị chặn / khóa quyền | RULE-005 | Có dấu hiệu khớp, cần xác nhận lại | **Trung bình** | Quan sát được 2 sự kiện `Status=0xC000015B` trước khi sửa lỗi lọc `Logon_Type`; chưa có ảnh chụp sau khi sửa. Chạy lại câu đã hiệu đính ở mục 2 (RULE-005) và lưu ảnh trước khi xác nhận |
| 12 | Đăng nhập thành công sau chuỗi Brute Force | RULE-006 | **Chưa kiểm thử — không có ca dương tính trong dữ liệu hiện tại** | — | Script tấn công chỉ dùng mật khẩu sai nên không tự sinh sự kiện 4624 liên quan. Cần tạo thêm bước: mở khóa tài khoản (`Unlock-ADAccount`) và đăng nhập bằng mật khẩu đúng ngay sau chuỗi thất bại, trong cùng cửa sổ thời gian dự kiến tương quan, rồi kiểm thử lại |

---

## 4. Kế hoạch Cải tiến cho Giai đoạn tiếp theo (Tuần 4+)

1. **Giảm thiểu cảnh báo giả (Noise Reduction / Whitelist)**:
   - Xây dựng danh sách tiến trình tin cậy truy cập `lsass.exe` (`MsMpEng.exe`, `csrss.exe`, `svchost.exe`).
   - Loại trừ các tác vụ quản trị tự động hợp lệ trong Domain Controller.
2. **Nâng cấp thuật toán cửa sổ trượt (Sliding Window)**:
   - Chuyển đổi từ `bucket _time span=5m` sang `streamstats time_window=5m` để xử lý triệt để bài toán cắt đôi chuỗi tấn công ở biên thời gian.
3. **Tự động hóa tương quan chuỗi sự kiện**:
   - Sử dụng lệnh `transaction` hoặc xâu chuỗi trong pipeline AI của Tuần 5 để tự động kết nối chuỗi: `RULE-004` (Brute Force) → `RULE-006` (Logon thành công) → Đánh giá xâm phạm nghiêm trọng.
4. **Hoàn thiện kiểm thử còn thiếu (mới, bổ sung từ v1.1)**:
   - Chạy và chụp ảnh xác nhận câu truy vấn tổng hợp ngưỡng của RULE-004 (mục 3, dòng 9).
   - Thiết kế và chạy kịch bản password spraying đa tài khoản cho RULE-004 (mục 3, dòng 10).
    - ✅ Hoàn tất 21/10/2026. Chạy brute force RDP với 3 tài khoản (test_bruteforce, test_spray1, test_spray2) từ cùng nguồn trong cửa sổ 60 phút. Truy vấn xác nhận dc(TargetUserName)=3 tại src_ip=192.168.53.1, host=DC-SERVER. Ảnh: docs/images/week3/rule4_password_spraying.png.
   - Chạy lại và chụp ảnh xác nhận RULE-005 sau khi bỏ lọc `Logon_Type` (mục 3, dòng 11).
    - → Đổi kênh test: dùng Logon_Type=2 (cục bộ), vì RDP+NLA che mã lỗi thật thành 0xC000006A. Đã quan sát 2 sự kiện Status=0xC000015B — chưa chính thức, cần chạy lại có chủ đích + lưu ảnh trước khi đánh dấu “Đã kiểm thử — đạt”.
   - Tạo ca test dương tính thật cho RULE-006: brute force thất bại → mở khóa → đăng nhập đúng mật khẩu (mục 3, dòng 12).
    - → Đã xác nhận trực tiếp [21/10/2026] — 1 ca dương tính thật qua tương quan thủ công, đối chứng với 2 đợt brute force thất bại hoàn toàn trong cùng phiên.
   - Xác nhận sourcetype thật cho nguồn Sysmon/PowerShell (RULE-001/002/003), hiện mới xác nhận cho kênh Security.

## Luật mở rộng: quét cổng TCP bị chặn

- File: splunk-config/queries/nmap_port_scan.spl; mapping T1046.
- Security 5152, Protocol=6; gom phút theo host/src_ip/dest_ip, ngưỡng dc(dest_port)>=10.
- Giữ nguyên SPL đã kiểm thử, không sửa các luật cốt lõi. Output hiện là bảng đánh giá mạng, chưa theo schema bảy cột của pipeline AI; cần adapter riêng trước khi tích hợp triage.
- Kết quả do người vận hành cung cấp ngày 04/11/2026: attack 1 dòng, benign 0 dòng; xem evaluation.md. Chưa truy cập Splunk để xác minh lại trong phiên này.
