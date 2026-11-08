# Báo cáo kết quả tuần 4

**Dự án:** cybersecurity-ai-soc-lab

**Nội dung:** Đối chứng dữ liệu bình thường, chốt SPL v2 và pilot dữ liệu ngoài lab

**Ngày lập báo cáo:** 05/11/2026

**Múi giờ trình bày:** UTC+07:00, trừ khi ghi rõ UTC

## 1. Kết quả tổng quát

Tuần 4 đã hoàn thành các kết quả kiểm thử/replay và pilot được trình bày trong báo cáo, đồng thời chốt cục bộ snapshot rule/manifest. Tuy nhiên, **chưa đóng tuần 4 vô điều kiện**: runner lateral mới chưa chạy thật và chưa xác minh cleanup; mốc local/remote và working tree còn phải được quản lý riêng. Các việc tồn đọng có mã và điều kiện đóng trong [TODO tuần 4](week4-open-items.md), tiến độ tuần 3/4 tại [tài liệu theo dõi repo](cau-truc-repo-muc-tieu.md). Kết quả được ghi nhận từ output, ảnh Splunk do người vận hành cung cấp, các báo cáo pilot đã lưu và kiểm tra offline trong repo.

Bộ v2 gồm chín vai trò phát hiện hoặc review. Các truy vấn gốc được giữ để đối chiếu. Thay đổi tập trung vào bỏ tín hiệu PowerShell quá rộng, bổ sung ngưỡng sai mật khẩu, bảo toàn các dòng credential activity thiếu field và phân biệt vai trò cảnh báo ưu tiên với hoạt động cần review. Không ép các mẫu benign phải trả về không dòng bằng cách whitelist rộng.

Pilot OTRF đã nạp 6.026 bản ghi vào index riêng và chạy được pipeline credential đã chốt. Đây là kết quả kiểm tra tương thích định dạng và field. Chưa có phép đo detection rate, false-positive rate hoặc đánh giá độc lập trên holdout. Runner lateral mới chỉ được kiểm tra offline; bằng chứng thực thi thủ công trước đó được ghi riêng.

## 2. Mục tiêu và môi trường

Mục tiêu tuần 4 là dùng dữ liệu hoạt động bình thường để đánh giá nhiễu của SPL tuần 3, tinh chỉnh có căn cứ và chốt phiên bản v2. Đồng thời, dự án cần quyết định giữ hoặc bỏ lateral movement và chạy một pilot công khai có giới hạn để kiểm tra khả năng nạp dữ liệu, mapping field và thực thi SPL trước giai đoạn đánh giá chính thức.

| Thành phần | Cấu hình sử dụng |
|---|---|
| Windows host | LAPTOP-231K3QCJ; mã nguồn tại D:\project1\cybersecurity-ai-soc-lab |
| Máy điều khiển | WSL; có NetExec, Hydra và Nmap |
| Domain Controller | DC-SERVER, 192.168.53.10 |
| Windows client | WIN10-CLIENT, 192.168.53.20, Windows 10 Pro |
| Domain | lab.local / LAB |
| Nguồn lưu lượng lab đã quan sát | 192.168.53.1 |
| Index lab | windows_security, windows_sysmon, windows_powershell, windows_system |
| Index pilot | external_validation |

Timestamp UTC trong script và thời gian hiển thị Splunk được đối chiếu khi chọn cửa sổ truy vấn. Các query replay dùng epoch cố định để tránh nhầm với Time picker. Không coi timestamp lịch sử thiếu thông tin múi giờ là UTC đã được xác minh.

## 3. Dữ liệu bình thường và phương pháp đối chứng

Bộ benign gồm normal_logons, admin_powershell và scheduled_tasks. Cửa sổ đối chứng chính trên WIN10/DC là 04/11/2026, 21:30:00–21:49:30, tương ứng epoch 1793802600–1793803770. Mẫu scheduled task riêng được tạo ngày 05/11/2026 lúc khoảng 02:45:23 sau khi bật audit cần thiết.

Quy trình gồm kiểm log gốc, chạy rule gốc, xác định nguyên nhân khớp, chuẩn bị candidate rồi replay các mẫu đã có bằng chứng. Self-test tổng hợp được dùng để kiểm nhánh và tình huống thiếu field; kết quả này được tách khỏi replay Windows thật và kiểm tra offline Python/Bash.

Số raw events, số dòng sau dedup và số bucket đạt ngưỡng được ghi riêng. Không xem các đơn vị này là số cuộc tấn công hoặc số scheduled alerts đã kích hoạt.

## 4. Kết quả PowerShell

### 4.1. Biến thể download cradle

WIN10 tải script vô hại từ HTTP server nội bộ 192.168.53.1:8080. Payload chỉ in marker SOC_LAB_DOWNLOAD_CRADLE_V1 và hostname. Bước Preflight kiểm HTTP/hash riêng; bước Execute sau đó xác nhận marker và WIN10-CLIENT. Không tải mã từ Internet, thu thập credential hoặc tạo persistence trong kịch bản này.

Log gốc có Sysmon EventCode 1 và PowerShell EventCode 4104. Rule PowerShell gốc khớp một dòng mỗi loại trong ca download cradle đã kiểm. Bằng chứng execution cục bộ và kết quả search được ghi nhận riêng.

### 4.2. Tinh chỉnh và hồi quy

Nhánh regex `\s-nop` của rule gốc bắt cả `-NoProfile` trong lệnh PowerShell quản trị hợp lệ. Candidate bỏ tín hiệu này khi nó đứng riêng, giữ các heuristic encoded command, download, expression và những tín hiệu khác của rule. Replay bốn mẫu cho kết quả:

| Mẫu | Số match rule gốc | Số match candidate |
|---|---:|---:|
| download_cradle | 2 | 2 |
| encoded_command | 1 | 1 |
| obfuscated | 2 | 2 |
| benign_admin_powershell | 1 | 0 |

Candidate giữ tín hiệu trên ba mẫu attack lab và không còn khớp mẫu admin PowerShell đã chọn. Kết quả không chứng minh độ bao phủ mọi kỹ thuật PowerShell hoặc FPR chung bằng không. Event 4104 của encoded command có thể chỉ chứa payload đã giải mã, vì vậy không bắt buộc mọi event của một ca phải khớp heuristic.

## 5. RDP, account lockout và ngưỡng brute force

### 5.1. Hai bài kiểm thử tách biệt

B1 dùng tài khoản chuyên dụng test_rdp_b1 để tạo thất bại đăng nhập RDP có kiểm soát. Event 4625 trên WIN10 cho thấy LogonType=3, NTLM, Status=0xc000006d và SubStatus=0xc000006a, nguồn 192.168.53.1. Kết quả xác nhận mã sai mật khẩu; không ép RDP thất bại phải có LogonType=10. Trong cửa sổ đã tra cục bộ trên DC chưa thấy 4776.

B2 dùng test_lockout riêng để chủ động kiểm thử khóa tài khoản. Chính sách hiệu lực PSO-Lab-Brute-Force có ngưỡng 20 và observation window/lockout duration 15 phút; domain default có threshold 0. Không đổi chính sách khóa toàn domain để phục vụ bài thử. Trạng thái AD đã xác nhận badPwdCount=20 và LockedOut=True, sau đó mở khóa thành công.

Splunk ghi nhận một EventCode 4740 trên DC-SERVER lúc 05/11/2026 01:46:05.978 cho test_lockout. Caller và IP nguồn không có trong mẫu; output để N/A. Các sự kiện 4625 quanh thời điểm đó được đối chiếu trên WIN10, không suy caller từ host hoặc subject của event DC. Ledger có 23 invocation entries, khác với 20 failure events và counter 20; chưa xác định đầy đủ nguyên nhân chênh lệch nên không gộp các số này.

### 5.2. Rule có ngưỡng và replay

Candidate đếm ít nhất 5 sự kiện 4625 có mã sai mật khẩu trong một bucket cố định 5 phút, theo host, source IP, domain và tài khoản. Rule hỗ trợ logon type 3/10, chuẩn hóa alias field và IPv4-mapped IPv6; không hard-code tài khoản lab. Mã locked, disabled hoặc thiếu quyền được tách khỏi chuỗi wrong-password. Event 4740 được review riêng, không cộng vào số lần sai.

| Mẫu replay | Input events | 4625 | 4740 | Bucket đạt ngưỡng | Failure trong bucket đạt ngưỡng |
|---|---:|---:|---:|---:|---:|
| B1 một failure | 1 | 1 | 0 | 0 | 0 |
| B2 chuỗi lockout | 21 | 20 | 1 | 1 | 8 |
| Benign logons | 63 | 0 | 0 | 0 | 0 |

Self-test tổng hợp 41 bản ghi trả PASS với ba bucket, mỗi bucket 5 failure. Replay thật giữ được một bucket trong B2; chỉ 8 trong 20 failure thuộc bucket đạt ngưỡng. Đây không phải phát hiện đủ cả chuỗi. Bucket cố định có thể bỏ sót chuỗi chậm, phân tán hoặc nằm qua ranh giới thời gian.

### 5.3. Khép đối chứng rule v1

Hai ảnh Splunk cuối cùng xác nhận raw benign có 63 sự kiện trong 5 nhóm, tất cả EventCode=4624; 4625=0 và 4740=0. Replay rule v1 giữ nguyên các hạn chế tài khoản, sourcetype và field alias cũ, chỉ thêm host/time, trả 0 dòng trong cùng cửa sổ.

Kết quả này khép phép replay benign đang chờ. Vì không có failure/lockout đầu vào, nó không xác minh nhánh dương tính, khả năng phân biệt tần suất hoặc độ đầy đủ field/sourcetype của rule v1.

## 6. Persistence

Rule ban đầu khớp hai Sysmon Event 13 do Microsoft Edge tạo Run value AutoLaunch. Đã kiểm Image, TargetObject, Details và chữ ký executable hiện tại; chữ ký trả Valid, signer Microsoft Corporation. Candidate chỉ loại mẫu hẹp khi đường dẫn executable, cấu trúc Run value và command flags cùng khớp; không loại toàn bộ hoạt động Edge hoặc toàn bộ Run key.

Event 4698 của task benign LabBenignCleanup được xác nhận cục bộ và trong Splunk sau khi bật Other Object Access Events. Cả task marker và task benign đều có hành vi cmd.exe echo, nên nhánh tạo task không đủ căn cứ phân biệt ý đồ. Bản chọn v2 giữ vai trò activity review với priority=review, verdict=needs_context và metadata task/registry.

| Mẫu | Input events | Review rows v2 |
|---|---:|---:|
| Registry marker lab | 1 | 1 |
| Scheduled task marker lab | 1 | 1 |
| Edge AutoLaunch đã đối chiếu | 2 | 0 |
| Scheduled task benign | 1 | 1 |

Self-test persistence trả PASS, giữ 5 dòng cần ngữ cảnh. Việc đổi sang review không được báo cáo là đã giảm false positive của task hoặc tự xác định task độc hại. Event 4702 chưa được coi là nhánh đã có bằng chứng trong bộ này.

## 7. Credential activity và truy cập LSASS

Cửa sổ đối chứng ghi nhận 57 raw Sysmon Event 10 tới LSASS, tương ứng 11 dòng sau dedup. Rule gốc rất rộng. Candidate giữ quan sát nhưng ưu tiên quyền có bit PROCESS_VM_READ=0x10 hoặc PROCESS_DUP_HANDLE=0x40, đồng thời giữ command heuristic Event 1. Mask thiếu hoặc không hợp lệ vẫn có tín hiệu review.

Candidate dùng dedup keepempty=true và bổ sung host/User trong khóa để tránh làm mất Event 1 khi GrantedAccess trống. Không whitelist tên WMI, VMware Tools, taskmgr hoặc updater chỉ để làm biến mất dòng trên dữ liệu benign.

| Nhóm trên dữ liệu đối chứng | Dòng sau dedup | Ưu tiên | Review |
|---|---:|---:|---:|
| lsass_access_observation | 8 | 0 | 8 |
| lsass_memory_or_handle_access | 3 | 3 | 0 |
| Tổng | 11 | 3 | 8 |

Ba dòng ưu tiên có mask 0x1410 và nguồn vmtoolsd, taskmgr, WmiPrvSE. Quyền truy cập không chứng minh đã đọc hoặc dump bộ nhớ, nên không gán ba dòng này thành độc hại hoặc tám dòng còn lại thành an toàn.

Replay nguồn lịch sử trả 22 dòng. Phần ảnh nhìn thấy giữ các mask cũ từ rdrleakdiag, powershell và rundll32, cùng Event 1 command/wrapper dù GrantedAccess thiếu. Không phân loại toàn bộ 22 dòng thành attack vì ảnh không hiển thị đầy đủ. Self-test credential trả PASS với 15 dòng giữ lại, gồm 10 ưu tiên và 5 review; đây là assertion trên fixture tổng hợp.

## 8. Quyết định lateral movement

Dự án giữ lateral movement vì thao tác thủ công smbexec chạy hostname trên WIN10 đã có bằng chứng. Ca ngày 04/11/2026 trả WIN10-CLIENT; System 7045 và Sysmon 1 liên quan đã vào Splunk. Rule service execution trả một dòng attack và không trả dòng trong cửa sổ benign đã kiểm. Kịch bản ánh xạ T1021.002/T1569.002; riêng 7045 không tự chứng minh nguồn từ xa hoặc SMB.

Đã bổ sung run.sh tối thiểu dùng shared guard và backend SMBEXEC, cố định mục tiêu cùng lệnh hostname, nhập mật khẩu ẩn và ghi evidence theo session. Có deadline, chặn session reuse và không tự fallback. Năm test offline và kiểm API backend đã đạt.

**Runner mới chạy thật và xác minh cleanup từ runner: Chưa kiểm thử.** Bằng chứng manual không được chuyển thành kết quả chạy runner. Không thực hiện lại Nmap hoặc lateral manual chỉ để bổ sung số liệu tuần 4.

## 9. Pilot dữ liệu ngoài lab

Đã chọn OTRF Security-Datasets, sample SDWIN-190518202151, nhãn kịch bản T1003.001. Nguồn được cố định tại commit d9d40ef123d2c87d5d3df28c96bcab4f0faccc87, giấy phép MIT theo repository. Manifest có revision, URL, SHA256 thực tế, nguồn nhãn, license, intended_use=pilot và exposure_status=pilot_reviewed.

| Chỉ số kiểm tra | Kết quả |
|---|---:|
| Events nạp vào external_validation | 6026 |
| Host nguồn | 3 |
| Sysmon Event 10 | 272 |
| Sysmon Event 1 | 1 |
| Thiếu EventCode, event_epoch hoặc dataset_host | 0 cho từng trường |
| Dòng ưu tiên sau pipeline credential và dedup | 1 |
| Dòng review sau pipeline credential và dedup | 2 |

Archive SHA256 là `bb4c057b62d781be5426e011872ba1a15070c07afbb24848a14458f4b22b06fb`. Dữ liệu gốc/chuyển đổi nằm trong cache được Git ignore; báo cáo sạch và manifest được theo dõi trong repo. Ngày tải được đối chiếu từ metadata filesystem và được ghi rõ cơ sở này trong runbook.

Adapter chuyển EventID/Hostname/thời gian sang các field cần thiết, giữ provenance và không chèn nhãn vào detection. 272 Event 10 thiếu User/SourceUser; không tự thay bằng danh tính collector. Wrapper chọn source/channel và mapping riêng, giữ nguyên pipeline detection đã đóng băng. Đã bỏ spath thừa gây field nhiều giá trị ở lượt QC đầu; không sửa logic rule theo kết quả pilot hoặc ingest lại để xử lý lỗi này.

Một dòng ưu tiên có mask 0x1010; hai dòng review có 0x1000/0x2000. Đây chỉ là kết quả chạy query và tương thích field. Nhãn cấp kịch bản không đủ để tính accuracy, DR hoặc FPR từng event. Sample đã được xem nên không dùng lại như holdout độc lập chưa tiếp xúc.

Nguồn LANL được khảo sát để dự trù background công khai. Chưa tải/nạp; format thiếu các field mà rule hiện tại yêu cầu nên chưa được chọn để đo trực tiếp FPR của v2.

## 10. Khôi phục môi trường và kiểm tra chất lượng

Theo output người vận hành, các tài khoản test_rdp_b1/test_lockout đã disabled và unlocked, được bỏ khỏi nhóm áp PSO thử nghiệm. WIN10 đã đặt fDenyTSConnections=1, không còn listener 3389 hoặc rule LAB-RDP-WSL-In; dịch vụ RDP dừng. Task benign đã được dọn, audit tạm đã hoàn nguyên theo kết quả được cung cấp. Người vận hành cho biết đã đóng cửa sổ HTTP server và chạy lệnh gỡ rule HTTP tạm; báo cáo không coi đó là phép kiểm listener hoặc tồn dư độc lập sau khi đóng. Không mở rộng kết luận cleanup thành đã xác minh toàn bộ artifact của các ca lịch sử.

Đã có 18 test offline đạt: 8 cho pilot, 5 cho lateral runner và 5 cho tính nhất quán v2. Kiểm Bash syntax, checksum 10 file và các hook commit đều đạt. Các kiểm tra này không thay thế engine SPL, extraction Windows hoặc phép đo hiệu quả thực tế.

Bộ rule được ghi nhận bằng rules-v2.csv và rules-v2.sha256. Git được cấu hình giữ bytes của snapshot để tránh đổi line ending làm lệch hash; không thay checksum để che khác biệt. Các hook kiểm bí mật vẫn được duy trì.

## 11. Sản phẩm và trạng thái bàn giao

| Nhóm sản phẩm | Vị trí chính |
|---|---|
| Danh mục và checksum v2 | splunk-config/rules-v2.csv; splunk-config/rules-v2.sha256 |
| SPL, self-test và replay | splunk-config/queries/ |
| Ghi chú thay đổi và MITRE | splunk-config/queries/README.md; splunk-config/mitre-mapping.csv; docs/mitre-mapping.md |
| Pilot và manifest | evaluation/PILOT-OTRF.md; evaluation/external_validation_manifest.csv |
| Báo cáo máy đọc được | evaluation/pilot_reports/ |
| Runner lateral | attacks/lateral-movement/run.sh; smbexec_hostname.py |
| Hướng dẫn bàn giao | docs/week4-checklist.md; docs/week4-handoff.md; tests/README.md |

Hai commit cục bộ phục vụ bàn giao là **892f553** cho snapshot/manifest và **cb354c9** cho bằng chứng replay benign v1. Chưa push hoặc triển khai alert từ các commit này. Working tree còn các thay đổi script VM, tài liệu và ảnh ngoài phạm vi hai commit; không coi toàn bộ repo đã sạch hoặc mọi file đang mở đã được kiểm thử.

## 12. Giới hạn và chuyển tiếp sang tuần 5

Các phần **Chưa kiểm thử** gồm runner lateral mới chạy thật/cleanup, formal holdout, FPR/DR tổng quát, scheduled alert deployment và độ bao phủ mọi biến thể. Các dữ liệu replay đã biết hoặc pilot đã xem không phải đánh giá độc lập. Không suy khả năng phát hiện của procdump_renamed hoặc biến thể khác chỉ từ tên file, việc có script hay một ảnh lịch sử không đầy đủ.

Trạng thái kết luận là **đã có snapshot bàn giao cục bộ, còn việc tồn đọng trước khi đóng mốc triển khai**. Ưu tiên chạy đúng runner lateral mới và xác minh cleanup trước khi thay đổi/đóng gói rule service execution trong tuần 5; giữ bằng chứng manual và runner tách biệt. TODO đối chiếu B2 phải được theo dõi, không làm thay đổi số liệu đã báo cáo. Các mục nhãn chuẩn/tách dữ liệu trong tài liệu cấu trúc cũng cần quyết định phạm vi rõ trước formal evaluation. Có thể chuẩn bị cấu trúc Splunk App, nhưng không đánh dấu nhánh lateral đã kiểm tích hợp hoặc app sẵn sàng triển khai khi các điều kiện này chưa được đáp ứng. Nhật ký [devlog](devlog.md) ghi mốc commit, tình trạng chưa push trong phiên bàn giao và phần working tree tách riêng.

## Tài liệu và bằng chứng đối chiếu

- [Nhật ký đánh giá và giới hạn theo từng mẫu](evaluation.md).
- [Checklist bàn giao tuần 4](week4-checklist.md).
- [Danh mục rule v2](../splunk-config/rules-v2.csv) và [checksum](../splunk-config/rules-v2.sha256).
- [Runbook pilot OTRF](../evaluation/PILOT-OTRF.md) và [manifest](../evaluation/external_validation_manifest.csv).
- [Bằng chứng replay benign rule v1](../evaluation/pilot_reports/legacy-bruteforce-benign-replay.json).
- [Nguồn background công khai dự trù](../evaluation/PUBLIC-BACKGROUND-SOURCES.md).
- [Hướng dẫn và kết quả offline của runner lateral](../attacks/lateral-movement/README.md).

Các tài liệu trên tổng hợp bằng chứng đã có; báo cáo này không tạo thêm sự kiện kiểm thử hoặc thay đổi trạng thái của các hạng mục chưa được xác minh.
