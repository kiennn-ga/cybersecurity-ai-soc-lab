# Ánh xạ MITRE ATT&CK → kịch bản tấn công → rule SPL

Runner lateral mới attacks/lateral-movement/run.sh cố định SMB/admin shares và service execution, tương ứng T1021.002/T1569.002. Manual execution có bằng chứng; runner mới offline, chạy thật Chưa kiểm thử. Query 7045 ánh xạ trực tiếp T1569.002, không tự chứng minh SMB. Pilot OTRF có nhãn nguồn T1003.001, không là hành vi attack agent thực thi hoặc thay logic/ánh xạ bộ v2; xem evaluation/PILOT-OTRF.md.

Tài liệu này mô tả cùng nội dung với `splunk-config/mitre-mapping.csv` ở dạng dễ đọc. Khi đổi ánh xạ, cập nhật cả hai file.

## Bảng ánh xạ

Draft v2 trong splunk-config/rules-v2.csv tách vai trò ưu tiên và review. credential_dumping_alert_candidate.spl ánh xạ T1003.001 cho quyền LSASS read/dup-handle, T1003 tổng quát cho các command heuristic (gồm hive save); không tự coi mọi command pattern là LSASS memory hoặc suy dump đã thành công. credential_dumping_candidate.spl giữ thêm observation/unknown để review. persistence_activity_review.spl ánh xạ T1053.005/T1547.001 cho hành vi quan sát, không phán quyết task/Run key độc hại. Hai pipeline mới đã self-test tổng hợp PASS; credential benign thật giữ 11 dòng tách 3 ưu tiên/8 review, replay nguồn lịch sử đã có 22 dòng với các mask/command cũ nhìn thấy được giữ, persistence enrichment thật cũng đã replay đủ bốn case; không chuyển trạng thái replay của candidate cũ sang bản mới chỉ vì cùng kỹ thuật.

bruteforce_threshold_candidate.spl ánh xạ T1110.001 (Password Guessing), dựa trên chuỗi 4625 có mã sai mật khẩu của cùng host/nguồn/domain/tài khoản, ngưỡng 5 event/bucket cố định 5 phút, type 3/10. Candidate-v1 có self-test tổng hợp PASS (3 bucket, mỗi bucket 5); replay thật xác nhận B1 1 fail → 0 bucket, B2 20 fail/1 lockout → 1 bucket gồm 8 fail, benign 63 success → 0 bucket. Chưa triển khai alert hoặc đánh giá độc lập; không suy bao phủ tất cả 20 fail. Không ghi là RDP thành công hoặc password spraying. Rule bruteforce.spl cũ vẫn là truy vấn review failure/lockout hard-code tài khoản, chưa có ngưỡng và được giữ để tái lập.

persistence_candidate.spl giữ mapping T1547.001/T1053.005 của bản gốc, chỉ thêm ngoại lệ hẹp Edge AutoLaunch cho Registry event 13. Ứng viên đã replay bốn mẫu: giữ hai attack 1 → 1, Edge benign 2 → 0, task benign vẫn 1 → 1; nhánh task chưa đổi và còn FP. Không bổ sung mapping 4702 như một hành vi đã kiểm thử khi chưa có dữ liệu.

`powershell_suspicious_candidate.spl` giữ mapping T1059.001/T1105 như rule gốc trong kịch bản này. Ảnh replay gửi 05/11/2026 giữ số match download/encoded/obfuscated (2/1/2) và benign giảm 1 → 0. Bản gốc không bị ghi đè; candidate đã qua replay bốn mẫu, chưa có đánh giá độc lập hoặc triển khai alert từ agent.

Download_cradle: T1059.001 cho PowerShell và T1105 cho tải script nội bộ; **đã xác nhận một ca dương tính** ngày 04/11/2026 theo output/ảnh, SPL khớp 1 Sysmon 1 và 1 PowerShell 4104. Hồi quy/benign và replay ứng viên đã có bằng chứng; xem evaluation.md. B1/B2: T1110.001 (password guessing qua RDP), đã có bằng chứng 4625/phân loại B1 và 4740/SPL/mở khóa B2; không khẳng định T1021.001/lateral movement thành công khi chỉ có thất bại. account_lockout.spl nhận diện trạng thái 4740, không tự chứng minh brute force hoặc nguồn IP. rdp_failures_review.spl phân loại logon failure, không phải bộ nhận diện riêng giao thức RDP.

| Kỹ thuật | Tên kỹ thuật | Chiến thuật | Rule | File SPL | Kịch bản tấn công | Nguồn log |
|---|---|---|---|---|---|---|
| T1059.001 | PowerShell | Execution | PowerShell đáng ngờ | `queries/powershell_suspicious.spl` | `attacks/powershell/` | Sysmon 1; PowerShell 4104 |
| T1053.005 | Scheduled Task | Persistence | Persistence - scheduled task | `queries/persistence.spl` | `attacks/persistence/` | Security 4698; Sysmon 1 |
| T1547.001 | Registry Run Keys / Startup Folder | Persistence | Persistence - Run key | `queries/persistence.spl` | `attacks/persistence/` | Sysmon 13; Sysmon 1 |
| T1003.001 | LSASS Memory | Credential Access | Credential dumping | `queries/credential_dumping.spl` | `attacks/credential-dumping/` | Sysmon 10; Sysmon 1 |
| T1110 | Brute Force | Credential Access | Brute force (ngưỡng thất bại / lockout) | `queries/bruteforce.spl` | `attacks/bruteforce-rdp-smb/` | Security 4625, 4740 |
| T1110 | Brute Force | Credential Access | Đăng nhập thành công sau thất bại | `queries/bruteforce_compromised.spl` | `attacks/bruteforce-rdp-smb/` | Security 4625, 4624 |
| T1110 | Brute Force | Credential Access | Credential bị từ chối (disabled/expired/restricted) | `queries/bruteforce_credential_leak.spl` | `attacks/bruteforce-rdp-smb/` | Security 4625 |

Phiên bản SPL hiện tại: v2 (tuần 4). Chi tiết thay đổi so với v1 nằm trong `queries/README.md`.

## Index Splunk dùng trong các rule

| Index | Nội dung |
|---|---|
| `windows_sysmon` | Sysmon (EventCode 1, 10, 13) |
| `windows_security` | Security (4624, 4625, 4698, 4740) |
| `windows_powershell` | PowerShell Script Block Logging (4104) |

## Phạm vi và hạn chế

- **Rule mở rộng:** `nmap_port_scan.spl` ánh xạ T1046, dựa trên Security 5152; `lateral_service_execution.spl` ánh xạ trực tiếp T1569.002, dựa trên System 7045. Kịch bản smbexec qua SMB/admin shares đồng thời ánh xạ T1021.002, nhưng 7045 riêng lẻ không chứng minh sử dụng SMB. Ca dương tính lateral đã kiểm chứng ngày 04/11/2026; mẫu benign 21:30:00–21:49:28 ngày 04/11/2026 trả 0 dòng; chưa kiểm thử quản trị hợp lệ tạo service tương tự.
- **Chưa bao phủ:** event 4702 (cập nhật scheduled task) cho T1053.005.
- **T1110:** ba rule dùng mã kỹ thuật cha. Nếu kịch bản là đoán mật khẩu một tài khoản thì dùng T1110.001, nếu là password spraying thì T1110.003; cần chốt theo kịch bản thật.
- Ánh xạ này chỉ nói rule nhắm tới kỹ thuật nào, không khẳng định rule phát hiện được mọi biến thể của kỹ thuật đó. Kết quả kiểm thử xem `queries/README.md`.
