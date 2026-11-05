# Checklist bàn giao tuần 4

Đối chiếu kế hoạch DOCX và bằng chứng ngày 05/11/2026. Không chạy lại Nmap, lateral manual, PowerShell hoặc B1/B2 đã có kết quả.

| Hạng mục | Trạng thái và giới hạn |
|---|---|
| Benign và log lab | Đã có log, cửa sổ thời gian và output; không suy FPR chung từ một cửa sổ |
| PowerShell v2 | Download/encoded/obfuscated và benign replay xác nhận; bản chọn có checksum |
| Persistence v2 | Đủ 4 case thật; 2 Edge bị loại đúng mẫu; task marker/benign đều giữ review/needs_context, không tự phân biệt ý đồ |
| Credential v2 | Self-test, benign 3 ưu tiên/8 review, nguồn lịch sử 22 dòng; không gán mọi dòng thành attack |
| Brute force v2 | Self-test PASS; B1 1 fail/0 bucket, B2 20 fail/1 lockout/1 bucket có 8 fail; benign 63 success/0 bucket |
| Replay trực tiếp brute force v1 | Đã có hai ảnh người vận hành: raw 63 events/5 nhóm, tất cả 4624; 4625/4740=0, replay v1=0 dòng. Chỉ xác nhận cửa sổ benign này, không kiểm nhánh dương tính/FPR chung |
| Cleanup VM | Tài khoản B1/B2 disabled/unlocked, RDP/firewall/audit/task đã có xác nhận từ người vận hành; không tự dọn lại |
| Bộ SPL v2 và MITRE | Có danh mục 9 role, checksum 10 file khớp; mapping lateral trỏ runner. Chưa deploy alert |
| Giữ lateral | Manual có bằng chứng; runner mới có 5 test offline/API check. LATERAL-01 còn mở: chạy thật đúng runner và xác minh cleanup trước đóng gói nhánh service execution tuần 5 |
| Pilot ngoài lab | OTRF T1003.001 đã nạp 6026 events, QC field/count đạt; frozen pipeline trả 1 ưu tiên/2 review; không chỉnh detection, không là DR/FPR |
| Manifest và hồ sơ pilot | Một dòng revision/hash/license/exposure thật; ngày tải có cơ sở filesystem. Runbook, mapping và JSON báo cáo sạch đã có |
| Dự trù nguồn background | LANL đã khảo sát nguồn/license/format; chưa tải/nạp, thiếu field cho FPR trực tiếp v2, chưa chọn formal holdout |
| Commit cuối tuần | Snapshot/manifest đã commit cục bộ 892f553; bổ sung evidence replay theo commit tiếp theo. Không push/deploy; các thay đổi khác trong working tree được giữ riêng |
| Đánh giá độc lập tuần 6–8 | **Chưa kiểm thử**. Không dùng pilot đã xem làm holdout unreviewed |
| Trạng thái tuần 3/4 trong tài liệu cấu trúc | Đã bổ sung bản theo dõi trong repo và cập nhật tài liệu gốc ngoài repo; tách trạng thái local/GitHub, không gán tuần 4 hoàn tất vô điều kiện |
| Đối chiếu ledger B2 | B2-01 còn mở: 23 invocation entries và 20 failure events/counter; có điều kiện đóng cụ thể, không tự đổi số liệu |
| Ground truth và splits | EVAL-01: tài liệu cấu trúc xếp tuần 4; chưa có file/protocol đã chốt trong repo. Không tạo nhãn hoặc timestamp commit hồi tố |

## Thứ tự để khép tuần 4

1. Legacy benign replay đã xác nhận qua ảnh: raw 63 sự kiện đều 4624, replay 0 dòng; không cần chạy lại. Evidence sạch: evaluation/pilot_reports/legacy-bruteforce-benign-replay.json. Giữ giới hạn thiếu failure/lockout; không suy FPR=0 hoặc độ bao phủ nhánh dương tính.
2. Có thể chạy external_pilot_raw.spl/external_pilot_credential.spl để xem lại dữ liệu đã nạp; không upload lại. Bằng chứng cũ đã lưu tại evaluation/pilot_reports.
3. Review diff, phạm vi commit, checksum và dữ liệu Git ignored; chốt snapshot/manifest trước formal validation. Giữ phần chưa có bằng chứng là Chưa kiểm thử.
4. Ưu tiên LATERAL-01 trước thay đổi đóng gói rule service execution tuần 5. B2-01 và EVAL-01 tiếp tục được theo dõi tại [week4-open-items.md](week4-open-items.md). Tuần 4 chưa được đóng vô điều kiện; chuẩn bị app không thay thế kiểm runner/cleanup hoặc formal evaluation.

Runbook chính: evaluation/PILOT-OTRF.md, evaluation/PUBLIC-BACKGROUND-SOURCES.md, splunk-config/V2-VALIDATION.md, attacks/lateral-movement/README.md. Các query replay epoch cố định là fixture, không phải saved alert production.
