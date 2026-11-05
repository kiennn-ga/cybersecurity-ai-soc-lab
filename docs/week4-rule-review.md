# Review bộ SPL trước khi chốt tuần 4

## Cập nhật bàn giao 05/11/2026

Phần thứ tự bên dưới là lịch sử trước hoàn thiện. Hiện đã có runner lateral tối thiểu (5 test offline, live Chưa kiểm thử), pilot OTRF ingest/QC/query 6026 events và manifest một dòng verified. 8 test adapter/guard đạt, snapshot 10 checksum không đổi. Đã khảo sát nguồn background LANL, ghi giới hạn format/nhãn, chưa tải/nạp. Legacy brute-force benign replay đã có ảnh raw 63 success/0 failure/0 lockout và v1=0 dòng, không cần chạy lại. Snapshot/manifest đã commit cục bộ 892f553; formal holdout và alert deployment không được coi đã hoàn tất. Xem checklist và evaluation/PILOT-OTRF.md.

Trạng thái theo output/ảnh người vận hành; xem evaluation.md để đối chiếu số liệu và cửa sổ. Đã chốt cục bộ danh mục SPL v2 cho vòng lab-review, kèm rules-v2.sha256; chưa là release/alert đã triển khai, đánh giá độc lập hoặc commit. Giữ bản gốc để tái lập; các file regression/review có epoch cố định chỉ dùng kiểm chứng.

| Phần | Bằng chứng hiện có | Quyết định/việc còn lại |
|---|---|---|
| PowerShell | Candidate giữ ba fixture attack (2/1/2), benign 1 → 0 | Bỏ nhánh NoProfile đứng riêng đã có replay hỗ trợ; candidate chưa được thay vào triển khai |
| Persistence | V2 self-test PASS; replay thật registry marker 1/1 review, task marker 1/1, Edge 2/0, benign task 1/1 | Chọn activity review trong danh mục; review/needs_context không tự phân biệt ý đồ hoặc chứng minh FP bằng 0 |
| Credential dumping | Synthetic PASS; benign 11 dòng (3 ưu tiên/8 review); lịch sử 22 dòng, năm mask cũ và command thiếu GrantedAccess nhìn thấy vẫn giữ | Có bằng chứng hỗ trợ nhóm ưu tiên v2; chưa xác minh mọi dòng/biến thể hoặc hiệu quả chung; không whitelist process |
| Brute force | Self-test PASS; replay B1 1 fail → 0 bucket, B2 20 fail/1 lockout → 1 bucket (8 fail), benign 63 success → 0 bucket | Candidate có bằng chứng hỗ trợ chọn cho v2 thay truy vấn cũ hard-code; giữ bản gốc để tái lập, chưa triển khai alert/đánh giá độc lập, không bao phủ cả 20 fail |
| RDP failure review | B1 có 4625 type 3/NTLM, mã sai mật khẩu trên target | Đây là phân loại sự kiện, không tự nhận diện RDP hoặc chuỗi brute force; không ép type 10 |
| Account lockout | B2/4740 đã xác nhận; caller/IP không có trong mẫu | Giữ N/A, không suy caller từ host/subject hoặc tự gán IP |
| Nmap/lateral | Có attack và benign replay như evaluation.md | Giữ giới hạn từng heuristic; không chạy lại bài đã xong |

## Thứ tự tiếp tục

1. Hoàn nguyên task benign mới đã xác nhận: output ngày 05/11/2026 hostname WIN10-CLIENT, Other Object Access Events=No Auditing, Get-ScheduledTask LabBenignCleanup không trả task. Không cần tạo hoặc dọn lại task để lấy thêm bằng chứng; backup/evidence vẫn giữ.
2. Self-test/replay lab đã chọn đều có bằng chứng: credential benign/lịch sử, persistence đủ bốn case, PowerShell/brute force như bảng trên. Không cần chạy lại khi pipeline không đổi; các nhánh/biến thể thiếu mẫu vẫn ghi giới hạn, không suy hiệu quả chung.
3. Chốt cục bộ rules-v2.csv theo role, ghi nhận bytes bằng rules-v2.sha256. Chưa là release/alert đã cài hoặc commit. Nếu thay rule phải cập nhật version/hash và kiểm tra/replay liên quan; giữ fixture tuning khác holdout.
4. Lateral: nếu giữ làm kịch bản tái lập thì bổ sung runner tối thiểu từ thao tác đã kiểm thử, không cần phát sinh lại attack để lấy thêm số liệu.
5. Pilot một dataset T1003 hoặc T1110 ngoài lab theo kế hoạch tuần 4: nguồn/giấy phép/version/hash/nhãn, index riêng và manifest; không dùng pilot để tinh chỉnh rule rồi coi nó là đánh giá độc lập. Đã tạo header manifest và evaluation/EXTERNAL-VALIDATION.md, chưa có dataset hoặc pilot, chưa commit.

Không commit/deploy hay ghi đạt/FPR bằng 0 từ bảng này. git diff/check cục bộ không thay cho chạy SPL và kiểm chứng môi trường thật.
