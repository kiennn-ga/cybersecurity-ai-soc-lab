# Nhật ký thực hiện (devlog)

Ghi ngắn gọn mỗi buổi làm việc: làm gì, vướng gì, quyết định gì. Dùng làm tư liệu cho báo cáo cuối và phỏng vấn.

## 2026-11-05 rà soát trước khi đóng tuần 4

- **Mốc Git local:** branch feat/splunk-queries; 892f553 là snapshot SPL/manifest/pilot/runner, cb354c9 bổ sung hai ảnh replay legacy benign. Hai commit không bao gồm toàn bộ working tree. Phiên bàn giao/rà soát không push hoặc deploy; refs remote cục bộ không thấy cb354c9 nhưng chưa fetch/xác minh server, không coi đó là bằng chứng remote tuyệt đối.
- **Working tree tách riêng:** còn thay đổi scripts/readme PowerShell, RDP/SMB, persistence, credential, Nmap, benign; docs/attack-scenarios.md, docs/detection-rules.md; các helper/validation, ảnh week4 và test RDP/persistence chưa nằm trong hai commit. Báo cáo tuần 4 mới cũng chưa nằm trong hai commit. Không tự gom các file này vào baseline hoặc push cùng khi chưa review. Dùng git status và git show để đối chiếu phạm vi thực tế.
- **Điều chỉnh kết luận:** đã có kết quả kiểm thử/replay/pilot và snapshot bàn giao cục bộ, nhưng tuần 4 chưa đóng vô điều kiện. Năm test offline lateral không thay chạy runner thật hoặc kiểm cleanup. LATERAL-01 ưu tiên trước thay đổi đóng gói rule service execution tuần 5.
- **Tiến độ cấu trúc:** tìm thấy tài liệu gốc D:\project1\cau-truc-repo-muc-tieu.md ngoài repo, vẫn mô tả đến tuần 2; bổ sung checkpoint tuần 3/4 và bản theo dõi docs/cau-truc-repo-muc-tieu.md trong repo, phân biệt local/commit/GitHub. Không chuyển các bảng lịch sử thành kết quả live mới.
- **B2-01:** TODO đối chiếu 23 invocation entries, 20 failure events và counter 20 bằng ledger/snapshot/result và log WIN10/DC có EventRecordID/time/status. Không tạo thêm lockout để điều tra, không sửa ledger. Đóng khi giải thích có bằng chứng hoặc xác định cụ thể giới hạn mất dữ liệu lịch sử; nguyên nhân hiện chưa xác định.
- **EVAL-01:** tài liệu cấu trúc liệt kê ground_truth.csv/splits.csv ở tuần 4 nhưng chưa tìm thấy hai file trong repo. Chưa chốt protocol/nhãn/split, không tạo file giả hoặc timestamp hồi tố để đánh dấu xong; phải giải quyết trước formal evaluation.
- **Quyết định Git:** ghi devlog thay cho tự push trong lượt này; không đổi remote/branch, không tạo tag baseline-frozen của giai đoạn AI. TODO và điều kiện đóng: [week4-open-items.md](week4-open-items.md).
- **Không phát sinh kiểm thử mới:** không chạy runner lateral, xác thực RDP/SMB, thay VM/firewall/account, hoặc truy vấn Splunk trong lượt rà soát tài liệu này.

---

## Cổng kiểm soát phương pháp (đánh dấu khi hoàn thành)

| Cổng | Yêu cầu | Ngày | Commit / tag |
|---|---|---|---|
| Nhãn chuẩn | `ground_truth.csv` và `splits.csv` được commit **trước** khi có kết quả đầu tiên | | |
| Khóa baseline | Luật rule-based được khóa (tag `baseline-frozen`) trước khi xem kết quả AI | | |
| Quyết định lateral movement | Giữ; manual có bằng chứng, runner mới live/cleanup còn mở LATERAL-01 | 05/11/2026 | 892f553 (local; không xác nhận push) |
| Mốc 1 | Tấn công → alert → webhook nhận được JSON (cuối tuần 5) | | |
| Mốc 2 | Có bảng số liệu và biểu đồ đánh giá (cuối tuần 8) | | |
| Rà soát bí mật | Không lộ API key, IP, hostname thật trước khi public | | |

---

## Bảng quyết định

| Ngày | Quyết định | Lý do | Phương án đã loại |
|---|---|---|---|
| | | | |

Nếu phải sửa luật baseline hoặc prompt sau khi đã khóa: ghi rõ ở đây (lý do, commit) thay vì sửa âm thầm.

---

## Mẫu ghi nhật ký theo ngày

> Sao chép khối này cho mỗi buổi làm việc.

### YYYY-MM-DD (Tuần N)

- **Đã làm:**
  -
- **Vướng mắc / lỗi:**
  -
- **Quyết định:**
  -
- **Số liệu / quan sát đáng nhớ:**
  -
- **Việc tiếp theo:**
  -
- **Commit liên quan:** `abc1234`

---

## Tuần 0 (khởi tạo)

### YYYY-MM-DD

- **Đã làm:** tạo repo (private), `README.md`, `.gitignore`, `.pre-commit-config.yaml`, `SECURITY.md`, `LICENSE`, `docs/devlog.md`; cài pre-commit và gitleaks.
- **Việc tiếp theo:** tuần 1, hoàn thiện hạ tầng (index, forwarder, Sysmon, audit policy).

---

## Tóm tắt cuối mỗi tuần
## 2026-10-12 — Dọn log 2 host cũ

- Xóa log của `WIN10-01` (latest 2026-10-09 14:09) và `DC01` (latest 2026-10-11 23:46) bằng `| delete`.
- Lý do: UF đã đổi hostname sang `WIN10-CLIENT` và `DC-SERVER`.
- Kết quả: `index=windows_* | stats count by host` chỉ còn 2 host mới.
- Lưu ý: `| delete` chỉ ẩn event khỏi search, không giải phóng disk.
- Đã gỡ role `can_delete` khỏi admin sau khi hoàn tất.
> Điền vào cuối tuần.

## Tuần 4 — bắt buộc trước khi đánh giá
- [ ] Bỏ `TargetUserName="test_bruteforce"` khỏi RULE-004, RULE-006
- [ ] Thêm `by TargetUserName` để vẫn theo dõi tài khoản bị nhắm
- [ ] Chạy benign/ (đăng nhập hợp lệ) để đo false positive sau khi tổng quát hóa
- [ ] Whitelist tài khoản dịch vụ/hệ thống nếu gây nhiễu

### Tuần N: tóm tắt

- **Mục tiêu tuần:**
- **Kết quả đạt được:**
- **Chưa đạt / dời sang tuần sau:**
- **Rủi ro mới:**
- **Điều chỉnh kế hoạch (nếu có):**
