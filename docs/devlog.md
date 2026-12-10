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
| Nhãn chuẩn | `ground_truth.csv` và `splits.csv` được commit **trước** khi có kết quả đầu tiên | 03/12/2026 (tuning); 07/12 (holdout); 08/12 (holdout 3) | `738b984` (nhãn tuning commit cùng lượt tuning đầu). Nhãn mỗi holdout commit trước triage: tag `eval-week8-frozen`, `eval-week9-frozen`, commit `0b5e1b2` |
| Khóa baseline | Luật rule-based được khóa (tag `baseline-frozen`) trước khi xem kết quả AI | 07/12/2026 | Không dùng tên `baseline-frozen`. Luật khóa qua băm trong `run_config.json` (tag `eval-week8-frozen`, `b558193`), và tag `spl-frozen-v1` trỏ `2cbb084` (23/11). **Tag `spl-frozen-v1` đặt muộn** (07/12); SPL không đổi từ commit đó |
| Quyết định lateral movement | Giữ; manual có bằng chứng, runner mới live/cleanup còn mở LATERAL-01 | 05/11/2026 | 892f553 (local; không xác nhận push) |
| Mốc 1 | Tấn công → alert → webhook nhận được JSON (cuối tuần 5) | 23/11/2026 | `cba2813` ([week5-acceptance-summary](week5-acceptance-summary.md): 5 POST từ 4 luật) |
| Mốc 2 | Có bảng số liệu và biểu đồ đánh giá (cuối tuần 8) | 07/12/2026 | `86c89a1`, PR #15 ([week8-work-report](week8-work-report.md)) |
| Rà soát bí mật | Không lộ API key, IP, hostname thật trước khi public | 08/12/2026 | Tuần 11 ngày 1, xem mục bên dưới |

---

## Bảng quyết định

| Ngày | Quyết định | Lý do | Phương án đã loại |
|---|---|---|---|
| 08/12/2026 | Giữ IP mạng lab `192.168.53.x` trong repo; chỉ thay tên laptop và IP WSL bằng `<HOST_NAME>`, `<WSL_IP>` | Subnet host-only riêng, không định tuyến ra ngoài; là một phần thiết kế lab, nằm trong code, nhãn, cấu hình forwarder và file đã chốt hash. Lịch sử git vẫn giữ các giá trị cũ | Thay mọi IP trong docs bằng placeholder (docs lệch với code, không xoá được khỏi lịch sử) |
| 08/12/2026 | Giữ email liên hệ trong `SECURITY.md` | Chủ ý làm kênh báo lỗ hổng | Chỉ dùng Private vulnerability reporting của GitHub |
| 08/12/2026 | File làm việc tuần 5 chưa track (~380 file) đưa vào `.gitignore`, giữ trên máy | Không bị add nhầm khi public; không xoá dữ liệu | Xoá; chuyển vào `.local/` |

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

## 2026-12-08 (Tuần 11, ngày 1): rà soát key và IP trước khi public

- **Key trong lịch sử:**
  - `gitleaks git . --redact` quét 110 commit: không có leak.
  - `git grep` trên mọi commit, theo các mẫu `sk-…`, `AKIA…`, `ghp_…`, `xox…`, private key: không khớp.
- **Key trong cây làm việc:** `gitleaks dir . --redact` báo 12 phát hiện.
  - 6 phát hiện ở `.env`, `.local/.env.backup*`: key thật, đều bị ignore và chưa từng commit.
  - 6 phát hiện còn lại là báo nhầm: mã băm sha256 của file trong các báo cáo tuần 5 và `logs/`, bị bắt vì tên file có chữ "auth" hoặc "key".
- **IP:**
  - `192.168.53.x` (mạng lab) được giữ, xem Bảng quyết định.
  - `192.0.2.x` là dải dành cho tài liệu (TEST-NET-1), dùng trong test.
  - `10.6.0.5` là phiên bản Splunk, không phải IP (ghi nhầm là IP OTRF ở bản đầu của mục này, sửa ngày 4).
  - Hai IP public duy nhất nằm trong danh sách loại trừ Digicert của `sysmon/sysmonconfig.xml` gốc.
- **Đã thay:** tên laptop (3 chỗ) và IP WSL (3 chỗ) trong `lab/network.md`, `docs/attack-scenarios.md`, `docs/bao-cao-tuan-4.md`, `docs/week8-day4.md`. Lịch sử git vẫn còn giá trị cũ; mức lộ thấp (tên máy cá nhân, IP NAT nội bộ của WSL), nên không viết lại lịch sử.
- **`.gitignore`:** đã có `.env`, `.local/`, `logs/`, `tmp/`, dataset và đĩa VM. Thêm khối cho file làm việc tuần 5 chưa track; sau đó `git status` không còn file chưa track. `tmp/` không có file nào được track.
- **Giữ:** email liên hệ trong `SECURITY.md` (chủ ý). Tên máy lab (`WIN10-CLIENT`, `DC-SERVER`, `lab.local`) là tên trong lab, không phải máy thật.
