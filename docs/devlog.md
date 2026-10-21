# Nhật ký thực hiện (devlog)

Ghi ngắn gọn mỗi buổi làm việc: làm gì, vướng gì, quyết định gì. Dùng làm tư liệu cho báo cáo cuối và phỏng vấn.

---

## Cổng kiểm soát phương pháp (đánh dấu khi hoàn thành)

| Cổng | Yêu cầu | Ngày | Commit / tag |
|---|---|---|---|
| Nhãn chuẩn | `ground_truth.csv` và `splits.csv` được commit **trước** khi có kết quả đầu tiên | | |
| Khóa baseline | Luật rule-based được khóa (tag `baseline-frozen`) trước khi xem kết quả AI | | |
| Quyết định lateral movement | Giữ hay bỏ, chốt cuối tuần 4 | | |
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
