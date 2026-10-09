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

> Điền vào cuối tuần.

### Tuần N: tóm tắt

- **Mục tiêu tuần:**
- **Kết quả đạt được:**
- **Chưa đạt / dời sang tuần sau:**
- **Rủi ro mới:**
- **Điều chỉnh kế hoạch (nếu có):**
