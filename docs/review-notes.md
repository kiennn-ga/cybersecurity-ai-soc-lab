# Ghi chú review cho maintainer

Đây là nhật ký bảo trì và hướng dẫn trước khi công khai repo, tách khỏi [tài liệu trình bày demo](week5-demo-guide.md). Không lưu giá trị credential, raw payload hoặc log lab trong file này.

Giữ log thô và các tệp reservation chứa metadata lab ở máy cục bộ. Khi kiểm thử offline gặp lỗi, lưu output để điều tra.

## Rà gọn ngày 24/11/2026

Người vận hành đã chạy `review_week5_demo.ps1 -RunOfflineChecks`: **24 tests, OK**. Hai log HTTP 503 là ca test chủ động gây lỗi SQLite, không là lỗi receiver lab.

Lần rà 20 file không phát hiện credential candidate theo các mẫu đã kiểm. Các ghi chú đã được xử lý bằng review:

- `10.6.0.5` là phiên bản Splunk, không phải IP.
- IP nội bộ trong `docs/evaluation.md` đã đổi thành nhãn; địa chỉ mẫu trong `.env.example` đổi sang dải tài liệu với chú thích cần điền lại.
- Không thay `.env` thật, cấu hình live, log nguồn hoặc số liệu. Báo cáo gốc trong `logs/` giữ nguyên theo hash các phiên bản file lúc quét; đây không phải bằng chứng đã quét lại toàn repo.

PR tiếp tục Draft. Không merge/tag, xóa index fixture, Docker volume hoặc reservation trong bước review tài liệu. Không gom add toàn repo, không đẩy `logs/`, `tmp/` hoặc `.env`.

## Trước khi đổi repo sang public

**Đã quét lịch sử cục bộ ngày 24/11/2026:** người vận hành dùng Gitleaks 8.30.1, console ghi 32 commit và `no leaks found`. Summary ghi `GITLEAKS_SCAN_COMPLETED_NO_FINDINGS_UNDER_ACTIVE_CONFIGURATION`, exit code 0, không sửa lịch sử Git. Evidence riêng: `logs/week5-git-history-f7f5655214a5461092e2cc4394c2d089/summary.json`.

Kiểm tra tối thiểu trước đó không thấy lịch sử đường dẫn `.env` trong refs cục bộ. Kết quả Gitleaks chỉ áp dụng cho refs/cấu hình đã quét; thay đổi chưa commit và refs chưa có trên máy không được bao phủ. Chưa kết luận mọi nội dung định công khai đã được review. Xóa secret khỏi file hiện tại hoặc thêm `.gitignore` không loại nó khỏi commit cũ.

Chạy thủ công từng bước dưới đây; không tự chuyển sang lệnh khác khi một lệnh lỗi.

### Kiểm tra tối thiểu lịch sử `.env`

```powershell
.\tools\review_week5_git_history.ps1 -Mode EnvHistory
```

Script chỉ chạy `git log --all` cho đúng đường dẫn `.env`, lưu hash/ngày commit và không đọc patch hoặc in nội dung file. Có commit liên quan `.env` là tín hiệu cần điều tra cục bộ, chưa tự chứng minh đã lộ credential; không có commit ở đường dẫn này cũng không chứng minh lịch sử sạch. Đổi tên file hoặc secret ở tệp khác có thể không được thấy bằng bước tối thiểu này.

### Quét secret trong lịch sử với Gitleaks

Nếu Windows chưa có Gitleaks, gói `Gitleaks.Gitleaks` có trong [catalog WinGet của Microsoft](https://github.com/microsoft/winget-pkgs/tree/master/manifests/g/Gitleaks/Gitleaks). Cài thủ công:

```powershell
winget install --id Gitleaks.Gitleaks --exact --source winget
```

Chỉ tiếp tục sau khi cài thành công; mở lại PowerShell để nhận PATH mới. Nếu lệnh cài lỗi, dừng và giữ output, không tự chuyển sang cách cài khác. Bước này cài công cụ, chưa quét repo hoặc sửa lịch sử Git.

Nếu Gitleaks đã được cài trên máy, chạy:

```powershell
.\tools\review_week5_git_history.ps1 -Mode Secrets
```

Wrapper dùng chế độ `gitleaks git`, `--log-opts=--all`, `--redact=100` và ghi JSON vào `logs/` cục bộ. Nó không cài công cụ, fetch, push, sửa commit hoặc tự retry; thiếu công cụ thì dừng. Chế độ Git quét patch lịch sử, khác với chỉ rà thư mục hiện tại; cú pháp theo [tài liệu Gitleaks chính thức](https://github.com/gitleaks/gitleaks#commands).

Phạm vi là các refs lịch sử có sẵn cục bộ, theo cấu hình/ignore đang hoạt động của Gitleaks; không fetch thêm refs, không chứng minh đã kiểm object unreachable/reflog, remote chưa có ở máy hoặc thay đổi chưa commit. Báo cáo chi tiết vẫn coi là dữ liệu riêng dù đã dùng redaction; chỉ chia sẻ summary đã xem xét.

Nếu có finding: dừng bước public và review file/commit được chỉ ra. Với secret thật, thu hồi/rotate tại nhà cung cấp trước; chỉ xóa file hiện tại là chưa đủ. Việc xử lý lịch sử cần kế hoạch riêng, không tự rewrite hoặc force-push. Chỉ kết luận kết quả của lần quét và phạm vi thực tế, không bảo đảm tuyệt đối không có secret.
