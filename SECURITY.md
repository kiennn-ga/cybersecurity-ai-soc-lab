# Chính sách bảo mật và phạm vi sử dụng

## 1. Mục đích và phạm vi

Repo này là một **lab học tập** về phát hiện tấn công (blue team). Các kịch bản mô phỏng tấn công trong thư mục `attacks/` chỉ nhằm tạo dữ liệu để kiểm thử luật phát hiện và đánh giá hệ thống phân tích cảnh báo.

### Được phép

- Chạy các kịch bản **chỉ trong môi trường lab do chính bạn sở hữu và kiểm soát** (VM và mạng ảo cô lập).
- Sử dụng bộ kiểm thử công khai, mức mô phỏng (ví dụ Atomic Red Team) để tái lập kết quả.
- Nghiên cứu, học tập, cải tiến luật phát hiện và quy trình triage.

### Không được phép

- Chạy bất kỳ kịch bản nào với hệ thống, mạng, tài khoản hoặc dữ liệu **không thuộc quyền sở hữu** của bạn, hoặc khi chưa có sự cho phép bằng văn bản của chủ sở hữu.
- Dùng nội dung repo cho mục đích gây hại, truy cập trái phép hoặc vi phạm pháp luật.
- Đưa mật khẩu, khóa, dữ liệu thật của người khác vào lab hoặc vào repo.

Người dùng tự chịu trách nhiệm về việc sử dụng. Tác giả không chịu trách nhiệm với hậu quả do sử dụng sai mục đích.

## 2. Yêu cầu khi dựng lab

- Đặt các máy trong **mạng nội bộ/host-only**, không để máy nạn nhân ra Internet khi đang chạy tấn công.
- Dùng **snapshot** trước mỗi đợt tấn công và khôi phục sau đó.
- Không dùng tài khoản, mật khẩu hoặc dữ liệu thật trên máy lab; dùng tài khoản thử nghiệm riêng.
- Không chạy lab trên máy dùng cho công việc hoặc chứa dữ liệu cá nhân quan trọng nếu không cách ly được.

## 3. Quản lý bí mật

- **Không commit** `.env`, API key, token Splunk, mật khẩu, khóa riêng, file VM, log thô, dữ liệu Splunk. File `.gitignore` và hook pre-commit (gitleaks) đã được cấu hình để hạn chế, nhưng bạn vẫn cần tự kiểm tra `git diff --cached` trước khi commit.
- Chỉ đặt giá trị mẫu trong `.env.example`; giá trị thật nằm trong `.env` cục bộ.
- Trước khi chuyển repo sang public: rà soát lịch sử git, ảnh chụp màn hình và cấu hình để loại bỏ IP, hostname, tên người dùng thật.
- Nếu lỡ commit bí mật: **thu hồi hoặc đổi khóa ngay**, sau đó mới xử lý lịch sử git (chỉ xóa file là chưa đủ vì bí mật vẫn nằm trong lịch sử).

## 4. Rủi ro riêng của dịch vụ AI

Dịch vụ `ai-analyze` đưa dữ liệu log (do kẻ tấn công có thể kiểm soát, ví dụ command line) vào prompt của LLM, nên có rủi ro **prompt injection**.

- Dữ liệu log được làm sạch và cắt độ dài trước khi vào prompt (`sanitizer.py`), nhưng đây là biện pháp giảm thiểu, không phải bảo đảm tuyệt đối.
- Kết quả của LLM được xác thực theo schema, và **không được dùng để tự động thực thi hành động** (cách ly máy, chặn tài khoản...) trong phạm vi lab này.
- Khi gửi dữ liệu log tới API của bên thứ ba, bạn cần chắc chắn dữ liệu đó không chứa thông tin thật nhạy cảm. Trong lab, chỉ dùng dữ liệu sinh ra từ môi trường thử nghiệm.
- Phân tích rủi ro chi tiết: `docs/threat-model.md` (sẽ bổ sung).

## 5. Báo cáo lỗ hổng

Nếu bạn phát hiện lỗi bảo mật trong mã nguồn của repo này (ví dụ lộ bí mật, lỗi xử lý đầu vào ở webhook):

1. **Không** công khai chi tiết trong issue công khai.
2. Dùng tính năng **Report a vulnerability** (Private vulnerability reporting) của GitHub nếu repo đã bật, hoặc liên hệ qua email: `thanhkien0306qk@gmail.com`.
3. Nêu rõ: mô tả, các bước tái hiện, ảnh hưởng và phiên bản/commit liên quan.

Đây là dự án học tập do một cá nhân thực hiện, nên thời gian phản hồi không được đảm bảo, nhưng mọi báo cáo sẽ được xem xét.

## 6. Phiên bản được hỗ trợ

Chỉ nhánh `main` và bản phát hành mới nhất được xem xét cho các vấn đề bảo mật.
