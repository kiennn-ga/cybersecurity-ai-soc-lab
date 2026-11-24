# Báo cáo công việc tuần 5

- **Dự án:** cybersecurity-ai-soc-lab
- **Ngày tổng hợp:** 24/11/2026
- **Nhánh làm việc theo bàn giao:** `feat/week5-soc-lab`
- **Phạm vi chốt:** demo SOC cốt lõi cho dự án cá nhân.

Chú giải SCH, APP-01, B2-01, EVAL-01, BEN-01, ERR-01, THR-01 và các mã rule: [bảng thuật ngữ trong README](../README.md#thuật-ngữ-và-mã-nội-bộ).

## 1. Mục tiêu

Đóng gói các luật SPL cốt lõi thành app Splunk, kiểm chứng đường log VM → scheduler → webhook trong lab, lưu bằng chứng có phạm vi rõ ràng và chuẩn bị tài liệu bàn giao sang giai đoạn triage AI/baseline.

Phạm vi bản đầu gồm PS-001, PERSIST-REVIEW, CD-001 và BF-001. Lateral movement/SERVICE-001 được loại khỏi phạm vi bản đầu vì chưa nghiệm thu đủ runner, telemetry và cleanup.

## 2. Công việc đã thực hiện

| Nhóm công việc | Kết quả |
|---|---|
| Đóng gói Splunk app | App `soc_lab` 0.1.2 đã cài trên lab; bốn core có cấu hình và metadata riêng. Core mặc định giữ tắt lịch và action. |
| Kiểm chứng E2E | Bốn rule được kiểm qua saved search thử do admin sở hữu. PS-001 cho 2 dòng kết quả/2 POST; PERSIST-REVIEW, CD-001 và BF-001 mỗi ca cho 1 dòng/1 POST. Tổng **2 + 1 + 1 + 1 = 5 dòng/5 POST từ 4 ca**. Các lượt thử có bằng chứng cleanup. |
| Đối chứng benign | BEN-01 đạt trong một run PowerShell benign: 15 event nguồn, 0 dòng kết quả, 0 action và 0 POST mới. |
| Xử lý lỗi receiver | ERR-01 xác nhận trường hợp HTTP 404: Splunk ghi lỗi sendalert, receiver từ chối và không có sự kiện được chấp nhận. |
| Throttle | THR-01 đạt trong phạm vi synthetic đã kiểm; không suy thành nghiệm thu throttle trên mọi dữ liệu thật. |
| Danh tính scheduler | APP-01 đã đóng cho cả bốn core. Job thực thi dưới `splunk-system-user`, DONE, 0 scan/0 kết quả và không có POST mới trong các lượt kiểm riêng; final readback cấu hình/ACL/role/index đạt. |
| Fixture công khai | Có 5 mẫu cấu trúc webhook đã làm sạch, bao phủ bốn rule; PS-001 có hai mẫu. Các định danh và dữ liệu nhạy cảm đã được thay trong fixture. |
| Tài liệu | Cập nhật README, summary nghiệm thu, giới hạn, README của app và hướng dẫn demo; bổ sung protocol nhãn/tuning/holdout ngắn. |

Kết quả trên saved search thử chứng minh đường E2E theo các ca đã chạy. APP-01 chứng minh danh tính và quyền thực thi theo phạm vi kiểm riêng. Hai nhóm bằng chứng không thay thế nhau và không đủ để suy detection rate hoặc FPR tổng quát.

## 3. Kiểm thử và rà soát cuối

Người vận hành đã chạy từ thư mục gốc:

```powershell
python -m unittest tests.test_webhook_echo tests.test_splunk_app
```

**Kết quả gần nhất: 24 tests, OK.** Hai log `storage_unavailable`/HTTP 503 phát sinh từ test chủ động mô phỏng lỗi SQLite, không phải lỗi của receiver lab.

Bộ công cụ SCH đã qua kiểm thử offline, nhưng kết quả đó không thay nghiệm thu native.

Lần rà có phạm vi gồm **20 file** tài liệu, cấu hình mẫu, báo cáo sạch và fixture; không phát hiện credential candidate theo các mẫu đã kiểm. Các ghi chú định danh đã được review và tài liệu/template đã được làm sạch, không thay cấu hình live hay evidence thô. Phạm vi này không chứng minh toàn repo hoặc lịch sử Git sạch secret; chi tiết bảo trì nằm trong [review notes](review-notes.md).

Người vận hành đã quét lịch sử bằng **Gitleaks 8.30.1: 32 commit, không có finding, exit code 0**, theo cấu hình đang hoạt động và các refs cục bộ với `--all`. Lần quét không bao phủ thay đổi chưa commit, refs chưa có trên máy hoặc object unreachable/reflog; không là bảo đảm tuyệt đối repo không có secret.

## 4. Công việc chưa hoàn tất và quyết định phạm vi

| Hạng mục | Trạng thái và cách xử lý |
|---|---|
| SCH-01/02/03 | Chưa nghiệm thu đầy đủ late visibility/recovery bucket. Giữ làm hạn chế đã biết/backlog, không tiếp tục mở vòng native để chốt bản demo. |
| Lỗi công cụ audit SCH | Lượt continuation cuối dừng ở audit index rỗng: HTTP 400, `Invalid latest_time: latest_time must be after earliest_time`, với cặp mốc 0/4102444800. Chưa tới ingest fixture, tạo search riêng hoặc bật scheduler trong lượt này. Không kết luận rule phát hiện sai từ lỗi công cụ. |
| B2-01 | Giữ số liệu lịch sử 23 invocation / 20 failure events / counter 20; chưa đủ căn cứ giải thích chênh lệch. Không chạy lại lockout để làm khớp số. |
| EVAL-01 | Đã viết protocol ngắn. Chưa chọn/khóa formal holdout và chưa đánh giá AI/baseline. Lab đã replay và OTRF pilot đã xem thuộc nhóm phát triển/đã tiếp xúc. |
| LATERAL-01 | Runner/telemetry/cleanup chưa nghiệm thu đầy đủ; loại SERVICE-001 khỏi phạm vi bản đầu. Bằng chứng manual lịch sử được giữ riêng. |
| FREEZE-01 | Chưa đóng. Đã quét Gitleaks trên 32 commit cục bộ, không có finding trong phạm vi/cấu hình đã dùng. Còn review diff/tệp định công khai, cấu hình hiệu lực và rollback; thay đổi chưa commit chưa được lần quét lịch sử bao phủ, hướng dẫn dựng toàn bộ E2E từ fresh clone chưa nghiệm thu. |

Grace BF hai phút là cấu hình cửa sổ `[T-7m@m, T-2m@m)`, chưa phải bảo đảm độ trễ ingest. Chưa có kết luận tự bù bucket khi scheduler bỏ lỡ lượt chạy. Index fixture và mọi reservation/evidence lỗi được giữ cục bộ; không xóa hoặc reset để chạy lại.

## 5. Tài liệu và bằng chứng bàn giao

- [README và giới hạn công khai](../README.md).
- [Summary nghiệm thu tuần 5](week5-acceptance-summary.md) và [báo cáo nghiệm thu sạch](../evaluation/week5_reports/week5_acceptance_public.json).
- [Kết quả APP-01 trong hồ sơ nghiệm thu](week5-acceptance-summary.md#app-01).
- [Fixture payload đã làm sạch](../ai-service/tests/fixtures/payloads/README.md).
- [Protocol đánh giá ngắn](baseline-comparison.md) và [hướng dẫn demo](week5-demo-guide.md).

Evidence thô nằm trong `logs/` cục bộ, không đưa vào báo cáo công khai. Năm fixture là mẫu cấu trúc đã làm sạch, không phải bản sao payload VM nguyên trạng.

## 6. Kết luận và bước tiếp theo

**Tuần 5 đủ để chốt trong phạm vi demo cốt lõi đã thu gọn; chưa hoàn tất toàn bộ gate của kế hoạch gốc.** Đã có bốn core, bằng chứng E2E theo ca, APP-01 đạt, fixture sạch và kiểm thử receiver/app đạt. Các phần chưa kiểm chứng được ghi rõ, không chuyển thành Đạt hoặc dùng làm claim trên CV.

Bước bàn giao còn lại là review đúng diff/tệp định đưa vào PR, chọn lọc commit tài liệu và cập nhật mô tả Draft PR. Không gom add toàn repo, không đưa `.env`, `logs/`, `tmp/` lên Git. Trong bước chốt gọn chưa merge PR hoặc tạo tag `spl-frozen-v1`.

Sau bàn giao có thể chuyển sang tuần 6: triển khai baseline triage và nhánh AI theo protocol đã ghi, giữ tách biệt dữ liệu phát triển và holdout trước khi báo cáo số liệu so sánh.
