# BÁO CÁO TIẾN ĐỘ TUẦN 5

**Dự án:** cybersecurity-ai-soc-lab
**Nội dung:** Đóng gói Splunk App và kiểm chứng đường gửi webhook
**Cập nhật đến:** 11/11/2026, múi giờ Asia/Saigon
**Nhánh làm việc:** `feat/week5-soc-lab`

## 1. Mục tiêu

Chuyển các truy vấn phát hiện từ giai đoạn trước thành Splunk App `soc_lab`, chuẩn hóa payload và xây dựng webhook receiver có lưu bằng chứng, chống trùng qua restart. Kiểm chứng cơ chế bằng dữ liệu tổng hợp trước khi nghiệm thu trên sự kiện VM thật.

## 2. Công việc đã thực hiện

| Hạng mục | Kết quả và phạm vi đã xác minh |
|---|---|
| Chốt phạm vi rule và payload | Chọn PS-001, BF-001, CD-001 và PERSIST-REVIEW; phân biệt tầng alert, priority và review. Giữ verdict `needs_context`, không tự coi mọi review là tấn công hoặc false positive. |
| Xây dựng webhook echo | Nhận JSON, kiểm tra field/kiểu dữ liệu, chuẩn hóa dữ liệu và lưu request cùng quyết định chống trùng vào SQLite. Chưa tích hợp LLM hoặc enrichment. |
| Đóng gói và cài app | Tạo app `soc_lab` phiên bản 0.1.1 với saved searches, metadata, manifest và endpoint template; có công cụ build/verify. Đã đối chiếu tám file sinh với bản cài trong lab. |
| Kiểm tra cấu hình và rollback | Đã sao lưu cấu hình trước thay đổi, đối chiếu SHA256 và kiểm tra archive đọc được. `btool check` đạt sau khi xử lý lỗi cấu hình. Đã quan sát app/search/ACL/index và cấu hình hiệu lực; nghiệm thu APP-01 đầy đủ vẫn còn mở. |
| Kiểm đường HTTP trực tiếp | Năm POST tổng hợp: hai accepted, một duplicate, một JSON lỗi bị từ chối và một thiếu key bị từ chối. Có bằng chứng HTTP và ledger riêng. |
| Kiểm hai result qua scheduler — PAY-01 | Một object thử riêng chạy theo scheduler tạo hai result, phát hai lần per-result và receiver nhận đủ hai payload có hai key khác nhau, cùng SID. PAY-01 đạt trong phạm vi cơ chế gửi dữ liệu tổng hợp. |
| Kiểm ledger qua restart — DUP-01 | Restart riêng receiver; tám request cũ được giữ nguyên. Replay đúng payload cũ nhận HTTP 200/duplicate, không tăng unique. DUP-01 đạt cho restart receiver có kiểm soát. |
| Lưu hồ sơ và cleanup | Lưu SID, log, cấu hình trước/sau, hash artifact, báo cáo JSON và CSV nghiệm thu. Logger DEBUG đã khôi phục INFO; tham số CSV thử nghiệm đã trả về auto; object scheduler thử đã tắt schedule, object và webhook. |

Bốn core search vẫn giữ disabled, chưa bật lịch hoặc webhook để chạy trên dữ liệu VM thật. Kết quả của object thử riêng không thay thế nghiệm thu vận hành bốn core rule.

## 3. Số liệu kiểm thử nổi bật

### PAY-01 — một lượt chạy scheduler tổng hợp

| Chỉ số | Kết quả |
|---|---:|
| Result rows | 2 |
| Per-result firing (`fired`) | 2 |
| POST thực nhận, cùng SID và hai key khác nhau | 2 |
| Unique mới | 1 |
| Duplicate | 1 |
| Suppressed | 0 |

Một key đã được nhận trong bài digest trước đó, nên lần gửi này được ghi duplicate đúng contract. Duplicate vẫn là bằng chứng payload đã đến, không phải mất dữ liệu.

### DUP-01 — restart receiver và replay một payload

- Tám request trước restart và các bộ đếm được bảo toàn.
- Replay trả HTTP 200, `status=duplicate`, request ID 9.
- Tổng ledger sau phép thử: **9 POST / 7 valid / 4 unique / 3 duplicate / 2 rejected**.

Các tổng này là bộ đếm tích lũy của receiver qua nhiều bài thử, không phải số sự kiện tấn công hoặc số lần chạy search. Toàn bộ dữ liệu kiểm cơ chế nêu trên là synthetic.

## 4. Vấn đề đã xử lý và điểm còn mở

- Lỗi cấu hình `actions` trong `savedsearches.conf` đã được xử lý; bản cài hiện qua `btool check`. Phân biệt field selector `actions` của REST API với cấu hình file.
- Một số lần dispatch per-result thủ công có hai result lưu trên đĩa nhưng notifier báo đọc 0 dòng, không phát action. Các phép thử kiểu `_time`, cửa sổ thời gian và CSV tường minh chưa giải quyết được hiện tượng. Đường scheduler trên object mới đã gửi đủ hai payload; chưa đủ cơ sở kết luận nguyên nhân gốc hoặc lỗi sản phẩm Splunk.
- Chưa có cơ sở đánh giá detection accuracy, false-positive rate hoặc hiệu quả AI từ các phép thử transport.

## 5. Phần chưa nghiệm thu

- PAY-02: ma trận field/kiểu dữ liệu và quy ước payload đầy đủ cho bốn rule.
- APP-01: hoàn tất nghiệm thu vận hành app; không đồng nhất kiểm tra cấu hình với end-to-end thành công.
- Ingest delay, grace window, lịch chạy, bucket brute force đầy đủ, ranh giới bucket, event muộn, job trễ/skipped và throttle.
- End-to-end trên sự kiện VM thật theo thứ tự PowerShell → persistence → credential → brute force.
- Benign, receiver dừng/trả lỗi, fixture thật đã làm sạch và hồ sơ tái lập đầy đủ. Việc JSON lỗi bị receiver từ chối đã được quan sát ở direct probe; gate ERR-02 trong CSV vẫn chưa được chốt riêng.
- LATERAL-01: runner thật, telemetry và cleanup chưa đạt nghiệm thu; SERVICE-001 chưa đủ điều kiện vào tag đầu. B2-01: còn rà bằng chứng lịch sử 23 invocation/20 failure, không chạy lại lockout. EVAL-01: còn hoàn thiện protocol nhãn và tuning/holdout; pilot OTRF vẫn là dữ liệu đã xem.

## 6. Kế hoạch tiếp theo

1. Hoàn tất PAY-02 và đối chiếu các gate transport còn mở với evidence đã có.
2. Đo ingest delay để quyết định lịch chạy, cửa sổ và throttle; kiểm chứng bucket, event muộn và job trễ/skipped bằng dữ liệu tổng hợp có kiểm soát.
3. Khi các điều kiện trước đạt, kiểm end-to-end thật, benign và receiver lỗi; ghi riêng source events, result rows, alert actions, POST, unique và duplicate.
4. Hoàn thiện hồ sơ, review thay đổi và chuẩn bị PR. Chỉ chốt `spl-frozen-v1` sau khi các cổng nghiệm thu đạt và được review.

## 7. Bằng chứng chính

- [Bảng nghiệm thu](../evaluation/week5_acceptance.csv)
- [Báo cáo PAY-01 qua scheduler](../evaluation/week5_reports/scheduled_two_result_synthetic.json)
- [Báo cáo DUP-01 qua restart](../evaluation/week5_reports/receiver_restart_synthetic.json)
- [Báo cáo direct HTTP](../evaluation/week5_reports/direct_http_synthetic.json)
- [Diễn biến và phạm vi kiểm thử](week5-validation.md)

**Đánh giá tiến độ:** Đã có bản app cài trong lab và bằng chứng đường gửi hai payload qua scheduler, cùng ledger chống trùng qua restart receiver. Tuần 5 hiện đạt các kiểm cơ chế nêu trên; chưa nghiệm thu toàn bộ app, bốn rule trên dữ liệu thật hoặc phiên bản phát hành.
