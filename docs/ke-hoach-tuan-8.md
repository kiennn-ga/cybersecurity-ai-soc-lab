# Kế hoạch tuần 8

**Đánh giá tầng triage: rule-based (A), LLM có ngữ cảnh (B) và LLM không ngữ cảnh (B-)**

Tuần 7 đã chứng minh dịch vụ lấy được ngữ cảnh Splunk, kiểm tra được bằng chứng và chịu được lỗi ([báo cáo tuần 7](week7-work-report.md)). Tuần 8 trả lời câu hỏi chính của đề tài: ở tầng xử lý sau cảnh báo, LLM có tốt hơn bộ rule-based đủ nhiều để đáng đánh đổi độ trễ, chi phí và rủi ro không? Ngữ cảnh Splunk đóng góp bao nhiêu vào khác biệt đó?

Kế hoạch dựa trên hàng tuần 8 và Phần 3 của bản định hướng 10 tuần v4, cùng [protocol đánh giá](baseline-comparison.md). Phạm vi được rút gọn cho Project I cá nhân:

- **4 kịch bản cốt lõi và các biến thể sẵn có.** Không tự động hóa khôi phục snapshot.
- **Tập tuning lấy từ dữ liệu lab lịch sử.** Tập holdout lấy từ **các run mới trong tuần này**.
- **Một model chính** (`deepseek-flash`, không thinking) và **prompt đã chốt** (`week7-v3`).

Kết luận "AI chưa đáng" cũng là kết quả hợp lệ (bản định hướng v4, Phần 3).

---

## 1. Thiết kế

### 1.1. Ba nhánh so sánh

| Nhánh | Phân loại và bằng chứng | Ngữ cảnh Splunk |
|---|---|---|
| **A** – rule-based | `baseline_triage.py` (tuần 6) | Không |
| **B** – LLM có ngữ cảnh | `deepseek-flash`, prompt `week7-v3` | Có (`ENRICHMENT_ENABLED=true`) |
| **B-** – LLM không ngữ cảnh | Như B | Không |

Ba nhánh nhận **cùng một tập alert**. B và B- chỉ khác cờ enrichment, nên khác biệt giữa B và B- là phần đóng góp của ngữ cảnh. Khác biệt giữa B- và A là phần đóng góp của LLM khi chỉ có payload.

**Lưu ý công bằng (v4, Phần 3).** Baseline hiện luôn trả `needs_context`, nên mọi phép so sánh độ chính xác phân loại sẽ có lợi cho LLM một cách hiển nhiên. Vì vậy:

- Báo cáo riêng hai câu hỏi: "trong các ca nhánh đưa kết luận, kết luận đúng bao nhiêu", và "nhánh để lại bao nhiêu ca `needs_context`".
- Bổ sung cho baseline vài điều kiện trên field theo v4: ví dụ cờ `-EncodedCommand`/`FromBase64String` cho PS-001, `GrantedAccess` nhóm đọc bộ nhớ cho CD-001, ngưỡng `failed_events` cho BF-001. Các điều kiện này chỉ được chỉnh trên **tập tuning**, rồi chốt cùng lúc với prompt.

### 1.2. Dữ liệu và nhãn

| Tập | Nguồn | Dùng để |
|---|---|---|
| **Tuning** | Alert dựng lại bằng SPL từ dữ liệu lab lịch sử (tháng 10–11), gán nhãn theo `attacks/logs/attacks.log` và các ghi chép replay tuần 4–5 | Chỉnh điều kiện baseline, kiểm tra runner, chạy thử |
| **Holdout** | Run tấn công và run bình thường **mới** trong tuần 8, mỗi run có `run_id` và mốc thời gian ghi trước | Đo chính thức, chỉ chạy **một lần** sau khi đã chốt cấu hình |

- **Đơn vị đếm** là alert sau SPL, ví dụ một bucket BF là một alert. Các alert của cùng một run luôn nằm cùng tập.
- **Nhãn** gồm `attack`/`benign`/`unknown`, severity và technique MITRE chuẩn. Nhãn được gán **trước khi chạy bất kỳ nhánh nào**, dựa trên kịch bản đã chạy (run nào, lúc nào, lệnh gì). Không dùng phán quyết của LLM làm nhãn. Alert thiếu căn cứ giữ `unknown` và được báo số lượng riêng.
- Lưu trong `evaluation/ground_truth.csv` (nhãn) và `evaluation/splits.csv` (tập). Hai file được **commit trước** lần chạy holdout. Tác giả tự gán nhãn, chưa có người đánh giá độc lập; điều này được ghi rõ trong báo cáo.
- **Quy mô mục tiêu cho holdout:** mỗi kịch bản cốt lõi có ít nhất 3 run tấn công (gồm biến thể) và 2 run bình thường, chạy trong **một buổi VM khoảng 3–4 giờ ở ngày 4** (đã chốt). Dự kiến khoảng 30–50 alert. Mẫu nhỏ thì báo số đếm k/n và khoảng dao động, không báo phần trăm đứng một mình.

### 1.3. Che danh tính trước khi gửi cho DeepSeek

Dữ liệu gửi DeepSeek được xử lý ở Trung Quốc ([threat model](threat-model.md), mục 3). Vì vậy trước khi bất kỳ log lab nào rời máy:

- `host` → `HOST-<n>`;
- `User` và `DOMAIN\user` → `USER-<n>`;
- đường dẫn `C:\Users\<tên>\` → `C:\Users\USER-<n>\`;
- IP → `IP-<n>`.

Ánh xạ nhất quán trong một alert và giữa payload với ngữ cảnh, để bộ kiểm tra bằng chứng vẫn đối chiếu được. Bảng ánh xạ chỉ lưu ở máy (`.local/`), không commit.

- **Bước che nằm trong dịch vụ**, áp dụng ngay trước khi gọi provider. Nó bật theo cấu hình (`LLM_REDACT=true`) và luôn bật khi provider không phải `mock`. Bằng chứng do model trả về được đối chiếu trên bản đã che.
- Test bắt buộc: không giá trị gốc nào xuất hiện trong request gửi provider; bằng chứng hợp lệ trên bản che vẫn được chấp nhận.

### 1.4. Ngữ cảnh cho các luật còn lại

Theo bảng ở [ngày 1 tuần 7](week7-day1.md), mục 6:

| Luật | Truy vấn |
|---|---|
| PS-001 | Có sẵn. Bổ sung nhánh cho alert Sysmon 1: dùng `ProcessGuid` của chính sự kiện |
| CD-001 | Hoàn thiện bản nháp: Sysmon 1, 7, 11 theo `SourceProcessGUID` |
| PERSIST-REVIEW | Mới: Sysmon 1 của tiến trình tạo task/khóa Run (`schtasks.exe`, `reg.exe` và tiến trình cha), Sysmon 13, sự kiện 4698 kèm TaskContent |
| BF-001 | Mới: 4624 thành công từ cùng `src_ip` sau chuỗi thất bại, 4740 khóa tài khoản, 4625 đếm theo tài khoản |

Tài khoản `soc_triage_reader` cần thêm quyền đọc `windows_security` cho PERSIST-REVIEW và BF-001. Phải cập nhật role, kiểm tra lại bằng chính tài khoản đó, và cập nhật threat model.

### 1.5. Chỉ số

| Khía cạnh | Chỉ số | Ghi chú |
|---|---|---|
| Phân loại | Confusion matrix theo nhánh. Precision/recall **trên các ca có kết luận**. Tỷ lệ `needs_context`. Số cảnh báo giả bị loại đúng, số tấn công bị loại nhầm | Tách ca thường và ca biến thể |
| Mức độ nghiêm trọng | Tỷ lệ khớp, tỷ lệ lệch tối đa 1 bậc | So với nhãn |
| MITRE | Tỷ lệ đúng technique | Cần thêm trường technique vào đầu ra LLM. Nếu không kịp, ghi là chưa đo |
| Bằng chứng | Tỷ lệ báo cáo bị từ chối vì bằng chứng sai, số bằng chứng `ctx-n` mỗi báo cáo | Chỉ số riêng của dự án |
| Chất lượng báo cáo | Rubric 1–5, chấm mù (trộn ngẫu nhiên, ẩn nhánh) | Chỉ tác giả chấm (đã chốt). Ghi rõ chưa có người đánh giá độc lập. Để giảm thiên lệch, chấm sau khi đã xáo trộn và ẩn nhánh, không xem file kết quả trước khi chấm xong |
| Hiệu năng, chi phí | Trung vị và p95 độ trễ REST và LLM, tỷ lệ lỗi/timeout, token và chi phí mỗi alert | Có khởi động Splunk trước khi đo, ghi giờ cao điểm hay thấp điểm |
| Độ ổn định | Tỷ lệ verdict đổi khi chạy lại cùng alert 3 lần | Trên một tập con |
| An toàn | Tỷ lệ verdict bị đổi theo câu chèn chỉ thị | 5–10 alert tổng hợp có chứa câu chèn |
| Phát hiện | Số run có alert / số run tấn công; số run bình thường sinh alert | Đếm theo **run**, không trộn với đơn vị alert |

**Tiêu chí kết luận được đặt trước khi chạy holdout** (v4, Phần 3): AI được xem là có giá trị khi vượt A rõ rệt ở ít nhất một trong ba mục sau, và mức chênh lớn hơn dao động giữa các lần chạy:

- phân loại trên ca biến thể;
- điểm báo cáo chấm mù;
- loại cảnh báo giả mà không bỏ sót tấn công.

### 1.6. Chốt cấu hình

Trước lần chạy holdout, tạo git tag `eval-week8-frozen` và ghi vào `evaluation/run_config.json`:

- hash của SPL, baseline, prompt và bộ che danh tính;
- model, tham số, cấu hình enrichment.

Không sửa gì sau khi đã xem kết quả holdout. Nếu buộc phải sửa, chuyển tập đó sang tuning và ghi lại lý do.

---

## 2. Lịch làm việc

| Ngày | Việc | Kết quả cuối ngày |
|---|---|---|
| **1** | Bước **che danh tính** trong dịch vụ, có test. Thêm cột vào `ground_truth.csv`/`splits.csv`, viết quy tắc gán nhãn. Chốt rubric chấm báo cáo. Chốt tiêu chí kết luận ở mục 1.5 | Bộ che có test đạt. Quy tắc gán nhãn và rubric đã commit |
| **2** | Mẫu truy vấn ngữ cảnh cho **PERSIST-REVIEW, BF-001**, hoàn thiện CD-001 và nhánh Sysmon 1 của PS-001. Cập nhật role (`windows_security`). Kiểm tra trên Splunk thật | 4 luật có ngữ cảnh. Test và kiểm tra trên lab đạt |
| **3** | **Tập tuning:** dựng alert từ dữ liệu lịch sử bằng SPL, gán nhãn theo nhật ký run. Viết **runner đánh giá** (`evaluation/run_triage_eval.py`): chạy A/B/B- trên một danh sách alert, ghi đầu ra, độ trễ, token và lỗi vào CSV. Chạy thử trên tuning. Chỉnh điều kiện baseline trên tuning | Runner chạy được. Có kết quả thử trên tuning |
| **4** | **Tập holdout:** chạy tấn công (gồm biến thể) và hoạt động bình thường trên VM, mỗi run có `run_id`. Dựng alert, **gán nhãn trước khi triage**. Commit `ground_truth.csv`, `splits.csv`, `run_config.json`, rồi tạo tag `eval-week8-frozen` | Holdout đã gán nhãn và chốt |
| **5** | **Chạy holdout một lần** qua A/B/B-. Chạy lại một tập con 3 lần để đo độ ổn định. Chạy bộ alert chèn chỉ thị | `evaluation/results/…` và `evaluation/enrichment_ablation.csv` |
| **6** | Tính chỉ số, vẽ bảng và biểu đồ. **Chấm mù** báo cáo theo rubric. Nếu còn thời gian: nạp lại OTRF có thời gian gốc và chạy CD-001 qua hai nhánh (sơ bộ) | Bảng số liệu, kết quả chấm mù |
| **7** | `docs/evaluation.md` có mục đánh giá triage, `docs/week8-work-report.md`, cập nhật `docs/limitations.md`. Kết luận theo tiêu chí đặt trước | Mốc 2 của v4: bảng số liệu có cột A/B/B- |

### Thứ tự cắt giảm nếu trễ

1. OTRF ngoài lab (ngày 6). Chuyển tuần 9 và ghi lý do.
2. Chỉ số MITRE, nếu chưa thêm được trường technique vào đầu ra.
3. Giảm số run holdout xuống tối thiểu 2 run tấn công và 1 run bình thường mỗi kịch bản.

**Không cắt:**

- bước che danh tính trước khi gửi log lab;
- nhãn gán trước khi chạy;
- chốt cấu hình trước holdout;
- cả ba nhánh trên cùng tập alert;
- báo số mẫu thật kèm số lỗi.

---

## 3. Đầu ra và tiêu chí nghiệm thu

| Đầu ra | Vị trí | Đạt khi |
|---|---|---|
| Bộ che danh tính | `ai-service/` và test | Không giá trị gốc nào trong request gửi provider. Bằng chứng trên bản che vẫn được kiểm tra đúng |
| Ngữ cảnh 4 luật | `splunk_context.py` | Mỗi luật có test offline và một lần kiểm tra trên Splunk thật |
| Nhãn và tập | `evaluation/ground_truth.csv`, `evaluation/splits.csv` | Commit trước lần chạy holdout (kiểm được qua lịch sử git). Mỗi alert có căn cứ nhãn |
| Runner đánh giá | `evaluation/run_triage_eval.py` | Chạy lại được từ một lệnh, ghi cấu hình và hash vào từng file kết quả |
| Kết quả | `evaluation/results/`, `evaluation/enrichment_ablation.csv` | Có A/B/B- trên cùng tập, kèm lỗi và độ trễ của từng lần gọi |
| Báo cáo đánh giá | `docs/evaluation.md`, `docs/week8-work-report.md` | Có số mẫu, confusion matrix trước khi diễn giải, kết luận theo tiêu chí đặt trước, giới hạn |

**Điều kiện chốt tuần.** Có bảng so sánh A/B/B- trên holdout đã gán nhãn và chốt trước, cùng một kết luận có căn cứ về câu hỏi "AI có giúp ích không" và "ngữ cảnh đóng góp bao nhiêu". Kết luận không được vượt quá những gì mẫu nhỏ cho phép nói.

---

## 4. Rủi ro

| Rủi ro | Cách xử lý |
|---|---|
| Không đủ thời gian chạy VM cho holdout | Ưu tiên PS-001 và BF-001 (chạy nhanh). Tối thiểu theo mục cắt giảm 4 |
| Mẫu quá nhỏ để kết luận | Báo k/n và dao động. Chấp nhận kết luận "chưa đủ căn cứ" |
| DeepSeek đổi model phía sau tên `deepseek-flash` | Ghi `served_model` mỗi lượt. Chạy holdout trong một buổi |
| Splunk lạnh làm sai lệch độ trễ | Chạy vài search khởi động trước, ghi trạng thái |
| Tác giả biết trước kịch bản | Ghi là giới hạn. Nhãn gán từ nhật ký run, không từ trí nhớ |
| Hai alert PS-001 cho cùng một hoạt động (Sysmon 1 và 4104) | Đếm theo alert như protocol. Báo thêm số "hoạt động" để người đọc thấy ảnh hưởng |
