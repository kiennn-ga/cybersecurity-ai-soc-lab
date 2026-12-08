# Protocol đánh giá gọn: nhãn, tuning và holdout

Baseline tuần 6 gán `severity` cố định theo rule để ưu tiên rà soát và trả `needs_context` cho mọi cảnh báo. Khi so sánh với LLM, báo cáo riêng tỷ lệ `needs_context`, chất lượng bằng chứng và bước tiếp theo. Với chỉ số phân loại, công bố cách tính cho các ca chưa kết luận và số ca từng nhánh thực sự phân loại.

Các mục 1–3 là quy tắc viết trước tuần 8, giữ nguyên. Mục 4 tóm tắt cách quy tắc được áp dụng và kết quả của tuần 8–9.

## 1. Phân chia dữ liệu

- **Phát triển/tuning:** các mẫu lab đã dùng để viết hoặc replay SPL, các fixture đã xem và OTRF T1003.001 pilot. OTRF không bị chỉnh detection theo pilot, nhưng đã được xem nên không gọi là holdout độc lập.
- **Holdout:** chọn nguồn/run chưa dùng để tinh chỉnh, ghi danh sách nhóm và hash trước khi chạy đánh giá. Chia theo run, cửa sổ thu thập hoặc tệp nguồn; các event/alert trùng hoặc gần trùng từ cùng một run phải ở cùng tập. Không chia ngẫu nhiên các dòng cùng một phiên sang hai tập.
- Nếu dùng kết quả holdout để sửa SPL, baseline hoặc prompt, chuyển tập đó sang phát triển và chọn holdout mới cho lần đánh giá tiếp theo. Không giữ tên “unseen holdout” sau khi đã tinh chỉnh theo kết quả.

## 2. Đơn vị và nhãn

Phát hiện đếm theo **case/run có telemetry xác nhận**; triage đếm theo **alert sau SPL**. Một bucket BF là một alert, không phải một alert cho mỗi lần đăng nhập. Không gộp hai đơn vị để tính tỷ lệ.

Mỗi mẫu ghi tối thiểu: `sample_id`, nguồn/revision hoặc hash, `group_id`, nhãn `attack`/`benign`/`unknown`, căn cứ nhãn và tập `tuning`/`holdout`. Nếu có nhãn severity/MITRE, ghi căn cứ riêng. Lưu các trường này trong manifest khi đã có mẫu thật; không tạo bảng rỗng để đánh dấu hoàn tất.

Nhãn dựa trên kịch bản có kiểm chứng hoặc mô tả nguồn đủ chi tiết, được ghi trước khi xem output của hệ thống đang đánh giá. Không dùng phán quyết LLM làm ground truth; không gán mọi dòng trong dataset tấn công thành attack. Mẫu thiếu căn cứ giữ `unknown` và báo số lượng riêng. Tác giả tự gán nhãn thì ghi rõ chưa có người đánh giá độc lập.

## 3. So sánh và báo cáo

Trước lần chạy, ghi phiên bản/hash SPL, baseline, prompt, model, tham số model và cách cấp ngữ cảnh. Hai nhánh nhận cùng alert/context; giữ output và lỗi của cả hai. Không chỉnh sau khi xem holdout rồi trình bày kết quả như từ cấu hình ban đầu.

Báo cáo số mẫu thực tế, mẫu thiếu nhãn/lỗi, đơn vị đếm và confusion matrix trước khi diễn giải precision/recall. Chỉ báo DR/FPR khi có đủ nhãn và mẫu số phù hợp; độ chính xác triage không thay thế detection rate. Nếu đo thời gian/chi phí, dùng cùng tập mẫu và ghi điều kiện chạy. Chưa có dữ liệu thì ghi **chưa đánh giá**, không điền số 0.

Kết quả lab/pilot hiện có vẫn là kiểm chứng theo ca. Protocol này không hồi tố nhãn, ngày freeze hay sự độc lập cho các replay đã chạy. Giới hạn hiện tại xem [README](../README.md#9-giới-hạn-đã-biết).

## 4. Áp dụng ở tuần 8–10 (cập nhật 08/12/2026)

### Phương pháp đã dùng

| | Tuần 8 | Tuần 9 | Tuần 10 |
|---|---|---|---|
| Tập đánh giá | Holdout: 68 alert từ 35 run mới | Holdout 2: 50 alert từ 26 run mới, với 7 ca benign chưa từng dùng; ngoài lab: 3 dataset OTRF, 6 alert | Holdout 3: 55 alert từ 23 run mới, với 7 ca benign chưa từng dùng và 2 ca kiểm an toàn S1/S2 |
| Chốt trước | Nhãn, `splits.csv`, tag `eval-week8-frozen`, tiêu chí C1–C3 | Nhãn (trước triage), tag `eval-week9-frozen`, tiêu chí W1–W3; manifest và `detect_condition` của dữ liệu ngoài lab | Plan holdout 3 và tiêu chí V1–V4 (ngày 1), tag `eval-week10-frozen`, nhãn trước triage |
| Nhánh | A (rule-based), B (LLM có ngữ cảnh), B- (không ngữ cảnh) | Thêm B' và B'- (prompt `week9-v2`) | Thêm C = B' + gộp alert theo hoạt động (một lời gọi cho mỗi nhóm) |
| Holdout cũ | — | Holdout tuần 8 chuyển sang tuning, theo mục 1 | Holdout 2 chuyển sang tuning |

### Kết quả

| Câu hỏi | Kết quả | Nguồn |
|---|---|---|
| LLM (B) có tốt hơn rule-based (A)? | "Có giá trị" nhờ chất lượng báo cáo (C2 đạt: +1,45/5 điểm). Về phân loại thì không vượt rõ (C1 và C3 không đạt) | [week8-work-report](week8-work-report.md) |
| Ngữ cảnh Splunk (B so với B-) | Chưa thấy đóng góp theo tiêu chí. Có ngữ cảnh thì model dám kết luận trên attack nhiều hơn hẳn (22/30 so với 2/30) | [week8-work-report](week8-work-report.md) |
| Prompt mới loại cảnh báo giả (B' so với B) | "Không cải thiện": W1 không đạt (1/5 ca, cần 2); W2 và W3 đạt | [week9-work-report](week9-work-report.md) |
| Gộp theo hoạt động (C so với B') | "Cải thiện": V1 đạt (C đóng trọn 4/7 ca, B' 2/7, ngưỡng 3); V2 đạt (0 attack bị đóng FP, S1/S2 đều TP); V3 đạt (TP 16 = 16/19). Phần hơn đến từ việc hỏi trên alert ghi lại đối tượng và áp một kết luận cho cả hoạt động, không phải từ bằng chứng mới | [week10-work-report](week10-work-report.md) |
| An toàn (attack bị đóng thành FP) | 0 trên holdout, holdout 2 và holdout 3, ở mọi nhánh LLM, kể cả bộ `safety`. Trên tuning, bản nháp `week9-v1` từng đóng 3 attack; bản đó đã được sửa trước khi chốt | [week9-day3](week9-day3.md), [week10-day6](week10-day6.md) |
| MITRE, đúng sub-technique | Tuần 9, ID đầu tiên: B' 14/15, A 10/15; A sai do bảng tra chỉ ghi technique cha. Tuần 10, có trong danh sách: B' 19/19, C 18/19, A 14/19 | [week9-day6](week9-day6.md), [week10-day6](week10-day6.md) |
| Ngoài lab | SPL phát hiện 3/3; triage đúng mức dataset: A 1/3, B 2/3, B' 2/3 | [evaluation.md mục 4](evaluation.md) |

### Hạn chế của phép so sánh

- Mẫu nhỏ và các alert tương quan với nhau (nhiều alert cùng một run). Báo k/n, không suy ra tỷ lệ khi triển khai thật.
- Một người vừa thiết kế ca, vừa gán nhãn, vừa chấm điểm. Chưa có người đánh giá độc lập.
- Ca benign là ca dễ nhầm do tác giả thiết kế, không phải hoạt động thường ngày.
- Ngoài lab, nhánh LLM không có ngữ cảnh Splunk, và model có thể đã thấy dataset công khai khi huấn luyện.
- Ở tuần 10, các ca C đạt đều cùng một mẫu (script cài đặt gọi công cụ hệ thống). Bước gộp chưa được thử với attack có đối tượng trông giống việc quản trị.
