# Protocol đánh giá gọn: nhãn, tuning và holdout

Baseline tuần 6 gán `severity` cố định theo rule để ưu tiên rà soát và trả `needs_context` cho mọi cảnh báo. Khi so sánh với LLM, báo cáo riêng tỷ lệ `needs_context`, chất lượng bằng chứng và bước tiếp theo. Với chỉ số phân loại, công bố cách tính cho các ca chưa kết luận và số ca từng nhánh thực sự phân loại.

Đây là quy tắc cho lần đánh giá chính thức tiếp theo, không phải báo cáo đã đánh giá. Chưa chọn holdout, chưa khóa baseline/prompt và chưa có số liệu so sánh AI với baseline.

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
