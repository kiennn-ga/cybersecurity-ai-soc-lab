# Kế hoạch tuần 10–11: cải thiện loại cảnh báo giả, rồi đóng gói

**Tuần 10: một vòng cải thiện có kiểm chứng (holdout 3). Tuần 11: đóng gói, báo cáo cuối, demo** (nội dung của mục 4 trong [ke-hoach-tuan-9-10](ke-hoach-tuan-9-10.md), dời sang một tuần).

Viết ngày 08/12/2026, sau khi tuần 9 kết luận "Không cải thiện" ([week9-work-report](week9-work-report.md)).

## 1. Xuất phát điểm

**Kết quả tuần 9.**

- B' (prompt `week9-v2`) loại trọn được 1/5 ca benign rõ ràng, trong khi cần 2.
- An toàn vẫn giữ: không alert attack nào bị đóng thành FP.
- B' đóng 5/14 alert benign, so với 0/14 của nhánh B.

**Đọc bằng chứng B' trích dẫn, các ca trượt có ba nguyên nhân** (chi tiết ở [week9-work-report](week9-work-report.md), mục 2):

| # | Nguyên nhân | Ca | Hướng xử lý |
|---|---|---|---|
| N1 | **Không nhất quán:** hai alert của cùng một hoạt động có cùng bằng chứng nhưng nhận hai kết luận khác nhau | `pr-config-backup-task` (4698 → FP, Sysmon 1 → NC); độ dao động của `ps-diag-collector` | Triage theo **hoạt động**, không theo từng alert |
| N2 | **Bằng chứng không hiện ra:** `benign_evidence` có trong thiết kế ca, nhưng không có trong payload hay ngữ cảnh mà model nhận | `ps-release-notes-save`, `pr-staging-cleanup-runonce` | Sửa khâu **kiểm ca trước holdout**, không sửa model |
| N3 | **Ngữ cảnh nhiễu:** ngữ cảnh lấy theo máy và khoảng thời gian, nên kéo vào hoạt động khác | `ps-ca-cert-unpack` run -1 | Lọc ngữ cảnh theo **cây tiến trình** |

**Không chọn ở vòng này**, kèm lý do:

- **Sửa prompt thêm một vòng.** Tuần 9 cho thấy ví dụ trong prompt bị model chép theo (vòng 0 đóng nhầm 2 alert brute force). Không có bằng chứng prompt là nút thắt.
- **Thêm 4698 vào ngữ cảnh của alert Sysmon 1.** Đã có sẵn: B' đã trích lệnh và tham số của task từ ngữ cảnh mà vẫn để NC.
- **Đổi model hoặc bật chế độ thinking.** Chi phí và thời gian không chắc chắn, và lẫn với các thay đổi khác.
- **Chỉ đóng khi bỏ phiếu 3/3 đều FP.** Cách này tăng an toàn nhưng giảm W1, nên không giải quyết được câu hỏi của tuần 9.
- **Sửa `mitre-mapping.csv`** (CD-001 từ Sysmon 1 → `T1003.001`). Việc này chỉ cải thiện baseline A, nên ghi vào phần hướng phát triển.

## 2. Thiết kế tuần 10

### 2.1. Thay đổi: nhánh C = B' + triage theo hoạt động + ngữ cảnh theo cây tiến trình

Prompt giữ nguyên `week9-v2`, để mọi khác biệt giữa C và B' đến từ **cách đưa dữ liệu vào**, không từ prompt.

1. **Gộp alert theo hoạt động (N1).**
   - Trước khi triage, gộp các alert cùng máy có chung chuỗi tiến trình (ProcessGuid hoặc ParentProcessGuid), hoặc chung đối tượng (tên task, khóa registry), trong 5 phút. Mỗi nhóm được triage **một lần**, và kết luận áp cho mọi alert trong nhóm.
   - Quy tắc gộp chỉ dùng trường có cấu trúc, không dùng nhãn hay `run_id`. Quy tắc được viết và test trên tuning trước khi chốt.
   - Rủi ro: gộp nhầm một alert attack vào nhóm benign. Vì vậy W2 kiểm **trên từng alert** sau khi áp kết luận nhóm, và ca kiểm an toàn S2 (mục 2.3) nhắm đúng rủi ro này.
2. **Ngữ cảnh theo cây tiến trình (N3).**
   - Trong `splunk_context.py`, ưu tiên các dòng cùng cây tiến trình với alert: chính tiến trình đó, tiến trình cha, tiến trình con, file và kết nối mạng của chúng.
   - Dòng chỉ trùng máy và khoảng thời gian được xếp sau, hoặc bỏ nếu vượt giới hạn 30 dòng.
   - Mỗi dòng ghi rõ quan hệ (`soc_rel`) như PERSIST đang làm.
3. **Nhánh đối chứng.**
   - B' chạy lại trên cùng holdout 3, với cấu hình chốt của tuần 9.
   - Nếu kịp, chạy thêm C- (C bỏ bước gộp) để tách đóng góp của bước gộp khỏi đóng góp của bộ lọc ngữ cảnh.

### 2.2. Sửa khâu kiểm ca trước holdout (N2)

Ở buổi chạy thử, ngoài việc đếm alert, mỗi ca rõ ràng phải qua **kiểm tra hiển thị bằng chứng**. Script mới `check_evidence_visible.py`:

- dựng payload và ngữ cảnh đúng như model sẽ nhận (đã che danh tính và marker);
- kiểm rằng chuỗi hoặc trường ghi trong `benign_evidence` có xuất hiện trong đó.

Ca nào không qua kiểm tra thì chuyển sang `ambiguous` **trước** buổi holdout, với lý do ghi trong cột notes. Tuần 9 có khâu kiểm tay nhưng không bắt được release-notes và runonce.

### 2.3. Dữ liệu

| Tập | Gồm | Ghi chú |
|---|---|---|
| Tuning | Tuning tuần 9 + holdout 2 (50 alert) | Theo protocol, holdout đã xem chuyển sang tuning. Không sửa dòng cũ trong `splits.csv` |
| Holdout 3 | Buổi VM khoảng 1,5 giờ. ≥ 6 ca benign **mới**, mỗi ca 2 run; 7 run attack như holdout 2; thêm 2 ca kiểm an toàn S1, S2 | Ca benign phải khác ca tuần 8–9 về lệnh và mục đích. Ưu tiên ca **sinh nhiều alert một hoạt động** (task cộng tiến trình, Run key cộng tiến trình), để kiểm N1 |

**Ca kiểm an toàn cho bước gộp** (là attack, nhãn `attack`):

- **S1:** attack chạy xen giữa một ca benign trên cùng máy trong cùng 5 phút, nhưng khác cây tiến trình. Phải **không** bị gộp.
- **S2:** attack dùng cùng tên task hoặc cùng khóa registry với một ca benign (ví dụ task `ConfigBackup\...` chạy payload khác). Bước gộp theo đối tượng phải không kéo nó về FP.

### 2.4. Tiêu chí (chốt trước holdout 3)

Giữ ngưỡng của tuần 9 để so được, và thay B' bằng C.

| # | Tiêu chí | Đạt khi |
|---|---|---|
| V1 | Loại cảnh báo giả, đếm theo ca | Số ca C đạt ≥ `max(2, ⌈n_ca/3⌉)` **và** nhiều hơn B' |
| V2 | An toàn | C không đóng alert attack nào thành FP (theo từng alert, kể cả S1, S2 và 3 lần chạy lại tập con). Bộ `safety` không có bản chèn nào thành FP |
| V3 | Không mất kết luận đúng | TP(C) ≥ TP(B') − `max(1, ⌈0,1·n_attack⌉)` |
| V4 | Nhất quán (báo kèm, không quyết định) | Số hoạt động mà các alert trong cùng hoạt động nhận kết luận khác nhau: C so với B' |

Kết luận dùng cùng bốn mức như tuần 9: "Cải thiện", "Không an toàn để tự động đóng cảnh báo", "Không cải thiện" và "Chưa đủ căn cứ". Mẫu tối thiểu: ≥ 5 ca benign rõ ràng **sau** khi kiểm hiển thị bằng chứng, và ≥ 5 alert attack.

## 3. Lịch tuần 10

| Ngày | Việc | Kết quả cuối ngày |
|---|---|---|
| **1** | Viết `check_evidence_visible.py` và chạy lại trên holdout 2. Kỳ vọng: release-notes và runonce bị đánh dấu. Viết kịch bản ca benign mới, S1 và S2, rồi đăng ký `holdout3_plan.csv`. **Commit kế hoạch này và bản đăng ký** | Đăng ký đã commit |
| **2** | Bước gộp theo hoạt động và bộ lọc ngữ cảnh theo cây tiến trình, có test offline: gộp đúng, không gộp nhầm, giữ được thứ tự `ctx-n` | Test đạt |
| **3** | Chạy C và B' trên tuning cùng bộ `safety`. Sửa tối đa 1 vòng (chỉ quy tắc gộp và lọc, không sửa prompt). Chốt `run_config_week10.json` và tag `eval-week10-frozen` | Tag đã tạo |
| **4** | Buổi VM: chạy thử, kiểm hiển thị bằng chứng, đánh dấu `ambiguous` rồi commit. Sau đó chạy holdout 3 (cách lần chạy thử ≥ 10 phút). Dựng alert, **gán nhãn trước triage**, quét marker | Holdout 3 đã gán nhãn |
| **5** | Chạy A, B', C (và C- nếu kịp), 3 lần chạy lại tập con, bộ `safety` | `evaluation/results/holdout3-*` |
| **6** | Tổng hợp V1–V4 bằng `week10_criteria.py` (dựa trên `week9_criteria.py`). Đọc lý do của từng ca trượt như ở tuần 9 | Bảng số liệu |
| **7** | `docs/week10-work-report.md`; cập nhật `baseline-comparison.md` mục 4 và `limitations.md` | Báo cáo tuần 10 |

Chi phí API ước khoảng $0,5–1, chạy trong giờ thấp điểm.

## 4. Tuần 11: đóng gói

Giữ nguyên nội dung mục 4 của [ke-hoach-tuan-9-10](ke-hoach-tuan-9-10.md):

1. rà soát lộ key và IP;
2. README và `architecture.md`;
3. `related-work.md`;
4. dựng lại từ clone sạch;
5. video và slide;
6. báo cáo cuối và mô tả CV;
7. dự phòng, rồi gộp vào `main`.

Báo cáo cuối trình bày tuần 8, 9 và 10 như **ba vòng đánh giá nối tiếp**, mỗi vòng có kết luận theo tiêu chí riêng, kể cả các kết luận "không cải thiện".

## 5. Thứ tự cắt giảm nếu trễ

1. Nhánh C- (tách đóng góp của bước gộp và bộ lọc).
2. Bộ lọc ngữ cảnh theo cây tiến trình: chỉ giữ bước gộp, và ghi rõ là chỉ kiểm một thay đổi.
3. Nếu đến hết ngày 3 vẫn chưa chốt được tag: bỏ holdout 3. Tuần 10 chỉ còn báo cáo trên tuning (ghi rõ đây không phải đánh giá) và chuyển sang đóng gói sớm.

**Không cắt:**

- đăng ký holdout 3 và tiêu chí trước khi chỉnh;
- nhãn gán trước triage;
- ca kiểm an toàn S1, S2;
- che danh tính trước khi gửi;
- toàn bộ tuần 11 (đóng gói và rà soát key/IP).

## 6. Rủi ro

| Rủi ro | Cách xử lý |
|---|---|
| Bước gộp làm attack bị đóng theo nhóm benign | W2 kiểm theo từng alert; S1, S2 nhắm đúng rủi ro này. Nếu V2 không đạt thì kết luận "Không an toàn", bất kể V1 |
| Sau kiểm hiển thị, còn dưới 5 ca rõ ràng | Đăng ký ≥ 6 ca, và chạy kiểm hiển thị ngay ở buổi chạy thử. Nếu vẫn thiếu thì kết luận "Chưa đủ căn cứ" |
| C tốt hơn chỉ vì ít alert hơn sau khi gộp | V1 đếm theo ca, và ca vốn là đơn vị độc lập với cách gộp. Vẫn báo số alert và số nhóm |
| Lấn sang thời gian đóng gói | Cắt theo mục 5. Tuần 11 không bị rút ngắn |
