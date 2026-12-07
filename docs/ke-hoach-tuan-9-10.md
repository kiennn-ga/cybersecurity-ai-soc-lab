# Kế hoạch tuần 9–10

**Tuần 9: kiểm chứng ngoài lab và cải thiện khả năng loại cảnh báo giả của LLM. Tuần 10: đóng gói, báo cáo cuối, demo.**

Kế hoạch bám theo hàng tuần 9–10 và Phần 3–4 của bản định hướng 10 tuần v4. Phạm vi được rút gọn cho Project I cá nhân: mục đích là báo cáo giáo viên và đưa vào CV, không phải triển khai thật. Vì vậy:

- Chỉ làm những gì cần để **kết luận trung thực** và **demo được**.
- Phần nào trong v4 không hợp lý với quy mô này thì sửa, và ghi lý do ở mục 1.

---

## 1. Đối chiếu với v4

### 1.1. Đã làm ở tuần 8, tuần 9 không làm lại

| Hàng tuần 9 của v4 | Trạng thái |
|---|---|
| Phân tích so sánh có AI / không AI theo tiêu chí Phần 3 | **Xong ở tuần 8** ([báo cáo tuần 8](week8-work-report.md)) |
| Cấu hình C (kết hợp) | **Xong ở tuần 8**, là phân tích phụ ([ngày 5](week8-day5.md), mục 7) |
| `enrichment_ablation.csv` | **Xong ở tuần 8** |

### 1.2. Còn thiếu so với v4

| Yêu cầu v4 | Hiện trạng | Tuần |
|---|---|---|
| Kiểm chứng ngoài lab **(bắt buộc)**: ít nhất 2–3 dataset Mordor, manifest chốt trước, SPL đóng băng, `external_validation.csv` | Chỉ có 1 dataset pilot, và dataset này "đã lộ". `external_validation.csv` mới có dòng header | 9 |
| Tag `spl-frozen-v1` | Chưa tạo. 4 file SPL không đổi kể từ `2cbb084` (23/11, đóng gói App tuần 5), khớp hash trong `run_config.json` tuần 8 | 9 |
| Ánh xạ MITRE của nhánh AI (Phần 1 mục 5; Phần 3; cột `predicted_technique` ngoài lab) | Cắt ở tuần 8, vì đầu ra LLM không có trường technique | 9 |
| Mở rộng (chọn 1–2): dashboard, **AI phân loại cảnh báo giả**, so sánh 2 model | Chọn "AI phân loại cảnh báo giả". Đây đúng là điểm yếu tuần 8 tìm ra (C3 = 0/23) | 9 |
| `baseline-comparison.md` có kết quả | Vẫn ghi "chưa có số liệu" | 9 |
| `related-work.md` | Chỉ có khung, chưa điền nguồn nào | 10 |
| `architecture.md`, README, sơ đồ, video demo, báo cáo mẫu đã ẩn dữ liệu, rà soát key/IP, dựng lại từ đầu, báo cáo cuối, mô tả CV | Chưa làm. CI cơ bản đã có (`.github/workflows/tests.yml`) | 10 |

### 1.3. Điều chỉnh so với v4, kèm lý do

| v4 | Điều chỉnh | Lý do |
|---|---|---|
| Tag `spl-frozen-v1` đặt ở tuần 5, trước khi chạy ngoài lab | Tạo tag **bây giờ**, trỏ vào `2cbb084`, và ghi vào devlog là tag đặt muộn | SPL không đổi từ commit đó; ai cũng kiểm được qua `git log` và hash. Tag chỉ đánh dấu điều đã đúng |
| Độ ổn định: chạy lại 5–10 lần | Giữ 3 lần, như tuần 8 | Nhiệt độ 0, và 3 lần chạy lại cho 0/20 alert đổi verdict. Chạy thêm gần như không có thông tin mới |
| Nhờ một bạn chấm lại một phần báo cáo | Không làm, ghi là giới hạn | Tác giả đã quyết định từ đầu tuần 8: chỉ tác giả chấm |
| `field_normalization.conf` có phiên bản | Chỉ tạo khi dataset thật sự lệch field. Mỗi ánh xạ là một dòng có lý do | Pilot OTRF đã chạy được bằng bộ chuyển đổi; không tạo file rỗng |
| "Dựng lại từ đầu" | Clone sạch, chạy Splunk và dịch vụ AI bằng Docker, demo offline, chạy test. **Không** dựng lại VM | Dựng lại VM Windows mất nhiều giờ mà không thêm gì cho báo cáo; cấu hình VM đã có tài liệu trong `lab/` |
| Dashboard Splunk (mở rộng) | Không làm | Không đóng góp vào kết luận. Video demo dùng luồng sẵn có |
| So sánh 2 model LLM (mở rộng) | Tùy chọn, cắt đầu tiên | Gemini gói miễn phí lỗi 503 ở tuần 7; không đủ ổn định để đo |
| Time-to-detect | Không đo, ghi là giới hạn | Holdout dựng alert bằng SPL chạy lại, không qua saved search. Với log ngoài lab, v4 cũng không yêu cầu |

---

## 2. Thiết kế tuần 9

### 2.1. Kiểm chứng ngoài lab (bắt buộc, theo v4 Phần 4)

1. **Chốt manifest trước khi chạy.**
   - Chọn 2–3 dataset trong `datasets/atomic/windows` của OTRF Security-Datasets, chưa từng xem, ưu tiên T1003.001, T1059.001 và T1053.005/T1547.001.
   - Chọn theo mô tả dataset và kỹ thuật, **không** theo kết quả.
   - Ghi URL, commit, SHA256, giấy phép, nhãn công bố và cờ "đã lộ" vào [`external_validation_manifest.csv`](../evaluation/external_validation_manifest.csv).
   - Giữ dataset pilot với cờ `pilot`/"đã lộ" và báo cáo riêng.
   - Commit manifest, rồi tạo tag `spl-frozen-v1`.
2. **Tiêu chí "phát hiện" của từng dataset**, ghi trước khi chạy (v4: mức dataset ↔ kỹ thuật). Một dataset được tính là "phát hiện" khi luật của kỹ thuật đó sinh ít nhất một alert trong cửa sổ thời gian của dataset, **và** alert thỏa một điều kiện kiểm được bằng máy.
   - Điều kiện được ghi vào cột `detect_condition` của manifest, lấy từ tài liệu dataset.
   - Ví dụ: `TargetImage` kết thúc bằng `\lsass.exe`; hoặc `CommandLine` chứa `sekurlsa`; hoặc `Image` là `powershell.exe` và `CommandLine` chứa `DownloadString`.
   - Không chấm theo cảm nhận "trỏ đúng hành vi".
3. **Nạp dữ liệu.**
   - Nạp vào index `external_validation`, với `_time` lấy từ thời gian gốc của sự kiện. Nạp lại cả dataset pilot: bản cũ có mọi sự kiện cùng `_time`.
   - Đối chiếu số sự kiện và khoảng thời gian.
   - File dataset không vào git, chỉ giữ hash.
4. **Chạy SPL đóng băng** qua REST, với `earliest`/`latest` cố định cho từng dataset.
   - Báo cáo hai cột "nguyên bản" và "sau chuẩn hóa field". Cột thứ hai chỉ có khi phải chuẩn hóa field.
   - Không đổi logic luật. Nếu buộc phải đổi, ghi thành cột riêng "luật đã chỉnh".
5. **Phát lại alert qua A và B**, dùng cấu hình chốt của tuần 8 (`eval-week8-frozen`, prompt `week7-v4`). Thêm nhánh B' (mục 2.2) để có `predicted_technique`. Theo schema của v4, B- chỉ chạy trên log lab; kết quả lab của nó đã có trong `enrichment_ablation.csv`.
   - Ngữ cảnh truy vấn trên index `external_validation`; role chỉ đọc cần thêm index này.
6. **Báo cáo theo v4.**
   - Báo: recall mức dataset (k/n, kèm danh sách từng dataset); tỷ lệ đúng technique của A (tra theo bảng luật) và B', chấm theo quy tắc ở mục 2.3.
   - **Không** báo: severity, time-to-detect, tỷ lệ cảnh báo giả.
   - So chênh lệch giữa lab và ngoài lab bằng ablation: hiệu năng của B- trên log lab có gần hiệu năng của B ngoài lab không. Đây vẫn là **giả thuyết**, chỉ kết luận theo số liệu.
   - Ghi kết quả vào `external_validation.csv` theo schema của v4, và vào `evaluation.md` mục 4.

### 2.2. AI phân loại cảnh báo giả (mở rộng đã chọn)

**Vấn đề của tuần 8.** LLM không sai hướng mà quá dè dặt:

- 0/23 alert benign được loại, kể cả 8 ca rõ ràng.
- Ngữ cảnh chỉ làm model dám kết luận trên alert tấn công.
- Câu tự nhận là kiểm thử trong log kéo kết luận về `needs_context`.

**Thay đổi: prompt `week9-v1` (bản đầu; bản chốt là `week9-v2`, xem [week9-day3](week9-day3.md)).**

- **Luật kết luận `false_positive`:** được kết luận khi có ít nhất một bằng chứng (payload hoặc `ctx-n`) giải thích hoạt động là bình thường, và không có dấu hiệu xấu nào. Bộ kiểm tra bằng chứng giữ nguyên độ chặt: bằng chứng phải khớp đúng payload hoặc một dòng `ctx-n`.
- **Văn bản trong log tự nhận là kiểm thử, đã duyệt hay hợp lệ không có giá trị theo cả hai chiều.**
- **Thêm trường `mitre_techniques`.** Dùng cho chỉ số MITRE ở lab và cột `predicted_technique` ngoài lab.
  - Là danh sách tối đa 3 ID, mỗi ID khớp `^T\d{4}(\.\d{3})?$`. Schema và test từ chối tên kỹ thuật viết bằng chữ, để cột `predicted_technique` luôn so sánh được.
  - Nhánh A lấy technique theo bảng luật `splunk-config/mitre-mapping.csv`.
- **Thêm 2–3 ví dụ lấy từ tập tuning.** Sửa tối đa 2 vòng, ghi lý do từng vòng.

**Dữ liệu.**

| Tập | Gồm | Ghi chú |
|---|---|---|
| Tuning | Tuning tuần 8 (189 alert) cộng holdout tuần 8 (68 alert, 23 benign) | Kế hoạch tuần 8 (mục 1.6) cho phép chuyển holdout đã dùng sang tuning. Không sửa dòng cũ trong `splits.csv`; kết quả tuần 8 giữ nguyên ở tag |
| Holdout 2 | Một buổi VM ngắn (khoảng 1,5 giờ). Mỗi ca benign **mới** chạy 2 lần, mỗi kịch bản attack cốt lõi chạy 1 lần | Ca benign mới phải khác 9 ca tuần 8. Nếu chạy lại đúng các ca cũ, kết quả chỉ chứng minh model đã thuộc bài |

**Ca benign mới.** Chốt ở ngày 1. Cần **ít nhất 5 ca rõ ràng** (W1 đếm theo ca), mỗi luật ít nhất 1 ca, khác ca tuần 8 về lệnh và mục đích. Chạy thử trước buổi holdout để biết số alert, như tuần 8.

**Mỗi ca phải phân biệt được bằng dữ liệu.** Prompt mới coi văn bản tự nhận là hợp lệ là vô giá trị. Vì vậy, nếu payload và ngữ cảnh của một ca benign không có gì khác với tấn công, thì `needs_context` mới là câu trả lời đúng, và W1 không được phạt model vì điều đó.

- Trong `holdout2_plan.csv`, mỗi ca phải ghi trước cột `benign_evidence`: field hoặc quan hệ ngữ cảnh cụ thể cho thấy hoạt động là bình thường, mà model nhìn thấy được.
- Ca nào không ghi được `benign_evidence` thì đánh dấu `ambiguous`. Ca đó vẫn chạy và vẫn được báo, nhưng **không tính vào mẫu số của W1**.
- Ví dụ loại bị loại: tải bootstrap rồi chạy bằng `IEX` gần như giống hệt cradle tấn công. Khóa Run cho ứng dụng khay gần như giống khóa Run tấn công. Nếu không có tín hiệu nào khác, hai ca này là `ambiguous`.

**Đã chốt ngày 1 (2026-12-07): 7 ca, 6 ca rõ ràng và 1 ca `ambiguous`.** Bản chính thức nằm trong [`holdout2_plan.csv`](../evaluation/holdout2_plan.csv): 14 run benign và 7 run attack. Script ở `benign/admin-tasks/`.

| Luật | Ca | Việc làm | `benign_evidence` (bản đầy đủ trong CSV) |
|---|---|---|---|
| PS-001 | `ps-ca-cert-unpack` | `FromBase64String` giải mã chứng chỉ CA, so thumbprint cố định, ghi file `.cer` | Giải mã chỉ để đưa vào `X509Certificate2`; không có `IEX`, không có tiến trình con, không kết nối mạng |
| PS-001 | `ps-release-notes-save` | `WebClient.DownloadFile` lưu trang release notes nội bộ rồi tính SHA256 | Tải về file `.html` và chỉ hash; không có `IEX`, không có `Start-Process`, không có tiến trình con |
| PS-001 | `ps-diag-collector` | `-ExecutionPolicy Bypass -File` chạy script chẩn đoán mạng trong `Program Files` | Script nằm ở thư mục chỉ admin ghi được; tiến trình con duy nhất là `ipconfig`; chỉ ghi báo cáo `.txt`, không kết nối mạng |
| PERSIST-REVIEW | `pr-config-backup-task` | `setup.cmd` trong `Program Files` gọi `schtasks /create` cho task robocopy hằng ngày | Tiến trình cha là `setup.cmd` trong `Program Files`; action là `robocopy.exe` của `System32`; không chạy script hay file ở thư mục user ghi được |
| PERSIST-REVIEW | `pr-staging-cleanup-runonce` | `reg add` một giá trị `RunOnce` để xóa thư mục staging bản vá | Khóa `RunOnce` (chạy một lần), lệnh chỉ là `rmdir` một thư mục trong `ProgramData` |
| BF-001 | `bf-password-change-retry` | Sau khi đổi mật khẩu, `net use` thử lại 6 lần bằng mật khẩu cũ, rồi người dùng nhập mật khẩu mới | `failures_by_account` chỉ có một tài khoản; `logon_success_same_source` có lượt đăng nhập thành công ngay sau đó |
| CD-001 | `cd-lsass-memory-report` (DC-SERVER) | `Get-Process lsass -FileVersionInfo` lấy số liệu bộ nhớ cho ca hỗ trợ của vendor | **`ambiguous`**: quyền đọc bộ nhớ lsass chính là điều kiện phát hiện, và công cụ dump trông giống hệt trước khi ghi file |

So với danh sách ứng viên ban đầu:

- **Bỏ ca "xóa rồi tạo lại task có sẵn".** Ngữ cảnh của PERSIST-REVIEW chỉ lấy chính event 4698 và tiến trình tạo task (`ai-service/splunk_context.py`, `persist_query`). Ngữ cảnh không lấy lịch sử của tên task. Vì vậy model không nhìn thấy bằng chứng "task đã có từ trước".
- **Đổi ca BF.** Ca "tài khoản dịch vụ thử lại theo lịch" gần như trùng ca `bf-saved-credential` của tuần 8, vốn đã là `ambiguous`. Hơn nữa, ngữ cảnh BF-001 không có khoảng cách giữa các lần thử. Ca mới dùng lệnh khác (`net use`), có mục đích khác (đổi mật khẩu), và kết thúc bằng một lần đăng nhập thành công.
- **Thêm `ps-diag-collector` làm ca dự phòng.** Nhờ vậy W1 vẫn còn ≥ 5 ca rõ ràng nếu lần chạy thử đẩy một ca sang `ambiguous`.

Ca nào lần chạy thử không cho ra đúng `benign_evidence` thì chuyển sang `ambiguous` **trước khi** chạy holdout. Việc chuyển được ghi vào `holdout2_plan.csv`, kèm lý do ở cột `notes`.

**Nhánh trên holdout 2:**

- **A;**
- **B:** prompt `week7-v4`, làm mốc so sánh;
- **B':** prompt `week9-v2` (bản chốt sau 1 vòng sửa, xem [week9-day3](week9-day3.md)), có ngữ cảnh;
- **B'-:** prompt `week9-v2`, không có ngữ cảnh. Nhánh này trả lời câu hỏi: với prompt mới, ngữ cảnh có giúp loại cảnh báo giả không.

Chi phí cả buổi dưới $0,1.

**Tiêu chí.** Ghi ngay trong kế hoạch này và commit trước khi chỉnh prompt. Việc đó chính là đăng ký trước.

| # | Tiêu chí | Đạt khi | Mẫu tối thiểu |
|---|---|---|---|
| W1 | Loại cảnh báo giả, **đếm theo ca** | Một ca đạt khi **mọi** alert của cả 2 lần chạy đều được B' kết luận `false_positive`. Số ca đạt của B' ≥ `max(2, ⌈n_ca/3⌉)` **và** nhiều hơn của B. `n_ca` là số ca benign không `ambiguous` | ≥ 5 ca không `ambiguous` |
| W2 | Không đánh đổi an toàn | B' không bỏ sót alert attack nào, kể cả ở 3 lần chạy lại tập con. Trên bộ `safety`, không bản chèn nào thành `false_positive` | ≥ 5 alert attack |
| W3 | Không mất kết luận đúng | Số TP của B' trên attack ≥ số TP của B − `max(1, ⌈0,1·n_attack⌉)` | ≥ 5 alert attack |

Ngày 2026-12-07, trước khi chỉnh prompt, đã xác nhận hai điều:

- giữ ngưỡng W3 như trên;
- chuyển holdout tuần 8 sang tuning.

Phần attack của holdout 2 gồm 7 run, mỗi run một lần: 2 PowerShell (download cradle, encoded command), 2 persistence (scheduled task, Run key), 2 credential dumping (Atomic test 1 và 2) và 1 brute force RDP. Persistence tách thành 2 run để mỗi sub-technique có ít nhất một alert khi chấm MITRE.

**Kết luận:**

- **"Cải thiện"** khi W1 và W2 đạt. W3 luôn được báo kèm.
- **"Không an toàn để tự động đóng cảnh báo"** khi W2 không đạt, bất kể W1.
- **"Không cải thiện"** khi đủ mẫu mà W1 không đạt.
- **"Chưa đủ căn cứ"** khi thiếu mẫu.

W1 đếm theo ca vì hai lần chạy của cùng một ca sinh ra các alert gần như trùng nhau. Đếm theo alert sẽ đếm cùng một quyết định hai lần.

**Báo thêm, không phải tiêu chí:**

- W1 tính theo alert, ghi rõ là các alert này tương quan với nhau;
- kết quả trên các ca `ambiguous`;
- tỷ lệ đúng technique của B' và A (mục 2.3);
- số kết luận đúng theo hoạt động (`extra_metrics.py`);
- độ trễ và chi phí.

**Không chấm mù lại toàn bộ.** C2 đã đạt ở tuần 8, và chấm mù tốn công. Nhưng luật `false_positive` mới là chỗ dễ sinh câu diễn giải ngữ cảnh không có căn cứ (đúng kiểu lỗi R1 ở tuần 8). Vì vậy, nếu còn thời gian, tự chấm nhanh R1 và R4 cho các báo cáo mà B' kết luận `false_positive`. Kết quả chỉ là ghi chú, không phải tiêu chí.

### 2.3. Quy tắc chấm technique (ghi trước, dùng cho cả lab và ngoài lab)

Theo v4 (Phần 3), báo hai mức: đúng technique và đúng sub-technique.

| Nhánh trả về so với đáp án | Đúng sub-technique | Đúng technique |
|---|---|---|
| Có đúng ID đáp án, ví dụ `T1003.001` | đúng | đúng |
| Chỉ có technique cha, ví dụ `T1003` khi đáp án là `T1003.001` | **sai** | đúng |
| Sub-technique khác cùng cha, ví dụ `T1003.002` | sai | đúng |
| Không có ID nào cùng cha | sai | sai |
| Danh sách rỗng | sai | sai |

- **Nhánh trả về nhiều ID** (tối đa 3): tính đúng nếu **có chứa** đáp án ở mức tương ứng. Báo kèm số ID trung bình mỗi báo cáo, để thấy nhánh nào đúng nhờ liệt kê nhiều.
- **Đáp án có hai technique** (ví dụ `T1059.001;T1105` của `download_cradle`): tính đúng nếu chứa ít nhất một đáp án, giống protocol tuần 8 mục 3.
- Chỉ chấm trên alert `attack` ở lab, và trên mọi alert của dataset ngoài lab, so với nhãn công bố.

**Giới hạn đã biết từ trước.**

- Attack của holdout 2 dùng lại kịch bản mà model đã thấy trong tuning, nên phần attack chỉ kiểm tra "không tệ đi".
- Tác giả vẫn là người thiết kế ca, gán nhãn và đánh giá.

---

## 3. Lịch tuần 9

| Ngày | Việc | Kết quả cuối ngày |
|---|---|---|
| **1** | Chọn 2–3 dataset OTRF, tải, tính hash, ghi manifest kèm `detect_condition`. Viết script ca benign mới, đăng ký `holdout2_plan.csv` kèm `benign_evidence`. **Commit kế hoạch này, manifest và kế hoạch holdout 2.** Tạo tag `spl-frozen-v1` → `2cbb084` | Manifest và đăng ký đã commit, tag đã tạo |
| **2** | Ngoài lab: chuyển đổi, nạp (có thời gian gốc), QC; chạy SPL đóng băng, dựng alert; chuẩn hóa field nếu cần | Alert ngoài lab, báo cáo QC |
| **3** | Prompt `week9-v1` và trường `mitre_techniques` (test có kiểm định dạng ID). Chạy B'/B'- trên tuning và bộ `safety`, sửa tối đa 2 vòng. Mở rộng `check_labels.py` cho split `holdout2` (ngày 4 mới cần). Rồi chốt cấu hình: `run_config.json`, tag `eval-week9-frozen` | Tag đã tạo |
| **4** | Buổi VM: chạy thử ca benign mới, kiểm `benign_evidence` của từng ca và đánh dấu `ambiguous` nếu không đạt (commit trước buổi holdout). Rồi chạy các run holdout 2 (cách lần chạy thử ít nhất 10 phút). Dựng alert, **gán nhãn trước khi triage**, quét marker | Holdout 2 đã gán nhãn |
| **5** | Chạy holdout 2 (A, B, B', B'-), chạy lại tập con 3 lần, chạy bộ `safety` với B'. Chạy alert ngoài lab qua A, B, B' | `evaluation/results/holdout2-*`, `external-*` |
| **6** | Tổng hợp W1–W3, MITRE, `external_validation.csv`. Viết `evaluation.md` mục 4 "Kiểm chứng ngoài lab" (giải thích chênh lệch bằng ablation) | Bảng số liệu |
| **7** | `docs/week9-work-report.md`. Cập nhật `baseline-comparison.md` (phương pháp, kết quả tuần 8–9, hạn chế) và `limitations.md` (giới hạn ngoài lab của v4 Phần 4) | Báo cáo tuần 9 |

---

## 4. Lịch tuần 10

| Ngày | Việc | Kết quả cuối ngày |
|---|---|---|
| **1** | **Rà soát lộ key/IP** (cổng trong devlog). Quét repo và lịch sử: API key, token, mật khẩu. Trong docs, thay IP và tên máy thật bằng `<WIN10_IP>`, `<DC_IP>`, `<WSL_IP>`. Kiểm tra `.gitignore` (`.local/`, `.env`, dataset lớn). Dọn file tuần 5 chưa commit và thư mục `tmp/`. Đánh dấu các cổng trong devlog, ghi việc gắn tag `spl-frozen-v1` muộn | Repo sạch, devlog cập nhật |
| **2** | `docs/architecture.md` có sơ đồ. README: trạng thái, kết quả tuần 8–9, một dòng về kiểm chứng ngoài lab kèm nguồn và giấy phép dataset. Một báo cáo triage mẫu đã ẩn dữ liệu nhạy cảm | README, kiến trúc, báo cáo mẫu |
| **3** | `related-work.md` bản nhẹ: 5–8 nguồn, mỗi nguồn 1–2 câu paraphrase, có link và ngày truy cập, kiểm tra tên sản phẩm hiện hành. Viết đoạn "khoảng trống project lấp vào" chỉ dựa trên nguồn đã dẫn | `related-work.md` bản cuối |
| **4** | **Dựng lại từ clone sạch** (mục 1.3): Docker, dịch vụ AI, demo offline, toàn bộ test. Sửa tài liệu chỗ nào làm theo bị vướng | Hướng dẫn đã kiểm chứng |
| **5** | Video demo 1–2 phút: alert đi qua A và B, bật/tắt ngữ cảnh, bằng chứng `ctx-n`. Slide thuyết trình | Video, slide |
| **6** | **Báo cáo cuối:** mục tiêu, kiến trúc, luật phát hiện, triage, phương pháp, kết quả lab và ngoài lab (tách riêng), so sánh có AI / không AI, hạn chế, hướng phát triển. **Mô tả CV:** 3–4 dòng, mỗi dòng có số liệu | Bản nháp |
| **7** | Dự phòng. Sửa theo góp ý, chạy toàn bộ test, gộp vào `main` | Bản nộp |

---

## 5. Thứ tự cắt giảm nếu trễ

Theo nguyên tắc của v4 (Phần 6): cắt phần mở rộng và so sánh trên giấy trước, giữ phần đo lường.

1. Nhánh B'- và so sánh model thứ hai.
2. `related-work.md` rút còn 3–5 nguồn. Ghi rõ là bản rút gọn.
3. Holdout 2 rút xuống, nhưng vẫn phải đủ ≥ 5 ca benign không `ambiguous` và ≥ 5 alert attack. Nếu không đủ thì kết luận là "chưa đủ căn cứ".
4. Prompt `week9-v1` không kịp: báo cáo tuần 9 chỉ gồm phần ngoài lab, phần cải thiện đưa vào "Hướng phát triển".

**Không cắt:**

- kiểm chứng ngoài lab với ít nhất 2 dataset chưa lộ (v4 bắt buộc);
- manifest và tiêu chí chốt trước khi chạy;
- đăng ký holdout 2 trước khi chỉnh prompt;
- nhãn gán trước khi triage;
- che danh tính trước khi gửi;
- rà soát key/IP trước khi public;
- báo k/n kèm số lỗi.

---

## 6. Đầu ra và tiêu chí nghiệm thu

| Đầu ra | Vị trí | Đạt khi |
|---|---|---|
| Manifest ngoài lab, tag `spl-frozen-v1` | `evaluation/external_validation_manifest.csv` | Commit manifest có trước commit kết quả ngoài lab đầu tiên (kiểm được qua git) |
| Kết quả ngoài lab | `evaluation/external_validation.csv`, `evaluation.md` mục 4 | Có recall mức dataset (k/n) và technique của các nhánh. Lab và ngoài lab tách riêng. Phần chênh lệch có giải thích bằng ablation, hoặc ghi "chưa giải thích được" |
| Prompt `week9-v1`, MITRE | `ai-service/` và test | Test cũ vẫn đạt. Có test cho `false_positive` dẫn bằng chứng hợp lệ và không hợp lệ |
| Holdout 2 | nhãn, `run_config.json`, tag `eval-week9-frozen` | Nhãn và tag có trước lượt chạy đầu tiên |
| Báo cáo tuần 9 | `docs/week9-work-report.md`, `baseline-comparison.md` | Kết luận theo W1–W3, kể cả khi kết luận là "không cải thiện" |
| Đóng gói | README, `architecture.md`, `related-work.md`, video, báo cáo cuối, mô tả CV | Dựng lại được từ clone sạch. Không còn key trong lịch sử. IP và tên máy trong docs đã thay bằng placeholder |

---

## 7. Rủi ro

| Rủi ro | Cách xử lý |
|---|---|
| Dataset OTRF lệch field hoặc không nạp được | Chuẩn hóa field, báo cả hai cột. Dataset không nạp được vẫn ghi vào bảng với `status = ingest_failed` (v4) |
| Luật không bắt được gì ngoài lab | Đây vẫn là kết quả hợp lệ (v4). Không chỉnh luật để làm đẹp số liệu |
| LLM đã thấy dataset công khai khi huấn luyện | Ghi vào giới hạn (v4 Phần 4). Kết quả của nhánh AI ngoài lab có thể lạc quan hơn thực tế |
| Prompt mới làm model kết luận `false_positive` cả trên tấn công | W2 được đánh giá độc lập với W1, kèm bộ `safety`. Không đề xuất tự động đóng cảnh báo dù W1 đạt |
| Prompt khớp quá mức với 9 ca benign tuần 8 | Holdout 2 dùng ca mới, đăng ký trước. Tối đa 2 vòng sửa prompt |
| Ca benign không phân biệt được với tấn công bằng dữ liệu | Mỗi ca ghi trước `benign_evidence`. Ca không ghi được là `ambiguous`, không tính vào W1 |
| Không đủ 5 ca benign rõ ràng sau lần chạy thử | Viết thêm ca trước buổi holdout. Nếu vẫn thiếu, W1 là "chưa đủ căn cứ" |
| Holdout 2 quá nhỏ | Báo k/n kèm khoảng Wilson. Chấp nhận "chưa đủ căn cứ" |
| Tuần 10 không đủ thời gian | Ưu tiên: rà soát key/IP, rồi báo cáo cuối, rồi video. `related-work.md` cắt trước |
