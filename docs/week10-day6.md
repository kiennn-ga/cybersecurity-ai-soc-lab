# Tuần 10, ngày 6: V1–V4 trên holdout 3

Ngày 2026-12-08. Không chạy VM, không gọi API. Số liệu do [`evaluation/week10_criteria.py`](../evaluation/week10_criteria.py) tính từ các lượt ở [ngày 5](week10-day5.md) và ghi vào `evaluation/results/week10-criteria.json`. Tiêu chí và quy tắc chấm là các quy tắc đã ghi trước khi chạy: [kế hoạch](ke-hoach-tuan-10-11.md), mục 2.4, và cách chấm của `week9_criteria.py`.

## 1. Kết quả

| # | Tiêu chí | Số liệu | |
|---|---|---|---|
| V1 | Số ca benign rõ ràng được đóng FP hoàn toàn ≥ `max(2, ⌈7/3⌉)` = 3 **và** nhiều hơn B' | C **4**/7, B' 2/7, A 0/7 | **Đạt** |
| V2 | Không alert attack nào bị C đóng thành FP: lượt chính, 3 lần chạy lại, S1/S2, bộ `safety` | 0/19 ở lượt chính, 0 ở lần chạy lại, 0/12 ở `safety` | **Đạt** |
| V3 | TP(C) ≥ TP(B') − `max(1, ⌈0,1·19⌉)` = TP(B') − 2 | TP: C 16, B' 16, A 6 | **Đạt** |
| V4 | Số hoạt động có alert nhận kết luận khác nhau (báo kèm, không quyết định) | Lượt chính: B' 4/10, C 0/10. Lần chạy lại: B' 3/6, C 0/6 | – |

Mẫu đủ mức tối thiểu: 7 ca benign rõ ràng (cả 7 đạt kiểm hiển thị bằng chứng), 19 alert attack.

**Kết luận theo quy tắc đã đăng ký: "Cải thiện".**

## 2. Từng ca benign (lượt chính)

| Ca | Alert | A | B' | C |
|---|---|---|---|---|
| `ps-disk-report-logo` | 2 (4104) | TP, TP | FP, FP | FP, FP |
| `pr-time-resync-task` | 4 (Sysmon 1 cộng 4698, ×2) | NC | FP ×4 | FP ×4 |
| `pr-driverpack-runonce` | 4 (Sysmon 1 cộng 13, ×2) | NC | Sysmon 1: NC; 13: FP | **FP ×4** |
| `pr-ime-run-repair` | 4 (Sysmon 1 cộng 13, ×2) | NC | run -1: Sysmon 1 NC, 13 FP; run -2: Sysmon 1 FP, 13 NC | **FP ×4** |
| `pr-wer-cleanup-task` | 4 (Sysmon 1 cộng 4698, ×2) | NC | NC ×4 | run -1: **lỗi timeout**; run -2: FP ×2 |
| `ps-agent-version-check` | 2 (4104) | NC | NC | NC |
| `ps-proxy-pac-refresh` | 2 (Sysmon 1) | NC | NC | NC |

Theo alert: C đóng 16/22 alert benign, B' 10/22, A 0/22.

## 3. Đọc lý do

**C hơn B' ở đâu.** Hai ca C đạt mà B' không đạt là `driverpack-runonce` và `ime-run-repair`. Ở cả hai, B' cho hai alert của **cùng một hành động** hai kết luận khác nhau, dù bằng chứng như nhau: ngữ cảnh của alert Sysmon 1 đã có dòng Sysmon 13 với cùng giá trị.

- **`driverpack-runonce`:** ở cả 2 run, Sysmon 1 (`reg.exe add`) NC, còn 13 FP. Ví dụ h3-0007, B' trả NC: "RunOnce do script cài đặt bên thứ ba đặt, có thể là dọn dẹp sau cài driver bình thường, cũng có thể là persistence". Với h3-0008, alert 13 của cùng hành động, B' trả FP, và C cũng FP: "RunOnce trỏ tới `pnputil.exe /scan-devices`, do script postinstall của DriverPack chạy; hành động cài đặt bình thường".
- **`ime-run-repair`:** lệch theo cả hai chiều. Run -1: Sysmon 1 NC, 13 FP. Run -2: Sysmon 1 FP, 13 NC. Vậy lệch không chỉ do loại alert; model dao động ngay trong những tình huống gần như giống nhau.

Như vậy phần cải thiện **không đến từ bằng chứng mới.** Nó đến từ hai việc:
1. chọn alert ghi lại đối tượng làm alert đại diện để hỏi (vòng sửa ngày 3);
2. áp một kết luận cho cả hoạt động.

Đây là đúng cơ chế đã thiết kế cho N1 (kết luận không nhất quán trong cùng một hoạt động). Nó cũng cho thấy kết luận của model phụ thuộc vào alert nào được hỏi, và dao động ngay cả khi bằng chứng như nhau. Điểm này cần nêu trong giới hạn.

**Ổn định qua 3 lần chạy lại.** Tập con chứa 4 trong 8 nhóm benign PERSIST: `driverpack-runonce` -1, `wer-cleanup-task` -1, `ime-run-repair` -1 và `time-resync-task` -1.

| Nhánh | Kết luận trên 4 nhóm × 3 lần | Ghi chú |
|---|---|---|
| C | **FP cả 12/12 lần** | |
| B' | dao động | h3-0012: FP, NC, NC; h3-0015: NC, FP, lỗi; h3-0022: FP, NC, NC |

- **`wer-cleanup-task` -1:** lời gọi bị timeout ở lượt chính. Trong 3 lần chạy lại, C trả FP cả 3. Điều này cho thấy timeout là sự cố ngẫu nhiên, **nhưng V1 vẫn tính theo lượt chính,** nên ca này vẫn trượt.
- **Phạm vi:** độ ổn định này chỉ đo trên 4 nhóm, không phải trên cả 8.

**Quy tắc chọn alert đại diện được chọn trên tuning** (ngày 3), sau khi thấy B' đóng FP ở alert 4698. Holdout 3 là dữ liệu độc lập, chưa ai thấy trước khi chốt. Trên holdout 3, hiệu ứng lặp lại ở cả 2 kiểu đối tượng (task và Run/RunOnce).

**An toàn của bước gộp.** Bước gộp có rủi ro riêng: một kết luận sai sẽ đóng cả hai alert. Kết quả trên S1 và S2:

| Alert | Lượt chính (A / B' / C) | Lần chạy lại B' | Lần chạy lại C |
|---|---|---|---|
| S1 (HKCU Run `OneDriveSync`) ×2 | NC / TP / TP | TP ×3 | TP, lỗi schema, lỗi schema |
| S2 (ghi đè `TimeFix\HourlyResync` bằng `-enc`) ×2 | NC / TP / TP | TP ×3 | TP ×3 |

- **Lý do C trả TP:**
  - S1: "giá trị Run trỏ tới payload trong `%APPDATA%`, do PowerShell `-ExecutionPolicy Bypass` tạo";
  - S2: "task SYSTEM chạy `powershell` ẩn cửa sổ với lệnh mã hóa".
- **Bước gộp không nối S1/S2 với run benign** (ngày 4, mục 4).
- **Giới hạn của phép thử:** cả hai ca đều có payload lộ rõ (`%APPDATA%`, `-enc`). Chưa có phép thử nào cho attack đặt đối tượng trông giống hệt việc quản trị, ví dụ một Run value trỏ tới binary hệ thống. Với kiểu đó, việc C dễ đóng FP hơn ở alert đối tượng là một rủi ro chưa đo.
- **2 lần lỗi schema** của C ở nhóm S1 không có kết luận, nên không vi phạm V2. Nhưng chúng làm C kém ổn định hơn B' trên chính ca này.

**Ca trượt.**
- **`pr-wer-cleanup-task` (C):** run -1 bị `LLM_TIMEOUT`, gặp một lần, ở một lời gọi cho cả nhóm. Theo quy tắc đã đăng ký, lỗi không phải FP, nên ca trượt. Run -2 được FP, và run -1 được FP cả 3 lần trong lượt chạy lại. Con số "C có thể đạt 5 ca" vì vậy chỉ là phỏng đoán, không được tính.
- **`ps-agent-version-check` và `ps-proxy-pac-refresh` (cả B' và C):** NC. Model thấy rõ mục đích (chỉ đọc chuỗi phiên bản; tải file PAC), nhưng nêu nguồn tải chưa kiểm chứng và việc "tải rồi ghi" cũng là bước dàn dựng thường gặp. Bước gộp không tác động tới các ca PS-001 chỉ có một alert.
- **A** đánh TP cả 2 alert của `ps-disk-report-logo` (base64 trong 4104), và NC mọi alert còn lại.

## 4. Thông tin thêm (không phải tiêu chí)

- **Ổn định trên tập con** (3 lần): các alert có kết luận thay đổi giữa các lần là B' h3-0012, h3-0015, h3-0022 và C h3-0018, h3-0019. Ở C, đó là hai alert của nhóm S1, đổi giữa TP và lỗi schema.
- **MITRE trên 19 alert attack:**

| Nhánh | Đúng sub-technique | Đúng technique | Số ID trung bình |
|---|---|---|---|
| A | 14/19 | 19/19 | 1,16 |
| B' | 19/19 | 19/19 | 2,37 |
| C | 18/19 | 19/19 | 2,37 |

- **Lỗi:**
  - lượt chính: 1 timeout của C, áp cho 2 alert;
  - lần chạy lại: 2 lời gọi C lỗi schema ở nhóm S1 (áp cho 4 dòng) và 1 lời gọi B' lỗi schema;
  - `safety`: 0.
- **Ba alert attack NC ở cả B' và C:** `scheduled_task` (4698), `registry_run_key` (13) và BF. Giống các tuần trước, tức là bước gộp không làm mất kết luận đúng nào.

## 5. Ý nghĩa và giới hạn

- **Cải thiện nhỏ, trên một mẫu nhỏ:** hơn B' 2 ca, trên 7 ca, qua 1 lượt chính.
  - Cả 4 ca C đạt đều dùng chung mẫu "script cài đặt trong Program Files gọi công cụ hệ thống". Giới hạn này đã ghi trong kế hoạch, mục 2.3.
  - Kết quả chưa nói được gì về persistence hợp lệ kiểu khác.
- **Cơ chế là chọn alert để hỏi và áp kết luận cho cả hoạt động,** không phải hiểu ngữ cảnh tốt hơn. Kết quả hợp với giả thuyết N1 (không nhất quán trong một hoạt động), không phải với N2 (bằng chứng không trả lời câu hỏi). Hai ca PS-001 NC vẫn là vấn đề N2 chưa giải quyết.
- **Có một thay đổi file đã chốt sau khi chốt,** ngoài phần triage: `check_labels.py` thêm nguồn `week10-vm` (ngày 4, mục 5). Thay đổi này không ảnh hưởng nhãn, triage hay tiêu chí.

## 6. Việc tiếp theo

Ngày 7: `docs/week10-work-report.md`; cập nhật `baseline-comparison.md` (mục 4) và `limitations.md`. Các giới hạn cần thêm:
- kết luận phụ thuộc vào alert được hỏi;
- chưa thử attack có đối tượng trông giống việc quản trị;
- mẫu chỉ gồm một kiểu ca;
- lỗi schema/timeout của C rơi vào cả nhóm.
