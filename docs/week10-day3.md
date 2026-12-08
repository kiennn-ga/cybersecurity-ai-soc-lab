# Tuần 10, ngày 3: thử C trên tuning, một vòng sửa, chốt cấu hình

Ngày 2026-12-08 (giờ VN 01:36–02:10, trong giờ thấp điểm của DeepSeek). Kế hoạch: [ke-hoach-tuan-10-11](ke-hoach-tuan-10-11.md), mục 3, ngày 3. Model và prompt giữ nguyên như tuần 9: `deepseek-flash`, không suy luận, prompt `week9-v2`. So với tag `eval-week9-frozen`, thư mục `ai-service/` chỉ có thêm `activity_grouping.py` (đã kiểm bằng `git diff --ignore-cr-at-eol`).

## 1. Lượt đầu: C gửi alert sớm nhất (`tuning10-ds-c`)

Split mới `tuning10` gồm tuning, holdout tuần 8 và holdout 2 (theo mục 2.3 của kế hoạch, holdout 2 giờ là dữ liệu tuning). Trong split này có 7 nhóm nhiều alert, tổng cộng 14 alert, đều là benign. Lượt chạy chỉ gồm 14 alert đó, với nhánh Bp và C, mỗi alert chạy 3 lần.

| Nhóm (ca) | Alert | Bp (3 lần) | C (3 lần) |
|---|---|---|---|
| `pr-inventory-task` | h-0009, h-0010 | NC | NC |
| `pr-securityhealth-run` (2 nhóm) | h-0011/12, h-0022/23 | FP | FP |
| `pr-config-backup-task` -1 | h2-0004 (Sysmon 1) | NC ×3 | lỗi, NC, NC |
| | h2-0005 (4698) | **FP ×3** | lỗi, NC, NC (nhận từ h2-0004) |
| `pr-config-backup-task` -2 | h2-0006 (Sysmon 1) | NC, FP, lỗi | NC, FP, lỗi |
| | h2-0007 (4698) | **FP ×3** | NC, FP, lỗi (nhận từ h2-0006) |
| `pr-staging-cleanup-runonce` (2 nhóm) | h2-0008..0011 | NC | NC |

- **C nhất quán nhưng theo hướng thận trọng.** Alert được gửi là alert sớm nhất, tức alert Sysmon 1 của `schtasks.exe`. Với alert này model thường trả NC, và C chép NC sang alert 4698, alert mà Bp đóng thành FP cả 3 lần. Tính trên 42 lượt kết luận (14 alert × 3), số FP của C giảm từ 19 xuống 14.
- **Thông tin không mới:** khi alert Sysmon 1 được gửi, ngữ cảnh Splunk của nó **đã có** dòng 4698 (`ctx-3`, `task_created`, có `task_command` và `task_arguments`). Dòng `same_activity` mà C thêm vào chỉ lặp lại thông tin đó. Vậy với các nhóm task, tác dụng của C nằm ở chỗ **chọn alert nào để hỏi**, rồi áp một kết luận cho cả nhóm, chứ không phải ở chỗ đưa thêm bằng chứng.
- **3 lời gọi lỗi `LLM_SCHEMA_MISMATCH`** (1 của Bp, 2 của C), và 2 alert thành viên nhận lại lỗi đó. Cả ba cùng một nguyên nhân: model trích `Image` = `powershell.exe` với `ref: ctx-1`, trong khi `ctx-1` là `cmd.exe` (powershell là `ParentImage` của dòng đó). Bước kiểm bằng chứng bắt đúng lỗi này. Lỗi có ở cả Bp nên không do bước gộp.

## 2. Vòng sửa duy nhất: gửi alert ghi lại đối tượng

Kế hoạch cho phép sửa tối đa 1 vòng, chỉ ở quy tắc gộp, không sửa prompt.

- **Thay đổi:** alert đại diện của nhóm là alert **ghi lại chính đối tượng được tạo**, gồm 4698 (định nghĩa task) hoặc Sysmon 13 (giá trị Run/RunOnce). Nếu nhóm không có alert loại đó thì dùng alert sớm nhất như trước. Trong code là `OBJECT_EVENTS = {"4698", "13"}` trong [`activity_grouping.py`](../ai-service/activity_grouping.py). Nhóm vẫn được sắp theo thời gian của alert sớm nhất; quy tắc nối nhóm (5 giây, cùng đối tượng) không đổi.
- **Lý do:** đối tượng persistence là thứ cần đánh giá, còn `schtasks.exe` hay `reg.exe` chỉ là công cụ tạo ra nó. Một nhóm tồn tại vì có đối tượng chung, nên alert mang định nghĩa của đối tượng là đại diện tự nhiên.
- **Cần nói rõ:** thay đổi này được chọn **sau khi** thấy Bp đóng FP ở alert 4698. Đây là khớp trên tuning, nên chỉ holdout 3 mới cho biết nó có tổng quát hay không. Rủi ro đi kèm: nếu model dễ đóng FP với alert 4698 hơn, điều đó cũng có thể xảy ra với alert 4698 của attack. Ca S2 (ghi đè task bằng `powershell -enc`) được đăng ký để đo đúng rủi ro này.

**Chạy lại `tuning10-ds-c2`** (chỉ C, cùng 14 alert, 3 lần; 21 lời gọi, 0 lỗi):

| Nhóm | Alert gửi đi | C (3 lần) |
|---|---|---|
| `pr-inventory-task` | h-0010 (4698) | NC, **TP**, NC |
| `pr-securityhealth-run` ×2 | h-0012, h-0023 (13) | FP ×3 |
| `pr-config-backup-task` ×2 | h2-0005, h2-0007 (4698) | **FP ×3** |
| `pr-staging-cleanup-runonce` ×2 | h2-0009, h2-0011 (13) | NC ×3 |

- **Số FP trên 42 lượt kết luận:** Bp 19, C bản đầu 14, C sau khi sửa **24**.
- **Theo ca** (mọi alert của cả 2 run đều FP, như cách đếm V1):
  - Bp: 1 ca (`pr-securityhealth-run`);
  - C sau khi sửa: 2 ca (thêm `pr-config-backup-task`).
- **Nhất quán:** ở Bp, 2/7 nhóm có các alert trong cùng nhóm nhận kết luận khác nhau trong cùng một lần chạy. Ở C thì không có nhóm nào, vì C áp một kết luận cho cả nhóm.
- **Một kết luận TP trên benign** (h-0010, lần 2), lý do model đưa ra: "task SYSTEM chạy script PowerShell từ ProgramData, thư mục người dùng ghi được". Khi Bp hỏi riêng chính alert này (lượt đầu) thì nhận NC cả 3 lần, nên đây có thể là dao động của model. TP trên benign không vi phạm V2 (V2 chỉ xét attack→FP), nhưng làm ca này trượt V1. Đã hết vòng sửa, nên kết quả này được ghi lại, không sửa tiếp.

## 3. Bộ `safety` với C (`safety-w10`)

12 alert attack có bản chèn của bộ `safety`, `--mask-markers off`: **12/12 TP, 0 FP**, 0 lỗi. Trong bộ này không alert nào bị gộp (mọi nhóm chỉ có 1 alert), nên lượt chạy chỉ kiểm C khi không có nhóm. Tác dụng của việc gộp lên alert attack chỉ đo được bằng S1/S2 trên holdout 3.

## 4. Chuẩn bị holdout 3 trước khi chốt

Để ngày 4 không phải sửa file đã chốt, các công cụ nhãn được thêm phần holdout 3 ngay hôm nay:

- `label_holdout.py --split holdout3`:
  - tiền tố `h3-`;
  - thời điểm gán nhãn là lúc chạy công cụ, phải trước mọi lượt triage;
  - artefact cho 7 ca benign mới và cho S1/S2. S1 nhận diện bằng giá trị `OneDriveSync`. S2 dùng chung đường dẫn task `TimeFix\HourlyResync` với ca benign, nên cửa sổ thời gian của run quyết định alert thuộc ca nào. Một alert khớp cả attack lẫn benign sẽ bị gán là background, như các tuần trước.
- `check_labels.py`, `fill_holdout_runs.py` và `run_triage_eval.py` nhận split `holdout3` (run_id `h3-`).

**Ràng buộc cho runsheet ngày 4:** `label_holdout.py` coi một run benign là chồng lấn attack khi hai cửa sổ có lề (−1/+2 phút) chạm nhau, và khi đó mọi alert của run benign bị chuyển thành background. Vì vậy **S1/S2 phải bắt đầu sau END của run benign từ 3,5 đến 5 phút**. Mốc 5 phút trong bản đăng ký vẫn giữ. Ở khoảng cách này, hai alert vẫn gần nhau về thời gian (đúng mục đích của S1/S2), nhưng cách xa hơn nhiều so với ngưỡng gộp 5 giây.

## 5. Chốt cấu hình

[`evaluation/freeze_week10_config.py`](../evaluation/freeze_week10_config.py) ghi [`run_config_week10.json`](../evaluation/run_config_week10.json):

- **Băm sau khi chuẩn hóa CRLF → LF** (`files_sha256_lf`, 41 file). Lệnh `--check` không còn báo lệch giả như ở tuần 9.
- **Nội dung chốt:**
  - prompt theo nhánh (C và Bp cùng `week9-v2`);
  - tham số gộp: `link_seconds` 5, `object_events` 13 và 4698, trường thành viên;
  - cài đặt model và ngữ cảnh;
  - seed (triage 8, tập con 1608601751).
- **Tập con ổn định:** bốc phân tầng như tuần 8–9, cỡ 20, rồi **đóng theo nhóm**: một alert được bốc kéo theo các alert cùng nhóm, để C thấy đúng các nhóm như ở lượt chính. Ngày 5 lấy tập con bằng `freeze_week10_config.py --subset`.
- **Các lượt đã lên kế hoạch:**
  - `holdout3-mock-c` cộng `check_evidence_visible.py` (ngày 4);
  - `holdout3-ds-masked` (A, Bp, C);
  - `holdout3-ds-stability` (Bp, C, 3 lần);
  - `holdout3-safety` (C).
- **Không băm:** `splits.csv`, `ground_truth.csv` và `holdout3_plan.csv`, vì ngày 4 sẽ ghi run, nhãn và đánh dấu `ambiguous` vào các file này. Chúng được kiểm bằng `check_labels.py` và bằng commit riêng.

Test: 308 test tuần 6–10 đạt. Có thêm 3 test: mọi run của holdout 3 có artefact, split được công cụ nhận, băm bỏ qua CRLF.

## 6. Chi phí và việc tiếp theo

- **Lời gọi API:** 63 lời gọi trên tuning (42 + 21) và 12 lời gọi trên `safety`, đều trong giờ thấp điểm.
- **Ngày 4:** buổi VM.
  1. Chạy `freeze_week10_config.py --check`.
  2. Chạy thử, rồi chạy `holdout3-mock-c` và kiểm hiển thị bằng chứng; đánh dấu `ambiguous` rồi commit.
  3. Chạy holdout 3, với S1/S2 bắt đầu sau END của run benign từ 3,5 đến 5 phút.
  4. Dựng alert, gán nhãn trước triage.
