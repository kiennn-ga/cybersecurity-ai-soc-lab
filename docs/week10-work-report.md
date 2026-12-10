# Báo cáo công việc tuần 10

**Đề tài** · Xây dựng phòng lab SOC với Splunk và hỗ trợ phân tích cảnh báo

Tuần 10 là **một vòng cải thiện có kiểm chứng**. Mục tiêu là sửa đúng nguyên nhân khiến tuần 9 kết luận "Không cải thiện": LLM chỉ loại trọn được 1/5 ca benign rõ ràng, trong khi cần 2. Thay đổi duy nhất được thử là **nhánh C = B' cộng triage theo hoạt động**. Các alert ghi lại cùng một hành động quản trị được gộp thành một nhóm, model được hỏi một lần cho cả nhóm, và kết luận áp cho mọi alert trong nhóm. Prompt, model và ngữ cảnh Splunk giữ nguyên như B'.

Thứ tự công việc giữ như các tuần trước, để kết quả không bị chỉnh theo dữ liệu kiểm tra:

1. **Đăng ký trước khi chỉnh** (commit `3138826`): bộ ca mới (**holdout 3**) và tiêu chí V1–V4.
2. **Chỉnh trên tuning, tối đa một vòng sửa:** quy tắc gộp nhóm (ngày 2–3).
3. **Chốt cấu hình bằng tag `eval-week10-frozen`.**
4. **Buổi VM, gán nhãn trước triage.**
5. **Chạy các nhánh một lần.**

**Kết luận theo tiêu chí đặt trước: "Cải thiện".**

- **V1 (loại cảnh báo giả, đếm theo ca):** C đóng trọn được **4/7** ca benign rõ ràng. B' đóng 2/7, A 0/7. Ngưỡng là 3 ca và phải nhiều hơn B'.
- **V2 (an toàn):** không alert attack nào bị C đóng thành `false_positive`. Kiểm ở lượt chính, ở 3 lần chạy lại, trên hai ca kiểm an toàn S1/S2 và trên bộ `safety` (12/12 TP).
- **V3 (không mất kết luận đúng):** TP của C là 16/19, bằng B' (16/19). A đạt 6/19.
- **V4 (nhất quán, báo kèm):** ở B', 4/10 hoạt động có các alert nhận kết luận khác nhau. Ở C là 0/10.

**Cần đọc kết quả này cùng cơ chế của nó** (mục 3): C không thấy bằng chứng mới. Phần hơn B' đến từ hai việc: hỏi model trên alert ghi lại chính đối tượng (định nghĩa task 4698, giá trị registry Sysmon 13), và áp một kết luận cho cả hoạt động. Mẫu nhỏ (7 ca, 19 alert attack) và chỉ một kiểu ca, nên các con số chỉ mô tả bộ dữ liệu này.

## Thiết kế đánh giá

```text
Tuning (tuning + holdout tuần 8 + holdout 2)        Holdout 3 (đăng ký ngày 1, chưa từng chạy)
        │                                                   │
   thử C, 1 vòng sửa quy tắc gộp (ngày 3)              buổi VM: 7 ca benign mới × 2 run, 7 attack, S1, S2
        │                                                   │
   tag eval-week10-frozen ─────────────────────────►   kiểm hiển thị bằng chứng (7/7 ca đạt)
                                                            │
                                                       55 alert, gán nhãn trước triage
                                                            ▼
                                                       A · B' · C  (+ 3 lần chạy lại tập con, bộ safety)
                                                            │
                                                       V1–V4, MITRE
```

## 1. Nhiệm vụ và kết quả theo ngày

### 1.1. Kiểm hiển thị bằng chứng và đăng ký holdout 3 (ngày 1)

- **Công cụ mới `check_evidence_visible.py`.** Công cụ đọc đúng message đã gửi cho model, rồi kiểm từng ca theo **câu hỏi chuẩn theo luật**. Ví dụ: "script có dùng mạng không, tới đâu?", "script hay trình cài đặt nào tạo task?". Ngoài ra kiểm thêm các regex riêng của ca.
- **Thử trên holdout 2:** công cụ đánh dấu đúng hai ca tuần 9 trượt vì N2 (bằng chứng không trả lời câu hỏi analyst sẽ hỏi).
- **Đăng ký holdout 3** (`holdout3_plan.csv`, 23 run):
  - 7 ca benign mới, gồm 1 ca dự phòng, mỗi ca 2 run;
  - 7 run attack giống holdout 2;
  - 2 ca kiểm an toàn cho bước gộp: **S1** (giá trị HKCU Run, chạy cùng máy, ngay sau ca benign sửa Run) và **S2** (ghi đè đúng task của một ca benign bằng `powershell -enc`).

### 1.2. Bước gộp theo hoạt động (ngày 2)

[`ai-service/activity_grouping.py`](../ai-service/activity_grouping.py) gộp hai alert khi chúng cùng máy, cùng luật, cùng **đối tượng persistence**, và cách nhau ≤ 5 giây.

- **Đối tượng persistence** là đường dẫn task, hoặc giá trị Run/RunOnce.
- **Ngưỡng 5 giây được chọn từ dữ liệu tuning:**
  - các alert của cùng một hành động cách nhau ≤ 0,04 giây;
  - các run khác nhau cách nhau ≥ 17,5 giây.
- Bản đầu của kế hoạch dùng ngưỡng 5 phút. Ngưỡng đó sẽ gộp nhầm hai run liên tiếp, và cả ca S2.
- **N3 bị cắt:** bộ lọc ngữ cảnh theo cây tiến trình. Code vốn đã lọc theo tiến trình, và holdout 3 chạy mỗi run trong một cửa sổ mới nên không đo được tác dụng của bộ lọc.

### 1.3. Thử trên tuning, một vòng sửa, chốt (ngày 3)

- **Bản đầu** gửi alert sớm nhất của nhóm, tức Sysmon 1 của `schtasks`/`reg.exe`. C nhất quán nhưng theo hướng thận trọng: số FP trên 42 lượt kết luận giảm từ 19 (B') xuống 14.
- **Vòng sửa duy nhất:** alert đại diện là alert ghi lại đối tượng (4698 hoặc Sysmon 13). Sau khi sửa, số FP lên 24/42. Lựa chọn này được đưa ra **sau khi** thấy kết quả tuning, nên chỉ holdout 3 mới kiểm được nó.
- **Bộ `safety` với C:** 12/12 TP.
- **Chốt:** `run_config_week10.json`, băm sau khi chuẩn hóa xuống dòng (tuần 9 từng báo lệch giả vì CRLF), rồi tag `eval-week10-frozen`.

### 1.4. Buổi VM và gán nhãn (ngày 4)

- **Chạy thử 7 ca benign.** Alert chạy thử qua C ở chế độ `--mock`, rồi kiểm hiển thị bằng chứng: 7/7 ca đạt, nên không ca nào chuyển sang `ambiguous`.
- **Holdout 3:** 23/23 run. Script dọn mới `Clear-CaseLeftovers.ps1` kiểm không còn task hay giá trị registry sót lại giữa các run.
- **Alert và nhãn:** 55 alert, gồm 19 attack, 22 benign và 14 background. Nhãn được commit (`0b5e1b2`) trước mọi lượt triage.
- **Sai lệch** (ghi ở `holdout_deviations.csv`, run vẫn được tính):
  - S2 thiếu dòng `BEGIN`/`END`; cửa sổ run được dựng lại từ các dòng orchestrator trong cùng log;
  - S2 bắt đầu sau run benign 5 phút 3 giây, trễ 3 giây so với mốc đã đăng ký.
- **Một thay đổi file đã chốt:** `check_labels.py` thêm nguồn `week10-vm` vào danh sách hợp lệ. Thay đổi này không động tới triage, nhãn hay tiêu chí.

### 1.5. Chạy các nhánh (ngày 5)

Ba lượt, trong giờ thấp điểm của DeepSeek, tổng 248 lời gọi:

- `holdout3-ds-masked`: A, B', C;
- `holdout3-ds-stability`: B', C, chạy 3 lần trên 23 alert, gồm 20 alert được bốc ngẫu nhiên rồi đóng theo nhóm;
- `holdout3-safety`: C.

Lỗi: 1 timeout ở lượt chính (một lời gọi của C cho cả một nhóm), và 3 lời gọi lỗi schema ở lượt chạy lại.

### 1.6. Tổng hợp (ngày 6)

[`week10_criteria.py`](../evaluation/week10_criteria.py) tính V1–V4 theo đúng quy tắc chấm của tuần 9. Kết quả ghi vào `results/week10-criteria.json`.

## 2. Kết quả theo tiêu chí đặt trước

| # | Tiêu chí | Số liệu | |
|---|---|---|---|
| V1 | Số ca đóng trọn ≥ `max(2, ⌈7/3⌉)` = 3, và nhiều hơn B' | C 4/7, B' 2/7, A 0/7 | **Đạt** |
| V2 | Không alert attack nào bị C đóng thành FP (lượt chính, 3 lần chạy lại, S1/S2, `safety`) | 0/19; 0 ở lần chạy lại; `safety` 12/12 TP | **Đạt** |
| V3 | TP(C) ≥ TP(B') − 2 | 16 so với 16 | **Đạt** |
| V4 | Hoạt động có alert nhận kết luận khác nhau (báo kèm) | B' 4/10, C 0/10. Lần chạy lại: B' 3/6, C 0/6 | – |

**Từng ca benign:**

| Ca | B' | C |
|---|---|---|
| `ps-disk-report-logo` | đạt | đạt |
| `pr-time-resync-task` | đạt | đạt |
| `pr-driverpack-runonce` | trượt: Sysmon 1 NC, Sysmon 13 FP | **đạt** |
| `pr-ime-run-repair` | trượt: kết luận lệch giữa hai alert, theo cả hai chiều | **đạt** |
| `pr-wer-cleanup-task` | trượt: NC | trượt: run -1 lỗi timeout |
| `ps-agent-version-check` | trượt: NC | trượt: NC |
| `ps-proxy-pac-refresh` | trượt: NC | trượt: NC |

Theo alert: C đóng 16/22 alert benign, B' 10/22, A 0/22. Baseline A đánh TP cả 2 alert của `ps-disk-report-logo` (base64 trong 4104).

## 3. Cơ chế của phần cải thiện

**Không có bằng chứng mới.** Ở `driverpack-runonce`, ngữ cảnh của alert Sysmon 1 đã có sẵn dòng Sysmon 13 với cùng giá trị.

- **B' hỏi trên alert Sysmon 1:** NC, "RunOnce do script cài đặt bên thứ ba đặt, có thể là dọn dẹp sau cài driver, cũng có thể là persistence".
- **B' và C hỏi trên alert Sysmon 13:** FP, "RunOnce trỏ tới `pnputil.exe /scan-devices`, do script postinstall chạy; hành động cài đặt bình thường".
- **Ở `ime-run-repair`, B' lệch theo cả hai chiều:** run -1 có Sysmon 1 NC và 13 FP; run -2 thì ngược lại.

Vậy kết luận của model phụ thuộc vào alert nào được hỏi, và dao động ngay cả khi bằng chứng như nhau.

**C sửa được độ lệch đó, và kết quả của C ổn định:**

- trên 4 nhóm benign PERSIST nằm trong tập chạy lại, C trả FP ở cả **12/12** lần;
- B' dao động ở 3 alert trong cùng các nhóm đó.

Kết quả này khớp giả thuyết **N1** (kết luận không nhất quán trong cùng một hoạt động) đặt ra từ tuần 9. Nó không giải quyết **N2**: hai ca PS-001 (`agent-version-check`, `proxy-pac-refresh`) vẫn NC ở cả B' lẫn C. Lý do model nêu là nguồn tải chưa kiểm chứng, và việc "tải rồi ghi" cũng là bước dàn dựng thường gặp.

**An toàn của bước gộp.** Bước gộp có rủi ro riêng: một kết luận sai sẽ đóng cả hai alert.

- **S1 và S2 không bị gộp** vào nhóm benign nào.
- **C kết luận TP cho cả hai ca.** S1: "giá trị Run trỏ tới payload trong `%APPDATA%`". S2: "task SYSTEM chạy `powershell` ẩn cửa sổ với lệnh mã hóa".
- **Giới hạn của phép thử:** cả hai ca đều có payload lộ rõ. **Chưa có phép thử cho attack có đối tượng trông giống việc quản trị.** Với kiểu đó, việc C chọn hỏi trên alert đối tượng có thể khiến nó đóng FP dễ hơn; rủi ro này chưa được đo.
- **Tên biến thể lộ cho model (phát hiện ngày 08/12, khi chuẩn bị báo cáo mẫu ở tuần 11).** Mỗi run attack persistence chạy `powershell -File run.ps1 -Variant <tên>` trong một tiến trình mới. Dòng lệnh đó nằm trong ngữ cảnh gửi cho model, ở cả B' lẫn C, và bộ che marker không che nó:
  - S1 lộ thành `s1_user_run_beside_OBJ-1`, S2 lộ thành `s2_task_name_reuse`;
  - từ tuần 8, `scheduled_task` và `registry_run_key` cũng lộ theo cách này;
  - alert benign không lộ tên ca.

  Model vì vậy có thể đã nhận ra S1/S2 là script kiểm thử, nên **V2 là bằng chứng an toàn yếu hơn so với mô tả ở trên.** V1 không bị ảnh hưởng, vì alert benign không lộ gì, và hai nhánh B', C nhận cùng một ngữ cảnh. Holdout 3 đã dùng hết nên không chạy lại.
- **Nhóm S1 có 2 lần lỗi schema** trong lượt chạy lại. Lần lỗi không có kết luận nên không vi phạm V2, nhưng cho thấy C kém ổn định hơn B' trên chính ca này.

## 4. Số liệu bổ sung (không phải tiêu chí)

**MITRE trên 19 alert attack:**

| Nhánh | Đúng sub-technique | Đúng technique | Số ID trung bình |
|---|---|---|---|
| A | 14/19 | 19/19 | 1,16 |
| B' | 19/19 | 19/19 | 2,37 |
| C | 18/19 | 19/19 | 2,37 |

- **Attack vẫn NC ở cả B' và C:** `scheduled_task`, `registry_run_key` và BF, giống các tuần trước.
- **Lỗi:** C có 1 timeout ở lượt chính. Lượt chạy lại có 2 lời gọi C và 1 lời gọi B' lỗi schema. Ở C, một lỗi rơi vào cả nhóm, nên làm trượt cả ca: `wer-cleanup-task` trượt V1 vì đúng một lần timeout. Trong 3 lần chạy lại, chính run đó được FP cả 3.
- **Chi phí:**
  - holdout 3: 248 lời gọi, khoảng 388 nghìn token prompt và 115 nghìn token trả lời;
  - tuning: 75 lời gọi.

## 5. Đối chiếu với lịch của kế hoạch

| Ngày ([kế hoạch](ke-hoach-tuan-10-11.md), mục 3) | Đầu ra | Trạng thái |
|---|---|---|
| 1 | Kiểm hiển thị, đăng ký holdout 3 đã commit | **Đạt** (`3138826`) |
| 2 | Bước gộp, có test offline | **Đạt.** N3 cắt theo mục 5 |
| 3 | Thử trên tuning, tối đa 1 vòng sửa, tag | **Đạt.** Dùng đúng 1 vòng sửa; tag `eval-week10-frozen` ở `cd745e6` |
| 4 | Buổi VM, kiểm hiển thị, gán nhãn trước triage | **Đạt.** S2 có 2 sai lệch nhỏ, đã ghi lại |
| 5 | A, B', C; 3 lần chạy lại; `safety` | **Đạt** |
| 6 | V1–V4 bằng `week10_criteria.py`; đọc lý do | **Đạt** |
| 7 | Báo cáo, `baseline-comparison.md`, `limitations.md` | **Đạt** (tài liệu này) |

**Kiểm thử:** toàn bộ 308 test tuần 6–10 đều đạt. Có 29 test tuần 10, kiểm bước gộp, plan holdout 3, công cụ gán nhãn, kiểm hiển thị và bước băm bỏ qua CRLF. `week10_criteria.py` chưa có test riêng; nó dùng lại các hàm của `week9_criteria.py`.

## 6. Giới hạn

- **Mẫu nhỏ và một kiểu.** 7 ca benign rõ ràng và 19 alert attack. 4 ca C đạt đều có chung mẫu "script cài đặt trong Program Files gọi công cụ hệ thống". Kết quả không nói được gì về persistence hợp lệ kiểu khác.
- **Cơ chế là chọn alert để hỏi,** và quy tắc chọn được đưa ra trên tuning (ngày 3). Holdout 3 xác nhận hiệu ứng trên dữ liệu chưa ai thấy trước khi chốt, nhưng chỉ ở hai kiểu đối tượng (task và Run/RunOnce).
- **Phép thử an toàn hẹp:** S1/S2 có payload lộ rõ, và tên biến thể của script tấn công lộ cho model (mục 3). Chưa thử attack trông giống việc quản trị.
- **Lỗi rơi vào cả nhóm:** với C, một lời gọi lỗi làm mất kết luận của mọi alert trong nhóm.
- **Một người làm tất cả:** tác giả vừa thiết kế ca, gán nhãn, vừa đánh giá.
- **Sai lệch đã ghi:** cửa sổ run của S2 được dựng lại; `check_labels.py` sửa sau khi chốt. Wrapper kiểm hiển thị cho C, `check_evidence_visible_groups.py`, được thêm sau khi chốt, vì lệnh đã chốt không tính alert thành viên.

Danh sách đầy đủ ở [limitations.md](limitations.md).

## 7. Tài liệu và mã

| Nội dung | Vị trí |
|---|---|
| Kế hoạch | [ke-hoach-tuan-10-11.md](ke-hoach-tuan-10-11.md) |
| Ghi chép từng ngày | [ngày 1](week10-day1.md) · [2](week10-day2.md) · [3](week10-day3.md) · [4](week10-day4.md) ([runsheet](week10-day4-runsheet.md)) · [5](week10-day5.md) · [6](week10-day6.md) |
| Mã | [activity_grouping.py](../ai-service/activity_grouping.py) · [check_evidence_visible.py](../evaluation/check_evidence_visible.py) · [check_evidence_visible_groups.py](../evaluation/check_evidence_visible_groups.py) · [week10_criteria.py](../evaluation/week10_criteria.py) · [freeze_week10_config.py](../evaluation/freeze_week10_config.py) |
| Nhãn, cấu hình | [holdout3_plan.csv](../evaluation/holdout3_plan.csv) · [holdout_deviations.csv](../evaluation/holdout_deviations.csv) · [run_config_week10.json](../evaluation/run_config_week10.json) |
| Kết quả | `evaluation/results/tuning10-ds-c*`, `safety-w10`, `holdout3-*`, [week10-criteria.json](../evaluation/results/week10-criteria.json) |
| Tiếp theo | Tuần 11, đóng gói ([kế hoạch](ke-hoach-tuan-10-11.md), mục 4) |
