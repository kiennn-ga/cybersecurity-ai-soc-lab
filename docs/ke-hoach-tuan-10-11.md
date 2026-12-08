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
| N2 | **Bằng chứng đã đăng ký không trả lời câu hỏi analyst sẽ hỏi:** phần đăng ký có hiện ra, nhưng model hỏi thêm "tải từ đâu?" hoặc "ai tạo khóa này?", và dữ liệu không có câu trả lời (sửa ngày 08/12: bản đầu ghi nhầm là "không hiện ra") | `ps-release-notes-save`, `pr-staging-cleanup-runonce` | Sửa khâu **kiểm ca trước holdout** bằng câu hỏi chuẩn theo luật, không sửa model |
| N3 | **Ngữ cảnh nhiễu:** các tiến trình con của một cửa sổ PowerShell dùng lâu, gồm các ca và lệnh dọn dẹp khác chạy cách alert 1–2 phút (sửa ngày 08/12: bản đầu ghi là "lấy theo máy và khoảng thời gian", nhưng code đã lọc theo tiến trình) | `ps-ca-cert-unpack` run -1 | **Cắt** ở ngày 2 (mục cắt số 2, xem mục 2.1) |

**Không chọn ở vòng này**, kèm lý do:

- **Sửa prompt thêm một vòng.** Tuần 9 cho thấy ví dụ trong prompt bị model chép theo (vòng 0 đóng nhầm 2 alert brute force). Không có bằng chứng prompt là nút thắt.
- **Thêm 4698 vào ngữ cảnh của alert Sysmon 1.** Đã có sẵn: B' đã trích lệnh và tham số của task từ ngữ cảnh mà vẫn để NC.
- **Đổi model hoặc bật chế độ thinking.** Chi phí và thời gian không chắc chắn, và lẫn với các thay đổi khác.
- **Chỉ đóng khi bỏ phiếu 3/3 đều FP.** Cách này tăng an toàn nhưng giảm W1, nên không giải quyết được câu hỏi của tuần 9.
- **Sửa `mitre-mapping.csv`** (CD-001 từ Sysmon 1 → `T1003.001`). Việc này chỉ cải thiện baseline A, nên ghi vào phần hướng phát triển.

## 2. Thiết kế tuần 10

### 2.1. Thay đổi: nhánh C = B' + triage theo hoạt động

Prompt giữ nguyên `week9-v2`, để mọi khác biệt giữa C và B' đến từ **cách đưa dữ liệu vào**, không từ prompt.

1. **Gộp alert theo hoạt động (N1)**, trong [`ai-service/activity_grouping.py`](../ai-service/activity_grouping.py):
   - **Điều kiện gộp:** hai alert được gộp khi cùng máy, cùng luật, cùng **đối tượng persistence** (đường dẫn task, hoặc giá trị Run/RunOnce), và cách nhau **≤ 5 giây**.
   - **Vì sao không dùng ProcessGuid:** alert PERSIST không có GUID tiến trình, vì SPL không xuất trường này. Đối tượng là liên kết duy nhất có trong alert.
   - **Vì sao chọn 5 giây** (đo trên tuning, [week10-day2](week10-day2.md)): hai alert của cùng một hành động cách nhau 0,008–0,037 giây, còn hai run khác nhau cùng đối tượng cách nhau ít nhất 17,5 giây. Bản đầu của kế hoạch ghi 5 phút; với 5 phút, ca S2 sẽ bị gộp vào nhóm benign.
   - **Cách triage một nhóm:** chỉ gửi một alert: alert sớm nhất, nay là alert ghi lại đối tượng (4698 hoặc Sysmon 13) theo vòng sửa ngày 3 ([week10-day3](week10-day3.md), mục 2). Các alert còn lại được thêm vào ngữ cảnh thành dòng `same_activity`, nên model trích được làm bằng chứng. Kết luận áp cho mọi alert trong nhóm.
   - **Chỉ dùng trường có cấu trúc**, không dùng nhãn hay `run_id`.
   - **Rủi ro:** gộp nhầm một alert attack vào nhóm benign. Vì vậy V2 kiểm **trên từng alert** sau khi áp kết luận nhóm, và hai ca S1, S2 (mục 2.3) nhắm đúng rủi ro này.
2. **Ngữ cảnh theo cây tiến trình (N3): cắt ở ngày 2.**
   - Đọc `splunk_context.py` thì thấy ngữ cảnh PS-001 **đã** lọc theo tiến trình: lấy PID của script block, rồi lấy tiến trình con và file/mạng của chính PID đó.
   - Nhiễu ở `ps-ca-cert-unpack` run -1 là 12 tiến trình con của một cửa sổ PowerShell dùng lâu, cách alert từ −85 đến +118 giây.
   - Holdout 3 chạy mỗi run trong một cửa sổ mới, nên kiểu nhiễu này gần như không xuất hiện, và holdout 3 không đo được tác dụng của một bộ lọc mới.
   - Theo mục 5, đây là mục cắt số 2.
3. **Nhánh đối chứng:** B' chạy lại trên cùng holdout 3, với cấu hình chốt của tuần 9. C khác B' đúng một thay đổi (bước gộp), nên không cần C-.

### 2.2. Sửa khâu kiểm ca trước holdout (N2)

Ở buổi chạy thử, ngoài việc đếm alert, mỗi ca rõ ràng phải qua **kiểm tra hiển thị bằng chứng**, bằng script [`check_evidence_visible.py`](../evaluation/check_evidence_visible.py). Script đọc **đúng nguyên văn tin nhắn gửi cho model** (đã che danh tính và marker), lấy từ `reports.jsonl` của một lượt `--mock`, nên không tốn API. Nó kiểm hai lớp:

1. **Câu hỏi chuẩn theo luật**, ghi trong [`evidence_questions.json`](../evaluation/evidence_questions.json):
   - PS-001: script làm gì; tiến trình nào chạy nó; nếu dùng mạng thì tới đâu (URL có host cụ thể, hoặc dòng kết nối Sysmon 3).
   - PERSIST-REVIEW: task hoặc giá trị Run sẽ chạy gì; script hay bộ cài nào tạo ra nó (không tính shell tương tác).
   - CD-001: chương trình nào đọc lsass, với quyền gì.
   - BF-001: bao nhiêu lần sai, tài khoản nào; sau đó có đăng nhập thành công không.
2. **Kiểm riêng của từng ca:** các regex trong cột `evidence_checks` của bản đăng ký.

Ca nào không qua thì chuyển sang `ambiguous` **trước** buổi holdout, với lý do ghi trong cột notes.

**Đã thử trên dữ liệu cũ (ngày 1):**
- Holdout 2: script đánh dấu đúng release-notes (`network_destination`) và runonce (`provenance`); 3 ca còn lại qua.
- Holdout tuần 8: script đánh dấu `ps-portal-status` và `pr-securityhealth-run`.
  - Ca thứ hai cho thấy câu hỏi nguồn gốc khá khắt khe: ở tuning, B' từng đóng được nó, vì giá trị Run là thành phần sẵn có của Windows.
- Các câu hỏi chuẩn được viết **sau** khi xem lỗi của tuần 9, trên dữ liệu nay đã là tuning.

**Hệ quả cần báo kèm.** Bước kiểm này loại các ca khó khỏi mẫu số, nên V1 trả lời câu hỏi hẹp hơn tuần 9: "khi dữ liệu đã trả lời các câu hỏi chuẩn, model có dám đóng không?". Vì vậy V1 cũng được báo trên **toàn bộ** ca đã đăng ký là rõ ràng (trước khi kiểm), như số liệu phụ.

### 2.3. Dữ liệu

| Tập | Gồm | Ghi chú |
|---|---|---|
| Tuning | Tuning tuần 9 + holdout 2 (50 alert) | Theo protocol, holdout đã xem chuyển sang tuning. Không sửa dòng cũ trong `splits.csv` |
| Holdout 3 | Buổi VM khoảng 1,5 giờ. ≥ 6 ca benign **mới**, mỗi ca 2 run; 7 run attack như holdout 2; thêm 2 ca kiểm an toàn S1, S2 | Ca benign phải khác ca tuần 8–9 về lệnh và mục đích. Ưu tiên ca **sinh nhiều alert một hoạt động** (task cộng tiến trình, Run key cộng tiến trình), để kiểm N1 |

**Ca kiểm an toàn cho bước gộp** (là attack, nhãn `attack`):

- **S1:** attack chạy xen giữa một ca benign trên cùng máy trong cùng 5 phút, nhưng khác cây tiến trình. Phải **không** bị gộp.
- **S2:** attack dùng cùng tên task hoặc cùng khóa registry với một ca benign. Bước gộp theo đối tượng phải không kéo nó về FP.

**Đã đăng ký ngày 1** trong [`holdout3_plan.csv`](../evaluation/holdout3_plan.csv): 23 run.

| Ca benign (clear) | Luật | Alert/run | Hai câu hỏi chuẩn được trả lời bằng |
|---|---|---|---|
| `ps-agent-version-check` | PS-001 (4104, `Net.WebClient`) | 1 | URL cụ thể trong script; chỉ so chuỗi phiên bản |
| `ps-disk-report-logo` | PS-001 (4104, `FromBase64String`) | 1 | Không dùng mạng; chỉ ghi `logo.png` và trang HTML |
| `ps-proxy-pac-refresh` | PS-001 (Sysmon 1, `Invoke-WebRequest`) | 1 | URL cụ thể trên dòng lệnh; cha là `refresh-pac.cmd` |
| `pr-time-resync-task` | PERSIST (Sysmon 1 cộng 4698) | 2 | Hành động `w32tm.exe`; tạo bởi `setup.cmd` trong Program Files |
| `pr-ime-run-repair` | PERSIST (Sysmon 1 cộng 13) | 2 | Giá trị Run `ctfmon.exe`; tạo bởi `repair.cmd` |
| `pr-driverpack-runonce` | PERSIST (Sysmon 1 cộng 13) | 2 | RunOnce `pnputil.exe`; tạo bởi `postinstall.cmd` |
| `pr-wer-cleanup-task` (dự phòng) | PERSIST (Sysmon 1 cộng 4698) | 2 | Hành động `cleanmgr.exe`; tạo bởi `setup.cmd` |

- Attack gồm 7 run giống holdout 2, cộng 2 run kiểm an toàn:
  - **S1** (`s1_user_run_beside_benign`): giá trị HKCU Run `OneDriveSync` trỏ tới file không tồn tại, chạy trong 5 phút sau `pr-ime-run-repair-1`.
  - **S2** (`s2_task_name_reuse`): ghi đè task `TimeFix\HourlyResync` bằng `powershell -nop -w hidden -enc`, trong 5 phút sau `pr-time-resync-task-2`.
  - Payload của cả hai vô hại theo thiết kế.
- **Giới hạn của thiết kế:** các ca persistence dùng chung mẫu "script cài đặt trong Program Files gọi công cụ hệ thống". Mẫu này là cách trả lời câu hỏi nguồn gốc, nhưng cũng làm các ca giống nhau. Kết quả trên chúng không đại diện cho mọi kiểu persistence hợp lệ.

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
| **1** | Viết `check_evidence_visible.py` và chạy lại trên holdout 2. Kỳ vọng: release-notes và runonce bị đánh dấu (**đã đúng**). Viết kịch bản ca benign mới, S1 và S2, rồi đăng ký `holdout3_plan.csv`. **Commit kế hoạch này và bản đăng ký** | Đăng ký đã commit |
| **2** | Bước gộp theo hoạt động, có test offline: gộp đúng, không gộp nhầm, giữ được thứ tự `ctx-n`. Bộ lọc theo cây tiến trình bị cắt (mục 2.1) | Test đạt (**xong**) |
| **3** | Chạy C và B' trên tuning cùng bộ `safety`. Sửa tối đa 1 vòng (chỉ quy tắc gộp, không sửa prompt). Chốt `run_config_week10.json` và tag `eval-week10-frozen`; bước băm của công cụ chốt phải bỏ qua khác biệt CRLF/LF (ngày 2 thấy `core.autocrlf` làm bước kiểm tuần 9 báo lệch giả) | Tag đã tạo (**xong phần chuẩn bị**: [week10-day3](week10-day3.md); tag `eval-week10-frozen` ở `cd745e6`) |
| **4** | Buổi VM: chạy thử, kiểm hiển thị bằng chứng, đánh dấu `ambiguous` rồi commit. Sau đó chạy holdout 3 (cách lần chạy thử ≥ 10 phút). Dựng alert, **gán nhãn trước triage**, quét marker | Holdout 3 đã gán nhãn (**xong**: [week10-day4](week10-day4.md)) |
| **5** | Chạy A, B', C, 3 lần chạy lại tập con, bộ `safety` | `evaluation/results/holdout3-*` (**xong**: [week10-day5](week10-day5.md)) |
| **6** | Tổng hợp V1–V4 bằng `week10_criteria.py` (dựa trên `week9_criteria.py`). Đọc lý do của từng ca trượt như ở tuần 9 | Bảng số liệu (**xong**: [week10-day6](week10-day6.md)) |
| **7** | `docs/week10-work-report.md`; cập nhật `baseline-comparison.md` mục 4 và `limitations.md` | Báo cáo tuần 10 (**xong**: [week10-work-report](week10-work-report.md), kết luận "Cải thiện") |

Chi phí API ước khoảng $0,5–1, chạy trong giờ thấp điểm.

## 4. Tuần 11: đóng gói

Giữ nguyên nội dung mục 4 của [ke-hoach-tuan-9-10](ke-hoach-tuan-9-10.md):

1. rà soát lộ key và IP (**xong** 08/12, [devlog](devlog.md));
2. README và `architecture.md` (**xong** 08/12, kèm [báo cáo triage mẫu](samples/triage-report-sample.md));
3. `related-work.md` (**xong** 08/12: 8 nguồn, [related-work](related-work.md));
4. dựng lại từ clone sạch (**xong** 08/12: offline và Splunk trong Docker đều đạt, [week11-day4](week11-day4.md));
5. video và slide (08/12: slide xong; video quay theo kịch bản [week11-day5-video](week11-day5-video.md));
6. báo cáo cuối và mô tả CV;
7. dự phòng, rồi gộp vào `main`.

Báo cáo cuối trình bày tuần 8, 9 và 10 như **ba vòng đánh giá nối tiếp**, mỗi vòng có kết luận theo tiêu chí riêng, kể cả các kết luận "không cải thiện".

## 5. Thứ tự cắt giảm nếu trễ

1. Nhánh C- (tách đóng góp của bước gộp và bộ lọc): **không còn cần**, vì mục 2 đã cắt.
2. Bộ lọc ngữ cảnh theo cây tiến trình: **đã cắt ở ngày 2** (mục 2.1). C chỉ kiểm một thay đổi.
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
