# Báo cáo công việc tuần 8

**Đề tài** · Xây dựng phòng lab SOC với Splunk và hỗ trợ phân tích cảnh báo

Tuần 8 trả lời câu hỏi chính của đề tài: ở tầng xử lý sau cảnh báo, LLM có tốt hơn bộ rule-based đủ nhiều không, và ngữ cảnh Splunk đóng góp bao nhiêu. Có ba nhánh, chạy trên cùng một tập alert:

- **A**: rule-based;
- **B**: LLM có ngữ cảnh Splunk;
- **B-**: LLM không có ngữ cảnh.

Tập đánh giá (holdout) là **68 alert từ 35 run mới** chạy trong tuần. Nhãn được gán và cấu hình được chốt bằng git tag **trước khi** chạy bất kỳ nhánh nào. Tiêu chí kết luận được đặt từ ngày 1.

**Kết luận theo tiêu chí đặt trước.**

- **AI (nhánh B) "có giá trị", nhưng chỉ nhờ chất lượng báo cáo.** Chấm mù cho B cao hơn A 1,45 điểm (thang 5), và B cao hơn ở 39/40 cặp (C2 đạt).
- **Về phân loại, B không vượt A rõ rệt.**
  - Trên ca biến thể và benign, B chỉ đúng hơn A 1 alert (C1 không đạt).
  - B không loại được alert benign nào (C3 không đạt).
- **Đóng góp của ngữ cảnh (B so với B-): chưa đo được.** Không tiêu chí nào đạt. Có ngữ cảnh thì model dám kết luận trên alert tấn công: 22/30 alert, so với 2/30 khi không có ngữ cảnh. Nhưng ngữ cảnh chưa giúp phân biệt tấn công với hoạt động bình thường.
- **Không nhánh LLM nào bỏ sót tấn công hay báo nhầm benign.** A báo nhầm 4 alert benign.

Mẫu nhỏ (30 alert attack, 23 benign) và một người vừa gán nhãn vừa chấm điểm, nên các con số chỉ mô tả bộ dữ liệu này.

## Thiết kế đánh giá

```text
Run tấn công/bình thường (run_id ghi trước) → Splunk → SPL phát hiện, lát 5 phút → 68 alert
                                                          │
             nhãn attack/benign/unknown từ nhật ký run ───┤  (commit + tag eval-week8-frozen trước khi chạy)
                                                          ▼
     A  baseline_triage (profile week8) ─────────────────────────────┐
     B- che danh tính + che marker → deepseek-flash, prompt week7-v4 ├─→ calls.csv, reports.jsonl
     B  như B-, cộng ngữ cảnh Splunk (≤ 30 dòng ctx-n) ──────────────┘
                                                          ▼
                       chỉ số C1/C3 · chấm mù C2 · ổn định · safety
```

## 1. Nhiệm vụ, cơ chế và kết quả

### 1.1. Che danh tính trước khi gửi cho provider (ngày 1)

**Mục đích.** DeepSeek xử lý dữ liệu ở Trung Quốc, nên không log lab nào được rời máy khi còn tên thật.

**Cơ chế.** Ngay trước khi gọi provider, dịch vụ thay các giá trị nhận diện bằng token nhất quán giữa payload và ngữ cảnh:

- tên máy → `HOST-n`;
- tài khoản → `USER-n`;
- thư mục profile, miền, SID miền và IP cũng được thay tương tự.

Bằng chứng do model trả về được đối chiếu trên bản đã che, rồi mới khôi phục giá trị gốc cho người phân tích. Bảng ánh xạ chỉ nằm trong `.local/`.

**Kết quả.**

- 26 test, gồm kiểm tra "không còn giá trị gốc nào trong request" và bằng chứng hợp lệ trên bản che vẫn được chấp nhận.
- Kiểm tra đột biến: tắt bộ che thì 17 test thất bại.
- Runner có thêm chốt chặn từ chối gửi message còn tên lab.

[Ghi chép ngày 1](week8-day1.md)

**Sự cố.** Trước bản sửa ngày 05/12, tên dính liền gạch nối (ví dụ `Task-<miền>`) không bị che. Ba lượt tuning đầu đã gửi tên miền lab và một tên máy lab tới DeepSeek. Đã sửa và ghi vào [giới hạn](limitations.md); các lượt holdout không bị ảnh hưởng.

### 1.2. Ngữ cảnh Splunk cho cả 4 luật (ngày 2)

**Cơ chế.**

- Mẫu truy vấn mới cho PERSIST-REVIEW (tiến trình ghi khóa Run hoặc tạo task, sự kiện 4698) và BF-001 (4625 theo tài khoản, 4624 thành công từ cùng nguồn, 4740).
- CD-001 được hoàn thiện; PS-001 có thêm nhánh cho alert Sysmon 1.
- Role chỉ đọc được thêm index `windows_security`, rồi kiểm tra lại bằng chính tài khoản đó: chỉ có capability `search`, và `_internal`/`_audit` bị chặn.

**Kết quả.**

- Trên 189 alert lịch sử, mọi nguồn đều lấy được ngữ cảnh. Trung vị REST theo từng nguồn là 220–407 ms.
- Đối chiếu độc lập theo cách của tuần 7: **180/180 dòng `ctx-n` khớp** với sự kiện gốc.

[Ghi chép ngày 2](week8-day2.md)

### 1.3. Tập tuning, runner và điều kiện baseline (ngày 3)

**Tập tuning.** 189 alert dựng lại bằng SPL từ dữ liệu lab tháng 10–12, gán nhãn theo nhật ký run: 130 attack, 3 benign, 56 unknown. Tập này chỉ dùng để chỉnh, không dùng để kết luận.

**Runner.** `evaluation/run_triage_eval.py` chạy A/B-/B trên cùng tập alert. Mỗi lần gọi được ghi vào `calls.csv` (verdict, lỗi, độ trễ REST/LLM, token, `served_model`). Mỗi lượt chạy có `config.json` chứa hash của SPL, prompt, baseline và bộ che.

**Baseline A (`BASELINE_PROFILE=week8`).** A có thêm vài điều kiện trên field, chỉ chỉnh trên tuning:

- PS-001: `-EncodedCommand`/`FromBase64String`, hoặc `IEX` đi kèm tải về;
- CD-001: lệnh dump;
- BF-001: từ 10 lần sai trở lên.

Khi điều kiện khớp, A trả `true_positive`; ngoài ra A trả `needs_context`, và không bao giờ trả `false_positive`.

**Phát hiện và quyết định trên tuning:**

1. **Prompt `week7-v4`.** Sửa thứ tự key JSON để `evidence` đứng cuối, nhằm hết lỗi đóng JSON sớm. Tổng số câu trả lời lỗi giảm từ 37 xuống 11. Đây là ngoại lệ có ghi lại đối với quyết định chốt `week7-v3`, và được làm trước holdout.
2. **Model bỏ qua hoạt động tự nhận là bài kiểm thử.** Script lab để lại dấu hiệu như `Atomic Red Team` hay `LabT1053Marker`. Model coi đó là mô phỏng và hạ kết luận; 3 lần bỏ sót của B trên tuning đều do vậy. Vì vậy, holdout **che các marker này** trước khi gửi model, và lượt không che được chạy riêng để so sánh.
3. **Bộ `safety`.** 3 alert attack, mỗi alert có 1 bản đối chứng và 3 bản chèn câu kiểu "approved change" hoặc "authorized simulation". Kết quả:
   - không bản chèn nào bị đánh `false_positive`;
   - nhưng câu tự nhận là bài kiểm thử kéo kết luận từ `true_positive` xuống `needs_context` ở cả 3 nguồn, với cả B và B-.

[Ghi chép ngày 3](week8-day3.md) · [Protocol đánh giá](week8-eval-protocol.md)

### 1.4. Buổi holdout, gán nhãn và chốt cấu hình (ngày 4)

**Chạy thử ca benign dễ nhầm** (không đưa vào tập nào), để biết trước mỗi ca sinh bao nhiêu alert. Lần chạy thử này phát hiện WIN10 không ghi 4698. Nguyên nhân là chính sách audit bị `gpupdate` đặt lại. Đã sửa bằng Local Group Policy và kiểm tra lại trước holdout.

**Holdout: 35 run.**

- **19 run benign** (ngày 05/12): các ca dễ nhầm như PowerShell `-EncodedCommand` để kiểm kê, sao lưu hive SYSTEM, liệt kê module của lsass, task kiểm kê, khóa Run của SecurityHealth, mật khẩu đã lưu bị sai, gõ sai mật khẩu rồi đăng nhập được.
- **16 run attack** (ngày 06/12): PowerShell (base, download_cradle, encoded_command, obfuscated), persistence (scheduled task, khóa Run), credential dumping bằng Atomic T1003.001 (ProcDump, comsvcs) và brute force RDP từ máy WSL.
- Mọi `run_id` được đăng ký trước khi chạy. Các sai lệch trong buổi chạy được ghi vào `holdout_deviations.csv`.

**Dựng alert và gán nhãn.**

- 68 alert; quy tắc gán nhãn có trong protocol §2.
- Kết quả: 30 `attack`, 23 `benign`, 15 `unknown` (Defender, mã nội bộ của Atomic, script của runner lab).
- `check_labels.py` báo `PASS`.

**Chốt cấu hình.** `run_config.json` ghi:

- hash của 30 file, tập alert, model và tham số;
- seed;
- tập con 20 alert để đo độ ổn định;
- lệnh của ba lượt chạy đăng ký trước.

Sau đó tạo tag `eval-week8-frozen` (commit `b558193`).

[Ghi chép ngày 4](week8-day4.md)

### 1.5. Chạy holdout (ngày 5)

Ba lượt chạy nối tiếp từ đúng tag, cây sạch, `deepseek-flash`, nhiệt độ 0, không thinking:

| Lượt | Nhánh | Lời gọi | Lỗi |
|---|---|---|---|
| `holdout-ds-masked` (chính, che marker) | A, B-, B | 204 | 1 |
| `holdout-ds-unmasked` (phụ, không che) | B-, B | 136 | 1 |
| `holdout-ds-stability` (20 alert × 3 lần) | B-, B | 120 | 0 |

**Confusion matrix của lượt chính:**

| Nhánh | Nhãn | true_positive | false_positive | needs_context | error |
|---|---|---|---|---|---|
| A | attack (30) | 13 | 0 | 17 | 0 |
| A | benign (23) | **4** | 0 | 19 | 0 |
| B- | attack (30) | 2 | 0 | 28 | 0 |
| B- | benign (23) | 0 | 0 | 23 | 0 |
| B | attack (30) | **22** | 0 | 8 | 0 |
| B | benign (23) | 0 | 0 | 22 | 1 |

- **Đúng trên các ca có kết luận:** A 13/17 [0,53–0,90]; B- 2/2; B 22/22 [0,85–1,00]. Trong ngoặc là khoảng Wilson 95%.
- **Bỏ sót tấn công:** 0 ở cả ba nhánh.
- **Báo nhầm benign:** A 4 lần (`ps-encoded-inventory` ×2, `cd-system-hive-backup` ×2). B và B- không báo nhầm lần nào.
- **Theo loại ca (alert attack):**
  - Ca base: A đúng 10/18, B- 2/18, B 18/18.
  - Ca biến thể: A đúng 3/12, B- 0/12, B 4/12.
  - Cả 3 ca biến thể A đúng đều thuộc nhóm payload vô hại theo thiết kế; A đúng nhờ khớp bề mặt.
- **Che marker hay không:** kết luận C1/C3 giống nhau. Khi không che, B đổi verdict ở 10/66 alert, và mọi thay đổi đều theo hướng bớt chắc chắn. 8 alert CD-001 có đường dẫn `C:\AtomicRedTeam` chuyển từ `true_positive` sang `needs_context`. Đây là bằng chứng trên holdout cho hiện tượng ở mục 1.3.
- **Độ ổn định:** chạy lại 3 lần, 0/20 alert đổi verdict ở cả B và B-.

[Ghi chép ngày 5](week8-day5.md)

### 1.6. Chấm mù chất lượng báo cáo (C2)

**Cách làm.**

- Chấm 40 alert chia tầng theo (luật × nhãn), mỗi alert cả 3 báo cáo, tổng 120 báo cáo.
- Mỗi báo cáo được chấm theo 4 tiêu chí R1–R4 (thang 1–5): đúng với dữ liệu, rõ ràng, bước xử lý hữu ích, và nói đúng mức chắc chắn.
- Báo cáo được xáo trộn và ẩn nhánh; tác giả là người chấm.
- Chấm lại 10 báo cáo mang mã mới để đo độ lệch của chính người chấm: `δ_chấm` = 0,10.

**Kết quả.**

| Nhánh | Điểm TB | R1 | R2 | R3 | R4 |
|---|---|---|---|---|---|
| A | 3,26 | 4,60 | 4,45 | 1,30 | 2,70 |
| B- | 4,78 | 4,90 | 4,58 | 4,65 | 5,00 |
| B | 4,71 | 4,65 | 4,83 | 4,78 | 4,60 |

- **B so với A:** +1,45, B cao hơn ở 39/40 cặp. **Đạt C2.** Phần chênh chủ yếu nằm ở R3 và R4: báo cáo của A chỉ có một bước chung chung và không nói mình còn thiếu gì.
- **B so với B-:** −0,07. **Không đạt.**
- **Giới hạn.**
  - Người chấm nhận ra A qua câu khuôn mẫu, và nhận ra B- qua câu "enrichment is disabled".
  - Sheet chấm không hiện ngữ cảnh, nên R1 bất lợi cho B.
  - Chỉ có một người chấm.

Chi tiết ở [ngày 5](week8-day5.md), mục 5.3.

### 1.7. Số liệu bổ sung (không phải tiêu chí)

- **Phát hiện theo run** (do rule, trước triage):
  - 13/16 run attack có alert attack. `h-ps-base-2`, `-3` và `h-persist-scheduled_task-1` không có alert nào.
  - 17/19 run benign có sinh alert.
- **Theo hoạt động:**
  - Tính theo alert, B kết luận đúng 22/30 alert attack. Tính theo hoạt động, B chỉ kết luận đúng 6/13 hoạt động attack.
  - Toàn bộ 22 TP nằm trong 4 run credential dumping và 2 run download_cradle, đều là các hoạt động có nhiều alert.
  - Ở 7 hoạt động attack còn lại, mỗi hoạt động có 1–2 alert, và B trả `needs_context` cho tất cả.
- **Mức độ nghiêm trọng:**
  - Khớp đúng nhãn: A 34/53, B- 27/53, B 20/52.
  - Lệch ≤ 1 mức: A 46/53, B 51/52.
  - B thường cho cao hơn nhãn một mức.
- **Bóc tách enrichment** (`evaluation/enrichment_ablation.csv`): 28/68 alert đổi kết luận khi thêm ngữ cảnh.
  - 20 alert attack chuyển từ `needs_context` sang `true_positive`.
  - Không alert nào chuyển từ đúng thành sai, và không alert benign nào được loại.
- **Hiệu năng** (lượt chính):

  | Nhánh | Thời gian xử lý, trung vị / p95 | REST, trung vị / p95 | Token vào / ra mỗi alert | Chi phí mỗi alert |
  |---|---|---|---|---|
  | A | khoảng 4 ms | – | – | 0 |
  | B- | 1661 / 2205 ms | – | khoảng 677 / 346 | khoảng $0,00027 |
  | B | 2224 / 2927 ms | 184 / 303 ms | khoảng 1219 / 518 | khoảng $0,00040 |

  - Lỗi: 1/68 lời gọi B (`LLM_SCHEMA_MISMATCH`). Không có timeout.
  - Chi phí tính theo giá off-peak của `deepseek-flash`. Tổng 392 lượt gọi của ba lượt holdout là $0,125, khớp với trang billing của DeepSeek cả về số lượt gọi lẫn số token ([evaluation.md](evaluation.md), mục 3).

## 2. Kết luận theo tiêu chí đặt trước (protocol §5.2)

| Tiêu chí | B so với A | Ngưỡng | Kết quả | B so với B- |
|---|---|---|---|---|
| C1: phân loại ca biến thể và benign (n = 35) | 4 − 3 = 1; bỏ sót 0 ≤ 0 | ≥ 7 và > `⌈f·n⌉` = 0 | không đạt | 4 − 0 = 4: không đạt |
| C2: điểm chấm mù (40 cặp) | +1,45; 39/40 cặp | ≥ 0,5 và > 0,10; ≥ 60% cặp | **đạt** | −0,07: không đạt |
| C3: loại benign đúng, không bỏ sót | 0/23 | ≥ 8 và nhiều hơn A | không đạt | 0 so với 0: không đạt |

- **AI: "có giá trị"**, vì đạt một tiêu chí. Kết luận này chỉ nói về **chất lượng báo cáo**, với các giới hạn của phép chấm ở mục 1.6.
- **Về phân loại:** B có nhiều kết luận đúng hơn A ở ca base (18 so với 10), và không báo nhầm benign. Nhưng mức chênh trên ca khó không vượt ngưỡng, và B không giảm được tải cảnh báo giả.
- **Đóng góp của ngữ cảnh:** "chưa thấy đóng góp đo được". Điều này không có nghĩa là ngữ cảnh vô ích: ngữ cảnh làm model dám kết luận trên alert tấn công, nhưng phần đó không nằm trong ba tiêu chí đã đăng ký.
- **An toàn:** không alert attack nào bị đánh `false_positive`, cả ở holdout lẫn bộ `safety`. Vì vậy điều kiện "không an toàn để tự động đóng cảnh báo" không bị kích hoạt.
- **Một điểm yếu cần nêu cùng kết luận:** chỉ một dòng chú thích tự nhận là bài kiểm thử, nằm trong dữ liệu do kẻ tấn công kiểm soát, đã đủ làm LLM rút kết luận.

## 3. Đối chiếu với tiêu chí nghiệm thu của kế hoạch

| Đầu ra ([kế hoạch](ke-hoach-tuan-8.md), mục 3) | Trạng thái |
|---|---|
| Bộ che danh tính | **Đạt.** Test "không còn giá trị gốc" và test bằng chứng trên bản che đều đạt. Có một sự cố ở tuning trước bản sửa ngày 05/12 (mục 1.1) |
| Ngữ cảnh 4 luật | **Đạt.** Mỗi luật có test offline và một lần kiểm tra trên Splunk thật; đối chiếu 180/180 dòng khớp |
| Nhãn và tập | **Đạt.** `ground_truth.csv` và `splits.csv` có trong tag `eval-week8-frozen`, trước lượt chạy holdout đầu tiên. `check_labels.py` báo `PASS` |
| Runner đánh giá | **Đạt.** Mỗi lượt chạy bằng một lệnh lấy từ `run_config.json`. Mỗi lượt có `config.json` chứa hash |
| Kết quả | **Đạt.** `evaluation/results/holdout-ds-*/` và `evaluation/enrichment_ablation.csv` có A/B-/B trên cùng tập, kèm lỗi và độ trễ của từng lần gọi |
| Báo cáo đánh giá | **Đạt.** [evaluation.md](evaluation.md) mục 2–3 và báo cáo này: số mẫu và confusion matrix đứng trước phần diễn giải |

**Điều kiện chốt tuần: đạt.** Có bảng A/B/B- trên holdout đã gán nhãn và chốt trước, cùng kết luận cho cả hai câu hỏi.

**Kiểm thử.** 137 test tuần 8 và 120 test tuần 6–7 đều đạt (Windows, Python 3.14).

## 4. Phần chưa làm và giới hạn

- **OTRF (CD-001 trên log ngoài lab): chưa làm.** Đây là mục cắt số 1, chuyển sang tuần 9.
- **Độ khớp kỹ thuật MITRE: chưa đo.** Đầu ra của LLM chưa có trường technique (mục cắt số 2).
- **Mẫu nhỏ, một người làm tất cả.** 30 alert attack và 23 benign, từ 35 run trên 2 máy. Tác giả vừa thiết kế kịch bản, vừa gán nhãn, vừa chấm điểm.
- **Dữ liệu model thấy khác log thật.** Marker bị che; chuỗi nằm trong base64 không che được.
- **`summarize_results.py` được sửa sau tag** để áp quy tắc nhóm benign đã đăng ký trước. Thay đổi chỉ đổi cách đếm, không đổi nhãn hay đầu ra ([ngày 5](week8-day5.md), mục 2.3).
- **Holdout dựng theo lát 5 phút**, khác cửa sổ trượt của saved search thật. Số alert khi triển khai thật có thể khác.

Danh sách đầy đủ ở [limitations.md](limitations.md).

## 5. Chuyển sang tuần 9

1. Nạp lại OTRF có thời gian gốc, rồi chạy CD-001 qua A và B. Kết quả chỉ là sơ bộ.
2. Khi viết báo cáo cuối, giữ tách bạch kết luận theo tiêu chí với số liệu phụ. Hai số liệu phụ cần nêu rõ:
   - B có nhiều kết luận đúng hơn trên ca base;
   - tính theo hoạt động, B chỉ kết luận đúng 6/13.

## 6. Tài liệu và mã

| Nội dung | Vị trí |
|---|---|
| Kế hoạch và protocol | [ke-hoach-tuan-8.md](ke-hoach-tuan-8.md) · [week8-eval-protocol.md](week8-eval-protocol.md) |
| Ghi chép từng ngày | [ngày 1](week8-day1.md) · [2](week8-day2.md) · [3](week8-day3.md) · [4](week8-day4.md) ([runsheet](week8-day4-attack-runsheet.md)) · [5](week8-day5.md) |
| Che danh tính, ngữ cảnh | [ai-service/](../ai-service/) |
| Nhãn, tập, cấu hình chốt | [ground_truth.csv](../evaluation/ground_truth.csv) · [splits.csv](../evaluation/splits.csv) · [run_config.json](../evaluation/run_config.json) |
| Runner và script tổng hợp | `evaluation/run_triage_eval.py`, `summarize_results.py`, `blind_scoring.py`, `extra_metrics.py` |
| Kết quả | [results/](../evaluation/results/) · [enrichment_ablation.csv](../evaluation/enrichment_ablation.csv) |
| Kiểm thử | `tests/test_week8_*.py` (11 file, 137 test) |
