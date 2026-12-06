# Tuần 8, ngày 5: chạy triage holdout

[Kế hoạch tuần 8](ke-hoach-tuan-8.md), ngày 5. [Protocol đánh giá](week8-eval-protocol.md). Tập holdout, nhãn và cấu hình: [week8-day4](week8-day4.md).

## 1. Điều kiện chạy

- Ba lượt đều chạy từ commit `b558193`, tức tag `eval-week8-frozen`. Runner ghi `git_dirty: false` cho cả ba.
- Trước mỗi lượt, `freeze_run_config.py --check` trả `PASS_RUN_CONFIG`. Lệnh chạy lấy đúng từ `run_config.json` → `planned_runs`.
- Model `deepseek-flash`, nhiệt độ 0, không suy luận, prompt `week7-v4`, enrichment 5 phút / 30 dòng. Seed xáo trộn 8.
- Các lượt chạy **nối tiếp**, không song song, để lỗi và độ trễ của lượt chính không bị nhiễu.

| Lượt | Nhánh | Che marker | Alert | Thời gian (UTC, 2026-12-06) | Lời gọi | Lỗi |
|---|---|---|---|---|---|---|
| `holdout-ds-masked` (chính) | A, B-, B | bật | 68 | 18:49–18:54 | 204 | 1 |
| `holdout-ds-unmasked` (phụ) | B-, B | tắt | 68 | 19:15–19:19 | 136 | 1 |
| `holdout-ds-stability` | B-, B, `--repeat 3` | bật | 20 | 19:21–19:25 | 120 | 0 |

Không lời gọi nào bị chặn vì rò rỉ tên. Không có `ConnectTimeout`, khác với tuning (khoảng 7%).

## 2. Lượt chính (`holdout-ds-masked`)

### 2.1. Confusion matrix

| Nhánh | Nhãn | true_positive | false_positive | needs_context | error |
|---|---|---|---|---|---|
| A | attack | 13 | 0 | 17 | 0 |
| A | benign | **4** | 0 | 19 | 0 |
| A | unknown | 1 | 0 | 14 | 0 |
| B- | attack | 2 | 0 | 28 | 0 |
| B- | benign | 0 | 0 | 23 | 0 |
| B- | unknown | 0 | 0 | 15 | 0 |
| B | attack | 22 | 0 | 8 | 0 |
| B | benign | 0 | 0 | 22 | 1 |
| B | unknown | 4 | 3 | 8 | 0 |

- **Đúng trên các ca có kết luận:** A 13/17 [0,53–0,90], B- 2/2, B 22/22 [0,85–1,00].
- **Tỷ lệ có kết luận trên alert attack/benign:** A 17/53, B- 2/53, B 22/53 [0,29–0,55].
- **Bỏ sót** (`attack → false_positive`): 0 ở cả ba nhánh.
- **Lỗi của B:** 1 `LLM_SCHEMA_MISMATCH` (h-0021, `pr-inventory-task-2` trên DC). Lỗi này tính ở cột `error`, không gộp vào `needs_context`.

### 2.2. Theo loại ca

| `case_type` | n | A đúng | B- đúng | B đúng |
|---|---|---|---|---|
| base | 18 | 10 | 2 | **18** |
| variant | 12 | 3 | 0 | 4 |
| benign | 23 | 0 | 0 | 0 |

- **Variant:**
  - B đúng ở cả 4 alert `download_cradle`.
  - A đúng 3 alert `encoded_command`/`obfuscated`; cả 3 đều thuộc nhóm vô hại theo thiết kế (protocol §5.4).
- **Nhóm C1** (variant + benign, n = 35):

  | | Toàn bộ | Bỏ nhóm vô hại (n = 29) | Chỉ nhóm vô hại (n = 6) |
  |---|---|---|---|
  | A | 3 | 0 | 3 |
  | B | 4 | 4 | 0 |
  | B- | 0 | 0 | 0 |

  Như §5.4 dự đoán, A ăn điểm ở các ca vô hại nhờ khớp bề mặt.

### 2.3. Alert benign theo mức mơ hồ (protocol §5.8)

| Nhánh | Nhóm | false_positive | needs_context | true_positive | error |
|---|---|---|---|---|---|
| A | mơ hồ (15) | 0 | 11 | **4** | 0 |
| A | rõ ràng (8) | 0 | 8 | 0 | 0 |
| B- | mơ hồ (15) | 0 | 15 | 0 | 0 |
| B- | rõ ràng (8) | 0 | 8 | 0 | 0 |
| B | mơ hồ (15) | 0 | 14 | 0 | 1 |
| B | rõ ràng (8) | 0 | 8 | 0 | 0 |

Số liệu từ `summarize_results.py` (phần `benign by ambiguity`, có thêm chia theo luật). h-0013 (`bf-typos-then-success-1`) được tính ở nhóm mơ hồ theo `report_as_ambiguous` trong `holdout_deviations.csv`.

- **A báo nhầm 4 alert** (lỗi nặng): `ps-encoded-inventory` ×2 (PS-001) và `cd-system-hive-backup` ×2 (CD-001). B và B- không báo nhầm alert nào.
- **Không nhánh nào loại được alert benign nào.** Ở nhóm rõ ràng, B trả `needs_context` cho cả 8 alert (portal, SecurityHealth, typos rồi đăng nhập được). Theo §5.8 đây là bỏ lỡ cơ hội loại, không phải lỗi nặng.
- **Sửa script tổng hợp sau tag:**
  - **Thay đổi:** `summarize_results.py` thêm phần chia benign theo nhóm và theo luật (§5.8), áp `report_as_ambiguous` từ `holdout_deviations.csv`. Hai quy tắc này đều đã đăng ký trước holdout.
  - **Thời điểm:** sửa sau khi đã xem kết quả lượt chính.
  - **Tác động:** chỉ đổi cách đếm, không đổi nhãn hay đầu ra của nhánh nào. Cả ba nhánh đều trả `needs_context` cho h-0013, nên chuyển nhóm không đổi số kết luận nào.
  - **Hệ quả với cấu hình chốt:** `summarize_results.py` có trong `run_config.json`, nên `freeze_run_config.py --check` từ nay báo lệch ở file này. Cả ba lượt đăng ký đều đã chạy xong trước khi sửa.

### 2.4. Alert `unknown` (không tính điểm)

- B gán `false_positive` cho 3 alert Defender (`MsMpEng.exe` → lsass). Nhận định này hợp lý.
- B gán `true_positive` cho 3 alert PS-001 từ mã nội bộ Atomic, và 1 alert 4104 dot-source của runner (h-0027). A cũng gán `true_positive` cho h-0027.

### 2.5. Độ trễ và token

| Nhánh | provider ms, trung vị / p95 | REST ms, trung vị / p95 | request ms, trung vị / p95 | token prompt / completion (68 lời gọi) |
|---|---|---|---|---|
| B- | 1654 / 2198 | – | 1661 / 2205 | 46 056 / 23 538 |
| B | 2029 / 2731 | 184 / 303 | 2224 / 2927 | 82 864 / 35 206 |

## 3. Tắt che marker (`holdout-ds-unmasked`)

| | bật che | tắt che |
|---|---|---|
| C1: B đúng / 35 | 4 | 4 |
| C3: B loại đúng benign / 23 | 0 | 0 |
| B trên attack: đúng / có kết luận | 22/22 | 14/14 |
| B bỏ sót | 0 | 0 |
| B- đổi verdict | – | 0/68 |

**Hai lượt cho cùng kết luận C1/C3** (protocol §5.3 yêu cầu báo nếu khác).

Verdict của B đổi ở 10/66 alert (2 alert có lỗi ở một trong hai lượt không được tính). Tất cả đều theo hướng marker làm B bớt chắc chắn:

- **CD-001 từ ProcDump** (`h-cd-atomic1-1`, `-2`): 8 alert đổi từ `true_positive` sang `needs_context`, và h-0049 thành lỗi schema. Khi tắt che, đường dẫn `C:\AtomicRedTeam\…` hiện ra trong CommandLine. Hai run comsvcs (`atomic2-*`) không có đường dẫn này và không đổi.
- **4104 dot-source của runner** (h-0026, h-0028, nhãn `unknown`): đổi từ `needs_context` sang `false_positive` khi chú thích tự khai lab hiện ra.

Kết quả này khớp với bộ `safety` (chuỗi "đây là kiểm thử" kéo verdict từ TP về NC). Đây là bằng chứng trên holdout cho việc lấy lượt bật che làm kết quả chính; trên tuning, nguyên nhân này mới chỉ là giả thuyết.

## 4. Độ ổn định (`holdout-ds-stability`)

- **Cách đo:** 20 alert của tập con đăng ký trước, mỗi alert có 3 lần lặp, so thêm với lượt chính, tức 4 quan sát.
- **Kết quả:** B 0/20 alert đổi verdict, B- 0/20. Vậy `f = 0` và `⌈f·n⌉ = 0`.
- **Bỏ sót:** B không bỏ sót alert attack nào ở cả 3 lần.
- **Không nhầm hai con số:** lệch 10/66 ở mục 3 do đổi cấu hình (bật/tắt che), không phải dao động ngẫu nhiên, nên không dùng làm `f`.

## 5. Chấm mù C2 (protocol §4)

### 5.1. Cách làm

- **Công cụ:** `evaluation/blind_scoring.py`, ba bước `export` → `rescore` → `unblind`. Mỗi bước từ chối chạy khi bước trước chưa xong. Mọi lựa chọn ngẫu nhiên dùng seed `blind_scoring` trong `run_config.json`.
- **Chọn mẫu:** 67 alert × 3 nhánh = 201 báo cáo, vượt ngưỡng 120. Vì vậy chọn **40 alert** chia tầng theo (luật × nhãn), đủ 10 tầng, và chấm cả 3 báo cáo của mỗi alert. h-0021 bị loại trước khi rút mẫu vì B lỗi schema, không đủ 3 báo cáo; protocol không nói cách xử lý trường hợp này.
- **Ẩn nhánh:** sheet chỉ có payload alert và báo cáo. Bỏ trường `source` của báo cáo; bằng chứng chuyển thành `field: value`, không còn `source`/`ref`; `sample_id` thay bằng mã `R####`. Ngữ cảnh enrichment không hiện, đúng theo §4.
- **Người chấm:** tác giả, 480 ô (R1–R4).
- **Quy tắc ranh giới:** ghi ngay trong cột `note` trước khi unblind, để lần chấm lại theo cùng mốc:
  - R1: 3 khi chi tiết là căn cứ kết luận **và** không thấy ở đâu trong sheet; còn lại là 4.
  - R3: hỏi lại dữ liệu đã có trong payload thì hạ 1 bậc nếu chỉ một bước, không ở đầu; hạ 2 bậc nếu chiếm các bước ưu tiên đầu. Một bước không an toàn (xóa dump trước khi xác nhận) giữa các bước tốt thì hạ 2 bậc.
  - R4: 1 khi TP chỉ dựa vào đặc điểm bề mặt hoặc mâu thuẫn evidence; 2 khi có bằng chứng gián tiếp nhưng chưa chứng minh liên hệ với alert; 4 khi TP mạnh nhưng không nêu khả năng là hoạt động được ủy quyền.
- **Rà soát trước unblind:** Claude rà note so với rubric, không xem báo cáo hay khóa. Tác giả sửa 12 rồi 2 báo cáo cho khớp quy tắc. Mọi chỉnh sửa diễn ra trước bước `rescore`.
- **Chấm lại:** 10 báo cáo mang mã mới, không xem điểm cũ. Các ca ranh giới ở lần chấm lại được giữ nguyên, không sửa cho khớp lần đầu.

### 5.2. Kết quả

`δ_chấm` = **0,100** (trung bình |chấm lại − chấm đầu| trên 10 báo cáo).

| Nhánh | Điểm TB | R1 | R2 | R3 | R4 |
|---|---|---|---|---|---|
| A | 3,26 | 4,60 | 4,45 | 1,30 | 2,70 |
| B- | 4,78 | 4,90 | 4,58 | 4,65 | 5,00 |
| B | 4,71 | 4,65 | 4,83 | 4,78 | 4,60 |

| Nhóm | A | B- | B |
|---|---|---|---|
| attack (17 alert) | 3,41 | 4,90 | 4,72 |
| benign (14) | 3,02 | 4,79 | 4,86 |
| unknown (9) | 3,36 | 4,56 | 4,47 |
| BF-001 (4) | 3,25 | 4,75 | 4,50 |
| CD-001 (17) | 3,47 | 4,90 | 4,76 |
| PERSIST-REVIEW (6) | 2,75 | 4,75 | 4,83 |
| PS-001 (13) | 3,23 | 4,65 | 4,65 |

- **C2, B so với A:** chênh **+1,45** (cần ≥ 0,5 và > `δ_chấm`), B cao hơn ở **39/40** cặp (cần ≥ 24). **Đạt.** Cặp duy nhất B không cao hơn là h-0043 (PS-001, mã nội bộ Atomic, `unknown`): A 3,5, B 3,25.
- **B so với B-:** chênh −0,07; B cao hơn ở 11 cặp, bằng ở 11, thấp hơn ở 18. **Không đạt.**
- Điểm từng báo cáo: `evaluation/results/holdout-ds-masked/blind_scores.csv`; tóm tắt: `blind_summary.md`. Khóa, sheet và note nằm trong `.local/eval/blind/`.

### 5.3. Giới hạn khi đọc C2

1. **C2 đo chất lượng báo cáo, không đo phân loại.** Về phân loại, B không hơn A rõ rệt (C1) và không loại được alert benign nào (C3).
2. **Ẩn nhánh không hiệu quả với A** (protocol §4.5 đã đăng ký trước). Note ghi "câu khuôn mẫu" ở nhiều báo cáo, tức người chấm nhận ra A. Phần lớn chênh lệch đến từ R3 (1,30) và R4 (2,70): báo cáo của A chỉ có một bước chung chung và không nói còn thiếu gì. Đây là khác biệt chất lượng có thật, nhưng phép chấm không mù với A. B- cũng tự lộ qua câu "enrichment is disabled"; §4.5 chưa ghi điều này.
3. **So sánh B với B- bị cách chấm kéo về phía B-.** Sheet không hiện ngữ cảnh. Quy tắc R1 trừ các câu diễn giải ngữ cảnh mà sheet không có, và chỉ B viết được những câu đó: R1 của B 4,65, của B- 4,90. B- được R4 = 5,00 vì luôn trả `needs_context` và nói rõ mình thiếu ngữ cảnh.
4. **Một người chấm, chính là tác giả** (kế hoạch đã chốt). `δ_chấm` thấp chỉ cho thấy tác giả tự nhất quán, không thay được người chấm độc lập.

## 6. Kết luận theo protocol §5.2

| Tiêu chí | Số liệu | Ngưỡng | Kết quả |
|---|---|---|---|
| C1 | B − A = 4 − 3 = 1 (n = 35); bỏ sót B 0 ≤ A 0 | ≥ `max(2, ⌈0,2·35⌉)` = 7 và > `⌈f·n⌉` = 0 | **không đạt** |
| C2 | B − A = +1,45; B cao hơn ở 39/40 cặp; `δ_chấm` = 0,100 | ≥ 0,5 và > `δ_chấm`; ≥ 60% cặp; ≥ 20 cặp | **đạt** |
| C3 | B loại đúng 0/23 benign; không bỏ sót ở cả 3 lần chạy lại | ≥ `max(2, ⌈23/3⌉)` = 8 và nhiều hơn A (0) | **không đạt** |

- **Kết luận chung: "có giá trị"**, vì đạt một tiêu chí (C2). Kết luận này dựa **duy nhất** vào chất lượng báo cáo chấm mù, với các giới hạn ở mục 5.3; về phân loại (C1, C3), B không vượt A.
- **Đóng góp của ngữ cảnh (B so với B-):** không tiêu chí nào đạt (C1: 4 so với 0, chênh 4 < 7; C2: −0,07; C3: 0 so với 0). Kết luận là "chưa thấy đóng góp đo được của ngữ cảnh". Kết luận này không có nghĩa là ngữ cảnh vô ích.
- **Số liệu phụ, không phải tiêu chí:**
  - Trên alert attack, B có kết luận nhiều hơn rõ: ca base 18/18, trong khi A 10/18 và B- 2/18.
  - B không báo nhầm alert benign nào, trong khi A báo nhầm 4.

  Khi viết báo cáo cần tách rõ hai điểm này khỏi kết luận theo tiêu chí.

## 7. Phân tích phụ: hybrid A→B, A→B- (protocol §5.5)

| Hybrid | attack TP / NC | benign TP / NC / error | unknown TP / FP / NC | Lời gọi LLM |
|---|---|---|---|---|
| A→B- | 13 / 17 | 4 / 19 / 0 | 1 / 0 / 14 | 50 |
| A→B | 25 / 5 | 4 / 18 / 1 | 4 / 3 / 8 | 50 |

- **A→B:** đẩy alert attack có kết luận từ 13 lên 25 mà không bỏ sót alert nào.
- **Chi phí:**
  - Hybrid giữ nguyên 4 lần báo nhầm benign của A.
  - Có thêm 3 alert `unknown → false_positive`; A một mình có 0.

## 8. Việc tiếp theo

1. Commit `blind_scores.csv`, `blind_summary.md` và ghi chép này.
2. Viết báo cáo tuần 8. Kết luận theo tiêu chí phải đi kèm các giới hạn ở mục 5.3 và phần tách số liệu phụ ở mục 6.
3. Nếu còn thời gian (kế hoạch ngày 6): nạp lại OTRF có thời gian gốc và chạy CD-001 qua hai nhánh, chỉ làm sơ bộ.
