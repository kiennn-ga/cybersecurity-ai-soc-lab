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

## 5. Kết luận theo protocol §5.2 (chưa có C2)

| Tiêu chí | Số liệu | Ngưỡng | Kết quả |
|---|---|---|---|
| C1 | B − A = 4 − 3 = 1 (n = 35); bỏ sót B 0 ≤ A 0 | ≥ `max(2, ⌈0,2·35⌉)` = 7 và > `⌈f·n⌉` = 0 | **không đạt** |
| C2 | chưa chấm | B − A ≥ 0,5 và > `δ_chấm`, B cao hơn ở ≥ 60% cặp | **chưa có** |
| C3 | B loại đúng 0/23 benign; không bỏ sót ở cả 3 lần chạy lại | ≥ `max(2, ⌈23/3⌉)` = 8 và nhiều hơn A (0) | **không đạt** |

- **Kết luận chung:** C1 và C3 đủ mẫu và không đạt. Nếu C2 đạt thì kết luận là "có giá trị"; nếu không thì "chưa đáng".
- **B so với B-:** C1 chênh 4 − 0 = 4 < 7; C3 là 0 so với 0. Chưa thấy đóng góp đo được của ngữ cảnh theo hai tiêu chí này.
- **Số liệu phụ, không phải tiêu chí:**
  - Trên alert attack, B có kết luận nhiều hơn rõ: ca base 18/18, trong khi A 10/18 và B- 2/18.
  - B không báo nhầm alert benign nào, trong khi A báo nhầm 4.

  Khi viết báo cáo cần tách rõ hai điểm này khỏi kết luận theo tiêu chí.

## 6. Phân tích phụ: hybrid A→B, A→B- (protocol §5.5)

| Hybrid | attack TP / NC | benign TP / NC / error | unknown TP / FP / NC | Lời gọi LLM |
|---|---|---|---|---|
| A→B- | 13 / 17 | 4 / 19 / 0 | 1 / 0 / 14 | 50 |
| A→B | 25 / 5 | 4 / 18 / 1 | 4 / 3 / 8 | 50 |

- **A→B:** đẩy alert attack có kết luận từ 13 lên 25 mà không bỏ sót alert nào.
- **Chi phí:**
  - Hybrid giữ nguyên 4 lần báo nhầm benign của A.
  - Có thêm 3 alert `unknown → false_positive`; A một mình có 0.

## 7. Việc tiếp theo

1. Chấm mù C2 (protocol §4): xuất báo cáo của cả ba nhánh từ lượt chính, ẩn nhánh, xáo trộn bằng seed `blind_scoring` trong `run_config.json`, giữ khóa trong `.local/`, chấm lại 10 báo cáo để có `δ_chấm`.
2. Kết luận chung sau khi có C2.
