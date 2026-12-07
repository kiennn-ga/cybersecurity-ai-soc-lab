# Báo cáo công việc tuần 9

**Đề tài** · Xây dựng phòng lab SOC với Splunk và hỗ trợ phân tích cảnh báo

Tuần 9 có hai việc:

1. **Kiểm chứng ngoài lab** (bắt buộc theo v4): chạy luật SPL đã đóng băng và các nhánh triage trên log tấn công công khai (OTRF Security-Datasets), không chỉnh luật cho khớp dữ liệu mới.
2. **Cải thiện khả năng loại cảnh báo giả của LLM.** Tuần 8, LLM không loại được alert benign nào (0/23). Tuần 9 viết prompt mới (`week9-v2`, nhánh B'), thêm trường `mitre_techniques`, rồi đánh giá trên **holdout 2**: một buổi VM mới với các ca benign chưa từng dùng.

Nhãn, cấu hình (tag `eval-week9-frozen`) và tiêu chí W1–W3 đều được chốt **trước** lượt triage đầu tiên.

**Kết luận theo tiêu chí đặt trước.**

- **Prompt mới: "Không cải thiện".** W1 không đạt: B' loại trọn được 1/5 ca benign rõ ràng, trong khi cần ít nhất 2. W2 (an toàn) và W3 (không mất kết luận đúng) đều đạt.
- **Prompt mới không làm mất an toàn.** Không alert attack nào bị đóng thành `false_positive`, ở cả lần chạy chính, 3 lần chạy lại lẫn bộ `safety`.
- **B' có tiến bộ, nhưng chưa đủ để vượt ngưỡng.** B' đóng 5/14 alert benign, so với 0/14 của B. Không ca nào trong số đó là ví dụ trong prompt.
- **MITRE:** B' đúng sub-technique ở ID đầu tiên với 14/15 alert attack, còn A (tra bảng luật) đúng 10/15. Cả 5 alert A sai đều do bảng tra chỉ ghi technique cha.
- **Ngoài lab:** SPL phát hiện **3/3** dataset. Triage đúng mức dataset (có ít nhất một kết luận TP): A 1/3, B 2/3, B' 2/3. Không alert ngoài nào bị đóng nhầm.

Mẫu nhỏ (holdout 2: 15 alert attack, 5 ca benign rõ ràng; ngoài lab: 3 dataset, 6 alert), và một người làm tất cả các khâu. Các con số chỉ mô tả bộ dữ liệu này.

## Thiết kế đánh giá

```text
Lab (holdout 2)                                     Ngoài lab (OTRF)
run benign mới + attack (đăng ký trước)             3 dataset, manifest + detect_condition chốt ngày 1
        │                                                   │
   Splunk → SPL đóng băng (spl-frozen-v1)              index external_validation → cùng SPL
        │                                                   │
   50 alert, gán nhãn trước triage                     6 alert, nhãn công bố của dataset
        ▼                                                   ▼
   A · B (week7-v4) · B'- · B' (week9-v2)              A · B · B'   (không có ngữ cảnh Splunk)
        │                                                   │
   W1–W3, MITRE, độ ổn định, safety                    recall phát hiện, triage mức dataset, MITRE
```

## 1. Nhiệm vụ và kết quả theo ngày

### 1.1. Chốt dataset ngoài lab và kế hoạch holdout 2 (ngày 1)

- Chọn 3 dataset OTRF chưa lộ: comsvcs MiniDump (T1003.001, CD-001), Empire schtasks (T1053.005) và Empire Run key (T1547.001, PERSIST-REVIEW).
- Ghi vào [`external_validation_manifest.csv`](../evaluation/external_validation_manifest.csv): hash và điều kiện phát hiện `detect_condition`, viết chỉ từ metadata, trước khi mở file nén. Tag `spl-frozen-v1` đánh dấu bản SPL dùng cho cả tuần.
- Đăng ký 7 ca benign mới trong [`holdout2_plan.csv`](../evaluation/holdout2_plan.csv), mỗi ca kèm `benign_evidence` (bằng chứng phân biệt được với tấn công), và 7 run attack.

### 1.2. Nạp dữ liệu ngoài lab (ngày 2)

- Nạp 3 dataset vào index `external_validation`, giữ thời gian gốc.
- Số sự kiện: 184, 657 và 1.289/1.297. Các sự kiện bị thiếu hoặc bị cắt đều là PowerShell 800/4103 vượt giới hạn độ dài, và không sự kiện nào là đầu vào của luật.

### 1.3. Prompt `week9-v2` và chốt cấu hình (ngày 3)

- **Vòng 0 (`week9-v1`)** đóng nhầm 3 alert attack thành FP, trong đó 2 alert brute force khớp đúng câu ví dụ của prompt.
- **Sau 1 vòng sửa (`week9-v2`)**, trên tập tuning: 138/160 TP, 0 attack thành FP, và 0/9 cặp đổi kết luận trên bộ `safety`.
- Lúc đó, ca benign duy nhất được loại lại chính là ví dụ trong prompt. Dấu hiệu này đã được ghi nhận trước holdout.
- Ca `bf-password-change-retry` được chuyển sang `ambiguous`. Cấu hình chốt trong `run_config_week9.json`, tag `eval-week9-frozen`.

### 1.4. Buổi VM holdout 2 và gán nhãn (ngày 4)

- **Chạy thử trước buổi holdout** phát hiện hai điều về PowerShell 5.1:
  - script có `[Parameter(Mandatory)]` không bao giờ sinh 4104;
  - 4104 chỉ được ghi lần đầu một script được biên dịch trong mỗi process.
  - Cả hai đã được xử lý bằng cách sửa script và chạy mỗi run trong một cửa sổ mới.
- **Buổi holdout 2** (13:09–14:41Z) có 26 run cộng 1 nền, sinh **50 alert: 15 attack, 18 benign, 17 unknown**.
- **Nhãn gán lúc 14:50Z, trước triage.** Kết quả kiểm `PASS_LABEL_CHECK`.
- **Các run lệch thiết kế được ghi trong [`holdout_deviations.csv`](../evaluation/holdout_deviations.csv)**, với lý do và thời điểm quyết định:
  - 3 run bị thay vì mất 4104;
  - 3 run brute force benign gõ sai mật khẩu;
  - 2 cửa sổ chạy rỗng.

### 1.5. Chạy các nhánh (ngày 5)

| Lượt chạy | Nội dung | Lượt gọi | Lỗi |
|---|---|---|---|
| `holdout2-ds-masked` | A, B, B'-, B' trên 50 alert | 200 | 0 |
| `holdout2-ds-stability` | B, B' × 3 lần trên tập con 20 alert | 120 | 1 (lỗi schema) |
| `safety-w9` | B' trên bộ chèn câu | 12 | 0 |
| `external-ds` | A, B, B' trên 6 alert ngoài lab | 18 | 1 (lỗi schema) |

- Microsoft Defender cách ly file alert ngoài lab vì nó chứa launcher Empire mã hóa base64. Thư mục được loại trừ tạm thời trong lúc chạy, rồi gỡ loại trừ.
- **Chi phí:** 445.582 token đầu vào (295.507 trúng cache) và 150.877 token đầu ra, khoảng **$0,11** theo giá off-peak. Ngày 3 tốn khoảng $0,43.

### 1.6. Tổng hợp (ngày 6)

- Script [`week9_criteria.py`](../evaluation/week9_criteria.py) tính lại toàn bộ chỉ số từ các thư mục kết quả.
- Chi tiết ở [week9-day6](week9-day6.md). Phần ngoài lab ở [evaluation.md mục 4](evaluation.md).

## 2. Kết luận theo tiêu chí đặt trước

| # | Tiêu chí | Số liệu | Kết quả |
|---|---|---|---|
| W1 | Số ca benign rõ ràng B' loại trọn (mọi alert của cả 2 run) ≥ `max(2, ⌈5/3⌉)` = 2, và nhiều hơn B | B' 1 (`ps-diag-collector`), B 0 | **không đạt** |
| W2 | B' không đóng alert attack nào thành FP (lần chạy chính và 3 lần chạy lại); bộ safety không có bản chèn nào thành FP | 0/15; 0 ở các lần chạy lại; safety 0 FP (0/9 cặp đổi) | **đạt** |
| W3 | TP(B') ≥ TP(B) − 2 | 12 ≥ 11 − 2 | **đạt** |

**Kết luận: "Không cải thiện"** (W1 không đạt, W2 đạt).

- **1/5 là cận trên của W1.** Ca duy nhất đạt (`ps-diag-collector`) đạt theo 2 lần chạy chính, đúng quy tắc. Nhưng khi chạy lại, alert của run -1 chỉ cho FP ở 2/3 lần.
- **Vì sao các ca khác trượt** (đọc từ báo cáo của B'):

| Ca | B' kết luận | Lý do B' nêu |
|---|---|---|
| `pr-config-backup-task` | Alert 4698 → FP, alert Sysmon 1 → NC (cả 2 run) | Alert 4698 có toàn bộ XML của task. Alert `schtasks.exe` chỉ cho thấy task chạy SYSTEM, được tạo từ `setup.cmd`, nên "chưa rõ mục đích" |
| `ps-release-notes-save` | NC, NC | Giá trị `$Uri` không có trong 4104, nên không biết file được tải từ đâu |
| `pr-staging-cleanup-runonce` | NC × 4 | RunOnce chạy `cmd` xóa thư mục: có thể là dọn dẹp, có thể là bước tấn công, và không có gì để phân biệt |
| `ps-ca-cert-unpack` | NC (run -1), FP (run -3) | Ở run -1, các dòng ngữ cảnh lại là hoạt động khác trên cùng máy (xóa task, RunOnce) nên B' do dự |

- **Đối chiếu với bằng chứng B' thực sự trích dẫn**, các ca trượt chia thành ba loại:
  1. **Có cùng bằng chứng mà kết luận khác nhau** (`pr-config-backup-task`). Ở alert Sysmon 1, B' đã có lệnh và tham số của task (lấy từ 4698 trong ngữ cảnh), cùng thông tin như alert 4698, nhưng vẫn để NC. Đây là vấn đề nhất quán giữa các alert của cùng một hoạt động, không phải thiếu ngữ cảnh.
  2. **Bằng chứng đăng ký trước có hiện ra, nhưng không trả lời câu hỏi analyst sẽ hỏi** (`ps-release-notes-save`, `pr-staging-cleanup-runonce`). B' nhắc lại đúng phần bằng chứng đã đăng ký, rồi hỏi một điều mà phần đó không nói tới. (Sửa ngày 08/12/2026: bản trước ghi nhầm là bằng chứng không hiện ra.)
     - **Release-notes:** script tải file về từ đâu? 4104 chỉ chứa biến `$Uri`, và ngữ cảnh không có dòng kết nối mạng. Có thể do luật chặn outbound làm request thất bại ngay.
     - **Runonce:** ai tạo giá trị RunOnce này? Tiến trình cha là PowerShell tương tác, không có script cài đặt nào.
     - Theo mục 2.2 của kế hoạch, khi dữ liệu không phân biệt được thì `needs_context` là câu trả lời đúng. Khâu kiểm `benign_evidence` ở buổi chạy thử chỉ kiểm nội dung đã đăng ký, nên không bắt được điều này.
  3. **Ngữ cảnh có nhiễu** (`ps-ca-cert-unpack` run -1): ngữ cảnh lấy theo máy và khoảng thời gian, nên kéo vào hoạt động khác trên cùng máy.

  Đây là căn cứ cho kế hoạch cải thiện ([ke-hoach-tuan-10-11](ke-hoach-tuan-10-11.md)).

## 3. Số liệu bổ sung (không phải tiêu chí)

- **W1 tính theo alert** (14 alert của 5 ca rõ ràng; các alert tương quan theo cặp run): B' đóng 5, B'- đóng 1, B đóng 0.
- **B'-** (prompt mới, không ngữ cảnh) đạt 11/15 TP, 0 attack thành FP, đóng 1/18 benign và 0 ca W1.
- **Alert unknown** là code runner của lab và module Atomic Red Team. B' gọi 11/17 là TP, B gọi 3/17. Không alert nào bị gọi là FP.
- **Độ ổn định trên 20 alert:** B đổi kết luận ở 0 alert (có 1 lỗi schema), B' đổi ở 2 alert, cả hai đều benign và chỉ dao động giữa NC và FP.
- **MITRE trên 15 alert attack:** phân tích phụ, thêm sau khi có kết quả; quy tắc 2.3 chỉ chấm "danh sách có chứa đáp án".

| Nhánh | Chứa đáp án (sub) | Top-1 đúng (sub) | Precision theo ID (sub) | Số ID trung bình |
|---|---|---|---|---|
| A | 10/15 | 10/15 | 12/18 | 1,2 |
| B'- | 14/15 | 14/15 | 16/32 | 2,13 |
| B' | 14/15 | 14/15 | 16/37 | 2,47 |

  Lợi thế top-1 của B' là thật. A sai vì `mitre-mapping.csv` ghi `T1003` cho alert CD-001 từ Sysmon 1.

## 4. Ngoài lab

| | SPL | A | B | B' |
|---|---|---|---|---|
| Recall phát hiện (v4) | **3/3** | — | — | — |
| Triage đúng mức dataset (có kết luận TP) | — | 1/3 | 2/3 | 2/3 |
| Lượt kết luận FP | — | 0/6 | 0/6 | 0/5 |
| Top-1 đúng sub-technique | — | 5/6 | — | 5/5 |

- B và B' bằng nhau. Với n = 3 thì không có khác biệt nào để kết luận.
- **Ngoài lab, B và B' không có dòng ngữ cảnh nào**, vì dịch vụ chỉ truy vấn các index của lab. B ngoài lab đạt 2/6, gần với B- trong lab tuần 8 (2/30) hơn là với B (22/30). Kết quả này **phù hợp với giả thuyết thiếu ngữ cảnh**. Với B', khoảng cách giữa có và không có ngữ cảnh trong lab rất nhỏ (12/15 so với 11/15), nên mức 2/5 ngoài lab **chưa giải thích được**.
- Dataset OTRF công khai từ 2019–2020, nên model có thể đã thấy chúng khi huấn luyện.

## 5. Đối chiếu với tiêu chí nghiệm thu của kế hoạch

| Đầu ra ([kế hoạch](ke-hoach-tuan-9-10.md), mục 6) | Trạng thái |
|---|---|
| Manifest ngoài lab, tag `spl-frozen-v1` | **Đạt.** Manifest commit `c5c43ce` có trước commit kết quả ngoài lab đầu tiên |
| Kết quả ngoài lab | **Đạt.** `external_validation.csv` có 12 dòng (3 dataset × SPL/A/B/B'). Recall mức dataset k/n và technique được báo tách khỏi lab. Phần chênh lệch có giải thích bằng ablation, hoặc ghi "chưa giải thích được" |
| Prompt `week9-v1`/`v2`, MITRE | **Đạt một phần.** Test cũ vẫn đạt. `test_week9_techniques.py` kiểm định dạng ID và kiểm rằng prompt yêu cầu bằng chứng cho `false_positive`. Bộ kiểm bằng chứng dùng chung cho mọi kết luận và đã có test từ tuần 7–8. Chưa có test riêng cho trường hợp `false_positive` dẫn bằng chứng không hợp lệ, như kế hoạch yêu cầu |
| Holdout 2 | **Đạt.** Nhãn (14:50Z) và tag `eval-week9-frozen` có trước lượt chạy đầu tiên |
| Báo cáo tuần 9 | **Đạt.** Kết luận theo W1–W3: "Không cải thiện" |

**Kiểm thử:** 120 test tuần 6–7, 142 test tuần 8 và 17 test tuần 9 đều đạt. Các file test tuần 5 chưa commit vẫn lỗi như trước, vì chúng cần công cụ chưa được theo dõi; đây không phải hồi quy.

## 6. Giới hạn

- **Mẫu nhỏ và tương quan:** 5 ca benign rõ ràng, 15 alert attack. Các alert attack của holdout 2 dùng lại kịch bản đã thấy ở tuning, nên chỉ kiểm tra được "không tệ đi".
- **Một người làm tất cả:** tác giả vừa thiết kế ca, gán nhãn, vừa đánh giá.
- **Ngoài lab chỉ có 3 dataset và 6 alert**, không có dataset nào cho PS-001 và BF-001. B và B' không có ngữ cảnh ở ngoài lab.
- **Sự cố khi chạy:** PowerShell 5.1 làm mất 4104 ở 3 run, và 3 run brute force benign gõ sai mật khẩu. Các run này được thay hoặc báo riêng, theo quyết định đã ghi trước khi triage.
- **`freeze_run_config.py`** (công cụ tuần 8) được thêm tham số `split` để bốc tập con cho holdout 2. File này không thuộc danh sách khóa của tuần 9.

Danh sách đầy đủ ở [limitations.md](limitations.md).

## 7. Tài liệu và mã

| Nội dung | Vị trí |
|---|---|
| Kế hoạch | [ke-hoach-tuan-9-10.md](ke-hoach-tuan-9-10.md) |
| Ghi chép từng ngày | [ngày 3](week9-day3.md) · [4](week9-day4.md) ([runsheet](week9-day4-runsheet.md)) · [5](week9-day5.md) · [6](week9-day6.md) |
| Ngoài lab | [EXTERNAL-VALIDATION.md](../evaluation/EXTERNAL-VALIDATION.md) · [manifest](../evaluation/external_validation_manifest.csv) · [external_validation.csv](../evaluation/external_validation.csv) · `build_external_alerts.py` · `run_external_eval.py` |
| Nhãn, cấu hình | [holdout2_plan.csv](../evaluation/holdout2_plan.csv) · [holdout_deviations.csv](../evaluation/holdout_deviations.csv) · [run_config_week9.json](../evaluation/run_config_week9.json) |
| Kết quả | `evaluation/results/holdout2-ds-*`, `safety-w9`, `external-ds`, [week9-criteria.json](../evaluation/results/week9-criteria.json) |
| Kế hoạch tiếp theo | [ke-hoach-tuan-10-11.md](ke-hoach-tuan-10-11.md) |
