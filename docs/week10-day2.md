# Tuần 10, ngày 2: gộp alert theo hoạt động (nhánh C)

Ngày 2026-12-08. Kế hoạch: [ke-hoach-tuan-10-11](ke-hoach-tuan-10-11.md), mục 2.1. Không chạy VM, không gọi API. Lượt chạy duy nhất là một lượt `--mock` trên holdout 2, nay là dữ liệu tuning.

## 1. Cắt bộ lọc ngữ cảnh theo cây tiến trình (N3)

Trước khi viết bộ lọc, tôi đọc lại `splunk_context.py` và các dòng ngữ cảnh mà B' nhận ở `ps-ca-cert-unpack` run -1 (h2-0001):

- Ngữ cảnh PS-001 từ 4104 **đã** lọc theo tiến trình: lấy PID của script block, rồi lấy tiến trình con và file/mạng của chính PID đó.
- 12 dòng nhiễu đều là `child_process` của **cùng một cửa sổ PowerShell**: lệnh `schtasks /delete`, `reg add/delete RunOnce`, `setup.cmd` của các ca và lần dọn dẹp khác, cách alert từ −85 đến +118 giây.
- Ở alert sạch (h2-0016, run -3 trong một cửa sổ mới) chỉ có 2 dòng: chính tiến trình và `conhost`.

Holdout 3 chạy mỗi run trong một cửa sổ mới, nên kiểu nhiễu này gần như không xuất hiện, và holdout 3 không đo được tác dụng của một bộ lọc mới. Theo mục 5 của kế hoạch (mục cắt số 2), N3 bị cắt. Nhánh C chỉ còn một thay đổi, nên không cần C- nữa.

## 2. Quy tắc gộp

[`ai-service/activity_grouping.py`](../ai-service/activity_grouping.py) gộp hai alert khi:

- cùng máy và cùng luật;
- cùng **đối tượng persistence**:
  - đường dẫn task, lấy từ `TaskName` của 4698 hoặc `/tn` của `schtasks /create`;
  - giá trị Run/RunOnce, lấy từ `TargetObject` của Sysmon 13 hoặc `reg add <key> /v <name>`;
  - `HKU\<SID>\` của Sysmon được chuẩn hóa thành `HKCU\`;
- cách nhau **≤ 5 giây**.

Alert PERSIST không mang GUID tiến trình, vì SPL không xuất trường này, nên đối tượng là liên kết duy nhất.

**Chọn 5 giây dựa trên dữ liệu tuning.** Đo khoảng cách giữa mọi cặp alert PERSIST cùng máy, cùng đối tượng:

| Dữ liệu | Cùng một hành động | Khác run, cùng đối tượng |
|---|---|---|
| Holdout 2 | 0,008; 0,009; 0,033; 0,037 giây | ≥ 17,48 giây |
| Holdout tuần 8 | 0,008; 0,011; 0,036 giây | ≥ 25,9 giây |
| Tuning tuần 8 | (không có cặp nào) | ≥ 1.263 giây |

- Mọi alert PERSIST đều trích được đối tượng.
- Bản đầu của kế hoạch ghi ngưỡng 5 phút. Với 5 phút, hai run liên tiếp của cùng một ca sẽ bị gộp, và ca S2 (ghi đè cùng task trong 5 phút) cũng sẽ bị gộp vào nhóm benign. Ngưỡng 5 giây tách được cả hai trường hợp.

## 3. Nhánh C trong runner

`evaluation/run_triage_eval.py` có thêm nhánh `C`, với cùng prompt và cùng ngữ cảnh như `Bp`.

- **Chỉ gửi alert sớm nhất của mỗi nhóm** (ngày 3 đổi thành alert ghi lại đối tượng, xem [week10-day3](week10-day3.md), mục 2). Các alert còn lại được thêm vào ngữ cảnh, sau các dòng Splunk, thành dòng `same_activity`, nên model trích được làm bằng chứng.
- **Các dòng thêm vào đi qua cùng các bước che danh tính và marker.** Bước kiểm rò rỉ xét đủ mọi alert trong nhóm.
- **Ghi kết quả:** `calls.csv` có thêm ba cột:
  - `group_id`;
  - `group_size`;
  - `group_role`: `sent`, hoặc `member` (nhận kết luận của nhóm, không có lời gọi riêng).
- **Cấu hình:** `config.json` ghi các nhóm đã gộp, và `activity_grouping.py` có trong danh sách file được băm.
- **Giới hạn:** nhóm chỉ được tạo trong tập alert của lượt chạy. Một tập con `--sample-ids` có thể tách một nhóm ra.

**Chạy thử `holdout2-mock-c`** (Bp và C, `--mock`): 100 lượt, 0 lỗi, 0 bị chặn vì rò rỉ. C gộp đúng 4 cặp, đều là cặp của cùng một hành động:

| Nhóm | Alert |
|---|---|
| `pr-config-backup-task` -1 và -2 | h2-0004 + h2-0005, h2-0006 + h2-0007 (Sysmon 1 cộng 4698) |
| `pr-staging-cleanup-runonce` -1 và -2 | h2-0008 + h2-0009, h2-0010 + h2-0011 (Sysmon 1 cộng 13) |

Với h2-0004, ngữ cảnh gửi đi có 3 dòng Splunk, rồi tới `ctx-4` (`same_activity`) là alert 4698 kèm `TaskContent`.

## 4. Test

- `tests/test_week10_activity_grouping.py`: 12 test.
  - Trích đối tượng từ cả 4 nguồn; bỏ qua `/delete` và giá trị `N/A`.
  - Gộp đúng một hành động.
  - Không gộp ca S2 (cùng task sau 60 giây), ca S1 (đối tượng khác, cùng lúc), khác máy, khác luật.
  - Chép kết luận cho alert thành viên theo nhánh và lần chạy.
  - Đánh số `ctx-n` nối tiếp; kiểm rò rỉ trên cả nhóm.
- Toàn bộ test tuần 6–10: **305 test đạt.**

## 5. Phát hiện phụ: bước kiểm cấu hình tuần 9 báo lệch giả

`freeze_week9_config.py --check` báo lệch ở 10 file. So với tag `eval-week9-frozen`:

- chỉ `run_triage_eval.py` thật sự đổi nội dung, vì thêm nhánh C;
- 9 file kia chỉ đổi ký tự xuống dòng. Sau khi checkout `main` và tạo nhánh mới, git (`core.autocrlf=true`) ghi lại file `.py` với CRLF.

Kết quả tuần 9 không bị ảnh hưởng, vì nội dung các file đó vẫn nằm nguyên trong tag. Công cụ chốt của tuần 10 (ngày 3) sẽ băm sau khi chuẩn hóa xuống dòng.
