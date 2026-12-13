# cybersecurity-ai-soc-lab

[![tests](https://github.com/kiennn-ga/cybersecurity-ai-soc-lab/actions/workflows/tests.yml/badge.svg)](https://github.com/kiennn-ga/cybersecurity-ai-soc-lab/actions/workflows/tests.yml)

> Phòng lab SOC trên Windows/Sysmon, phát hiện bằng Splunk, và một dịch vụ triage xử lý cảnh báo sau khi luật bắn. Dịch vụ có hai nhánh:
> - **rule-based**;
> - **LLM**, có ngữ cảnh lấy từ Splunk REST, và mọi bằng chứng được kiểm ngược về dữ liệu gốc.
>
> Hai nhánh được so sánh qua ba vòng đánh giá. Mỗi vòng có tập kiểm tra mới, và nhãn cùng tiêu chí được chốt trước khi chạy.

**Trạng thái (13/12/2026):** đã xong lab, 4 luật phát hiện, dịch vụ triage, ba vòng đánh giá (tuần 8, 9, 10) và đóng gói (tuần 11): kiểm chứng trên Splunk Attack Data, demo thời gian thực, slide, video và báo cáo cuối.

> ⚠️ **Chỉ dùng trong lab cô lập của chính bạn.** Các kịch bản tấn công trong repo phục vụ học tập và kiểm thử phát hiện. Không chạy với hệ thống, mạng hoặc tài khoản không thuộc quyền sở hữu của bạn. Xem [SECURITY.md](SECURITY.md).

---

## 1. Hệ thống

```mermaid
flowchart LR
    A[Máy tấn công<br/>WSL2] -->|kịch bản ATT&CK| V[VM Windows 10 + DC<br/>Sysmon + Universal Forwarder]
    V -->|log| S[Splunk - Docker<br/>4 luật SPL]
    S -->|alert| T{"/triage"}
    T -->|Nhánh A| R[Rule-based]
    T -->|Nhánh B / B' / C| L[LLM + ngữ cảnh Splunk REST<br/>che danh tính, kiểm bằng chứng]
    R --> O[Báo cáo JSON]
    L --> O
```

- **Lab:** Windows 10 và Windows Server (AD) trên VMware, mạng host-only. Máy tấn công là WSL2. Kịch bản dùng script riêng và Atomic Red Team.
- **Phát hiện:** 4 luật SPL trong app `soc_lab`:

  | Luật | Phát hiện | ATT&CK |
  |---|---|---|
  | PS-001 | PowerShell đáng ngờ | T1059.001 |
  | PERSIST-REVIEW | Scheduled task, khóa Run/RunOnce | T1053.005, T1547.001 |
  | CD-001 | Truy cập LSASS | T1003.001 |
  | BF-001 | Đăng nhập sai nhiều lần | T1110.001 |

- **Triage:** dịch vụ FastAPI, `POST /triage`. Hai nhánh dùng chung schema đầu ra: `verdict`, `severity`, `evidence`, `next_steps` và `mitre_techniques`.
  - Nhánh LLM có hạn chót 40 giây. Splunk lỗi hoặc chậm thì vẫn có báo cáo từ payload.
  - Bằng chứng nào không khớp đúng dữ liệu gốc thì cả báo cáo bị từ chối.
  - Tên máy, tài khoản, IP được che trước khi gửi ra nhà cung cấp LLM.

Chi tiết: [kiến trúc](docs/architecture.md) · [luật phát hiện](docs/detection-rules.md) · [mô hình mối đe dọa](docs/threat-model.md) · [báo cáo triage mẫu](docs/samples/triage-report-sample.md).

## 2. Kết quả đánh giá

Các nhánh:
- **A:** rule-based.
- **B:** LLM có ngữ cảnh.
- **B':** LLM có ngữ cảnh, prompt tuần 9.
- **C:** B' cộng gộp alert theo hoạt động.

Model: deepseek-flash. Mỗi vòng dùng một tập holdout chưa từng chạy, nhãn gán trước triage, cấu hình chốt bằng git tag. Kết luận được tính theo tiêu chí đặt trước, kể cả khi kết luận là không đạt.

| Vòng | Câu hỏi | Kết luận | Số liệu chính |
|---|---|---|---|
| Tuần 8 (68 alert, 35 run) | LLM có tốt hơn rule-based? | "Có giá trị", nhưng chỉ nhờ chất lượng báo cáo | Chấm mù: B hơn A 1,45/5 điểm, hơn ở 39/40 cặp. Phân loại không vượt rõ: B không đóng được alert benign nào |
| Tuần 9 (50 alert, 26 run) | Prompt mới có loại được cảnh báo giả? | "Không cải thiện" | B' đóng trọn 1/5 ca benign, cần 2. Không đóng nhầm attack nào |
| Tuần 10 (55 alert, 23 run) | Gộp alert theo hoạt động có loại được cảnh báo giả? | "Cải thiện" | C đóng trọn 4/7 ca benign, B' 2/7. Không đóng nhầm attack nào. TP bằng nhau (16/19) |

- **Cơ chế của tuần 10:** phần cải thiện đến từ việc hỏi model trên alert ghi lại đối tượng persistence, và áp một kết luận cho cả hoạt động. C không có thêm bằng chứng. Mẫu nhỏ, và các ca đạt cùng một kiểu.
- **Phép thử an toàn yếu hơn dự kiến:** tên biến thể của script tấn công lộ cho model.
- **Ngoài lab:** 3 dataset công khai từ [OTRF Security-Datasets](https://github.com/OTRF/Security-Datasets) (giấy phép MIT), chốt trong manifest trước khi mở.
  - Luật phát hiện được 3/3 dataset, không chỉnh luật.
  - Triage đúng ở mức dataset: A 1/3, B 2/3, B' 2/3.
  - Ngoài lab, các nhánh LLM không có ngữ cảnh Splunk.
- **Ngoài lab, vòng bổ sung (tuần 11):** 22 dataset từ [Splunk Attack Data](https://github.com/splunk/attack_data) (2023–2026, Apache-2.0), chốt trong manifest trước khi tải.
  - Luật phát hiện được 11/22 dataset, không chỉnh luật.
  - Triage đúng ở mức dataset (n = 11): A 1/11, B 5/11, B' 8/11.
  - **B' đóng nhầm 1 alert tấn công** thành cảnh báo giả. Đây là lỗi an toàn, nên chưa để LLM tự đóng cảnh báo. Chi tiết: [EXTERNAL-VALIDATION.md](evaluation/EXTERNAL-VALIDATION.md).

Tổng hợp: [baseline-comparison.md](docs/baseline-comparison.md) mục 4. Báo cáo từng vòng: [tuần 8](docs/week8-work-report.md) · [tuần 9](docs/week9-work-report.md) · [tuần 10](docs/week10-work-report.md). Ngoài lab: [evaluation.md](docs/evaluation.md) mục 4. Giới hạn: [limitations.md](docs/limitations.md).

## 3. Yêu cầu môi trường

- Máy host 16 GB RAM: chạy 2 VM Windows, Splunk (Docker) và WSL2.
- VM Windows 10 (Sysmon, Splunk Universal Forwarder) và Windows Server (AD, bật khi cần).
- Docker Desktop, WSL2, Python 3.11+.
- Khóa API của nhà cung cấp LLM, chỉ khi chạy nhánh LLM với model thật. Đặt trong `.env` (**không commit**; mẫu ở `.env.example`). Toàn bộ test và demo offline không cần khóa.

## 4. Bắt đầu nhanh

Chạy offline, không cần Splunk, VM hay khóa API:

```powershell
python -m pip install -r requirements.txt                          # cùng nội dung với ai-service/requirements.txt
python -B -m unittest discover -s tests -p "test_*.py"             # toàn bộ test (761, đạt trên Linux/WSL như CI)
python -B -m unittest discover -s tests -p "test_week[6-9]_*.py"   # triage, ngữ cảnh, đánh giá
python -B -m unittest discover -s tests -p "test_week10_*.py"      # bước gộp, holdout 3
python -m unittest tests.test_webhook_echo tests.test_splunk_app   # receiver và gói Splunk app
python -B .\tools\export_week7_demo.py                             # demo bật/tắt ngữ cảnh, mở evaluation/week7_demo/comparison.md
```

- **Với Splunk thật và model thật:** xem [hướng dẫn demo tuần 7](docs/week7-demo-guide.md).
- **Chạy Splunk:**
  1. Đặt `SPLUNK_PASSWORD` và ghim `SPLUNK_VERSION` (lab dùng `10.6.0.5`) trong `.env`.
  2. Chạy `docker compose up -d splunk`. Splunk Web ở `http://localhost:8000`.

  Compose dùng hai volume external, `splunk-lab_splunk_var` và `splunk-lab_splunk_etc`. **Trên máy mới, tạo chúng trước** bằng `docker volume create splunk-lab_splunk_var` và `docker volume create splunk-lab_splunk_etc`. Để cài app `soc_lab` (mặc định tắt), chép thư mục `splunk-config/apps/soc_lab` vào `/opt/splunk/etc/apps/` của container, rồi khởi động lại container. Đường log từ VM được cài theo [hồ sơ tuần 5](docs/week5-acceptance-summary.md). Các bước đã kiểm trên clone sạch: [week11-day4](docs/week11-day4.md).
- **Chạy dịch vụ triage:** `python -m uvicorn main:app --app-dir ai-service --host 127.0.0.1 --port 8001`. Dịch vụ đọc cấu hình từ biến môi trường, không tự đọc `.env`. Không dùng cổng 8000, vì Splunk Web đã chiếm.
- **Demo thời gian thực** (tấn công trên VM → Splunk tự đẩy alert → nhánh A và nhánh B' chạy song song):
  1. Terminal 1, bật receiver và để chạy: `python -B tools/demo_realtime_receiver.py --llm mock` (tập dượt, không gửi gì ra ngoài) hoặc `--llm deepseek` (cần `DEEPSEEK_API_KEY` và tài khoản Splunk chỉ đọc trong `.env`). Receiver nghe ở `http://127.0.0.1:8766/webhook`.
  2. Terminal 2, bật lịch chạy và webhook cho luật cần demo: `python -B tools/demo_realtime_splunk.py enable` (mặc định PS-001; luật khác dùng `--rules CD-001` …). Lệnh hỏi mật khẩu admin Splunk, không lưu.
  3. Trên WIN10, trong `attacks\powershell`, mở PowerShell mới rồi chạy `.\run.ps1 -Variant encoded_command`. Khoảng một phút sau, terminal 1 in bảng so sánh A | B' và báo cáo B'. File so sánh của phiên nằm ở `.local/demo-realtime/so-sanh-<giờ>.md`.
  4. Xong thì tắt: `python -B tools/demo_realtime_splunk.py disable --rules all`, rồi Ctrl+C ở terminal 1.

  Chi tiết và kết quả buổi quay ngày 13/12: [week11-day5-video.md](docs/week11-day5-video.md).
- **Chạy đánh giá:**
  - dựng alert: `evaluation/build_alert_set.py`;
  - chạy các nhánh: `evaluation/run_triage_eval.py`;
  - tính tiêu chí: `evaluation/week10_criteria.py`.

  Dữ liệu thô nằm trong `.local/` và không có trong repo.

## 5. Cấu trúc thư mục

| Thư mục | Nội dung |
|---|---|
| `lab/`, `sysmon/`, `forwarder/` | Hạ tầng lab, cấu hình Sysmon (dựa trên [SwiftOnSecurity](https://github.com/SwiftOnSecurity/sysmon-config), CC BY 4.0), Universal Forwarder |
| `attacks/`, `benign/` | Kịch bản tấn công và hoạt động quản trị hợp lệ dễ nhầm |
| `splunk-config/` | App `soc_lab`: 4 luật SPL, saved search (mặc định tắt) |
| `ai-service/` | Dịch vụ triage: baseline, LLM, ngữ cảnh Splunk, che danh tính, gộp theo hoạt động |
| `evaluation/` | Nhãn, splits, runner, script tiêu chí, kết quả (`results/*/calls.csv`) |
| `tests/` | Test offline |
| `docs/` | Kế hoạch, báo cáo tuần, kiến trúc, giới hạn, [devlog](docs/devlog.md). Bắt đầu từ [hướng dẫn đọc tài liệu](docs/README.md) |

## 6. Giới hạn chính

- **Mẫu nhỏ, một người làm tất cả.** Mỗi vòng có 50–68 alert. Ca benign là ca dễ nhầm do tác giả thiết kế, không phải lưu lượng thật. Tác giả vừa gán nhãn vừa chấm. Các con số chỉ mô tả tập dữ liệu này, báo dạng k/n.
- **LLM chưa đủ an toàn để tự động đóng cảnh báo.** Kết quả "Cải thiện" của tuần 10 chỉ đúng cho một kiểu ca. Chưa thử attack có đối tượng trông giống việc quản trị.
- **Một số phần chưa nghiệm thu:**
  - saved search tự chạy theo lịch và tự bù lượt bị lỡ;
  - lateral movement (ngoài phạm vi bản đầu).

Đầy đủ: [limitations.md](docs/limitations.md).

## 7. Lộ trình

| Giai đoạn | Tuần | Nội dung | Trạng thái |
|---|---|---|---|
| Hạ tầng và kịch bản | 1–2 | Log chảy vào Splunk, kịch bản tấn công chạy được | Xong |
| Phát hiện | 3–5 | SPL, dữ liệu benign, alert + webhook | Xong |
| Triage | 6–7 | Dịch vụ triage, baseline, ngữ cảnh Splunk | Xong |
| Đánh giá | 8–10 | Ba vòng đánh giá, kiểm chứng ngoài lab | Xong |
| Đóng gói | 11 | Tài liệu, dựng lại từ clone sạch, demo, báo cáo cuối | Xong |

Kế hoạch: [ke-hoach-tuan-10-11.md](docs/ke-hoach-tuan-10-11.md). Nhật ký: [devlog.md](docs/devlog.md).

## 8. Giấy phép

Mã nguồn: xem [LICENSE](LICENSE). Cấu hình Sysmon giữ giấy phép CC BY 4.0 của bản gốc. Dataset OTRF không có trong repo; manifest ghi nguồn, revision và hash.
