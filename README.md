# cybersecurity-ai-soc-lab

[![tests](https://github.com/kiennn-ga/cybersecurity-ai-soc-lab/actions/workflows/tests.yml/badge.svg)](https://github.com/kiennn-ga/cybersecurity-ai-soc-lab/actions/workflows/tests.yml)

> Windows/Sysmon SOC lab với phát hiện bằng Splunk và tiếp nhận webhook. Tầng triage sau cảnh báo có nhánh rule-based và nhánh LLM, với ngữ cảnh lấy từ Splunk REST và bằng chứng được kiểm tra ngược về dữ liệu gốc. Đánh giá so sánh hai nhánh là giai đoạn tiếp theo.

**Trạng thái:** Demo cốt lõi gồm PS-001, PERSIST-REVIEW, CD-001 và BF-001. Bốn ca E2E dùng saved search thử đã tạo tổng cộng 5 dòng kết quả và 5 POST được chấp nhận; APP-01 đã xác nhận danh tính scheduler của cả bốn core. Các core mặc định giữ tắt lịch/action. Xem [nghiệm thu tuần 5](docs/week5-acceptance-summary.md), [checklist tuần 4](docs/week4-checklist.md) và [SPL v2](splunk-config/V2-VALIDATION.md). Chưa có đánh giá độc lập AI/baseline. Lateral movement không thuộc phạm vi demo bản đầu.

Ca PS-001 trả 2 dòng kết quả, còn PERSIST-REVIEW, CD-001 và BF-001 mỗi ca trả 1 dòng; tổng là **2 + 1 + 1 + 1 = 5**, không phải 5 ca thử.

**Triage (tuần 6–7):** dịch vụ FastAPI nhận cảnh báo và trả báo cáo JSON qua hai nhánh dùng chung schema: rule-based baseline và LLM (mock, DeepSeek hoặc Gemini).

- **Ngữ cảnh:** nhánh LLM có thể lấy các sự kiện liên quan qua Splunk REST, bằng tài khoản chỉ đọc và TLS ghim chứng chỉ. Truy vấn nối theo tiến trình, và đầu vào được kiểm tra trước khi dựng SPL.
- **Kiểm tra bằng chứng:** mọi bằng chứng mà LLM đưa ra phải khớp đúng payload hoặc một dòng ngữ cảnh `ctx-n`.
- **Chịu lỗi:** Splunk lỗi, chậm hoặc không có dữ liệu thì vẫn có báo cáo từ payload, trong hạn chót 40 giây.

Demo bật/tắt ngữ cảnh đã chạy trên một cảnh báo lab thật, đối chiếu độc lập khớp 2/2 dòng. Có 120 test tuần 6–7. Xem [báo cáo tuần 7](docs/week7-work-report.md), [hướng dẫn demo](docs/week7-demo-guide.md) và [mô hình mối đe dọa](docs/threat-model.md). Lượt thử model thật mới chạy trên dữ liệu tổng hợp, chưa phải đánh giá chất lượng.

> ⚠️ **Chỉ dùng trong lab cô lập của chính bạn.** Các kịch bản tấn công trong repo phục vụ học tập và kiểm thử phát hiện. Không chạy với hệ thống, mạng hoặc tài khoản không thuộc quyền sở hữu của bạn. Xem [SECURITY.md](SECURITY.md).

---

## 1. Giới thiệu

Dự án xây dựng một pipeline SOC mô phỏng: từ mô phỏng tấn công, thu thập log endpoint (Sysmon, Windows Event), phát hiện và cảnh báo bằng Splunk, đến tự động phân tích cảnh báo bằng mô hình ngôn ngữ lớn (LLM).

Mục tiêu đánh giá ở giai đoạn tiếp theo:

- Đo tỷ lệ phát hiện và cảnh báo giả khi có đủ nhãn, mẫu đối chứng và đơn vị đếm rõ ràng. Kết quả lab hiện tại là bằng chứng theo từng ca.
- So sánh tầng triage **có AI** với **rule-based baseline** trên cùng dữ liệu holdout, theo [protocol ngắn](docs/baseline-comparison.md). Chưa kết luận AI cải thiện chất lượng.

### Thuật ngữ và mã nội bộ

Các mã `*-01`/`*-001` dưới đây là mã của dự án, không phải mã kỹ thuật MITRE ATT&CK.

| Thuật ngữ/mã | Ý nghĩa trong dự án |
|---|---|
| SOC / SPL / LLM | Trung tâm vận hành an ninh / ngôn ngữ truy vấn Splunk / mô hình ngôn ngữ lớn. |
| E2E / POST | Kiểm chứng xuyên suốt đường log → scheduler → receiver / request HTTP mang payload webhook. |
| PS-001 | Rule PowerShell đáng ngờ. |
| PERSIST-REVIEW | Rule ghi nhận hoạt động persistence để review, chưa tự kết luận ý đồ. |
| CD-001 | Rule tín hiệu truy cập LSASS/credential dumping cần ngữ cảnh. |
| BF-001 | Rule nhiều lần đăng nhập sai mật khẩu theo bucket 5 phút. |
| APP-01 | Hạng mục kiểm cấu hình, quyền và danh tính thực thi của core search trong app `soc_lab`. |
| SCH-01/02/03 | Nhóm kiểm ngưỡng, ranh giới bucket và hành vi scheduler khi log đến muộn hoặc bỏ lỡ lượt chạy. |
| B1 / B2 / B2-01 | Ca đăng nhập thất bại đơn lẻ / ca lockout lịch sử / việc đối chiếu ledger 23 invocation với 20 failure events và counter 20. |
| BEN-01 / ERR-01 / THR-01 | Đối chứng benign / kiểm nhánh lỗi receiver / kiểm throttle trong phạm vi đã khai báo. |
| EVAL-01 | Việc chốt nhãn và chia dữ liệu phát triển với holdout trước đánh giá chính thức. |
| LATERAL-01 / SERVICE-001 | Việc xác minh runner lateral và cleanup / rule service execution tương ứng, ngoài bản đầu. |
| FREEZE-01 | Review cấu hình hiệu lực, rollback và phạm vi bản đóng gói trước khi chốt phiên bản. |
| DR / FPR | Tỷ lệ phát hiện / tỷ lệ dương tính giả; cần nhãn và mẫu số phù hợp. |
| OTRF / SID | Open Threat Research, nguồn dữ liệu pilot / Splunk search job ID khi nói về job. Windows security identifier cũng viết SID; tài liệu payload sẽ nêu ngữ cảnh. |

## 2. Kiến trúc (dự kiến)

```mermaid
flowchart LR
    A[Máy tấn công<br/>WSL2 / Docker] -->|kịch bản MITRE ATT&CK| V[VM Windows 10 / Server<br/>Sysmon + Universal Forwarder]
    V -->|log| S[Splunk - Docker<br/>luật SPL + alert]
    S -->|webhook| T{Triage}
    T -->|Nhánh A| R[Rule-based<br/>baseline_triage.py]
    T -->|Nhánh B| L[AI: FastAPI + LLM<br/>+ ngữ cảnh từ Splunk REST]
    R --> O[Báo cáo sự cố]
    L --> O
    O --> E[Đánh giá<br/>so sánh A / B]
```

> Sơ đồ sẽ được cập nhật khi hệ thống hoàn thiện (xem `docs/architecture.md`).

## 3. Kịch bản tấn công

| Mức | Kịch bản | MITRE ATT&CK | Trạng thái |
|---|---|---|---|
| Cốt lõi | PowerShell đáng ngờ | T1059.001 | Download/encoded/obfuscated và đối chứng đã replay lab |
| Cốt lõi | Persistence | T1053.005 / T1547.001 | Có telemetry/replay; task marker vẫn cần ngữ cảnh |
| Cốt lõi | Credential dumping | T1003 | V2 self-test, benign và nguồn lịch sử đã replay; giới hạn ở evaluation |
| Cốt lõi | Brute force | T1110.001 | B1/B2, lockout và ứng viên có ngưỡng đã replay lab |
| Mở rộng | Quét dịch vụ | T1046 | Có attack/benign replay; chỉ bao phủ TCP bị chặn |
| Ngoài bản đầu | Lateral movement / SERVICE-001 | T1021.002 / T1569.002 | Có bằng chứng manual lịch sử; runner và cleanup chưa nghiệm thu, không đưa vào demo/claim bản đầu |

## 4. Kết quả đánh giá

Kết quả self-test/replay lab tuần 4 đã ghi trong [evaluation](docs/evaluation.md). Đây chưa là đánh giá độc lập/AI hoặc chỉ số tổng quát. Các số liệu dự kiến từ tuần 8 gồm detection rate, cảnh báo giả, độ chính xác phân loại và MITRE, điểm báo cáo chấm mù, độ trễ, chi phí, độ ổn định và kết quả trên payload prompt injection; phần chưa đo vẫn Chưa kiểm thử.

Phương pháp so sánh có AI / không AI: [protocol nhãn và tuning/holdout](docs/baseline-comparison.md).

OTRF T1003.001 đã được dùng làm pilot trên dữ liệu công khai; đây là dữ liệu đã xem, không phải holdout độc lập và chưa đủ để báo cáo DR/FPR.

## 5. Yêu cầu môi trường

- Máy chủ 16 GB RAM (đã tính toán ngân sách tài nguyên cho 2 VM Windows, Splunk, WSL2).
- VM Windows 10 (Sysmon, Splunk Universal Forwarder), Windows Server (bật khi cần).
- Docker Desktop (Splunk, dịch vụ AI), WSL2 (máy tấn công).
- Python 3.11+ cho công cụ và phần dịch vụ Python trong `ai-service/`.
- Khóa API của nhà cung cấp LLM khi triển khai nhánh AI (đặt trong `.env`, **không commit**). Kiểm thử receiver/app offline không cần khóa LLM.

## 6. Bắt đầu nhanh

Kiểm thử receiver và gói Splunk từ thư mục gốc repo:

```powershell
python -m unittest tests.test_webhook_echo tests.test_splunk_app
```

Lệnh này kiểm hợp đồng payload và cấu hình app offline; không khởi động VM, tạo event hoặc bật alert.

Triage và bổ sung ngữ cảnh, chạy offline (không cần Splunk hay khóa API):

```powershell
python -m pip install -r ai-service/requirements.txt
python -B -m unittest discover -s tests -p "test_week7_*.py"
python -B .\tools\export_week7_demo.py      # mở evaluation/week7_demo/comparison.md
```

Lượt với Splunk thật và với model thật: xem [hướng dẫn demo tuần 7](docs/week7-demo-guide.md).

Để trình bày demo từ bằng chứng sẵn có và rà trước khi chia sẻ, xem [hướng dẫn demo gọn](docs/week5-demo-guide.md).

`make up`, `make attack` và `make eval` **chưa được triển khai/chưa hỗ trợ**; không dùng chúng như lệnh chạy dự án hiện tại. Quy trình review và kiểm tra lịch sử secret trước khi public nằm trong [ghi chú cho maintainer](docs/review-notes.md).

Để khởi động lại **lab đã có**, đặt `SPLUNK_PASSWORD` và ghim `SPLUNK_VERSION` trong `.env` riêng. Compose hiện dùng hai volume có sẵn:

```powershell
docker volume inspect splunk-lab_splunk_var splunk-lab_splunk_etc
docker compose up -d splunk
```

Splunk Web ở `http://localhost:8000`. Nếu thiếu volume, dừng tại bước kiểm tra: hướng dẫn cài mới hoàn toàn chưa được nghiệm thu. Compose gốc gắn cấu hình legacy `soc_lab_app`; riêng app `soc_lab` 0.1.2 và đường log VM cần được cài/cấu hình theo [hồ sơ tuần 5](docs/week5-acceptance-summary.md). Hai lệnh trên không tự tái tạo toàn bộ demo E2E. Không cần chạy lại các attack để xem kết quả đã lưu.

## 7. Cấu trúc thư mục

Cấu trúc đầy đủ (tạo dần theo từng tuần):

```
lab/  sysmon/  forwarder/  attacks/  benign/  splunk-config/
ai-service/  tests/  evaluation/  docs/  reports/
```

## 8. Lộ trình

| Giai đoạn | Tuần | Nội dung |
|---|---|---|
| Hạ tầng và kịch bản | 1-2 | Log chảy vào Splunk, kịch bản tấn công chạy được |
| Phát hiện | 3-5 | SPL, dữ liệu bình thường, alert + webhook |
| AI và đối chứng | 6-8 | Dịch vụ AI, baseline rule-based, đánh giá |
| Hoàn thiện | 9-10 | Phân tích so sánh, tài liệu, demo |

Nhật ký thực hiện: [docs/devlog.md](docs/devlog.md).

## 9. Giới hạn đã biết

- Lab nhỏ và các ca kiểm chứng có phạm vi hẹp; chưa có detection rate/FPR tổng quát hoặc số liệu chứng minh AI tốt hơn baseline. Một run benign không đại diện cho lưu lượng doanh nghiệp.
- **Triage:** mẫu truy vấn ngữ cảnh mới có cho PS-001 (hoàn chỉnh) và CD-001 (bản nháp). Chưa gửi log lab cho model bên ngoài, vì còn thiếu bước che danh tính. Hiệu quả chống chèn chỉ thị trên model thật chưa được đo. Xem [rủi ro còn lại](docs/threat-model.md#4-rủi-ro-còn-lại).
- **SCH:** chưa nghiệm thu đầy đủ visibility của log đến muộn và recovery bucket bị bỏ lỡ. BF dùng cửa sổ `[T-7m@m, T-2m@m)`; grace 2 phút là cấu hình, chưa phải bảo đảm độ trễ ingest. Không tuyên bố có tự bù bucket.
- **LATERAL-01:** loại `SERVICE-001` khỏi phạm vi bản đầu. Bằng chứng manual cũ không thay thế kiểm đúng runner và cleanup.
- **B2-01:** còn chênh lệch lịch sử 23 invocation / 20 failure events / counter 20 chưa giải thích đầy đủ. Giữ số liệu gốc, không suy quan hệ 1:1 hoặc chạy lại lockout để làm khớp.
- **EVAL:** dữ liệu lab đã replay và OTRF pilot đã xem thuộc nhóm phát triển/đã tiếp xúc; chưa chọn và khóa formal holdout. Payload fixture đã làm sạch là mẫu cấu trúc, không phải bản sao nguyên trạng payload VM.
- Hướng dẫn fresh clone → demo hoàn chỉnh và bước review cấu hình/rollback cuối chưa nghiệm thu. Các file evidence thô, index fixture và reservation vẫn giữ cục bộ; không dùng chúng làm claim đã hoàn tất SCH.

Chỉ đưa vào CV/báo cáo các kết quả đã có bằng chứng và kèm phạm vi kiểm chứng. Chi tiết: [giới hạn](docs/limitations.md), [nghiệm thu tuần 5](docs/week5-acceptance-summary.md).

## 10. Giấy phép

Xem [LICENSE](LICENSE).
