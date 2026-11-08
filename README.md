# cybersecurity-ai-soc-lab

> AI-assisted SOC lab: Windows/Sysmon detection with Splunk and LLM-based alert triage, benchmarked against a rule-based baseline.

**Trạng thái:** Tuần 4: đã chốt cục bộ bộ SPL v2 theo role ưu tiên/review, có self-test/replay lab và checksum phiên bản. Xem [checklist tuần 4](docs/week4-checklist.md), [evaluation](docs/evaluation.md) và [SPL v2](splunk-config/V2-VALIDATION.md). Pilot OTRF đã nạp 6026 events vào index riêng và chạy QC/pipeline credential, không sửa detection theo pilot. Runner lateral mới chỉ kiểm tra offline. Chưa triển khai đầy đủ alert hoặc đánh giá độc lập; xem checklist cho phần bàn giao/commit còn lại và [pilot](evaluation/PILOT-OTRF.md).

> ⚠️ **Chỉ dùng trong lab cô lập của chính bạn.** Các kịch bản tấn công trong repo phục vụ học tập và kiểm thử phát hiện. Không chạy với hệ thống, mạng hoặc tài khoản không thuộc quyền sở hữu của bạn. Xem [SECURITY.md](SECURITY.md).

---

## 1. Giới thiệu

Dự án xây dựng một pipeline SOC mô phỏng: từ mô phỏng tấn công, thu thập log endpoint (Sysmon, Windows Event), phát hiện và cảnh báo bằng Splunk, đến tự động phân tích cảnh báo bằng mô hình ngôn ngữ lớn (LLM).

Điểm chính của đề tài là **đo lường**, không chỉ xây dựng:

- Luật phát hiện (SPL) được kiểm chứng bằng tỷ lệ phát hiện và cảnh báo giả.
- Tầng xử lý sau cảnh báo (phân loại mức độ, ánh xạ MITRE ATT&CK, báo cáo sự cố) được so sánh giữa **nhánh có AI** và **nhánh rule-based không AI**, để kết luận AI có thực sự giúp ích hay không.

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
| Mở rộng | Lateral movement | T1021.002 / T1569.002 | smbexec/service telemetry đã xác nhận trong lab |

## 4. Kết quả đánh giá

Kết quả self-test/replay lab tuần 4 đã ghi trong [evaluation](docs/evaluation.md). Đây chưa là đánh giá độc lập/AI hoặc chỉ số tổng quát. Các số liệu dự kiến từ tuần 8 gồm detection rate, cảnh báo giả, độ chính xác phân loại và MITRE, điểm báo cáo chấm mù, độ trễ, chi phí, độ ổn định và kết quả trên payload prompt injection; phần chưa đo vẫn Chưa kiểm thử.

Chi tiết phương pháp so sánh có AI / không AI: `docs/baseline-comparison.md` (sẽ bổ sung).

Project có kiểm chứng ngoài lab trên dữ liệu công khai

## 5. Yêu cầu môi trường

- Máy chủ 16 GB RAM (đã tính toán ngân sách tài nguyên cho 2 VM Windows, Splunk, WSL2).
- VM Windows 10 (Sysmon, Splunk Universal Forwarder), Windows Server (bật khi cần).
- Docker Desktop (Splunk, dịch vụ AI), WSL2 (máy tấn công).
- Python 3.11+ cho dịch vụ `ai-analyze`.
- Khóa API của nhà cung cấp LLM (đặt trong `.env`, **không commit**).

## 6. Bắt đầu nhanh

_Sẽ hoàn thiện ở tuần 10. Dự kiến:_

```bash
cp .env.example .env     # điền API key
make up                  # dựng Splunk + dịch vụ AI
make attack              # chạy kịch bản tấn công trong lab
make eval                # chạy đánh giá và sinh biểu đồ
```

## 7. Cấu trúc thư mục

Cấu trúc đầy đủ (tạo dần theo từng tuần):

```
lab/  sysmon/  forwarder/  attacks/  benign/  splunk-config/
ai-analyze/  tests/  evaluation/  docs/  reports/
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

- Quy mô lab nhỏ (2 VM), số mẫu đánh giá hạn chế; kết quả phản ánh các kịch bản tự xây dựng, không đại diện cho môi trường doanh nghiệp.
- Sẽ bổ sung chi tiết ở `docs/limitations.md`.

## 10. Giấy phép

Xem [LICENSE](LICENSE).
