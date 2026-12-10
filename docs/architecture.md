# Kiến trúc

Tài liệu mô tả hệ thống như nó đang có trong repo, cập nhật đến hết tuần 10 (08/12/2026). Hệ thống có ba phần:

- **lab sinh log;**
- **Splunk phát hiện;**
- **dịch vụ triage xử lý sau cảnh báo.**

Các phép đánh giá ở tuần 8–10 không đi qua lịch chạy của Splunk. Chúng phát lại các alert đã dựng sẵn qua đúng code của dịch vụ triage (mục 3).

## 1. Toàn cảnh

```mermaid
flowchart LR
    subgraph LAB["Lab (mạng host-only 192.168.53.0/24)"]
        ATK["Máy tấn công<br/>WSL2: NetExec, Python"]
        WIN["WIN10-CLIENT<br/>Sysmon + Universal Forwarder<br/>Atomic Red Team, script benign"]
        DC["DC-SERVER<br/>AD lab.local"]
    end
    subgraph HOST["Máy host"]
        SPL["Splunk (Docker)<br/>index windows_sysmon / _security / _powershell<br/>app soc_lab: PS-001, PERSIST-REVIEW, CD-001, BF-001"]
        SVC["Dịch vụ triage (FastAPI)<br/>POST /triage"]
        REC["Receiver webhook<br/>tools/webhook_echo.py"]
    end
    LLM["Nhà cung cấp LLM<br/>DeepSeek / Gemini / mock"]

    ATK -->|RDP, SMB| WIN
    WIN -->|log, cổng 9997| SPL
    DC -->|log| SPL
    SPL -->|webhook: một dòng kết quả SPL| REC
    SPL -. "dòng kết quả = payload /triage" .-> SVC
    SVC -->|"REST 8089: chỉ đọc, ghim chứng chỉ"| SPL
    SVC -->|"chỉ dữ liệu đã che danh tính"| LLM
    SVC --> OUT["Báo cáo JSON<br/>verdict, severity, evidence, next_steps"]
```

- **Đường đã nghiệm thu E2E ở tuần 5:** Splunk → receiver. 4 luật, 5 POST.
- **Đường Splunk → `/triage`:** dùng cùng định dạng payload. Ở các lượt đánh giá, alert được phát lại qua code của dịch vụ (mục 3).
- **Cấu hình saved search trong repo** mặc định tắt lịch và tắt action (`disabled = 1`, `action.webhook = 0`). Muốn chạy thật phải bật trên Splunk.

## 2. Thành phần

| Thành phần | Vị trí | Vai trò |
|---|---|---|
| Hạ tầng lab | [lab/](../lab/), [lab/network.md](../lab/network.md) | VM Windows 10 và Windows Server (AD), mạng host-only, WSL2 làm máy tấn công |
| Sysmon | [sysmon/](../sysmon/) | Dựa trên cấu hình SwiftOnSecurity (CC BY 4.0), có chỉnh cho lab |
| Forwarder | [forwarder/](../forwarder/) | Universal Forwarder gửi Sysmon, Security và PowerShell 4104 về Splunk |
| Kịch bản | [attacks/](../attacks/), [benign/](../benign/) | Tấn công (PowerShell, persistence, credential dumping, brute force) và hoạt động quản trị hợp lệ dễ nhầm |
| Luật phát hiện | [splunk-config/apps/soc_lab/](../splunk-config/apps/soc_lab/) | 4 luật SPL, mỗi dòng kết quả là một alert có `event_key`. Phiên bản chốt: tag `spl-frozen-v1` |
| Dịch vụ triage | [ai-service/main.py](../ai-service/main.py) | `POST /triage?mode=baseline` (nhánh A) hoặc `mode=llm` (nhánh B/B') |
| Baseline | [ai-service/baseline_triage.py](../ai-service/baseline_triage.py) | Luật cố định theo payload, không gọi Splunk |
| Ngữ cảnh | [ai-service/splunk_context.py](../ai-service/splunk_context.py) | Truy vấn sự kiện liên quan qua Splunk REST, bằng tài khoản chỉ đọc, TLS ghim chứng chỉ. Kiểm tra đầu vào trước khi dựng SPL |
| Che danh tính | [ai-service/redaction.py](../ai-service/redaction.py) | Thay tên máy, tài khoản, domain, SID, IP bằng `HOST-n`, `USER-n`, `DOMAIN-n`, `SID-n`, `IP-n` trước khi gửi; khôi phục trong báo cáo trả về |
| LLM | [ai-service/llm_client.py](../ai-service/llm_client.py) | Prompt, gọi nhà cung cấp, kiểm schema và kiểm bằng chứng |
| Schema | [ai-service/schemas.py](../ai-service/schemas.py) | Hợp đồng chung cho cả hai nhánh: `TriageOutput` |
| Gộp theo hoạt động | [ai-service/activity_grouping.py](../ai-service/activity_grouping.py) | Nhánh C (tuần 10): gộp alert cùng máy, luật, đối tượng persistence, cách ≤ 5 giây. **Hiện chỉ được gọi từ runner đánh giá**, chưa nằm trong `/triage` |

## 3. Một lượt triage (`mode=llm`)

```mermaid
sequenceDiagram
    participant C as Splunk / runner
    participant S as /triage
    participant R as Splunk REST
    participant L as LLM
    C->>S: payload (một dòng kết quả SPL)
    S->>S: kiểm payload, dựng TriageInput
    S->>R: truy vấn ngữ cảnh (tối đa nửa thời gian còn lại)
    R-->>S: các dòng ctx-1..n, hoặc lỗi hay hết giờ
    S->>S: che danh tính (HOST-n, USER-n, DOMAIN-n, SID-n, IP-n)
    S->>L: prompt + alert + ngữ cảnh đã che
    L-->>S: JSON
    S->>S: kiểm schema; mỗi evidence phải khớp payload hoặc một dòng ctx-n
    S-->>C: báo cáo (đã khôi phục tên thật)
```

- **Hạn chót chung:** 40 giây cho cả lượt (`TRIAGE_DEADLINE_SECONDS`). Splunk được dùng tối đa một nửa thời gian còn lại, nên Splunk chậm không làm mất báo cáo.
- **Splunk lỗi hoặc không có dữ liệu:** đây là trạng thái `enrichment.status`, không phải lỗi. Model vẫn kết luận từ payload.
- **Model trả sai schema, hoặc trích bằng chứng không có thật:** lượt bị từ chối với mã `LLM_SCHEMA_MISMATCH`, không trả báo cáo nửa vời.
- **Nhánh A** không gọi Splunk và không gọi model.

Ví dụ báo cáo thật đã ẩn dữ liệu: [samples/triage-report-sample.md](samples/triage-report-sample.md).

## 4. Đường đánh giá (tuần 8–10)

```mermaid
flowchart LR
    RUN["Run có run_id<br/>(nhật ký VM)"] --> SPL["Splunk"]
    SPL -->|"build_alert_set.py<br/>SPL theo lát 5 phút"| ALERTS[".local/eval/alerts-*.jsonl"]
    RUN -->|"label_holdout.py<br/>trước triage"| GT["ground_truth.csv<br/>splits.csv"]
    ALERTS --> RUNNER["run_triage_eval.py<br/>A · B · B' · C<br/>(TestClient → /triage)"]
    RUNNER --> CALLS["evaluation/results/*/calls.csv<br/>(commit được)"]
    RUNNER --> REP[".local/eval/results/*/reports.jsonl<br/>(chỉ cục bộ)"]
    CALLS --> CRIT["week8/9/10_criteria.py"]
    GT --> CRIT
    CRIT --> DOC["báo cáo tuần"]
```

- **Cùng code:** runner gọi đúng code của `/triage` trong cùng tiến trình, nên các nhánh nhận cùng alert và cùng đường xử lý.
- **Chốt trước khi chạy:** cấu hình và băm file được chốt trong `run_config*.json`, kèm git tag `eval-week{8,9,10}-frozen`.
- **Dữ liệu thô** (tên máy, tài khoản, dòng lệnh) chỉ nằm trong `.local/`. Phần commit chỉ có mã, số và nhãn.

Phương pháp: [baseline-comparison.md](baseline-comparison.md). Kết quả: [evaluation.md](evaluation.md), [week8](week8-work-report.md) · [week9](week9-work-report.md) · [week10](week10-work-report.md).

## 5. Ranh giới bảo mật

| Ranh giới | Biện pháp |
|---|---|
| Dịch vụ → Splunk | Tài khoản `soc_triage_reader` chỉ đọc; TLS ghim chứng chỉ (`.local/`); giá trị đầu vào được kiểm trước khi chèn vào SPL |
| Dịch vụ → LLM bên ngoài | Che danh tính trước khi gửi. Khi đánh giá, runner còn kiểm lại từng request: còn tên thật thì chặn (`LEAK_BLOCKED`) và che marker kiểm thử. Bộ che marker không che hết: tên biến thể attack vẫn lộ ([limitations](limitations.md)) |
| Đầu ra LLM | Kiểm schema; bằng chứng phải khớp đúng dữ liệu gốc. Prompt coi nội dung log là dữ liệu, không phải chỉ thị |
| Bí mật | Key và mật khẩu chỉ nằm trong `.env`, có ignore; gitleaks trong pre-commit; đã quét lịch sử ngày 08/12/2026 ([devlog](devlog.md)) |

Chi tiết: [threat-model.md](threat-model.md).

## 6. Chưa có

- `/triage` chưa có nhánh C. Bước gộp mới chạy trong runner đánh giá.
- Chưa có lớp lưu trữ báo cáo, chưa có giao diện cho analyst, chưa có ticketing.
- Saved search trong repo mặc định tắt. Chưa nghiệm thu đầy đủ việc tự bù lượt chạy bị lỡ (SCH, xem [limitations](limitations.md)).
- Không có `make up` / `make attack` / `make eval`.
