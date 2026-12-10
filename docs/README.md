# Hướng dẫn đọc tài liệu

Repo có gần 100 file Markdown, viết dần qua 11 tuần. File này chỉ nên đọc gì trước, cách đặt tên file, và mỗi file nằm ở đâu.

## 1. Đọc theo mục đích

**Xem nhanh project (khoảng 10 phút):**
1. [README gốc](../README.md): hệ thống, kết quả ba vòng đánh giá, cách chạy.
2. [architecture.md](architecture.md): sơ đồ và thành phần.
3. [samples/triage-report-sample.md](samples/triage-report-sample.md): hai báo cáo triage thật.
4. [week10-work-report.md](week10-work-report.md): vòng đánh giá gần nhất.

**Xem phương pháp và kết quả đánh giá:**
1. [baseline-comparison.md](baseline-comparison.md): protocol chung (tuning/holdout, nhãn) và bảng tổng hợp tuần 8–10 ở mục 4.
2. [week8-eval-protocol.md](week8-eval-protocol.md): nhãn, rubric chấm mù, tiêu chí C1–C3.
3. Báo cáo ba vòng: [tuần 8](week8-work-report.md) → [tuần 9](week9-work-report.md) → [tuần 10](week10-work-report.md).
4. [evaluation.md](evaluation.md) mục 4: kiểm chứng ngoài lab (OTRF).
5. [limitations.md](limitations.md): mọi giới hạn đã biết, gồm các sai lệch sau khi chốt.
6. [related-work.md](related-work.md): so với sản phẩm và nghiên cứu khác.

**Dựng lại hoặc chạy lab:**
1. [lab/network.md](../lab/network.md), [lab/win10-endpoint.md](../lab/win10-endpoint.md), [lab/win-server.md](../lab/win-server.md), [lab/snapshots.md](../lab/snapshots.md).
2. [sysmon/README.md](../sysmon/README.md), [forwarder/README.md](../forwarder/README.md).
3. [splunk-config/apps/soc_lab/README.md](../splunk-config/apps/soc_lab/README.md), [detection-rules.md](detection-rules.md).
4. Demo triage: [week6-demo-guide.md](week6-demo-guide.md) (offline) → [week7-demo-guide.md](week7-demo-guide.md) (ngữ cảnh Splunk).
5. Kịch bản: [attacks/README.md](../attacks/README.md), [benign/admin-tasks/README.md](../benign/admin-tasks/README.md).

## 2. Quy ước tên file

| Mẫu tên | Là gì | Ghi chú |
|---|---|---|
| `ke-hoach-tuan-N.md` | Kế hoạch, viết **trước** khi làm | Có lịch theo ngày và tiêu chí đặt trước. Kế hoạch có thể đã bị điều chỉnh: xem báo cáo tuần tương ứng |
| `weekN-dayM.md` | Ghi chép một ngày làm việc | Chi tiết nhất: lệnh đã chạy, số liệu, lỗi gặp phải. Không phải ngày nào cũng có file riêng |
| `weekN-dayM-runsheet.md` | Bảng chạy cho buổi VM | Viết trước buổi chạy, dùng khi đang ở trên VM |
| `weekN-work-report.md` | Báo cáo tuần | Tóm tắt và kết luận của tuần. **Đọc file này trước** các file theo ngày |
| `weekN-*-guide.md` | Hướng dẫn demo | Cách tái hiện demo của tuần đó |
| `bao-cao-tuan-4.md`, `week4-*.md`, `week5-*.md` | Tài liệu giai đoạn đầu | Ghi trạng thái **tại thời điểm đó**, viết theo kiểu cũ |

**Khi hai tài liệu mâu thuẫn:** file mới hơn đúng hơn. Thứ tự ưu tiên là báo cáo tuần mới nhất, rồi [limitations.md](limitations.md), rồi [README gốc](../README.md). Tài liệu tuần 4–5 không được sửa lại cho khớp, để giữ đúng lịch sử.

## 3. Danh mục

### Tổng quan và định hướng

| File | Nội dung |
|---|---|
| [README gốc](../README.md) | Giới thiệu, kết quả, bắt đầu nhanh |
| [bao-cao-tong-ket-project-I.docx](bao-cao-tong-ket-project-I.docx) | Báo cáo tổng kết cuối kỳ (Word): hệ thống, phương pháp, kết quả ba vòng và ngoài lab, giới hạn, tiến độ |
| [architecture.md](architecture.md) | Kiến trúc hiện tại, sơ đồ, ranh giới bảo mật |
| [limitations.md](limitations.md) | Giới hạn theo từng phần và hướng phát triển |
| [related-work.md](related-work.md) | Sản phẩm và nghiên cứu liên quan, khoảng trống project lấp vào |
| [threat-model.md](threat-model.md) | Mô hình mối đe dọa của dịch vụ triage |
| [devlog.md](devlog.md) | Nhật ký, các cổng kiểm soát phương pháp, bảng quyết định |
| [SECURITY.md](../SECURITY.md) | Phạm vi sử dụng an toàn, cách báo lỗ hổng |

### Kế hoạch và báo cáo theo tuần

| Tuần | Kế hoạch | Báo cáo | Ghi chép theo ngày |
|---|---|---|---|
| 4 | — | [bao-cao-tuan-4](bao-cao-tuan-4.md) | [checklist](week4-checklist.md) · [handoff](week4-handoff.md) · [open-items](week4-open-items.md) · [rule-review](week4-rule-review.md) |
| 5 | — | [week5-work-report](week5-work-report.md) | [phạm vi và payload](week5-scope-payload.md) · [nghiệm thu](week5-acceptance-summary.md) · [demo](week5-demo-guide.md) |
| 6 | [ke-hoach-tuan-6](ke-hoach-tuan-6.md) | [week6-work-report](week6-work-report.md) | [ngày 1: schema](week6-day1-schema.md) · [ánh xạ OTRF](week6-otrf-field-mapping.md) · [demo](week6-demo-guide.md) |
| 7 | [ke-hoach-tuan-7](ke-hoach-tuan-7.md) | [week7-work-report](week7-work-report.md) | [1](week7-day1.md) · [2](week7-day2.md) · [3](week7-day3.md) · [4](week7-day4.md) · [5](week7-day5.md) · [6](week7-day6.md) · [demo](week7-demo-guide.md) |
| 8 | [ke-hoach-tuan-8](ke-hoach-tuan-8.md) | [week8-work-report](week8-work-report.md) | [protocol](week8-eval-protocol.md) · [1](week8-day1.md) · [2](week8-day2.md) · [3](week8-day3.md) · [4](week8-day4.md) ([runsheet](week8-day4-attack-runsheet.md)) · [5](week8-day5.md) |
| 9 | [ke-hoach-tuan-9-10](ke-hoach-tuan-9-10.md) | [week9-work-report](week9-work-report.md) | [3](week9-day3.md) · [4](week9-day4.md) ([runsheet](week9-day4-runsheet.md)) · [5](week9-day5.md) · [6](week9-day6.md) |
| 10–11 | [ke-hoach-tuan-10-11](ke-hoach-tuan-10-11.md) | [week10-work-report](week10-work-report.md) | [1](week10-day1.md) · [2](week10-day2.md) · [3](week10-day3.md) · [4](week10-day4.md) ([runsheet](week10-day4-runsheet.md)) · [5](week10-day5.md) · [6](week10-day6.md) |

- Tuần 1–3 không có báo cáo riêng: kết quả nằm trong [bao-cao-tuan-4](bao-cao-tuan-4.md) và [devlog](devlog.md).
- Tuần 9 ngày 1–2 được ghi trong [week9-work-report](week9-work-report.md) và [evaluation/EXTERNAL-VALIDATION.md](../evaluation/EXTERNAL-VALIDATION.md).
- Tuần 11 được theo dõi trong [ke-hoach-tuan-10-11](ke-hoach-tuan-10-11.md) mục 4 và [devlog](devlog.md). Ngày 4 (dựng lại từ clone sạch): [week11-day4](week11-day4.md). Ngày 5 (kịch bản video demo): [week11-day5-video](week11-day5-video.md).

**Tóm tắt từng tuần:**
- **4:** chốt bộ luật SPL v2 và pilot OTRF.
- **5:** đường cảnh báo → webhook chạy E2E với 4 luật.
- **6:** dịch vụ triage, với baseline và LLM dùng chung schema.
- **7:** thêm ngữ cảnh Splunk REST, hạn chót chung, chống chèn chỉ thị.
- **8:** vòng đánh giá 1, A/B/B-.
- **9:** vòng 2 với prompt mới, và kiểm chứng ngoài lab.
- **10:** vòng 3, gộp alert theo hoạt động.
- **11:** đóng gói.

### Lab và hạ tầng

| File | Nội dung |
|---|---|
| [lab/network.md](../lab/network.md) | Sơ đồ máy, IP, mạng host-only |
| [lab/win10-endpoint.md](../lab/win10-endpoint.md), [lab/win-server.md](../lab/win-server.md) | Cấu hình hai VM, audit policy |
| [lab/snapshots.md](../lab/snapshots.md) | Snapshot và quy trình khôi phục |
| [lab/defender-config.md](../lab/defender-config.md) | Trạng thái Microsoft Defender và ảnh hưởng tới dữ liệu |
| [sysmon/README.md](../sysmon/README.md) | Nguồn cấu hình Sysmon, giấy phép, các thay đổi |
| [forwarder/README.md](../forwarder/README.md) | Universal Forwarder trên hai VM |
| [cau-truc-repo-muc-tieu.md](cau-truc-repo-muc-tieu.md) | Theo dõi cấu trúc repo ở mốc tuần 3–4 (lịch sử) |

### Tấn công và hoạt động benign

| File | Nội dung |
|---|---|
| [attack-scenarios.md](attack-scenarios.md) | Tổng hợp các kịch bản và quan sát |
| [mitre-mapping.md](mitre-mapping.md) | ATT&CK → kịch bản → luật |
| [attacks/README.md](../attacks/README.md) | Quy trình chung khi chạy tấn công |
| [attacks/powershell/](../attacks/powershell/README.md) ([VALIDATION](../attacks/powershell/VALIDATION.md)), [persistence](../attacks/persistence/README.md), [credential-dumping](../attacks/credential-dumping/README.md), [bruteforce-rdp-smb](../attacks/bruteforce-rdp-smb/README.md) ([RDP-VALIDATION](../attacks/bruteforce-rdp-smb/RDP-VALIDATION.md)), [nmap](../attacks/nmap/README.md), [lateral-movement](../attacks/lateral-movement/README.md) | Từng kịch bản: cách chạy, biến thể, bằng chứng |
| [attacks/atomic/](../attacks/atomic/README.md) ([selected-tests](../attacks/atomic/selected-tests.md)) | Atomic Red Team và các test đã chọn |
| [benign/README.md](../benign/README.md) | Hoạt động bình thường làm nền |
| [benign/admin-tasks/README.md](../benign/admin-tasks/README.md) | Ca benign dễ nhầm của tuần 8–10: thiết kế, số alert, cách dọn |

### Phát hiện (Splunk)

| File | Nội dung |
|---|---|
| [detection-rules.md](detection-rules.md) | Đặc tả bộ luật |
| [splunk-config/apps/soc_lab/README.md](../splunk-config/apps/soc_lab/README.md) | App `soc_lab`: 4 saved search, payload, lịch sử sửa |
| [splunk-config/V2-VALIDATION.md](../splunk-config/V2-VALIDATION.md) | Kiểm chứng SPL v2 |
| [splunk-config/queries/README.md](../splunk-config/queries/README.md) | Các truy vấn kiểm chứng và pilot |

### Triage (dịch vụ AI)

| File | Nội dung |
|---|---|
| [week6-day1-schema.md](week6-day1-schema.md) | Hợp đồng dữ liệu đầu vào và đầu ra |
| [week7-day2.md](week7-day2.md) → [week7-day4.md](week7-day4.md) | Truy vấn ngữ cảnh, nối vào `/triage`, hạn chót, chống chèn chỉ thị |
| [week8-day1.md](week8-day1.md), [week8-day2.md](week8-day2.md) | Che danh tính, ngữ cảnh cho cả 4 luật |
| [week9-day3.md](week9-day3.md) | Prompt `week9-v*`, trường `mitre_techniques` |
| [week10-day2.md](week10-day2.md) | Gộp alert theo hoạt động (nhánh C) |
| [ai-service/tests/fixtures/payloads/README.md](../ai-service/tests/fixtures/payloads/README.md), [fixtures/week7/README.md](../ai-service/tests/fixtures/week7/README.md) | Dữ liệu mẫu cho test |

### Đánh giá

| File | Nội dung |
|---|---|
| [baseline-comparison.md](baseline-comparison.md) | Protocol chung và bảng tổng hợp tuần 8–10 |
| [week8-eval-protocol.md](week8-eval-protocol.md) | Protocol chi tiết của vòng 1 |
| [evaluation.md](evaluation.md) | Nhật ký đánh giá từ tuần 4; mục 4 là ngoài lab |
| [evaluation/EXTERNAL-VALIDATION.md](../evaluation/EXTERNAL-VALIDATION.md) | Manifest dữ liệu ngoài lab: OTRF (tuần 9) và vòng bổ sung Splunk Attack Data (tuần 11: SPL 11/22, triage A 1/11, B 5/11, B' 8/11) |
| [evaluation/PILOT-OTRF.md](../evaluation/PILOT-OTRF.md), [PUBLIC-BACKGROUND-SOURCES.md](../evaluation/PUBLIC-BACKGROUND-SOURCES.md) | Pilot OTRF tuần 4, nguồn dữ liệu công khai đã dự trù |
| [evaluation/results/holdout-ds-masked/blind_summary.md](../evaluation/results/holdout-ds-masked/blind_summary.md) | Tóm tắt chấm mù tuần 8 (tự sinh) |
| [evaluation/results/tuning9-ds-1/week9-compare.md](../evaluation/results/tuning9-ds-1/week9-compare.md), [tuning9-ds-2](../evaluation/results/tuning9-ds-2/week9-compare.md) | So sánh prompt trên tuning tuần 9 (tự sinh) |
| [evaluation/week7_demo/comparison.md](../evaluation/week7_demo/comparison.md), [live/comparison.md](../evaluation/week7_demo/live/comparison.md) | Demo bật/tắt ngữ cảnh (tự sinh) |

### Bảo trì và kiểm thử

| File | Nội dung |
|---|---|
| [review-notes.md](review-notes.md) | Ghi chú cho maintainer, kiểm trước khi public |
| [tests/README.md](../tests/README.md) | Kiểm thử và bằng chứng giai đoạn tuần 4–5. Lệnh chạy test hiện tại nằm ở [README gốc](../README.md) mục 4 |
| [evaluation/week5_probes/key-string-repair/README.md](../evaluation/week5_probes/key-string-repair/README.md) | Lịch sử sửa serializer khóa của app tuần 5 |

**File tự sinh** (ghi "tự sinh" ở trên): không sửa tay; chạy lại script để cập nhật.
