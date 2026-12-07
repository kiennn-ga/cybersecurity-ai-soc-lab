# Manifest dữ liệu ngoài lab

## Tuần 9: tập chính thức (chốt 2026-12-07 giờ VN, trước khi giải nén hay nạp)

Theo [kế hoạch tuần 9–10](../docs/ke-hoach-tuan-9-10.md), mục 2.1. Ba dataset OTRF `formal_holdout`, cùng commit `d9d40ef` với pilot. Chưa từng mở hay nạp. Archive chỉ được tải về để tính SHA256.

| dataset_id | Kỹ thuật (nhãn công bố) | Luật kiểm | Hành vi theo metadata |
|---|---|---|---|
| SDWIN-201018195009 | T1003.001 | CD-001 | `rundll32 comsvcs.dll, MiniDump` lên lsass (Atomic T1003.001 test 3) |
| SDWIN-190319024742 | T1053.005 | PERSIST-REVIEW | Empire `persistence/userland/schtasks`, task `MordorSchtask` |
| SDWIN-200722001847 | T1547.001 | PERSIST-REVIEW | Empire `persistence/elevated/registry`, giá trị Run `Updater` trong HKLM |

- **Cách chọn:** theo kỹ thuật khớp với 3 luật lab và theo mô tả dataset, trước khi xem bất kỳ kết quả nào. Không có dataset nào được bỏ sau khi chọn. Dataset nào không nạp được vẫn giữ dòng, với `status = ingest_failed`.
- **Không có dataset BF-001 hay PS-001 riêng.** Thư mục `atomic/windows` của OTRF không có dataset brute force. Các dataset Empire có launcher PowerShell; alert PS-001 sinh ra từ đó được báo kèm, không tính recall.
- **Cột mới:**
  - `target_rule`: luật của kỹ thuật được kiểm.
  - `detect_condition`: JSON, là danh sách nhóm `{field: regex}`. Dataset được tính là "phát hiện" khi luật `target_rule` sinh ít nhất một alert trong cửa sổ thời gian của dataset, và alert đó khớp **ít nhất một nhóm**; khớp một nhóm nghĩa là mọi field của nhóm khớp `re.search`. Điều kiện được viết chỉ từ phần `adversary_view` trong metadata.
  - `retrieved_at_utc`: thời điểm tải archive.
- **Dòng pilot** có `detect_condition` được viết sau khi đã xem dữ liệu pilot (tuần 4), nên được báo riêng, không tính vào recall chính thức.
- **Đóng băng SPL:** tag `spl-frozen-v1` trỏ vào `2cbb084`. 4 file trong `splunk-config/apps/soc_lab/searches/` không đổi kể từ commit đó, và khớp hash trong `evaluation/run_config.json` của tuần 8.
- **Chấm technique:** theo kế hoạch tuần 9–10, mục 2.3.

### Nạp dữ liệu (ngày 2, 2026-12-07)

- **Chuẩn bị:** dùng `evaluation/prepare_external.py <dataset_id>`. Script kiểm hash archive với manifest, rồi chuyển JSON của OTRF thành JSONL. Các field dạng scalar được giữ nguyên; script thêm `EventCode`, `event_epoch`, `dataset_host` và `source_line`. Số đếm được ghi ở `external_reports/<id>-prepare.json`.
- **Nạp:** upload qua Splunk Web vào index `external_validation`, sourcetype `_json`, host `external-holdout-input`. Số event đếm được ghi ở `external_reports/<id>-ingest.json`.

| dataset_id | Dòng chuẩn bị | Event trong Splunk |
|---|---|---|
| SDWIN-201018195009 | 184 | 184 |
| SDWIN-200722001847 | 657 | 657 |
| SDWIN-190319024742 | 1297 | 1289 |

- **Event bị cắt và bị thiếu:** Splunk cắt mỗi event ở 10.000 byte (`TRUNCATE` mặc định). Các dòng dài hơn mức đó mất field JSON, và với dataset schtasks thì có 8 dòng không vào Splunk.
  - Mọi dòng bị ảnh hưởng đều là log pipeline PowerShell (800/4103), trừ một dòng Sysmon 13 ghi `CurrentVersion\Debug`, không phải khóa Run.
  - Không event nào thuộc loại luật kiểm cần: Sysmon 1, Sysmon 13 trên khóa Run, Security 4698, Sysmon 10. Riêng dataset schtasks, số Sysmon 1 (1), Sysmon 13 (24) và 4698 (1) đều khớp. Vì vậy không nạp lại, để tránh trùng event.
- **Microsoft Defender** cách ly file JSONL của dataset schtasks, vì trong log có launcher Empire mã hóa base64. Lúc chuẩn bị và upload, thư mục `evaluation/cache` được thêm tạm vào danh sách loại trừ của Defender; upload xong thì gỡ.

## Pilot tuần 4 (lịch sử)

external_validation_manifest.csv đã có một pilot OTRF SDWIN-190518202151/T1003.001, revision và hash archive thực tế, license MIT và exposure=pilot_reviewed. Đã nạp 6026 events vào external_validation; QC/mapping và pipeline credential đã chạy, trả 1 dòng ưu tiên/2 review. Không là DR/FPR hoặc đánh giá độc lập. Xem [PILOT-OTRF.md](PILOT-OTRF.md) cho ngày tải, mapping, kết quả và giới hạn. external_validation.csv cũ là khung khác, không bị ghi đè.

Theo kế hoạch tuần 4, pilot một kỹ thuật T1003 hoặc T1110 để kiểm tra nguồn, format và mapping field; không dùng pilot để sửa rule rồi gọi nó là holdout độc lập.

Trước khi thêm một sample, xác minh nguồn chính thức, version/commit và tên sample, giấy phép cùng quyền sử dụng, nguồn nhãn và format. Tính SHA256 từ bytes file thực tế sau tải; không điền checksum suy đoán hoặc từ một file khác. Mỗi sample một dòng; technique_ids dùng dấu chấm phẩy nếu nhiều giá trị, các cột chứa dấu phẩy phải được quote theo CSV.

- intended_use: pilot hoặc formal_holdout. Tập formal_holdout tuần 9: xem mục trên.
- exposure_status: unreviewed, pilot_reviewed hoặc exposed_by_rule_change. Chỉ đánh unreviewed khi sample chưa được dùng để xem/tinh chỉnh. Nếu đổi logic detection từ pilot, ghi exposed_by_rule_change; ghi riêng thay đổi adapter/mapping để tránh đánh tráo thành sửa logic.
- rule_snapshot: phiên bản/hash đã chốt, hiện có splunk-config/rules-v2.csv và rules-v2.sha256 của vòng lab-review. Hash rule không thay cho hash dataset.
- validation_status: Chưa kiểm thử cho sample chưa có kết quả; chỉ cập nhật số liệu/trạng thái sau bằng chứng thật.

Pilot đã xác minh index external_validation live tại lượt ingest; index đã có sẵn, không sửa cấu hình index lab. Không đưa nhãn vào điều kiện detection. Giữ log gốc/dữ liệu ngoài Git theo .gitignore, chỉ theo dõi manifest, nguồn, checksum và thống kê sạch phù hợp giấy phép. Bỏ spath thừa trong wrapper JSON và map field nguồn được ghi riêng; logic detection không đổi, snapshot vẫn khớp. Kiểm tra tiếp ngày 05/11/2026 thấy container đang dừng, không coi báo cáo cũ là phép kiểm tra live mới.

Đã dự trù nguồn background công khai trong [PUBLIC-BACKGROUND-SOURCES.md](PUBLIC-BACKGROUND-SOURCES.md), chưa tải/nạp và chưa đủ cơ sở đo FPR v2. Review và commit manifest/rule snapshot trước đánh giá chính thức tuần 6–8. Formal holdout: **Chưa kiểm thử**. Chưa có commit được tạo; xem docs/week4-checklist.md.
