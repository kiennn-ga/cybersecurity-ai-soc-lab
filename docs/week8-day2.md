# Tuần 8, ngày 2: ngữ cảnh Splunk cho cả 4 luật

[Kế hoạch tuần 8](ke-hoach-tuan-8.md), mục 1.4. Tuần 7 mới có mẫu truy vấn hoàn chỉnh cho PS-001/4104 và bản nháp cho CD-001. Hôm nay bổ sung đủ cả 4 luật cốt lõi, trong `ai-service/splunk_context.py`.

## 1. Tìm hiểu dữ liệu trước khi viết truy vấn

Trước khi viết truy vấn, tôi chạy một probe chỉ đọc. Probe chỉ in tên field và số đếm, không in giá trị.

| Phát hiện | Hệ quả cho truy vấn |
|---|---|
| CD-001 sinh alert từ cả Sysmon 10 (truy cập lsass) lẫn Sysmon 1 (lệnh dump) | Mẫu CD-001 nhận cả hai loại. Nguồn là `SourceProcessGUID` với Sysmon 10, và `ProcessGuid` với Sysmon 1 |
| Payload PERSIST-REVIEW không có `ProcessGuid` | Neo vào chính sự kiện của alert tại `_time`, rồi nối theo GUID/PID của sự kiện đó |
| `TaskContent` của 4698 dài 2.018–2.285 ký tự, và 19/20 bị escape entity (`&lt;Command&gt;`) | Nếu cắt ở 512 ký tự thì mất phần `Actions`. Vì vậy truy vấn trích `task_command`/`task_arguments` bằng `rex`, rồi dịch vụ giải escape |
| `ClientProcessId` của 4698 là PID thập phân. Nối với Sysmon 1 cho ra các cặp cha–con nhất quán (explorer/userinit, wmiprvse/svchost) | Dùng được làm khóa nối, kèm chốt chống tái dùng PID |
| Sysmon 13 có lúc tới 261 sự kiện trong 1 giây. Riêng sự kiện ghi khóa Run thì tối đa 2/giây, và 30/30 có `ProcessGuid` | Neo Sysmon 13 phải lọc thêm theo khóa Run |
| 4740 (khóa tài khoản) được ghi trên DC, còn 4625 ghi trên máy đích | Phần 4740 trong truy vấn BF-001 không lọc theo `host` |
| Lab **không có Sysmon 7**, nhưng có Sysmon 3 (279) và 11 (5.690) | Nhánh `debug_library` của CD-001 chưa bao giờ ra dòng trên lab |
| Kịch bản lab tạo task bằng `Register-ScheduledTask`, không qua `schtasks.exe` | `creator_process` của 4698 là `WmiPrvSE.exe`, không phải PowerShell gốc |

## 2. Mẫu truy vấn

Mỗi alert dùng **một** lần gọi oneshot. Mọi chuỗi đưa vào SPL đều đã được kiểm tra định dạng trước (mục 3).

| Luật / nguồn alert | Khóa nối | Quan hệ (`relation`) |
|---|---|---|
| PS-001 / 4104 (tuần 7) | `ScriptBlockId` → `ProcessID` | `process`, `child_process`, `process_access`, `process_io` |
| PS-001 / Sysmon 1 (mới) | `ProcessGuid` của chính sự kiện | Như trên |
| CD-001 / Sysmon 10 | `SourceProcessGUID` | `process`, `child_process`, `process_access` (gộp theo đích + `GrantedAccess`, có `access_count`), `file_write`, `debug_library` |
| CD-001 / Sysmon 1 (mới) | `ProcessGuid` của chính sự kiện | Như trên |
| PERSIST-REVIEW / Sysmon 1 | Neo: Sysmon 1 của `schtasks`/`reg` tại `_time` | `alert_event`, `parent_process`, `child_process`, `registry_set`, `task_created` |
| PERSIST-REVIEW / Sysmon 13 | Neo: Sysmon 13 ghi khóa Run tại `_time` | `writer_process`, `registry_set` |
| PERSIST-REVIEW / 4698 | Neo: 4698 tại `_time`, theo `ClientProcessId` | `task_created` (có `task_command`, `task_arguments`), `creator_process` (lấy tiến trình mới nhất trước alert) |
| BF-001 | `src_ip`, `User`, cửa sổ `[first_seen − 5 phút, last_seen + 5 phút]` | `logon_success_same_source` (4624, LogonType 3/10), `account_lockout` (4740, mọi máy), `failures_by_account` (4625 gộp theo tài khoản, có `failure_count`) |

Vài điểm thiết kế:

- **PERSIST-REVIEW không đưa chuỗi nào của alert vào SPL.** Tên task, đường dẫn registry và CommandLine đều do người viết log kiểm soát. Thay vào đó, `eventstats` tìm lại sự kiện của alert trong cửa sổ, rồi nối theo GUID/PID của nó.
- **Gộp truy cập lsass trong CD-001.** Một tiến trình nguồn có thể mở lsass hàng nghìn lần. Nếu không gộp, các dòng `process_access` sẽ chiếm hết hạn mức 30 dòng.
- **Allowlist field mới:**
  - Sysmon 13: `Image`, `EventType`, `TargetObject`, `Details`.
  - 4698: `TaskName`, `task_command`, `task_arguments`, `SubjectUserName`, `SubjectDomainName`.
  - 4624: tài khoản, miền, `LogonType`, `IpAddress`, `WorkstationName`, `AuthenticationPackageName`.
  - 4625 (dòng gộp): `TargetUserName`, `failure_count`.
  - 4740: `TargetUserName`, `TargetDomainName`. Với 4740, field này chứa máy gọi.
  - Mọi field tài khoản, máy và IP mới đều nằm trong danh sách field mà bộ che danh tính của ngày 1 nhận ra.
- **Dòng gộp không có `_cd`.** Trong `trace.json`, dòng gộp có `_cd` rỗng. Muốn kiểm chứng thì phải đếm lại (mục 4).

## 3. Kiểm thử offline

`tests/test_week8_context_queries.py` có 19 test:

- Cả 4 luật đều có mẫu truy vấn. Mỗi mẫu gọi đúng 1 lần, cửa sổ không quá 1 giờ, có `head 30` và `fields - _raw`.
- PS-001 / Sysmon 1: nối theo GUID của chính sự kiện. GUID sai thì không gọi REST.
- CD-001: chọn đúng GUID theo nguồn alert, gộp truy cập lặp lại, từ chối mã sự kiện khác.
- PERSIST-REVIEW:
  - **chuỗi độc hại** trong `TaskName`, `TargetObject`, `CommandLine` không xuất hiện trong SPL;
  - neo đúng sự kiện tại `_time`;
  - mỗi nguồn alert chỉ có đúng các quan hệ của nó;
  - có chốt chống tái dùng PID;
  - cần `windows_security` trong allowlist;
  - giải escape `task_arguments`.
- BF-001:
  - cửa sổ phủ hết bucket;
  - 4740 không lọc theo `host`;
  - nhận IPv6;
  - từ chối `src_ip`/`User`/`first_seen`/`last_seen` sai định dạng, và cửa sổ vượt 1 giờ;
  - dòng gộp vẫn được đánh `ctx-n`.
- Kiểm tra đầu-cuối với bộ che ngày 1: alert BF-001 có ngữ cảnh đi tới DeepSeek giả đã được che. Bằng chứng dẫn dòng `ctx-1` đã che vẫn được chấp nhận, rồi trả lại IP thật.

**Kiểm tra đột biến.** 8 đột biến, mỗi đột biến làm ít nhất 1 test thất bại:

- bỏ kiểm tra `src_ip`: 3 test;
- bỏ kiểm tra `User`: 3 test;
- nhúng `TaskName` vào SPL;
- bỏ chốt PID;
- bỏ bước gộp;
- bỏ giới hạn cửa sổ;
- lọc 4740 theo `host`;
- bỏ giải escape.

**Đổi 3 test tuần 7** vì hành vi đổi theo kế hoạch:

- `BF-001` không còn là luật "chưa hỗ trợ". Test giờ dùng `LM-001`.
- PS-001 / `EventCode=1` đã hợp lệ. Test giờ dùng `4688`.
- Test CD-001 bỏ chữ "draft" và kiểm tra dạng truy vấn mới.

**Hồi quy:**

- 178 test tuần 6–8 đều đạt.
- `export_week6_demo.py --check` và `export_week7_demo.py --check` đều `PASS`.

## 4. Kiểm tra trên Splunk thật

**Quyền của role.**

- `soc_triage_ro` được thêm `windows_security` qua `tools/week7_create_readonly_role.py --ca-file .local/splunk-mgmt.pem --pinned-cert --apply`.
- Script này được sửa ở hai chỗ. Khi role đã tồn tại, script cũng ghi lại danh sách index theo `ENRICHMENT_INDEXES`. Script có thêm tùy chọn `--pinned-cert`, xác thực TLS giống dịch vụ: tin đúng chứng chỉ đã ghim, bỏ kiểm tra hostname.
- `.env`: `ENRICHMENT_INDEXES` có thêm `windows_security`.

**Kiểm tra bằng chính tài khoản `soc_triage_reader`:**

| Kiểm tra | Kết quả |
|---|---|
| Capability thực tế (`authentication/current-context`) | Chỉ có `search` |
| Đọc trong giờ 18:00–19:00Z ngày 04/11 | `windows_sysmon` 1.314, `windows_powershell` 166, `windows_security` 1.295 |
| `_internal`, `_audit` trong giờ vừa qua | Reader thấy 0. Admin thấy 59.609 và 14.404, nên đây là bị chặn chứ không phải trống |
| `windows_system`, `main` | 0 với cả admin trong hai cửa sổ trên, nên lần này chưa chứng minh được bằng dữ liệu. Hai index này không nằm trong `srchIndexesAllowed` |
| Yêu cầu quét 24 giờ | Bị cắt còn 3.546 giây |
| `srchMaxTime` | Vẫn `null`, vì Splunk chưa restart kể từ tuần 7 (rủi ro còn lại trong threat model) |

**Độ phủ trên toàn bộ 189 alert lịch sử, chạy bằng tài khoản reader.** Bước tạo alert chạy SPL phát hiện bằng admin. Bước lấy ngữ cảnh chạy đúng như dịch vụ.

| Luật / nguồn | n | `ok` | Alert có quan hệ | Dòng tối đa | REST trung vị / tối đa |
|---|---|---|---|---|---|
| PS-001 / Sysmon 1 | 22 | 22 | `process` 22, `process_io` 13, `child_process` 10, `process_access` 2 | 5 | 236 / 371 ms |
| PS-001 / 4104 | 75 | 65 (10 `empty`) | `process` 45, `process_io` 40, `child_process` 37, `process_access` 11 | 30 | 407 / 570 ms |
| CD-001 / Sysmon 10 | 18 | 18 | `process_access` 18, `process` 11, `child_process` 9 | 7 | 226 / 289 ms |
| CD-001 / Sysmon 1 | 29 | 29 | `process` 29, `child_process` 12, `file_write` 8, `process_access` 5 | 4 | 220 / 317 ms |
| PERSIST / Sysmon 13 | 16 | 16 | `registry_set` 16, `writer_process` 11 | 3 | 288 / 379 ms |
| PERSIST / 4698 | 20 | 20 | `task_created` 20, `creator_process` 14 | 2 | 291 / 356 ms |
| BF-001 | 9 | 9 | `failures_by_account` 9, `logon_success_same_source` 3, `account_lockout` 2 | 15 | 243 / 312 ms |

Những alert thiếu `process` hay `writer_process` là do tiến trình được tạo trước cửa sổ ±5 phút, ví dụ một tiến trình chạy lâu. Lịch sử chưa có alert PERSIST nào từ `schtasks`/`reg`, nên nhánh Sysmon 1 của PERSIST mới chỉ có test offline.

**Đối chiếu độc lập** theo cách tuần 7: lấy 9 alert mỗi nguồn, đọc lại từng dòng `ctx-n` bằng `index` + `_time` + `_cd` qua một search khác, rồi so từng field.

- Kết quả **180/180 dòng khớp**, gồm đủ 13 quan hệ của 4 luật. Với 16 dòng `failures_by_account`, phép đếm lại độc lập ra cùng số.
- Hai trục trặc ở lần chạy đầu đều nằm ở script đối chiếu, không ở truy vấn:
  - oneshot không kèm danh sách field thì chỉ trả field mặc định;
  - phép đếm lại dùng cửa sổ bắt đầu từ `first_seen`, trong khi truy vấn bắt đầu từ `min(bucket_start, first_seen)`.
- Phép đối chiếu này chứng minh mỗi dòng là một sự kiện thật với đúng giá trị. Nó **chưa** kiểm riêng từng quan hệ nối có đúng ngữ nghĩa hay không, ví dụ `creator_process` có thật sự là tiến trình đã tạo task. Phần đó dựa trên logic SPL và test offline.

## 5. Giới hạn

- Không có Sysmon 7 trong lab, nên dấu hiệu nạp `dbghelp.dll`/`dbgcore.dll` của CD-001 chưa quan sát được.
- Với task tạo bằng `Register-ScheduledTask`/WMI, `creator_process` là `WmiPrvSE.exe`. Truy vấn không nối ngược được tới PowerShell gốc.
- Các tiến trình chạy lâu, được tạo trước cửa sổ ±5 phút, không có dòng `process`/`writer_process`. Mở rộng cửa sổ thì phải đánh đổi với giới hạn 1 giờ của role.
- Từ nay tài khoản triage đọc được toàn bộ `windows_security` (threat model, mục 4).

## 6. Việc tiếp theo (ngày 3)

- Dựng tập tuning từ 189 alert lịch sử, gán nhãn theo [protocol](week8-eval-protocol.md), tạo `splits.csv`/`ground_truth.csv`, chạy `check_labels.py`.
- Viết `evaluation/run_triage_eval.py` cho A/B/B-.
- Tạo `.local/redact-names.json` trước lượt gửi DeepSeek đầu tiên.
