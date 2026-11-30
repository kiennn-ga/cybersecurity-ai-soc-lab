# Tuần 7, ngày 1: xác nhận lab và chốt đặc tả

Biên bản này chốt các quyết định trong [kế hoạch tuần 7](ke-hoach-tuan-7.md) trước khi viết code ngày 2. Phần kết quả lab được điền từ lần chạy probe chỉ đọc.

## 1. Xác nhận lab

Chạy từ thư mục gốc repo, khi container `splunk_siem` đang chạy:

```bash
python -B tools/week7_lab_probe.py --insecure-lab
```

Script chỉ gửi GET và search `oneshot`, không tạo hay sửa gì trong Splunk. Báo cáo lưu tại `evaluation/week7_reports/day1_lab_probe.json`. Tên máy được băm, không lưu CommandLine hay nội dung script.

Lần chạy ngày 2026-11-30 (UTC), kèm vài truy vấn chỉ đọc bổ sung:

| Kiểm tra | Kết quả | Ghi chú |
|---|---|---|
| Splunk REST truy cập được | Đạt | Splunk 10.6.0.5, user `admin` |
| Loại license | Ban đầu là Enterprise Trial, hết hạn 2026-12-04. **Đã thay bằng Developer License, hết hạn 2027-05-30** | Xem mục 7.1 |
| Có sự kiện 4104 | Đạt, 5.336 sự kiện, 2 máy | Từ 2026-10-11 đến 2026-11-22 |
| Có Sysmon 1 | Đạt, 32.504 sự kiện, 2 máy | |
| `PS-001.spl` chạy tay trên dữ liệu cũ ra alert | Đạt, lấy 5 alert mới nhất (4 alert 4104, 1 alert Sysmon 1) | Cả 5 alert có `normalization_status = candidate` |
| Alert có Sysmon cùng máy trong ±5 phút | Đạt nhưng **quá nhiều**: 81–303 sự kiện Sysmon 1 mỗi alert | Vượt xa giới hạn 30 dòng, xem mục 7.2 |
| Sysmon 3 và 11 quanh alert | Không có | Ngữ cảnh thực tế chủ yếu là Sysmon 1 và 10 |
| Role `soc_triage_ro` và user `soc_triage_reader` | Đã tạo và kiểm tra | Chỉ còn capability `search`. Đọc được 3 index được phép, bị chặn ở `windows_security`, `windows_system`, `_internal`, `_audit`. Xem mục 2 và 7.5 |
| TLS | Chưa kiểm tra bằng CA | Probe dùng `--insecure-lab`, báo cáo ghi `tls_verified: false` |
| Index `external_validation` | 6.026 sự kiện, nhưng **cùng một `_time`** | Xem mục 7.3 |

Báo cáo gốc: [day1_lab_probe.json](../evaluation/week7_reports/day1_lab_probe.json).

**Alert dùng cho demo:** PS-001/4104, `_time = 1795377155.247`, `event_key = v1:adc76f185b4116c91b0ff7b9c06beb53b0208f91c43b947ab11887fa437d80d6`. Đây là alert mới nhất. Trong ±10 phút, Sysmon có đúng tiến trình PowerShell tương ứng và có tiến trình con.

**Kết luận:** lab đủ dữ liệu cho lượt Splunk thật. Tuần 7 làm với Splunk thật.

## 2. Tài khoản chỉ đọc

```bash
python -B tools/week7_create_readonly_role.py --insecure-lab            # xem trước
python -B tools/week7_create_readonly_role.py --insecure-lab --apply    # tạo thật
```

| Thành phần | Giá trị |
|---|---|
| Role | `soc_triage_ro`, chỉ có capability `search`, không kế thừa role nào |
| Index cho phép | lấy từ `ENRICHMENT_INDEXES` (mặc định `windows_sysmon`, `windows_powershell`, `external_validation`) |
| Giới hạn | 3 search job cùng lúc, không realtime, 50 MB đĩa, mỗi search quét tối đa 1 giờ (`srchTimeWin`), chạy tối đa 30 giây (`srchMaxTime`, có hiệu lực sau lần restart Splunk kế tiếp) |
| Capability mặc định bị tắt | `run_collect`, `run_mcollect`, `edit_own_objects`, `list_all_objects`, `schedule_rtsearch` |
| User | `soc_triage_reader`, chỉ có role trên. Mật khẩu sinh ngẫu nhiên, ghi vào `.env` |

Tool quản trị lab tuần 5 vẫn dùng `SPLUNK_USERNAME` (admin). Dịch vụ triage chỉ dùng `SPLUNK_TRIAGE_USERNAME`.

## 3. Tham số đã chốt

Đã cập nhật trong [.env.example](../.env.example).

| Biến | Giá trị | Ghi chú |
|---|---|---|
| `ENRICHMENT_ENABLED` | `false` | Mặc định tắt, để hành vi tuần 6 giữ nguyên |
| `ENRICHMENT_INDEXES` | `windows_sysmon,windows_powershell,external_validation` | Allowlist |
| `ENRICHMENT_WINDOW_MINUTES` | 5 | Cửa sổ ±5 phút quanh `_time` |
| `ENRICHMENT_MAX_ROWS` | 30 | Giữ 30 dòng gần `_time` nhất |
| `ENRICHMENT_MAX_FIELD_CHARS` | 512 | Cắt trước khi đưa vào prompt |
| `ENRICHMENT_TIMEOUT_SECONDS` | 5 | Không retry |
| `ENRICHMENT_DELAY_SECONDS` | 30 | Bên gọi tự chờ, ngoài request |
| `TRIAGE_DEADLINE_SECONDS` | 40 | `ENRICHMENT_TIMEOUT_SECONDS + LLM_TIMEOUT_SECONDS` phải nhỏ hơn giá trị này. Với 5 + 30 = 35, đạt |
| `SPLUNK_CA_FILE` | trống | Ngày 2 thử lấy CA của lab. Không được thì ghi rủi ro |

**Hạn chót.** Timeout của httpx tính theo từng giai đoạn (kết nối, đọc), không phải tổng thời gian. Tuần 7 bảo đảm hạn chót ở mức tổng các timeout cấu hình. Cách này được ghi trong báo cáo, không tuyên bố là hạn chót cứng.

## 4. Hành vi theo trạng thái

| `status` | Khi nào | REST có được gọi | LLM thấy `rows` | Kết quả |
|---|---|---|---|---|
| `disabled` | `ENRICHMENT_ENABLED=false` | Không | Không | Phản hồi giống hệt tuần 6, không có khối `enrichment` |
| `invalid_input` | Thiếu `host`/`_time`, `host` sai regex, `_time` không phải epoch, rule chưa có mẫu truy vấn | Không | Không | Báo cáo từ payload |
| `ok` | REST trả ≥1 dòng | Có, một lần | Có | Báo cáo có thể dẫn `ctx-n` |
| `empty` | REST trả 0 dòng | Có | Không | Báo cáo từ payload |
| `timeout` | Quá `ENRICHMENT_TIMEOUT_SECONDS` | Có | Không | Báo cáo từ payload |
| `rest_error` | Lỗi HTTP, lỗi TLS, lỗi xác thực, JSON hỏng | Có | Không | Báo cáo từ payload |

Mọi trạng thái khác `disabled` đều ghi `enrichment.status`, `rows_used` và `rest_latency_ms` trong phản hồi. Lỗi enrichment không bao giờ biến thành mã lỗi `LLM_*`.

## 5. Đối chiếu hợp đồng bằng chứng với code

Đã đối chiếu [llm_client.py](../ai-service/llm_client.py):

- Bộ kiểm tra bằng chứng ở dòng 123–128 chỉ tra `alert.context.get(item.field)`. Ngày 3 thêm nhánh riêng cho `source == "enrichment"`. Nhánh payload giữ nguyên.
- Cổng verdict kết luận (dòng 119–122) dựa trên `missing_context()` của payload. Enrichment **không** bù được trường bắt buộc. Với PS-001, `CommandLine` vẫn phải có trong payload.
- `mock_llm_triage` chỉ trả bằng chứng `EventCode`. Ngày 3 thêm bằng chứng `ctx-1` khi `status = ok`.
- `SOC_TIER1_PROMPT` chưa nói gì về `enrichment`. Ngày 3 viết bản mới, dùng cho cả hai lượt.

## 6. Trường ngữ cảnh cho các luật còn lại

| Luật | Payload đã có | Ngữ cảnh cần từ REST | Index |
|---|---|---|---|
| PS-001 (làm tuần 7) | ScriptBlock (trong `CommandLine`), User, host, ScriptBlockId | Sysmon 1 của chính tiến trình PowerShell: Image, CommandLine, ParentImage, ParentCommandLine. Sysmon 1 của tiến trình con. Sysmon 10 do tiến trình đó gây ra. Sysmon 3 và 11 nếu có (lab hiện chưa ghi quanh alert) | `windows_powershell` (bước tra ProcessID), `windows_sysmon` |
| CD-001 (bản nháp tuần 7) | TargetImage, GrantedAccess | Sysmon 1 của tiến trình nguồn (SourceProcessGUID): Image, CommandLine, ParentImage. Sysmon 11: file `.dmp` được tạo. Sysmon 7: nạp `dbghelp.dll`/`dbgcore.dll` | `windows_sysmon`, `external_validation` |
| PERSIST-REVIEW (tuần 8) | activity_type, TaskName | Sysmon 1: tiến trình tạo task (`schtasks.exe` và tiến trình cha). Sysmon 13: khóa Run được ghi. 4698: TaskContent | `windows_sysmon`, `windows_security` |
| BF-001 (tuần 8) | src_ip, failed_events | 4624 thành công từ cùng `src_ip` sau chuỗi lỗi. 4740 khóa tài khoản. 4625 đếm theo TargetUserName | `windows_security` |

## 7. Phát hiện ngày 1 và quyết định

### 7.1. License Trial hết hạn ngày 2026-12-04

Splunk đang chạy bản Enterprise Trial. Khi hết hạn và chuyển sang Free, Splunk không còn user/role riêng và không còn alert theo lịch. Tài khoản chỉ đọc ở mục 2 sẽ mất tác dụng, và cả đường alert → webhook của tuần 8 cũng bị ảnh hưởng.

**Đã xử lý ngày 2026-12-01.** Đã nạp Splunk Developer Personal License. Kiểm tra bằng REST:

- nhóm license đang hoạt động là `Enterprise`, quota 10 GB/ngày, trạng thái `VALID`, hết hạn 2027-05-30;
- `isTrial = false`, `licenseState = OK`, không có cảnh báo license;
- tài khoản `soc_triage_reader` vẫn hoạt động, quyền vẫn chỉ là `search`.

License này còn hạn tới hết dự án. Ghi vào báo cáo cuối: license Developer chỉ dùng cho mục đích cá nhân, không phân phối lại.

### 7.2. Lọc ngữ cảnh theo tiến trình thay vì theo cửa sổ thời gian

Lọc theo máy và ±5 phút trả 81–303 sự kiện Sysmon 1. Đa số không liên quan, vì lab chạy nhiều bài kiểm thử gần nhau. Nếu chỉ lấy 30 dòng gần nhất, LLM sẽ nhận nhiễu. Kiểm tra trên alert demo cho thấy cách nối theo tiến trình hoạt động:

- Sự kiện 4104 có field `ProcessID`, giá trị bị bọc dấu nháy đơn (`'5188'`), phải bỏ nháy trước khi dùng.
- `ProcessID` khớp với `ProcessId` của Sysmon 1 cùng máy, ra đúng `powershell.exe`.
- **PID bị dùng lại:** trong 10 phút, PID `3568` khớp hai tiến trình khác nhau (`powershell.exe` và `splunk-admon.exe`). Vì vậy phải lọc thêm `Image` là `powershell.exe`/`pwsh.exe`, rồi lấy tiến trình được tạo gần nhất trước `_time`.

Truy vấn ngữ cảnh PS-001 chốt như sau:

1. Từ `ScriptBlockId` trong payload, tra sự kiện 4104 cùng máy trong ±1 giây để lấy `ProcessID`. `ScriptBlockId` phải khớp định dạng GUID.
2. Lấy Sysmon 1 của tiến trình đó, gồm `ProcessId` khớp và `Image` là PowerShell, tạo trước `_time` trong cửa sổ. Sau đó lấy tiến trình con (`ParentProcessId`) và Sysmon 10 (`SourceProcessId`) trong ±5 phút.
3. Gộp bước 1 và 2 thành một lần gọi REST bằng subsearch.
4. Nếu không tìm được `ProcessID`, trả `status = empty`. Không quay về lọc theo cả cửa sổ.

Hệ quả cho code:

- `PS-001.spl` đã xuất `ScriptBlockId` trong payload, nhưng `CONTEXT_FIELDS` trong `schemas.py` bỏ field này. Ngày 3 đọc `ScriptBlockId` riêng cho enrichment, không thêm vào `alert.context`, để phản hồi khi tắt enrichment giữ nguyên như tuần 6.
- Fixture `ps-001-4104.json` cần thêm một `ScriptBlockId` tổng hợp.
- Không sửa `PS-001.spl` trong tuần 7, vì bộ luật đang đóng băng. Ghi đề xuất cho phiên bản sau: xuất `ProcessID` trực tiếp trong payload.

### 7.3. `external_validation` chưa có thời gian sự kiện

Cả 6.026 sự kiện trong `external_validation` có cùng `_time` và cùng `_indextime`. Lúc nạp, Splunk không đọc được thời gian gốc của OTRF, nên truy vấn theo thời gian sự kiện sẽ trả toàn bộ index. Việc thử OTRF ở ngày 6 vì vậy bị chặn, chuyển sang tuần 8: nạp lại có trích thời gian gốc trước khi chạy ablation ngoài lab.

### 7.4. Alert trùng giữa hai nhánh của PS-001

Alert Sysmon 1 lúc `1795377154.889` và alert 4104 lúc `1795377155.247` cách nhau 0,4 giây, cùng máy, nhiều khả năng là cùng một hoạt động. Hai alert có `event_key` khác nhau, vì `event_key` định danh sự kiện, không định danh hoạt động. Tuần 7 không xử lý trùng. Ghi lại để tuần 8 quyết định cách đếm khi tính số liệu.

### 7.5. Role mới tự nhận quyền ghi

Script tạo role chỉ xin capability `search`, nhưng Splunk 10.6 tự gán thêm cho mọi role mới năm capability: `run_collect`, `run_mcollect`, `edit_own_objects`, `list_all_objects`, `schedule_rtsearch`. Hai capability đầu cho phép lệnh `| collect` ghi sự kiện vào index. Vì vậy role chưa thật sự chỉ đọc.

Quá trình sửa:

1. Ghi `disabled` qua `/services/configs/conf-authorize/...` không có tác dụng. Cấu hình rơi vào app `search`, trong khi role nằm ở `etc/system/local`, nơi có độ ưu tiên cao hơn.
2. Ghi vào namespace `system` thì cập nhật đúng file, nhưng Splunk vẫn dùng quyền cũ trong bộ nhớ. Không có endpoint `_reload` cho role.
3. Gọi `POST /services/authorization/roles/soc_triage_ro` với `capabilities=search` và `srchTimeWin=3600` thì có hiệu lực ngay. Endpoint này không nhận `srchMaxTime`, nên giá trị đó chỉ nằm trong file và có hiệu lực sau lần restart kế tiếp.

Đã kiểm tra bằng chính tài khoản `soc_triage_reader`:

- capability thực tế chỉ còn `search`;
- yêu cầu quét 2 giờ bị Splunk cắt còn khoảng 1 giờ;
- truy vấn ±5 phút trên alert demo chạy được.

Cho tới khi restart, dịch vụ triage tự giới hạn thời gian ở phía client: timeout REST 5 giây, cộng tham số `max_time` của search.

**Bài học cho threat model:** không tin tham số lúc tạo role. Phải kiểm tra quyền thực tế bằng chính tài khoản đó sau khi tạo.

Còn một stanza `role_soc_triage_ro` thừa trong `apps/search/local/authorize.conf`, để lại từ bước 1. Stanza chỉ chứa giá trị siết quyền nên vô hại. Chưa xóa, để dọn cuối tuần.
