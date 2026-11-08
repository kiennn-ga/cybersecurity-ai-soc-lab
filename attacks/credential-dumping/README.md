# Credential Dumping (T1003.001)

## Replay tuần 4 của ứng viên v2

Self-test tổng hợp đã PASS; benign 04/11/2026 giữ 11 dòng sau dedup, tách 3 ưu tiên/8 review. Replay nguồn lịch sử 17–19/10 UTC trả 22 dòng; ảnh hiện thấy các mask 0x1410/0x10147a/0x1010/0x1fffff/0x1f3fff được giữ cùng Event 1 thiếu GrantedAccess. Không suy mọi dòng là attack, mọi biến thể đều đã kiểm hoặc so 22 với 11 của phiên bản cũ như cùng một phép đo. Không cần chạy lại dump. Xem docs/evaluation.md và splunk-config/V2-VALIDATION.md.

Mốc 04:14 trên ảnh lịch sử là _time hiển thị; ký hiệu Z ở phần Validation Results cũ chưa được xác minh bằng raw UTC/epoch. Query replay dùng khoảng epoch rộng để tránh dựa vào giả định timezone này.

- **Mục tiêu:** Sinh telemetry cho truy cập bộ nhớ LSASS (Sysmon EID 10, luật đã bật trong `sysmon/sysmonconfig.xml`).
- **Máy chạy:** Trực tiếp trên VM (`WIN10-CLIENT` hoặc `DC-SERVER`).
- **MITRE:** T1003.001 – OS Credential Dumping: LSASS Memory
- **Điều kiện trước:**
  - Snapshot `clean-baseline`.
  - Sysmon đã bật rule `ProcessAccess` cho `lsass.exe` (xem `sysmon/README.md`, mục LAB MODIFICATION).
  - Đã cài Atomic Red Team PowerShell module (xem `attacks/atomic/README.md`).

## Vì sao không có `variants/` tự viết

Kỹ thuật truy cập LSASS được thực hiện **bởi test đã công bố của Atomic Red Team** (`T1003.001`), không phải script tự viết trong repo này. Lý do:
- Đây là framework kiểm thử phát hiện mã nguồn mở, được MITRE/Red Canary duy trì, hành vi của từng test được tài liệu hóa công khai trên GitHub (`redcanaryco/atomics`).
- Giữ logic kỹ thuật ở một framework bên ngoài, đã kiểm chứng, dễ cập nhật và dễ giải thích trong báo cáo hơn là tự duy trì một script tương đương.
- Thống nhất với `atomic/` — nơi bạn quản lý danh sách test Atomic Red Team đã chọn cho cả project.

## Cách chạy

```powershell
cd C:\path\to\cybersecurity-ai-soc-lab\attacks\credential-dumping
powershell -ExecutionPolicy Bypass -File run.ps1          # chạy test
powershell -ExecutionPolicy Bypass -File run.ps1 -Cleanup # dọn dẹp sau khi kiểm tra Splunk
```

## Dấu vết kỳ vọng

| Nguồn | EID | Trường | Giá trị mong đợi |
|---|---|---|---|
| Sysmon | 10 | TargetImage | kết thúc bằng `\lsass.exe` |
| Sysmon | 10 | SourceImage | tiến trình thực hiện test (xem chi tiết test T1003.001 trên atomics) |
| Sysmon | 11 | TargetFilename | file `.dmp` nếu test tạo file dump — kiểm tra và xóa khi dọn dẹp |

## Dấu vết quan sát được

(Điền sau khi chạy thật)

- [ ] EID 10 — thời điểm _____, SourceImage: _____

Index/Host: `windows_sysmon` / `WIN10-CLIENT` hoặc `DC-SERVER`.

## Dọn dẹp

```powershell
powershell -ExecutionPolicy Bypass -File run.ps1 -Cleanup
```
Kiểm tra thủ công không còn file `.dmp` sót lại (`.gitignore` đã chặn `*.dmp`, nhưng vẫn nên xóa khỏi VM). Đầy đủ: khôi phục snapshot `clean-baseline`.

## Lưu ý Defender

Rất có khả năng bị chặn nếu Defender real-time đang bật — đây là hành vi mong đợi của kỹ thuật này. Ghi kết quả (bị chặn hay không) vào `lab/defender-config.md`, vì nó ảnh hưởng trực tiếp đến detection rate khi đánh giá.

## Dấu vết quan sát được (Validation Results)

- **Thời gian kiểm thử:** 2026-10-18T04:14:00Z
- **Kỹ thuật kiểm thử:** T1003.001 (OS Credential Dumping: LSASS Memory)
- **Công cụ / Biến thể đã kích hoạt:**
  1. `comsvcs.dll` MiniDump (`rundll32.exe`)
  2. `Out-Minidump.ps1` & `Invoke-Mimikatz` (`powershell.exe`)
  3. LOLBin `rdrleakdiag.exe /fullmemdmp`
  4. `procdump_renamed.ps1` (`diagtrack_helper.exe`)
- **Sự kiện ghi nhận trên Splunk (11 events sau khi dedup):**
  - `Sysmon EventCode=10`: Ghi nhận truy cập trực tiếp vào `C:\Windows\system32\lsass.exe` với `GrantedAccess` (`0x1410`, `0x10147a`, `0x1010`, `0x1fffff`, `0x1f3fff`).
  - `Sysmon EventCode=1`: Ghi nhận dòng lệnh khởi tạo tiến trình dump bộ nhớ LSASS.
- **Minh chứng Splunk:** Xem ảnh `docs/images/week3/rule3_credential_dumping.png`.
