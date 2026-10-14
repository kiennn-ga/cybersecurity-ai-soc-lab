# Credential Dumping (T1003.001)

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
