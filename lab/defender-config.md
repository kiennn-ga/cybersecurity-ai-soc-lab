# Cấu hình Microsoft Defender

Mục đích: Defender có thể chặn hoặc không chặn một kịch bản tấn công, và điều đó thay đổi dữ liệu thu được. Ghi cấu hình để **kết quả đánh giá tái lập được**. Mỗi lần thay đổi phải ghi ngày và lý do.

## Cấu hình khi đánh giá

| Mục | WIN10-CLIENT | DC-SERVER |
|---|---|---|
| Real-time protection | `Tắt` | `Tắt` |
| Tamper Protection | `Tắt` | `Tắt` |
| Cloud-delivered protection | `Tắt` | `Tắt` |
| Automatic sample submission | `Tắt` | `Tắt` |
| Thư mục loại trừ (exclusion) | `Chưa có` | `Chưa có` |
| Phiên bản signature / ngày cập nhật | `1.459.673.0/ 2026-10-11 04:16` | `1.459.673.0/ 2026-10-11 18:16` |

## Lệnh kiểm tra

```powershell
Get-MpComputerStatus | Select-Object RealTimeProtectionEnabled, IsTamperProtected, AntivirusSignatureVersion, AntivirusSignatureLastUpdated
Get-MpPreference | Select-Object ExclusionPath, ExclusionProcess, MAPSReporting, SubmitSamplesConsent
```

## Nguyên tắc

- Giữ cấu hình Defender **cố định trong suốt đợt đánh giá** (tuần 8); không thay đổi giữa chừng.
- Chỉ thêm exclusion cho thư mục chứa công cụ kiểm thử khi cần, và ghi vào bảng trên.
- Không tắt Tamper Protection hay Defender trên máy dùng cho mục đích khác ngoài lab.
- Ghi kết quả vào `evaluation/runs/` cho mỗi lần chạy (cấu hình Defender và phiên bản signature).

## Nhật ký thay đổi

| Ngày | Máy | Thay đổi | Lý do |
|---|---|---|---|
| 2026-10-09 | WIN10-CLIENT | Tắt Real-time, Tamper, Cloud-delivered, Auto sample | Chuẩn bị viết rule SPL (Tuần 2-4), tránh Defender chặn công cụ tấn công |
| 2026-10-09 | DC-SERVER | Tắt Real-time, Tamper | Như trên |
| 2026-10-12 | WIN10-CLIENT | Defender tự bật lại Real-time sau update/reboot | Windows Update chạy nền |
| 2026-10-12 | DC-SERVER | Defender tự bật lại Real-time sau update/reboot | Windows Update chạy nền |
| 2026-10-12 | Cả 2 | Tắt lại + đặt registry `DisableRealtimeMonitoring=1` để không tự bật lại | Khắc phục triệt để |

## Nhận xét

Chưa chạy thử kịch bản nào. Sẽ cập nhật khi chạy Atomic Test ở Tuần 2-3.
