# Snapshot và quy trình khôi phục

Snapshot giúp mỗi lần chạy tấn công bắt đầu từ cùng một trạng thái sạch. Đây là điều kiện để kết quả đánh giá tái lập được.

## Quy ước đặt tên

Snapshot chuẩn dùng cho lab: `Win10_Base_Clean1` và `DC01_Base_Clean` (tạo ngày 08/10/2026). Đây là điểm xuất phát cho mọi đợt chạy tấn công.

Các snapshot cũ hơn (ngày 04-05/10) giữ làm dự phòng, không dùng trong đánh giá chính.

## Danh sách snapshot

| Tên | VM | Ngày | Trạng thái lúc chụp | Dùng cho |
|---|---|---|---|---|
| `Win10_Base_Clean1` | WIN10-CLIENT | 2026-10-08 11:04 | Sysmon + UF đã cài, audit policy 6/6, Defender OFF, log về Splunk, chưa chạy tấn công | Điểm xuất phát mỗi lần chạy |
| `Win10_Base_Clean` | WIN10-CLIENT | 2026-10-08 11:01 | Trước khi có `Win10_Base_Clean1` | (dự phòng, ít dùng) |
| `Win10-Fresh-ToolsInstalled` | WIN10-CLIENT | 2026-10-05 01:05 | Vừa cài Sysmon/UF, chưa cấu hình audit | (dự phòng) |
| `DC01_Base_Clean` | DC-SERVER | 2026-10-08 10:55 | DC đã cấu hình, PSO threshold 20, Sysmon + UF đã cài, audit policy 6/6, Windows Update Disabled | Điểm xuất phát mỗi lần chạy |
| `DC-Sysmon-Ready` | DC-SERVER | 2026-10-04 09:02 | Vừa cài Sysmon | (dự phòng) |
| `DC Configured - lab.local` | DC-SERVER | 2026-10-04 02:52 | DC đã join lab.local | (dự phòng) |
| `Fresh Install - Renamed DC` | DC-SERVER | 2026-10-04 02:24 | Vừa cài Windows Server | (dự phòng) |
## Quy trình mỗi đợt tấn công

1. Khôi phục VM về snapshot:
   - WIN10-CLIENT → `Win10_Base_Clean1`
   - DC-SERVER → `DC01_Base_Clean`
2. Bật VM, chờ forwarder kết nối lại, kiểm tra log mới về Splunk.
3. Kiểm tra đồng hồ VM đồng bộ với máy host (lệch giờ làm sai thời gian phát hiện).
4. Chạy kịch bản tấn công.
5. Thu kết quả, ghi vào `evaluation/`.
6. Khôi phục về snapshot trên trước đợt tiếp theo.
## Lưu ý

- Khôi phục snapshot làm VM quay về trạng thái cũ, **không** xóa dữ liệu đã nằm trong Splunk (Splunk chạy ngoài VM). Cần ghi mốc thời gian mỗi lần chạy để tách dữ liệu các lần khác nhau.
- Hết hạn bản Evaluation (nếu dùng): ghi ngày hết hạn vào `lab/win10-endpoint.md` và `lab/win-server.md`, tạo snapshot trước khi hết hạn.
- Snapshot chiếm nhiều ổ đĩa; xóa snapshot cũ không còn dùng. **Không commit file VM hay snapshot** vào repo.
