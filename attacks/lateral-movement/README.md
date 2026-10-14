# Lateral Movement (T1021) — kịch bản mở rộng, CHƯA triển khai

- **MITRE:** T1021 – Remote Services (ví dụ T1021.001 RDP, T1021.002 SMB/Admin Shares, hoặc T1021.006 WinRM)
- **Trạng thái:** **Cổng quyết định ở cuối tuần 4** (theo kế hoạch 10 tuần): nếu đến lúc đó 4 kịch bản cốt lõi và brute force/nmap chưa ổn định, bỏ hẳn kịch bản này và ghi lý do vào `docs/devlog.md`.
- **Yêu cầu hạ tầng:** Cần cả `WIN10-CLIENT` và `DC-SERVER` cùng chạy, và một đường di chuyển hợp lệ giữa hai máy (ví dụ tài khoản thử nghiệm có quyền trên cả hai, hoặc share SMB).

## Vì sao chưa viết script

Kịch bản này phụ thuộc vào cấu hình domain thực tế (tài khoản, share, quyền) mà đến thời điểm này repo chưa cố định. Viết script trước khi hạ tầng ổn định dễ tạo ra kịch bản không chạy được hoặc chạy sai cách.

## Việc cần làm nếu quyết định giữ kịch bản này (sau cổng quyết định tuần 4)

1. Chọn một kỹ thuật con cụ thể (khuyến nghị T1021.002 – SMB/Admin Shares, dễ thiết lập nhất với PsExec hoặc `Invoke-Command`).
2. Tạo tài khoản thử nghiệm có quyền hợp lệ trên cả hai máy.
3. Viết `run.ps1` theo đúng khuôn mẫu các kịch bản khác (dot-source `_common.ps1`, dispatch `-Variant`).
4. Cập nhật bảng trong `attacks/README.md` và `docs/attack-scenarios.md`.

## Dấu vết kỳ vọng (tham khảo, cần xác nhận lại sau khi chọn kỹ thuật con)

| Nguồn | EID | Ghi chú |
|---|---|---|
| Security | 4624 | LogonType 3 (Network) trên máy đích, từ máy nguồn trong lab |
| Sysmon | 1 | Tiến trình thực thi từ xa (ví dụ `PSEXESVC.exe`, `wsmprovhost.exe`) |
