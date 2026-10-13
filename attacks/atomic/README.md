# Atomic Red Team

Framework kiểm thử phát hiện mã nguồn mở (MITRE/Red Canary), dùng để chạy các test đã công bố thay vì tự viết lại kỹ thuật tấn công — đặc biệt cho `credential-dumping/` (xem README của kịch bản đó).

## Cài đặt (trên từng VM, PowerShell quyền Administrator)

```powershell
IEX (IWR 'https://raw.githubusercontent.com/redcanaryco/invoke-atomicredteam/master/install-atomicredteam.ps1' -UseBasicParsing)
Install-AtomicRedTeam -getAtomics -Force
```

Ghi lại **phiên bản module** đã cài vào `lab/win10-endpoint.md` / `lab/win-server.md` để kết quả tái lập được. Thư mục atomics tải về (thường tại `C:\AtomicRedTeam\`) **không** commit vào repo — đã nằm trong `.gitignore`.

## Danh sách test đã chọn

Xem [selected-tests.md](selected-tests.md).

## Chạy nhanh nhiều test

```powershell
powershell -ExecutionPolicy Bypass -File run_atomic_tests.ps1 -TestNumbers T1003.001
powershell -ExecutionPolicy Bypass -File run_atomic_tests.ps1 -TestNumbers T1003.001 -Cleanup
```

Với các kịch bản đã có orchestrator riêng (ví dụ `credential-dumping/run.ps1`), ưu tiên dùng orchestrator đó thay vì gọi trực tiếp ở đây, vì nó đã gắn đúng guard và log theo khuôn chung của project.
