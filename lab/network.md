# Mạng lab

> Điền các chỗ `<...>` bằng giá trị thật của bạn. Không để mật khẩu trong file này.

## Sơ đồ máy

| Máy | Vai trò | Hostname | IP | Ghi chú |
|---|---|---|---|---|
| Máy host | Chạy Splunk (Docker), dịch vụ AI, hypervisor | `LAPTOP-231K3QCJ` | `192.168.53.1` (IP trên mạng lab, theo `forwarder/outputs.conf`) | Cổng 9997 nhận log từ forwarder |
| VM Windows 10 | Endpoint nạn nhân chính | `WIN10-CLIENT` | `192.168.53.20` | Sysmon, Splunk UF |
| VM Windows Server | Domain Controller | `DC-SERVER` | `192.168.53.10` | Sysmon, Splunk UF; bật theo kịch bản |
| Máy tấn công | Chạy script tấn công | `WSL2` | `172.28.111.231` | Xem mục "IP nguồn" bên dưới |

- Hypervisor: `VMware® Workstation Pro 26H1u1` (phiên bản `26.0.1.25688693`)
- Kiểu mạng của VM: `NAT`
- Dải mạng lab: `192.168.53.0/24`

## Cổng sử dụng

| Cổng | Dịch vụ | Hướng | Ghi chú |
|---|---|---|---|
| 8000 | Splunk Web | Chỉ từ máy host (`127.0.0.1`) | |
| 8089 | Splunk REST API | Chỉ từ máy host (`127.0.0.1`) | Dùng cho kiểm thử và enrichment |
| 9997 | Splunk Receiving | VM → máy host | Windows Firewall trên host phải cho phép |

## Cô lập mạng

- [x] Các VM không ra Internet khi chạy tấn công
- [x] Máy tấn công chỉ tới được dải lab
- Cô lập một phần

    + Giữ NAT cho lab nội bộ.

    + Tắt Windows Update + tắt telemetry trên cả 2 VM.

    + Chặn outbound Internet qua Windows Firewall trên host (chỉ cho phép VM ↔ Host, VM ↔ VM).

    + Ưu: Kết quả tái lập tốt, vẫn cài được công cụ.

    + Nhược: Phải cấu hình firewall.

## Dữ liệu ngoài
- Splunk sẽ nhận thêm dữ liệu nạp trực tiếp (qua “Add Data”), không qua forwarder

## IP nguồn khi tấn công từ WSL2 / Docker

Khi máy tấn công chạy trong WSL2 hoặc Docker, kết nối tới VM thường đi qua NAT của máy host, nên log trên VM có thể ghi **IP nguồn là IP của host/gateway**, không phải IP riêng của máy tấn công. Ghi lại IP nguồn thực tế quan sát được trong log (Security 4625, Sysmon Event ID 3) để dùng khi viết SPL:

- IP nguồn quan sát được: `192.168.53.1 `

## Kiểm tra kết nối

```powershell
# Từ VM tới Splunk
Test-NetConnection 192.168.53.1 -Port 9997

# Kiểm tra tới Win10 (192.168.53.20)
ping -c 2 192.168.53.20
nmap -Pn -p 445,3389 192.168.53.20

# Kiểm tra tới DC01 (192.168.53.10)
ping -c 2 192.168.53.10
nmap -Pn -p 445,3389,389,88 192.168.53.10
```

Kết quả kiểm tra gần nhất (ngày 12/10/2026): đạt — 2 VM ping và scan port 445 thành công từ WSL2.
