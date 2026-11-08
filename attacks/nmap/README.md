# Network Service Scan — T1046

## Trạng thái đã xác nhận

Theo kết quả người vận hành cung cấp ngày 04/11/2026: Security 5152 đã vào index windows_security. Không cần thêm index hoặc monitor pfirewall.log cho luật hiện tại. Chưa chạy lại trong phiên cập nhật repo này.

## Mẫu đã kiểm thử — chạy trên WSL

```bash
nmap -sT -Pn -n -T3 -p 22,80,135,139,443,445,3389,5985,8080,8443 192.168.53.20
```

scan.sh hiện dùng -sS -sV -T4, không cùng cấu hình trên; không suy kết quả đánh giá sang script đó.

## Telemetry và phát hiện

WIN10 đã bật firewall cả ba profile và audit failure Filtering Platform Packet Drop. Security 5152 có Protocol=6, SourceAddress, DestAddress, DestPort; nguồn WSL thấy là 192.168.53.1.

Pktmon ngày 03/11 xác nhận đủ 10 cổng nhận SYN; pfirewall.log chỉ ghi DROP 135,139,445. FilterRTID/layer chỉ là quan sát của lần thử, không coi ID là cố định hoặc suy ra nguyên nhân nội bộ.

SPL đã kiểm thử: [nmap_port_scan.spl](../../splunk-config/queries/nmap_port_scan.spl). Gom theo phút, host, IP nguồn/đích; cảnh báo khi có ít nhất 10 cổng TCP đích khác nhau bị chặn. Kết quả: [evaluation.md](../../docs/evaluation.md).

Luật là heuristic quét cổng, không nhận diện riêng Nmap. Chỉ bao phủ TCP bị WFP chặn; có thể bỏ sót quét chậm, qua ranh giới phút hoặc lưu lượng được cho phép. Audit 5152 có thể tạo nhiều log và hiện vẫn bật theo người vận hành.

## Dọn dẹp

Quét không tạo service/file trên VM. Ghi lại mọi thay đổi audit/firewall nếu hoàn nguyên sau bài thử.
