# Network Service Scan (T1046) — kịch bản mở rộng

- **Mục tiêu:** Sinh telemetry cho hành vi quét cổng.
- **Máy chạy:** Máy tấn công (WSL2), nhắm vào VM lab.
- **MITRE:** T1046 – Network Service Scan
- **Trạng thái:** Mở rộng — chỉ làm nếu còn thời gian sau 4 kịch bản cốt lõi (xem quyết định ở `docs/devlog.md`).

## Giới hạn đã biết

Sysmon **không ghi lại gói quét** của nmap, chỉ ghi `NetworkConnect` (EID 3) khi một tiến trình khớp luật trong `sysmonconfig.xml` thực hiện kết nối. Dấu vết quét cổng đáng tin cậy hơn nằm ở **Windows Firewall log**, hiện chưa được thu thập trong `forwarder/inputs.conf`. Trước khi viết SPL cho kịch bản này, cân nhắc:
- Bật kênh `Microsoft-Windows-Windows Firewall With Advanced Security/Firewall` trong forwarder, hoặc
- Chấp nhận detection rate thấp cho kịch bản này và ghi vào `docs/limitations.md`.

## Cách chạy

```bash
cd attacks/nmap
export TARGET_IP="<IP VM đích>"
export LAB_ALLOWED_TARGETS="$TARGET_IP"
./scan.sh
```

## Dấu vết kỳ vọng

| Nguồn | EID | Ghi chú |
|---|---|---|
| Sysmon | 3 | Chỉ nếu nmap dùng `-sV` khiến tiến trình đích phản hồi theo cách khớp luật |
| Windows Firewall (nếu bật) | — | Nguồn đáng tin cậy hơn, cần cấu hình thêm |

## Dấu vết quan sát được

(Điền sau khi chạy thật — có thể trống nếu đúng như giới hạn đã nêu)

## Dọn dẹp

Không để lại trạng thái trên VM. Không cần snapshot riêng.
