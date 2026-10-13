#!/usr/bin/env bash
# T1046 – Network Service Scan. Chạy từ máy tấn công, nhắm vào VM lab.
set -euo pipefail
source "$(dirname "$0")/../_common.sh"

banner "T1046 – Network Service Scan"
log "Quét $TARGET_IP"

nmap -sS -sV -T4 "$TARGET_IP" -oN "${LAB_LOG_DIR}/nmap-${TARGET_IP}.txt"

log "Xong. Mong đợi: Sysmon EID 3 lẻ tẻ trên VM đích (Sysmon không thấy gói quét, chỉ thấy kết nối khớp luật ProcessAccess/NetworkConnect nếu có tiến trình khớp)."
echo ""
echo "Lưu ý: dấu vết quét cổng chủ yếu nằm ở Windows Firewall log, không phải Sysmon."
echo "Nếu muốn phát hiện quét cổng tốt hơn, cân nhắc bật Windows Firewall logging (xem docs/limitations.md)."
