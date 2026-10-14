#!/usr/bin/env bash
# Chạy toàn bộ kịch bản tấn công, kiểm tra alert, ghi kết quả vào evaluation/results.csv.
# Khung sườn — hoàn thiện logic thật ở tuần 8, khi có đủ SPL (tuần 3-5) và
# dịch vụ AI + baseline (tuần 6-7) để so sánh.
#
# Điều kiện trước khi chạy:
#   - Snapshot clean-baseline sẵn sàng cho cả 2 VM (xem lab/snapshots.md)
#   - .env đã nạp: set -a; source .env; set +a
#   - evaluation/ground_truth.csv và evaluation/splits.csv đã có (commit trước kết quả đầu tiên)

set -euo pipefail
cd "$(dirname "$0")/.."

RESULTS_FILE="evaluation/results.csv"
RUN_TIMESTAMP="$(date -u +%FT%TZ)"

echo "=== tests/run_all.sh — bắt đầu $RUN_TIMESTAMP ==="

# TODO (tuần 8):
# 1. Khôi phục snapshot clean-baseline cho WIN10-CLIENT (và DC-SERVER nếu kịch bản cần)
#    — hiện chưa có API tự động hóa hypervisor trong script này; làm thủ công hoặc
#      gọi CLI của VirtualBox/VMware nếu đã chọn công cụ cụ thể.
# 2. Với mỗi kịch bản cốt lõi (powershell, persistence, credential-dumping, bruteforce-rdp-smb)
#    và mỗi biến thể (attacks/*/variants/):
#      a. Chạy kịch bản (run.ps1 trên VM qua WinRM/PsExec, hoặc run.sh từ máy này)
#      b. Đợi vài giây cho log được index (xem ENRICHMENT_DELAY_SECONDS trong .env)
#      c. Gọi tests/verify_alert.sh để kiểm tra alert đã bắn qua Splunk REST API chưa
#      d. Ghi một dòng vào $RESULTS_FILE: kịch bản, biến thể, thật/giả, pipeline (ai/baseline),
#         đúng severity/technique, độ trễ, lỗi/timeout
# 3. Lặp lại với attacks/benign/*.ps1 và benign/*.ps1 để đo false positive.
# 4. Khôi phục lại clean-baseline sau khi xong.

echo "=== Khung sườn — chưa triển khai logic thật. Xem TODO trong file này. ==="
echo "Kết quả dự kiến ghi vào: $RESULTS_FILE"
