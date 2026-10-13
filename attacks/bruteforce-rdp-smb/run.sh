#!/usr/bin/env bash
# Orchestrator cho T1110 – Brute Force RDP/SMB.
# Chạy từ máy tấn công (WSL2), KHÔNG chạy trên VM.
set -euo pipefail
source "$(dirname "$0")/../_common.sh"

source "$(dirname "$0")/variants/rdp.sh"
source "$(dirname "$0")/variants/smb.sh"

VARIANT="${1:-all}"

banner "T1110 – Brute Force RDP/SMB (orchestrator)"
log "Biến thể: $VARIANT"

case "$VARIANT" in
  rdp)  run_rdp_bruteforce ;;
  smb)  run_smb_bruteforce ;;
  all)  run_rdp_bruteforce; run_smb_bruteforce ;;
  *) echo "Dùng: $0 [rdp|smb|all]" >&2; exit 1 ;;
esac

log "Kết thúc orchestrator."
echo ""
echo "Kiểm tra Splunk:"
echo "  index=windows_security host=WIN10-CLIENT EventCode=4625 | stats count by src_ip"
