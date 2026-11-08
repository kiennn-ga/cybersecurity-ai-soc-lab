#!/usr/bin/env bash
# Orchestrator cho T1110 – Brute Force RDP/SMB.
# Chạy từ máy tấn công (WSL2), KHÔNG chạy trên VM.
set -euo pipefail
source "$(dirname "$0")/../_common.sh"

source "$(dirname "$0")/variants/rdp.sh"
source "$(dirname "$0")/variants/smb.sh"

VARIANT="${1:-help}"

banner "T1110 – Brute Force RDP/SMB (orchestrator)"
log "Biến thể: $VARIANT"

case "$VARIANT" in
  rdp|rdp-b1|rdp-lockout) shift; run_rdp_bruteforce "$VARIANT" "$@" ;;
  smb)  run_smb_bruteforce ;;
  all) echo 'REFUSING: run B1 and B2 separately; all no longer runs RDP.' >&2; exit 1 ;;
  *) echo "Usage: bash $0 rdp-b1|rdp-lockout STATE_JSON SESSION_ID; or explicit legacy smb" >&2; exit 1 ;;
esac

log "Kết thúc orchestrator."
echo ""
echo "Kiểm tra Splunk:"
echo "  index=windows_security host=WIN10-CLIENT EventCode=4625 | stats count by src_ip"
