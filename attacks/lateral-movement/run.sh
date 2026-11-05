#!/usr/bin/env bash
set -euo pipefail
SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
usage() {
  echo 'Usage: run.sh check | run.sh execute SESSION_ID'
  echo 'Set TARGET_IP, LAB_ALLOWED_TARGETS, TARGET_DOMAIN and TARGET_USER explicitly.'
  echo 'check is offline; execute performs one fixed smbexec hostname invocation.'
}
case "${1:-help}" in
  help|-h|--help) usage; exit 0 ;;
  check) [[ $# -eq 1 ]] || { usage; exit 2; } ;;
  execute) [[ $# -eq 2 ]] || { usage; exit 2; } ;;
  *) usage; exit 2 ;;
esac
: "${TARGET_USER:?Set the authorized lab account explicitly}"
: "${TARGET_DOMAIN:?Set TARGET_DOMAIN explicitly}"
source "$SCRIPT_DIR/../_common.sh"
if [[ -z "${LATERAL_PYTHON:-}" ]]; then
  nxc_path="$(command -v nxc)" || { echo 'nxc not found; set LATERAL_PYTHON to its Python environment.' >&2; exit 1; }
  IFS= read -r nxc_shebang < "$nxc_path"
  LATERAL_PYTHON="${nxc_shebang#\#!}"
  LATERAL_PYTHON="${LATERAL_PYTHON%$'\r'}"
fi
[[ -x "$LATERAL_PYTHON" ]] || { echo 'Set LATERAL_PYTHON to the executable Python in the NetExec environment.' >&2; exit 1; }
exec "$LATERAL_PYTHON" "$SCRIPT_DIR/smbexec_hostname.py" "$@"
