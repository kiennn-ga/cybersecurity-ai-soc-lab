#!/usr/bin/env bash
# Common helpers for attack scripts – LAB ONLY
# Mọi script bash trong attacks/ phải source file này.
set -euo pipefail

# ─── Cấu hình target ─────────────────────────────────────────
# TARGET_IP không có giá trị mặc định: phải đặt rõ ràng để tránh chạy nhầm.
: "${TARGET_IP:?Hãy đặt TARGET_IP (IP của VM trong lab) trước khi chạy}"
export TARGET_IP
export TARGET_DOMAIN="${TARGET_DOMAIN:-LAB}"
export TARGET_USER="${TARGET_USER:-jdoe}"   # tài khoản thử nghiệm; mật khẩu lấy từ biến môi trường, không ghi vào script

LAB_ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
export LAB_LOG_DIR="${LAB_LOG_DIR:-${LAB_ROOT}/logs}"   # logs/ đã nằm trong .gitignore

# ─── Danh sách đích được phép (khớp CHÍNH XÁC từng IP) ───────
# Đặt LAB_ALLOWED_TARGETS="ip1 ip2" hoặc để mặc định lấy từ
# TARGET_WIN10_IP và TARGET_WINSERVER_IP trong .env (nạp .env trước: set -a; source .env; set +a).
LAB_ALLOWED_TARGETS="${LAB_ALLOWED_TARGETS:-${TARGET_WIN10_IP:-} ${TARGET_WINSERVER_IP:-}}"

is_ipv4() {
  local ip="$1" octet
  local -a octets
  [[ "$ip" =~ ^[0-9]{1,3}(\.[0-9]{1,3}){3}$ ]] || return 1
  IFS=. read -r -a octets <<< "$ip"
  for octet in "${octets[@]}"; do
    (( 10#$octet <= 255 )) || return 1
  done
  return 0
}

is_lab_target() {
  local ip="$1" allowed
  is_ipv4 "$ip" || return 1
  for allowed in $LAB_ALLOWED_TARGETS; do
    [[ "$ip" == "$allowed" ]] && return 0
  done
  return 1
}

# ─── GUARD: từ chối chạy nếu đích không nằm trong danh sách lab ──
if [[ -z "${LAB_ALLOWED_TARGETS// /}" ]]; then
  echo "❌ REFUSING: chưa khai báo LAB_ALLOWED_TARGETS (hoặc TARGET_WIN10_IP / TARGET_WINSERVER_IP)." >&2
  exit 1
fi
if ! is_lab_target "$TARGET_IP"; then
  echo "❌ REFUSING: TARGET_IP=$TARGET_IP không phải IPv4 hợp lệ hoặc không nằm trong danh sách lab." >&2
  echo "   Script này chỉ dùng cho lab cô lập, không dùng ngoài." >&2
  echo "   Đích được phép: ${LAB_ALLOWED_TARGETS}" >&2
  exit 1
fi

# ─── Tạo thư mục log nếu chưa có ─────────────────────────────
mkdir -p "$LAB_LOG_DIR"

# ─── Hàm log ─────────────────────────────────────────────────
log() { echo "[$(date -u +%FT%TZ)] $*" | tee -a "${LAB_LOG_DIR}/attacks.log"; }

# ─── Hàm in banner ───────────────────────────────────────────
banner() {
  echo "════════════════════════════════════════════════════════"
  echo "  $*"
  echo "  Target: ${TARGET_IP}  User: ${TARGET_USER}"
  echo "  Thời gian: $(date -u +%FT%TZ)"
  echo "════════════════════════════════════════════════════════"
}
