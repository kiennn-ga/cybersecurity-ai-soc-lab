#!/usr/bin/env bash
# ĐƯỢC GỌI bởi run.sh. KHÔNG chạy trực tiếp.
run_rdp_bruteforce() {
  if [[ $# -ne 3 || "$1" == rdp ]]; then
    echo 'Use rdp-b1|rdp-lockout STATE_JSON SESSION_ID. No bulk wordlist execution.' >&2
    return 1
  fi
  local script_dir rc=0
  script_dir="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
  log "START $1 account=$TARGET_USER target=$TARGET_IP state=$2 session=$3"
  python3 "$script_dir/rdp_step.py" "$1" "$2" "$3" || rc=$?
  log "END $1 runner_exit=$rc; verify DC and logs before another invocation"
  return "$rc"
}
