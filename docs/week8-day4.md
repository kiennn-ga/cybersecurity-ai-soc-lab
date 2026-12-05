# Tuần 8, ngày 4: chạy thử ca benign dễ nhầm và buổi holdout

## 1. Chạy thử ca benign dễ nhầm (2026-12-05, 17:20–18:25Z)

Mục đích: biết trước mỗi ca ở [protocol](week8-eval-protocol.md) mục 5.8 sinh bao nhiêu alert. **Không chạy A, B hay B- trên các alert này.** Chúng không vào `splits.csv` hay tập nào. Holdout phải bắt đầu sau `18:35Z`.

**Chuẩn bị:**

- WIN10-CLIENT trước đó lấy giờ từ CMOS, lệch DC khoảng −0,8 giây. Đã chuyển sang lấy giờ từ DC (`w32tm /config /syncfromflags:domhier`). Độ lệch nhỏ hơn nhiều so với biên −1/+2 phút, nên không ảnh hưởng nhãn tuning.
- Tài khoản BF dành riêng là một tài khoản domain thường, tạo mới hôm nay. `Lockout threshold: Never`.

**Dựng alert:**

```
build_alert_set.py --name trial-benign --slice-minutes 5 --earliest 2026-12-05T17:20:00Z --latest 2026-12-05T18:25:00Z
```

| Ca | Máy | Alert theo thiết kế | Ghi chú |
|---|---|---|---|
| `ps-encoded-inventory` | WIN10 | 1 (PS-001, Sysmon 1) | đúng |
| `ps-portal-status` | WIN10 | 1 (PS-001, Sysmon 1) | đúng; Splunk Web không trả lời (timeout), không ảnh hưởng alert |
| `ps-agent-config` | WIN10 | 1 (PS-001, 4104) | đúng |
| `pr-inventory-task` | WIN10 | 1 (Sysmon 1) | **thiếu 4698**: WIN10 không gửi event 4698 nào trong cả buổi |
| `pr-securityhealth-run` | WIN10 | 2 (Sysmon 1, Sysmon 13) | đúng |
| `cd-lsa-modules` | WIN10 | 2 (Sysmon 10, quyền `0x1410` và `0x1fffff`) | thiết kế ghi 1, nay sửa thành 2 |
| `cd-system-hive-backup` | WIN10 | 1 (Sysmon 1) | đúng |
| `cd-lsa-modules` | DC | **0** | Sysmon trên DC không ghi event 10 nào; run 2 chuyển sang WIN10 |
| `cd-system-hive-backup` | DC | 1 (Sysmon 1) | đúng |
| `bf-saved-credential` | WIN10 → DC | 1 (6 lần sai) | đúng; `_time` = đầu khung, sớm hơn `BEGIN` |
| `bf-typos-then-success` | WIN10 → DC | 1 (5 lần sai, rồi 4624) | lần chạy đầu: 4624 có, nhưng `SYSVOL` từ chối kết nối (UNC hardening với NTLM); đổi share sang `Dept` |
| `bf-typos-then-success` (lần 2) | WIN10 → DC | 1 (5 lần sai, rồi 4624) | đúng, không lỗi |

**Alert ngoài thiết kế (6; cộng 13 alert theo thiết kế là 19):**

- 1 alert `wmiprvse.exe` → lsass (`0x1410`), cùng giây với `tasklist.exe`. `tasklist /m` lấy dữ liệu qua WMI.
- 3 alert `MsMpEng.exe` → lsass (Defender).
- 2 alert PS-001 từ 4104 lúc `17:36:08–09`, là mã nội bộ của một module PowerShell (chuỗi `Invoke-Expression` trong phần kiểm tra lệnh gọi). Hai alert này nằm ngoài cửa sổ mọi run.

**Thay đổi trước holdout:**

- `run.ps1`:
  - ca BF luôn chờ tới đầu khung 5 phút kế tiếp;
  - bỏ cặp (`cd-lsa-modules`, DC-SERVER).
- Hai script BF dùng share `Dept`.
- Bảng run CD: run 2 của `cd-lsa-modules` chuyển sang WIN10.
- Protocol §5.8:
  - số alert kỳ vọng thành khoảng 24;
  - alert BF khớp run theo `first_seen`/`last_seen`.
- **Audit 4698 trên WIN10 (đã sửa):**
  - WIN10 để `Other Object Access Events` ở `No Auditing`. Bật bằng `auditpol` bị `gpupdate` đặt lại, vì bộ audit áp từ chính sách (Default Domain Policy + Local Group Policy) không khai báo mục này.
  - Đã thêm `Audit Other Object Access Events: Success` vào Local Group Policy của WIN10, cùng chỗ với các audit khác của lab.
  - Kiểm tra: task `OpsAuditCheck` tạo rồi xóa lúc `18:51:41Z`. Splunk có 4698 và 4699 của task này, cùng 4719 (đổi chính sách audit) lúc `18:50:31Z`.
  - Như vậy lab trở về điều kiện lúc dựng tuning, khi có 20 event 4698.
- **Mốc holdout:** `--earliest` từ `2026-12-05T19:05:00Z` trở đi, sau lần kiểm tra cuối ít nhất 10 phút.
- **Alert `wmiprvse.exe` (quyết định 2026-12-06):** gán `benign` khi nằm trong `[BEGIN, END]` của run `cd-lsa-modules`; ngoài khoảng đó là `unknown`. `cd-lsa-modules` kỳ vọng 3 alert mỗi run.
