# Brute Force RDP/SMB (T1110)

- **Mục tiêu:** Sinh telemetry Security 4625 (đăng nhập sai) hàng loạt, và 4740 nếu đạt ngưỡng khóa tài khoản.
- **Máy chạy:** Máy tấn công (WSL2), nhắm vào VM lab.
- **MITRE:** T1110 – Brute Force
- **Điều kiện trước:**
  - Snapshot `clean-baseline`.
  - Tài khoản thử nghiệm đã tạo trên VM đích, **không dùng tài khoản thật**.
  - Mật khẩu thật của tài khoản thử nghiệm KHÔNG nằm trong `wordlist.txt` (để brute force thất bại hết, đúng mục đích sinh 4625 — nếu muốn test cả trường hợp đoán đúng, thêm 1 dòng cuối file và ghi rõ trong devlog).
  - Đã xem `lab/win-server.md` để biết `LockoutThreshold` hiện tại (ảnh hưởng việc có sinh Event 4740 hay không).
  - `hydra` đã cài trong WSL2.

## Cách chạy

```bash
cd attacks/bruteforce-rdp-smb
export TARGET_IP="<IP VM đích>"
export TARGET_USER="<tài khoản thử nghiệm>"
export LAB_ALLOWED_TARGETS="$TARGET_IP"
./run.sh all     # hoặc: rdp | smb
```

## Dấu vết kỳ vọng (tách theo biến thể)

### rdp
| Nguồn | EID | Trường | Giá trị mong đợi |
|---|---|---|---|
| Security | 4625 | LogonType | 10 (RemoteInteractive) |
| Security | 4740 | TargetUserName | nếu đạt `LockoutThreshold` |

### smb
| Nguồn | EID | Trường | Giá trị mong đợi |
|---|---|---|---|
| Security | 4625 | LogonType | 3 (Network) |

## Dấu vết quan sát được

(Điền sau khi chạy thật)

- [ ] rdp: 4625 × ___ lần — thời điểm _____
- [ ] smb: 4625 × ___ lần — thời điểm _____

Index/Host: `windows_security` / `WIN10-CLIENT` hoặc `DC-SERVER`.

## Dọn dẹp

Không để lại trạng thái trên VM ngoài log và (có thể) tài khoản bị khóa. Mở khóa nếu cần test tiếp:

```powershell
Unlock-ADAccount -Identity <tài khoản thử nghiệm>   # nếu trên domain
```

Đầy đủ: khôi phục snapshot `clean-baseline`.

## Lưu ý Defender / Firewall

Windows Firewall hoặc Defender có thể throttle/chặn kết nối RDP lặp lại nhanh. Nếu không thấy đủ số lần 4625 mong đợi, kiểm tra và ghi vào `lab/defender-config.md`.

## Kịch bản test đã thực hiện (Tuần 3)

### Setup
- Target: `DC-SERVER` (domain account `test_bruteforce`, group `Lab-Brute-Force-Targets`)
- PSO: `PSO-Lab-Brute-Force` (LockoutThreshold=20, LockoutDuration=15m, LockoutObservationWindow=15m)
- Audit policy bổ sung cần bật thêm (ngoài 6 mục tuần 1): `User Account Management` (Success and Failure) — cần cho EventCode 4740

### Test 1 — Brute force RDP, dẫn tới lockout
- Công cụ: `hydra` (module `rdp`, đánh dấu experimental)
- Kết quả: 20 lần `4625` (Status=0xC000006D/0xC000006A), sau đó tài khoản bị khóa (`LockedOut=True`, `BadLogonCount=20`)
- **Hạn chế phát hiện được:** module RDP của Hydra v9.5 báo "might be valid but account not active" ở 1 lần thử, nhưng Status code thật trong log vẫn là sai mật khẩu — không nên tin output của Hydra RDP để xác nhận mật khẩu đúng.
- **Hạn chế khác:** EventCode 4740 (account locked) không được ghi nhận trong lần test vì audit subcategory "User Account Management" ban đầu ở trạng thái `No Auditing`, dù báo cáo tuần 1 ghi "audit policy 6/6 mục" — đã bổ sung bật subcategory này.

### Test 2 — Mật khẩu đúng nhưng bị chặn do thiếu quyền logon type (RDP)
- Xác nhận qua test trực tiếp bằng `System.DirectoryServices.AccountManagement.PrincipalContext.ValidateCredentials` (PowerShell, network logon)
- Status = `0xC000015B` (STATUS_LOGON_TYPE_NOT_GRANTED), SubStatus = `0x0`
- Nguyên nhân: `test_bruteforce` không thuộc nhóm có quyền "Allow log on through Remote Desktop Services" trên DC-SERVER (mặc định không cấp cho domain user thường)
- Ý nghĩa: mật khẩu đã bị lộ dù chưa đăng nhập thành công — mức độ nghiêm trọng cao hơn brute-force thường, cần rule riêng (xem `bruteforce_credential_leak.spl`)

### Test 3 — Brute force SMB, dẫn tới compromise thật sự
- Công cụ: `netexec` (crackmapexec deprecated — không hỗ trợ SMBv2/v3; Hydra module `smb` cũng lỗi "invalid reply" vì chỉ hỗ trợ SMBv1, trong khi DC-SERVER tắt SMBv1 mặc định)
- Kết quả: 3 lần `4625` (sai mật khẩu) → 1 lần `4624` thành công (LogonType=3, Network)
- Khác RDP: SMB dùng LogonType=3, là quyền mặc định mọi domain user có sẵn, không bị chặn như RDP (LogonType=10)
- **Khuyến nghị bảo mật rút ra:** chỉ hạn chế RDP là không đủ — cùng 1 bộ credential vẫn có thể bị khai thác qua SMB nếu không có kiểm soát tương đương (vd. MFA, hạn chế Network logon cho tài khoản nhạy cảm)

### Công cụ tấn công — ghi chú tương thích
| Công cụ | RDP | SMB |
|---|---|---|
| hydra v9.5 | Chạy được nhưng kết quả không đáng tin (module experimental) | Lỗi "invalid reply" — chỉ hỗ trợ SMBv1 |
| netexec (nxc) | Chưa test | Hoạt động đúng, kết quả đáng tin |
