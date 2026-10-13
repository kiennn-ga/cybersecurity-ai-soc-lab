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
