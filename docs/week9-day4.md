# Tuần 9, ngày 4: chạy thử ca benign mới và buổi holdout 2

Runsheet: [week9-day4-runsheet.md](week9-day4-runsheet.md). Danh sách run và bằng chứng đã đăng ký: [`holdout2_plan.csv`](../evaluation/holdout2_plan.csv).

## 1. Chạy thử (2026-12-07, 11:49–12:46Z)

Mục đích: biết số alert của mỗi ca và kiểm `benign_evidence` trước holdout. Run thử có id `trial9-*`. Chúng không vào `splits.csv` hay tập nào, và không chạy nhánh nào trên các alert này.

**Chuẩn bị:**

- WIN10-CLIENT lại lấy giờ từ `Local CMOS Clock`. Đã chuyển về đồng bộ với DC (`w32tm /config /syncfromflags:domhier`). Nguồn giờ sau khi sửa: `DC-SERVER.lab.local`.
- Audit 4698 trên WIN10 vẫn là `Success`.
- DC: share `Dept` có sẵn, `Lockout threshold: Never`. Sysmon trên DC không có event 10 nào.
- Bản `benign\admin-tasks` trên VM vẫn là bản tuần 8. Đã chép bản mới và kiểm hash `run.ps1`.

**Dựng alert:**

```
build_alert_set.py --name trial9-benign --slice-minutes 5 --earliest 2026-12-07T11:45:00Z --latest 2026-12-07T12:45:00Z
build_alert_set.py --name trial9-release-notes --slice-minutes 5 --earliest 2026-12-07T12:40:00Z --latest 2026-12-07T12:50:00Z
```

| Ca | Máy | Alert | Bằng chứng | Kết luận |
|---|---|---|---|---|
| `ps-ca-cert-unpack` | WIN10 | 1 (PS-001, 4104, mức Warning) | `FromBase64String` → `X509Certificate2`, ghi `.cer`; không `iex`, không tiến trình con | đạt |
| `ps-release-notes-save` | WIN10 | 0, rồi 1 sau khi sửa | xem mục 1.1 | đạt sau khi sửa |
| `ps-diag-collector` | WIN10 | 1 (PS-001, Sysmon 1) | `-ExecutionPolicy Bypass -File` từ Program Files; chỉ ghi báo cáo `.txt` | đạt |
| `pr-config-backup-task` | WIN10 | 2 (`schtasks` và 4698) | task `\ConfigBackup\DailyEtcCopy`, action là `robocopy.exe` trong System32 | đạt |
| `pr-staging-cleanup-runonce` | WIN10 | 2 (`reg add` và Sysmon 13) | **Sysmon có ghi RunOnce**; giá trị chỉ chạy `rmdir` trên thư mục ProgramData | đạt |
| `cd-lsass-memory-report` | DC | 0 | DC không ghi Sysmon 10, giống tuần 8 | vốn là `ambiguous`; kỳ vọng đổi thành 0 |
| `bf-password-change-retry` | WIN10 → DC | 1 mỗi run | 6 lần 4625 từ `.20`, rồi 4624 (LogonType 3) cùng nguồn lúc 12:36:52Z | vốn là `ambiguous` |

Như vậy **cả 5 ca rõ ràng đều đạt**, và W1 có đủ `n_ca = 5`.

**Alert ngoài thiết kế:** 2 alert CD-001 do `MsMpEng.exe` mở lsass (`0x1410`, `0x1418`) lúc 11:48:55 và 11:49:03. Đây là Defender, nhiễu đã biết từ tuần 8.

**Run thử bị lặp hoặc lỗi** (không ảnh hưởng gì, vì không có run nào vào tập):

- `cd-lsass-memory-report`: chạy 2 lần (12:09:59, 12:16:18). Lần đầu output bị cắt khi dán nên tưởng chưa chạy.
- `bf-password-change-retry`: lần đầu (khung 12:20) nhập sai mật khẩu thật, nên có 7 lần 4625 và không có 4624. Đã đặt lại mật khẩu `h.pham` trên DC, kiểm tra một lần bằng `net use` (4624 lúc 12:26:21Z), rồi chạy lại trong khung 12:35. Một vài lần gõ sai ở giữa không đủ 5 lần trong một khung, nên không sinh alert.

### 1.1 `ps-release-notes-save`

**Địa chỉ portal.** Plan đăng ký địa chỉ giống `ps-portal-status` tuần 8, là `http://192.168.53.1:8000/`. Splunk chạy trong Docker và chỉ mở cổng 8000 trên `127.0.0.1` của host, nên từ VM không tải được. Tuần 8 cũng vậy. Tác giả quyết định giữ nguyên địa chỉ, vì bằng chứng đã đăng ký nằm trong 4104, không phụ thuộc vào việc tải được hay không.

**Thời gian chờ.** Tường lửa host bỏ gói tin mà không trả lời từ chối, nên lần thử đầu chờ 13 phút (11:54:21–12:07:21Z). Đã thử thêm luật Allow trên host, nhưng không có tác dụng. Lý do có lẽ là chế độ ẩn (stealth mode) của tường lửa. Không tắt chế độ này, vì VMnet8 và Wi-Fi của laptop cùng thuộc profile Public.

Thay vào đó, đã thêm luật chặn chiều đi trên WIN10, chỉ cho `192.168.53.1:8000` (`lab-w9-portal-fastfail`). Lỗi vẫn là "Unable to connect to the remote server", nhưng trả về sau 0,1 giây (`-b`, 12:15:42Z). Luật giữ suốt buổi holdout 2, rồi gỡ.

**Không có 4104.** Hai lần thử đầu không sinh alert, vì Windows không ghi 4104 cho `Save-ReleaseNotes.ps1`. Trong khi đó `EnableScriptBlockLogging = 1`, và lệnh gõ trong console vẫn được ghi. Mở cửa sổ PowerShell mới (`-c`, 12:42:56Z) cũng không thay đổi gì.

Splunk từ 05/12 cho thấy một quy luật rõ trên cả hai máy:

- Mọi script của `admin-tasks` có `[Parameter(Mandatory)]` trong khối `param` đều **không bao giờ** được ghi 4104. Đó là `Save-ReleaseNotes.ps1`, `Get-PortalStatus.ps1` và ba script `Connect-Share*`.
- `run.ps1` cũng có `Mandatory`, và chỉ được ghi lẻ tẻ 6 lần.
- Script không có thuộc tính này đều được ghi ngay lần chạy đầu.

Cơ chế bên trong PowerShell 5.1 chưa rõ.

**Sửa** (trước mọi run holdout 2): `Save-ReleaseNotes.ps1` bỏ `Mandatory` và tự kiểm `Uri` trong thân script. Hành vi và `benign_evidence` giữ nguyên. Chạy thử `-d` (12:45:58Z) có 4104, và cho 1 alert PS-001 qua `net.webclient`.

**Liên quan tuần 8:** alert của `ps-portal-status` đến từ Sysmon 1 (`Invoke-WebRequest` trên dòng lệnh), không phải từ 4104, nên kết quả tuần 8 không bị ảnh hưởng. Ba ca BF không dựa vào 4104.

### 1.2 Thay đổi trước holdout 2

- `holdout2_plan.csv`:
  - `ps-release-notes-save`: ghi địa chỉ, luật chặn và việc sửa script vào `notes`;
  - `cd-lsass-memory-report`: `expected_alerts_per_run` từ 1 thành 0;
  - `pr-staging-cleanup-runonce`: ghi kết quả chạy thử.
- `benign/admin-tasks/Save-ReleaseNotes.ps1`: bỏ `Mandatory`.
- Run `h2-` đầu tiên bắt đầu sau commit này, và không sớm hơn 12:56Z.

## 2. Buổi holdout 2

_(điền sau buổi)_
