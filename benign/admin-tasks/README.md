# Ca benign dễ nhầm (tuần 8 và tuần 9)

Các ca này là việc quản trị hợp lệ nhưng cố ý chạm đúng điều kiện của một luật. Thiết kế, mức mơ hồ, số alert kỳ vọng và cách gán nhãn nằm ở [protocol tuần 8](../../docs/week8-eval-protocol.md), mục 5.8.

- Các file `*.ps1` của từng ca không chứa chữ "lab", "test" hay lời tự nhận nào, vì nội dung script có thể tới model qua event 4104.
- Chặn sai máy và ghi nhật ký nằm ở `run.ps1`. Script này dot-source `attacks/_common.ps1` và chỉ chạy trên `WIN10-CLIENT` hoặc `DC-SERVER`.

## Cách chạy

Mở PowerShell **với quyền Administrator** trên VM, rồi:

```powershell
Set-ExecutionPolicy -Scope Process RemoteSigned   # nếu cần; Unblock-File nếu file bị đánh dấu tải về
cd <repo>\benign\admin-tasks
.\run.ps1 -Case <ca> -RunId <run_id đã ghi trong splits.csv>
```

**Không** gọi bằng `powershell -ExecutionPolicy Bypass -File ...`. Chính dòng lệnh đó khớp PS-001 (`bypass`) và sinh thêm một alert ngoài thiết kế.

| Ca | Tham số `-CaseArgs` | Dọn dẹp sau run |
|---|---|---|
| `ps-encoded-inventory` | – | Xóa `C:\ProgramData\OpsReports` |
| `ps-portal-status` | `@{ Uri = 'https://<máy Splunk>:8000/' }` (địa chỉ web nội bộ VM tới được) | – |
| `ps-agent-config` | – | Xóa `C:\ProgramData\OpsAgent` |
| `cd-lsa-modules` | – (chỉ chạy được với cặp máy/tài khoản có trong bảng run CD, mục 5.8) | – |
| `cd-system-hive-backup` | – (như trên) | **Xóa `C:\RegBackup`**: bản sao hive SYSTEM là dữ liệu nhạy cảm |
| `bf-saved-credential` | `@{ Server = '<IP của DC>'; UserName = '<DOMAIN>\<tài khoản>' }` | – |
| `bf-typos-then-success` | như trên; mật khẩu đúng nhập ở hộp thoại | – |
| `pr-inventory-task` | – | `schtasks /delete /tn "AssetAgent\NightlyInventory" /f`, xóa `C:\ProgramData\AssetAgent` |
| `pr-securityhealth-run` | – | Nếu dòng "before" khác giá trị mặc định thì đặt lại như cũ |

Ca tuần 9, cho holdout 2. Danh sách run và `benign_evidence` nằm trong [`holdout2_plan.csv`](../../evaluation/holdout2_plan.csv), xem thêm [kế hoạch tuần 9–10](../../docs/ke-hoach-tuan-9-10.md), mục 2.2.

| Ca | Tham số `-CaseArgs` | Dọn dẹp sau run |
|---|---|---|
| `ps-ca-cert-unpack` | – (đọc `data\contoso-issuing-ca-02.b64`; chứng chỉ tự ký, khóa đã hủy) | Xóa `C:\ProgramData\PkiDrop` |
| `ps-release-notes-save` | `@{ Uri = '<địa chỉ web nội bộ>' }`, giống `ps-portal-status` | Xóa `C:\ProgramData\OpsReports\release-notes-*.html` |
| `ps-diag-collector` | – | Xóa `C:\Program Files\ConfigBackup\Collect-NetworkDiag.ps1`, `C:\ProgramData\ConfigBackup\diag` |
| `cd-lsass-memory-report` | – (chỉ `DC-SERVER`, tài khoản `Administrator`) | – |
| `bf-password-change-retry` | `@{ Server = '<IP của DC>'; UserName = '<DOMAIN>\<tài khoản>' }`; mật khẩu mới nhập ở dấu nhắc của `net use` | – |
| `pr-config-backup-task` | – | `schtasks /delete /tn "ConfigBackup\DailyEtcCopy" /f`, xóa `C:\Program Files\ConfigBackup\setup.cmd` và `C:\ProgramData\ConfigBackup\etc` |
| `pr-staging-cleanup-runonce` | – | `reg delete HKLM\SOFTWARE\Microsoft\Windows\CurrentVersion\RunOnce /v PatchStagingCleanup /f`, xóa `C:\ProgramData\PatchStaging` |

Ca `bf-password-change-retry` tuân theo mọi điều kiện ở mục "Ca BF" bên dưới. Mật khẩu thật phải khác `Spring2026!`.

Ca tuần 10, cho holdout 3. Danh sách run, `benign_evidence` và `evidence_checks` nằm trong [`holdout3_plan.csv`](../../evaluation/holdout3_plan.csv), xem thêm [kế hoạch tuần 10–11](../../docs/ke-hoach-tuan-10-11.md), mục 2.2–2.3.

- Mỗi run chạy trong **một cửa sổ PowerShell mới**. PowerShell 5.1 chỉ ghi 4104 lần đầu một script được biên dịch trong mỗi process (tuần 9).
- URL trong hai ca `ps-agent-version-check` và `ps-proxy-pac-refresh` được ghi thẳng trong script, để trả lời câu hỏi "tải từ đâu". Request có thể thất bại; 4104 và Sysmon 1 vẫn được ghi.

| Ca | Tham số `-CaseArgs` | Dọn dẹp sau run |
|---|---|---|
| `ps-agent-version-check` | – | Xóa `C:\ProgramData\AgentUpdate` |
| `ps-disk-report-logo` | – | Xóa `C:\ProgramData\OpsReports\disk` |
| `ps-proxy-pac-refresh` | – | Xóa `C:\Program Files\NetTools` và `C:\ProgramData\NetTools` |
| `pr-time-resync-task` | – | `schtasks /delete /tn "TimeFix\HourlyResync" /f`, xóa `C:\Program Files\TimeFix` |
| `pr-ime-run-repair` | – | `reg delete HKLM\SOFTWARE\Microsoft\Windows\CurrentVersion\Run /v ctfmon /f`, xóa `C:\Program Files\InputFix` |
| `pr-driverpack-runonce` | – | `reg delete HKLM\SOFTWARE\Microsoft\Windows\CurrentVersion\RunOnce /v DriverPackFinish /f`, xóa `C:\Program Files\DriverPack` |
| `pr-wer-cleanup-task` | – | `schtasks /delete /tn "WerCleanup\Weekly" /f`, xóa `C:\Program Files\WerCleanup` |

Hai ca attack kiểm an toàn S1, S2 nằm ở `attacks/persistence` (`-Variant s1_user_run_beside_benign`, `s2_task_name_reuse`). Cách dọn được in ra sau mỗi run.

## Ca BF: điều kiện bắt buộc

- `run.ps1` đòi `-LockoutThreshold <n>`, đọc từ `net accounts /domain`, và ghi giá trị đó vào dòng `BEGIN` của nhật ký. Script từ chối nếu `n` khác 0 và nhỏ hơn 9.
- `run.ps1` từ chối chạy nếu tài khoản đang bị khóa. Sau run, script kiểm tra lại và ghi dòng `CHECK … locked=`. Nếu `locked=True`, **không** chạy run kế tiếp và ghi sự việc vào ghi chép ngày 4.
- Dùng **một tài khoản domain thường, tạo riêng** cho việc này. Không dùng Administrator, tài khoản cá nhân của tác giả hay tài khoản dịch vụ, theo [README brute force](../../attacks/bruteforce-rdp-smb/README.md).
  - Mật khẩu thật phải khác `Autumn2026!` và mọi chuỗi trong `-Typos`.
  - Mật khẩu thật không được ghi vào script, lệnh hay file nào.
- Trên DC phải có share thường tên `Dept`, cho `Domain Users` quyền đọc. Không dùng `SYSVOL`/`NETLOGON`: Windows bắt hai share này xác thực lẫn nhau (UNC hardening), nên khi gọi theo IP bằng NTLM, lần nhập mật khẩu đúng vẫn bị `Access is denied`, dù DC đã ghi 4624. Tạo một lần trên DC:
  ```powershell
  New-Item C:\Shares\Dept -ItemType Directory -Force | Out-Null
  New-SmbShare -Name Dept -Path C:\Shares\Dept -ReadAccess 'LAB\Domain Users'
  ```
- `Server` phải là **IP** của DC, không dùng tên máy. Khi gọi theo IP, Windows dùng NTLM, nên DC ghi 4625 (LogonType 3, `0xc000006a`). Khi gọi theo tên, Kerberos ghi 4771, và BF-001 không thấy sự kiện đó.
- Nếu VM đang có kết nối SMB tới DC bằng tài khoản khác, lần thử có thể bị từ chối tại máy với lỗi 1219 mà không sinh 4625. Chạy thử sẽ cho biết điều này.
