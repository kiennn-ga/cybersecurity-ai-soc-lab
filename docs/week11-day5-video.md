# Tuần 11, ngày 5: kịch bản video demo (khoảng 2 phút)

Kế hoạch: [ke-hoach-tuan-9-10](ke-hoach-tuan-9-10.md) mục 4, ngày 5. Video phải cho thấy:
- một alert đi qua nhánh A (rule-based) và nhánh LLM;
- bật và tắt ngữ cảnh Splunk;
- bằng chứng `ctx-n` trỏ về dòng log gốc.

Slide thuyết trình là một deck riêng; video được chiếu sau slide kết luận.

**Cách quay đã chọn: không gọi API, không cần VM.** Mọi cảnh dùng các lệnh offline đã kiểm chứng ở [week11-day4](week11-day4.md), cùng hai báo cáo thật của model đã lưu trong [samples/triage-report-sample.md](samples/triage-report-sample.md). Video vì vậy quay lại được bất cứ lúc nào và không tốn phí.

Từ 09/12 có thêm bản trực tiếp của cảnh 3: chạy kịch bản tấn công trên VM, rồi triage đúng alert đó từ Splunk thật trên host (LLM vẫn là mock). Bản offline giữ làm dự phòng.

## 1. Chuẩn bị (5 phút)

- **Công cụ quay:** Xbox Game Bar (`Win + Alt + R` để bắt đầu và dừng) hoặc OBS. Độ phân giải 1920×1080.
- **Terminal:** PowerShell trong thư mục repo, chữ cỡ 18–20, nền tối, đã xóa lịch sử trên màn hình (`Clear-Host`).
- **VS Code:** mở sẵn 3 tab ở chế độ xem trước Markdown (`Ctrl + Shift + V`):
  - `evaluation/week7_demo/comparison.md`;
  - `docs/samples/triage-report-sample.md`;
  - `README.md`, kéo tới mục 2 "Kết quả đánh giá".
- **Không để lộ:** đóng `.env`, file mật khẩu và tab trình duyệt không liên quan. Tắt thông báo của Windows (Focus Assist).
- **Chạy thử một lần** toàn bộ lệnh ở mục 2, để thư viện và cache đã sẵn. Không quay lần chạy thử.

## 2. Kịch bản

Tổng khoảng 1 phút 55 giây với bản offline, khoảng 2 phút 5 giây với cảnh 3 trực tiếp; các cảnh sau lùi tương ứng. Lời thoại là gợi ý; nói tự nhiên, không cần đọc nguyên văn.

### Cảnh 1 · 0:00–0:12 · Giới thiệu

**Màn hình:** `README.md` ở chế độ xem trước, sơ đồ hệ thống mục 1.

**Lời:** "Đây là phòng lab SOC: log Windows vào Splunk, bốn luật SPL sinh cảnh báo, rồi một dịch vụ triage xử lý cảnh báo bằng hai nhánh: rule-based và LLM."

### Cảnh 2 · 0:12–0:40 · Một alert qua nhánh A và nhánh LLM

**Màn hình:** terminal. Gõ từng khối, dừng một nhịp sau mỗi kết quả.

```powershell
$env:LLM_PROVIDER = 'mock'; $env:ENRICHMENT_ENABLED = 'false'
$svc = Start-Process python -ArgumentList '-m','uvicorn','main:app','--app-dir','ai-service','--host','127.0.0.1','--port','8001' -WindowStyle Minimized -PassThru; Start-Sleep 3
$body = Get-Content ai-service/tests/fixtures/payloads/persist-review-4698.json -Raw
foreach ($m in 'baseline','llm') { Invoke-RestMethod -Method Post -Uri "http://127.0.0.1:8001/triage?mode=$m" -ContentType 'application/json' -Body $body | Select-Object source, verdict, severity }
```

**Lời:** "Cùng một cảnh báo scheduled task gửi vào `/triage` hai lần. Nhánh A trả kết luận từ payload theo luật cố định. Nhánh LLM trả cùng một định dạng báo cáo, nên hai nhánh so sánh trực tiếp được. Ở đây LLM chạy chế độ mock để demo không cần gọi API."

**Kết quả đã kiểm (08/12):** `baseline` → `needs_context`, `low`; `llm` (mock) → `source = llm-mock`.

### Cảnh 3 · 0:40–1:40 · Real-time: tấn công trên VM, Splunk tự đẩy alert, LLM triage (thêm ngày 12/12)

Luồng: VM chạy tấn công → Sysmon/PowerShell log → forwarder → Splunk chạy saved search `SOC Lab - PS-001` mỗi phút → webhook → `tools/demo_realtime_receiver.py` trên host → `POST /triage` hai lần trên cùng alert: nhánh A (rule-based) và nhánh B' (LLM DeepSeek, prompt `week9-v2`, ngữ cảnh Splunk bật) → bảng so sánh hai nhánh và báo cáo B' in ra terminal. Không ai gõ lệnh giữa lúc tấn công và lúc có báo cáo.

**Trước khi quay (một lần, khoảng 5 phút):**

1. Bật VM WIN10-CLIENT, Docker Desktop và container `splunk_siem`. Kiểm giờ: DeepSeek chỉ chạy trong giờ thấp điểm (17–24, 00–08, 11–13 giờ VN); ngoài giờ đó receiver từ chối khởi động.
2. Terminal 1 trên host, bật receiver và để chạy suốt buổi quay:

   ```powershell
   python -B tools/demo_realtime_receiver.py --llm deepseek
   ```

   Dòng đầu: `Đang chờ webhook từ Splunk tại http://127.0.0.1:8766/webhook (A: rule-based; B': deepseek-flash, prompt week9-v2, ngữ cảnh Splunk bật)`. Tập dượt thì dùng `--llm mock`, không gửi gì ra ngoài.
3. Terminal 2, chuyển saved search của luật sắp demo sang chế độ demo (hỏi mật khẩu admin Splunk, không lưu). Mặc định chỉ PS-001:

   ```powershell
   python -B tools/demo_realtime_splunk.py enable
   ```

   Demo tấn công khác thì bật đúng luật của nó, ví dụ `--rules CD-001` (credential-dumping), `--rules BF-001` (bruteforce-rdp-smb), `--rules PERSIST-REVIEW` (persistence), hoặc nhiều luật `--rules PS-001,CD-001`. Chỉ bật luật cần dùng: PERSIST-REVIEW còn bắt cả task và khóa Run do Windows hay phần mềm tự tạo, nên màn hình có thể lẫn alert nền; BF-001 gộp theo khung 5 phút nên số lần sai trong báo cáo có thể thấp hơn tổng cuối.

   Với mỗi luật đã bật, kết quả phải có `disabled = 0`, `is_scheduled = 1`, `action.webhook = 1`, `action.webhook.param.url = http://host.docker.internal:8766/webhook`. Dòng `[webhook] enable_allowlist` là `false` trên lab (kiểm 12/12): Splunk không lọc URL webhook nên không cần cấu hình thêm. Nếu sau này thấy `1` hay `true`, Splunk sẽ chặn URL này: báo lại trước khi quay.

**Màn hình 1:** cửa sổ VMware, PowerShell trên WIN10, thư mục `attacks\powershell`. Mở một cửa sổ PowerShell mới cho mỗi lần chạy: PowerShell chỉ ghi 4104 khi biên dịch script lần đầu trong một phiên, nên chạy lại trong cùng cửa sổ sẽ không có alert 4104 mới.

```powershell
.\run.ps1 -Variant encoded_command
```

**Lời:** "Trên máy nạn nhân, tôi chạy một kịch bản PowerShell giấu lệnh bằng mã hóa base64, kỹ thuật T1059.001. Tôi không làm gì thêm trên máy phân tích."

Tùy chọn, nếu muốn một tấn công rõ hơn: `download_cradle` (tải script từ host rồi chạy bằng `IEX`, T1059.001 và T1105). Biến thể này cần một rule firewall tạm trên host (cổng 8080, chỉ cho 192.168.53.20) và `serve-payload.ps1` chạy suốt buổi quay, theo [attacks/powershell/VALIDATION.md](../attacks/powershell/VALIDATION.md) mục 1; trên WIN10 chạy `.\run.ps1 -Variant download_cradle -CradlePhase Execute` (không có `-CradlePhase Execute` thì chỉ tải, không chạy). Quay xong gỡ rule firewall theo cùng tài liệu.

**Màn hình 2:** chuyển sang terminal 1 và chờ. Sau khoảng 1–2 phút (forwarder đẩy log, rồi lượt chạy tiếp theo của saved search) sẽ hiện:

```text
[00:39:00] webhook từ Splunk: PS-001 EventCode 4104 -> /triage (A và B') ...
------------------------------------------------------------------------
[00:39:00] ALERT PS-001 · EventCode 4104 · <HOST> · SOC Lab - PS-001
  Sự kiện lúc 00:38:07 -> báo cáo lúc 00:39:11 (64 s từ sự kiện, triage 10.8 s)
              A · rule-based                B' · LLM + ngữ cảnh Splunk
  Kết luận    NEEDS_CONTEXT                 TRUE_POSITIVE
  Mức độ      MEDIUM                        HIGH
  ATT&CK      T1059.001, T1105 (bảng rule)  T1059.001, T1105, T1027
  Bằng chứng  5 trường alert                3 trường alert, 3 dòng ngữ cảnh
  Thời gian   6 ms                          3.4 s (REST 509 ms, LLM 2909 ms)
  A  tóm tắt: PS-001 reported event code 4104. Review the evidence and confirm whether the activity was expected.
  B' tóm tắt: PowerShell 4104 script block defines a download cradle that fetches a payload from an external IP and, in Execute phase, pins content before IEX; a child PowerShell process was spawned with an -EncodedCommand argument, indicating obfuscated execution.
  B' bằng chứng: alert Image; alert EventCode; alert CommandLine; ctx-3 CommandLine; ctx-3 ParentImage; ctx-3 User
  - Decode the -EncodedCommand in ctx-3 to confirm what it executes
  - Check whether http://<IP>:8080/sample_payload.ps1 was actually retrieved and any file written to disk
  - Review the cradle_helpers.ps1 and run.ps1 scripts referenced by the script block
  Ngữ cảnh Splunk: ok, 3 dòng · deepseek-flash · token 2189/1054
  Cả hai là đề xuất cho analyst; không nhánh nào tự đóng cảnh báo.
  So sánh lưu tại .local\demo-realtime\so-sanh-20261213-003659.md
```

Mỗi alert được hỏi hai nhánh trên cùng payload: A (rule-based, profile `week8` như lúc đánh giá, chạy cục bộ, không gọi ra ngoài) rồi B' (DeepSeek + ngữ cảnh Splunk). Bảng đầu đặt hai kết luận cạnh nhau; phần dưới là tóm tắt của A và báo cáo đầy đủ của B'. Tên máy, tài khoản, domain và IP hiện thành nhãn `<HOST>`, `<USER>`, `<DOMAIN>`, `<IP>` (tên thứ hai cùng loại thành `<HOST_2>`…), SID thành `S-1-5-21-<DOMAIN_ID>-<RID>`; cùng một tên giữ cùng nhãn suốt phiên.

Mỗi phiên receiver ghi một file so sánh `.local/demo-realtime/so-sanh-<giờ bắt đầu>.md`, cập nhật sau mỗi alert: phần tổng kết (số alert, số alert hai nhánh cùng kết luận dạng k/n, bảng kết luận A × B'), rồi mỗi alert một bảng hai cột (kết luận, mức độ, ATT&CK, bằng chứng, thời gian, tóm tắt, bước tiếp theo) và danh sách bằng chứng có giá trị của từng nhánh, cùng mục "Ngữ cảnh Splunk B' đã nhận": mọi dòng `ctx-n` dịch vụ lấy từ Splunk cho alert đó, với quan hệ (chính tiến trình đó, tiến trình con, mạng/file…), EventCode, giờ, các trường và đánh dấu dòng nào B' có trích; tất cả đã thay tên bằng nhãn. Mục này cho thấy model được đọc gì, kể cả dòng nó không dùng. Các alert demo không có nhãn đúng/sai, nên file chỉ cho biết hai nhánh khác nhau ở đâu, không cho biết nhánh nào đúng. Mở file này ở cuối video nếu muốn cho thấy kết quả cả phiên. Mỗi alert còn một file JSON với báo cáo đầy đủ của cả hai nhánh và tên thật, chỉ để bạn tra lại.

Khối trên là kết quả thật, alert thứ tư của lần chạy 13/12 lúc 00:38 (`encoded_command`, DeepSeek). Cả lần chạy ra 4 alert; tổng kết trong file so sánh: hai nhánh cùng kết luận 2/4.

| Alert | A | B' |
|---|---|---|
| Sysmon 1, dòng lệnh `-EncodedCommand` | `true_positive`, medium | `true_positive`, high |
| 4104 thứ nhất | `needs_context`, medium | `true_positive`, medium |
| 4104 thứ hai | `true_positive`, medium (điều kiện "download and execute") | `true_positive`, high |
| 4104 thứ ba (khối trên) | `needs_context`, medium | `true_positive`, high |

Cần nói đúng khi quay: `run.ps1` nạp (dot-source) file của mọi biến thể, nên ba alert 4104 là PowerShell ghi lại **mã định nghĩa hàm** của `download_cradle.ps1`, `obfuscated.ps1`…, không phải lệnh tải đã chạy. Lần này chỉ `encoded_command` chạy thật; payload của nó (ctx-3) giải mã ra `Write-Host "T1059.001 encoded marker"`, vô hại. B' viết "defines a download cradle" (đúng là định nghĩa) và bước tiếp theo yêu cầu kiểm xem payload có thật sự được tải không, nhưng vẫn kết luận `true_positive`, mức `high`, và gọi IP của host lab là "external IP" (sai: đó là máy host trong lab). Với khối chỉ có định nghĩa hàm, `needs_context` của A thận trọng hơn. Không nói B' "đúng hơn" ở alert này; nói hai nhánh khác nhau và vì sao. Các alert demo không có nhãn, nên tỷ lệ 2/4 chỉ là mức đồng thuận, không phải độ chính xác.

Lần quay có thể khác về chữ và số. Số alert mỗi lần chạy không cố định: alert Sysmon 1 (dòng lệnh `-EncodedCommand`) luôn có; alert 4104 chỉ có khi khối script chứa `FromBase64String`, `iex`, `Net.WebClient`… và là lần biên dịch đầu trong phiên. Lần chạy đầu trong cửa sổ mới (12/12, 23:18, mock) ra 4 alert, ít nhất 3 cái là 4104; lần chạy lại trong cùng cửa sổ (23:20) ra đúng 1 alert Sysmon 1. Mỗi alert hiện một khối và là một lần gọi DeepSeek, khoảng 2–3 nghìn token (nhánh A không gọi ra ngoài). Muốn màn hình gọn thì quay lần chạy chỉ ra alert Sysmon 1; nếu có thêm khối 4104, đọc cả chúng, không cắt bỏ. Cắt video lúc chờ nếu cần, nhưng giữ dòng "từ sự kiện … s".

**Lời:** "Splunk tự chạy luật mỗi phút, thấy alert và đẩy webhook. Dịch vụ triage lấy thêm ngữ cảnh từ Splunk bằng tài khoản chỉ đọc, che tên máy, tài khoản và IP, rồi mới gửi cho DeepSeek. Cùng một alert được chấm bởi hai nhánh: luật cố định và LLM có ngữ cảnh, đặt cạnh nhau. Báo cáo của LLM có kết luận, mức độ, kỹ thuật ATT&CK và bằng chứng trỏ về từng dòng log. Từ lúc tấn công tới lúc có báo cáo khoảng một phút, và đây vẫn là đề xuất cho analyst, không tự đóng cảnh báo."

**Sau khi quay, bắt buộc:**

```powershell
python -B tools/demo_realtime_splunk.py disable --rules all
```

`--rules all` tắt cả bốn saved search, kể cả luật quên chưa tắt. Mỗi luật phải có `disabled = 1`, `is_scheduled = 0`, `action.webhook = 0`, tức là về đúng giá trị nháp đã commit. Dừng receiver bằng Ctrl+C. Báo cáo đầy đủ của từng alert nằm trong `.local/demo-realtime/` (không commit).

**Đã kiểm (12/12):**

- 21:30: container Splunk gọi được receiver qua `host.docker.internal`; một webhook mô phỏng đúng định dạng Splunk với alert PS-001 thật đi qua `/triage` với mock và với DeepSeek (REST 727 ms, LLM 3,9 s, không request nào bị chặn vì rò rỉ, tên lab hiện thành `<lab>`).
- 23:18–23:21: luồng đầy đủ với `enable` thật. Chạy `encoded_command` trên WIN10, Splunk tự chạy saved search và tự gửi webhook, không gõ lệnh nào giữa chừng. Với mock: 4 alert, 35–36 s từ sự kiện tới báo cáo. Với DeepSeek: 1 alert Sysmon 1, 47 s từ sự kiện tới báo cáo, `true_positive`, `high`. `enable_allowlist = false`.
- 13/12, 00:38–00:39: receiver hai nhánh với DeepSeek, `encoded_command` trên WIN10. 4 alert (1 Sysmon 1, 3 khối 4104), 55–64 s từ sự kiện tới báo cáo, B' 2,3–3,4 s mỗi alert, A 5–11 ms. Hai nhánh cùng kết luận 2/4; file so sánh không còn tên lab (đã kiểm theo danh sách tên lab).

**Lưu ý khi quay:**

- Với `encoded_command`, payload chỉ giải mã một chuỗi vô hại. Trên alert 4104 của biến thể này (thử 21:30), DeepSeek trả `needs_context`, mức `medium`, ATT&CK `T1059.001, T1027`, với lý do không thấy tải hay chạy payload. Trên alert Sysmon 1 (thử 23:20), DeepSeek trả `true_positive`, mức `high`, cùng hai kỹ thuật, dựa vào dòng lệnh `-EncodedCommand` và tiến trình chạy quyền cao. Hai alert của cùng một lần tấn công có thể có kết luận khác nhau; đó là điều nên nói khi quay nếu cả hai cùng hiện. Kết luận nào cũng là kết quả thật; nói đúng như màn hình hiện, không chỉnh.
- Lần 13/12 (00:38), cùng biến thể nhưng B' trả `true_positive` cho cả ba alert 4104, khác lần thử 21:30 (`needs_context`): lần này B' nhận thêm dòng ngữ cảnh có tiến trình con `-EncodedCommand`. Kết luận của B' trên cùng loại alert thay đổi theo ngữ cảnh lấy được; không trình bày một lần chạy như kết quả cố định.
- Không nói đây là luồng vận hành đã nghiệm thu: lịch chạy của saved search vẫn là bản nháp, chỉ bật cho buổi quay (xem `docs/limitations.md`).

### Cảnh 3 (bản lấy alert thủ công, dự phòng) · 0:40–1:20 · Tấn công thật trên VM, triage trên host (thêm ngày 09/12)

Cần VM WIN10-CLIENT và container `splunk_siem` đang chạy, tài khoản `soc_triage_reader` và chứng chỉ ghim đã có từ tuần 7 ([week7-demo-guide](week7-demo-guide.md) mục 3). Nếu lab không sẵn, dùng bản offline ngay dưới.

**Màn hình 1:** cửa sổ VMware, PowerShell trên WIN10, đang ở thư mục `attacks\powershell`.

```powershell
.\run.ps1 -Variant encoded_command
```

**Lời:** "Trên máy nạn nhân, tôi chạy một kịch bản PowerShell mã hóa lệnh, kỹ thuật T1059.001. Sysmon và PowerShell ghi log, forwarder đẩy về Splunk."

Cắt khoảng 1 phút chờ log về Splunk.

**Màn hình 2:** terminal trên host.

```powershell
python -B tools/demo_find_recent_alert.py
```

Script in các alert PS-001 mới nhất (giờ, EventCode, `event_key` rút gọn), và in sẵn lệnh triage. Chép và chạy lệnh đó:

```powershell
python -B tools/run_week7_live_demo.py --alert <event_key> --around <epoch> --out-dir .local/demo-live
```

- Dừng ở các dòng `REST off/on: False/True, status: ok, rows: 2`, `independent cross-check: 2/2 rows match`, `evidence refs: ['ctx-1']` và `PASS_WEEK7_LIVE_DEMO`.
- Mở `.local/demo-live/comparison.md` ở chế độ xem trước, cuộn qua bảng "Không ngữ cảnh / Có ngữ cảnh" và bảng các dòng `ctx-n`.

**Lời:** "Luật PS-001 đã bắn. Tôi lấy đúng alert vừa sinh ra từ Splunk và gửi vào `/triage` hai lượt. Tắt ngữ cảnh thì dịch vụ không gọi Splunk. Bật ngữ cảnh thì dịch vụ gọi Splunk bằng tài khoản chỉ đọc, lấy hai sự kiện liên quan thành `ctx-1`, `ctx-2`, và một lần đọc độc lập xác nhận cả hai dòng khớp dữ liệu gốc. Bằng chứng trong báo cáo trỏ về `ctx-1`. LLM ở đây vẫn là mock để không gửi log lab ra ngoài."

**Kết quả đã kiểm (09/12):** alert PS-001 từ Sysmon 1, REST 189–202 ms, 2/2 dòng khớp, `PASS_WEEK7_LIVE_DEMO`. Cả hai lượt: `llm-mock`, `needs_context`, `low`.

**Lưu ý khi quay:**
- Dấu nhắc PowerShell trên VM hiện đường dẫn có tên tài khoản lab. Đó là tài khoản lab, không phải tài khoản cá nhân; nếu không muốn lộ, đặt `function prompt { 'PS> ' }` trước khi quay.
- Không mở file JSON trong `.local/demo-live/`. `comparison.md` đã qua bước kiểm rò rỉ của script (tên máy được thay bằng `host-…`), các file khác cũng vậy, nhưng chỉ cần chiếu `comparison.md`.
- Luồng này lấy alert bằng một truy vấn SPL theo `event_key`, giống cách đánh giá dựng alert. Saved search tự chạy theo lịch và webhook tới `/triage` chưa được nối; không nói là "tự động".

### Cảnh 3 (bản offline, dự phòng) · 0:40–1:10 · Bật và tắt ngữ cảnh, bằng chứng `ctx-n`

**Màn hình:** terminal, rồi chuyển sang tab `comparison.md`.

```powershell
python -B .\tools\export_week7_demo.py
```

- Dừng ở dòng cuối: `REST calls off/on: 0/1, evidence refs: ['ctx-1']` và `PASS_WEEK7_OFFLINE_DEMO`.
- Chuyển sang `evaluation/week7_demo/comparison.md`, cuộn qua bảng "Không ngữ cảnh / Có ngữ cảnh" và bảng các dòng `ctx-1`, `ctx-2`.

**Lời:** "Cùng một cảnh báo PowerShell, chạy hai lượt. Tắt ngữ cảnh: dịch vụ không gọi Splunk. Bật ngữ cảnh: dịch vụ gọi Splunk một lần, lấy các sự kiện liên quan thành dòng `ctx-1`, `ctx-2`. Bằng chứng trong báo cáo trỏ về `ctx-1`. Mỗi giá trị model trích dẫn phải khớp đúng một dòng như vậy, nếu không cả báo cáo bị từ chối."

### Cảnh 4 · 1:10–1:40 · Báo cáo thật của model

Nếu dùng cảnh 3 real-time thì báo cáo thật của model đã có trên màn hình: rút cảnh này còn khoảng 15 giây hoặc bỏ, để video vẫn khoảng 2 phút.

**Màn hình:** tab `docs/samples/triage-report-sample.md`.
- Dừng ở bảng của mẫu 1 (A, B', C × hai alert).
- Cuộn tới khối JSON và bôi đậm các dòng có `"ref": "ctx-1"`, `"ref": "ctx-2"`.

**Lời:** "Đây là báo cáo thật của model trong vòng đánh giá thứ ba. Ca này là script cài driver hợp lệ. Hỏi riêng từng cảnh báo thì model trả hai kết luận khác nhau; nhánh C hỏi một lần cho cả hoạt động và đóng được cả hai. Bằng chứng vẫn trỏ về các dòng ngữ cảnh."

### Cảnh 5 · 1:40–1:55 · Kết quả

**Màn hình:** `README.md`, mục 2: bảng ba vòng đánh giá, rồi cuộn xuống hai mục "Ngoài lab".

**Lời:** "Ba vòng đánh giá, mỗi vòng một tập kiểm tra mới và tiêu chí đặt trước. LLM viết báo cáo tốt hơn, lọc cảnh báo giả chỉ cải thiện ở vòng ba, và trong lab không đóng nhầm tấn công nào. Nhưng trên dữ liệu công khai Splunk Attack Data, nhánh B' đã đóng nhầm một cảnh báo tấn công. Vì vậy LLM nên đề xuất, analyst quyết định."

(Sửa ngày 09/12: bản trước ghi "không đóng nhầm tấn công nào trên dữ liệu này", không còn đúng sau vòng Splunk Attack Data.)

### Sau khi quay

```powershell
Stop-Process -Id $svc.Id
git status --short
```

- Lệnh đầu tắt dịch vụ, nhờ biến `$svc` giữ ở cảnh 2. Nếu đã đóng terminal, đóng cửa sổ uvicorn đang thu nhỏ.
- `git status` phải sạch. Script xuất demo đã được sửa ở ngày 4 để không làm git báo file bị sửa.

## 3. Kiểm trước khi nộp

| Kiểm | Đạt khi |
|---|---|
| Độ dài | 1–2 phút |
| Ba ý bắt buộc | Thấy A và LLM trên cùng alert; thấy bật và tắt ngữ cảnh; thấy `ctx-n` trong bằng chứng |
| Không lộ thông tin | Không thấy `.env`, mật khẩu, khóa API, email; tên máy trong báo cáo mẫu đã ẩn |
| Đọc được | Chữ trong terminal và VS Code đọc được ở 1080p |
| Nói đúng | Nói rõ cảnh 2 dùng LLM mock; số liệu khớp README |

Lưu file video ngoài repo, vì file video lớn và không nên commit. Ghi đường dẫn hoặc link chia sẻ vào báo cáo cuối.

## 4. Ghi chú về cảnh Splunk thật

Chỉ thêm khi muốn cho thấy Splunk của lab. Cần:
- bật container lab: `docker start splunk_siem`;
- đã cấu hình tài khoản `soc_triage_reader` và chứng chỉ ghim.

Đã thành bản trực tiếp của cảnh 3 (mục 2). Luôn chạy `tools/run_week7_live_demo.py` với `--out-dir .local/demo-live` khi quay: không có tùy chọn này, script ghi đè các file demo đã commit trong `evaluation/week7_demo/live/` (chỉ khác thời điểm ghi và độ trễ; khôi phục bằng `git checkout -- evaluation/week7_demo/live/`).

Không gọi model thật trong video: tốn phí, và báo cáo thật đã có ở cảnh 4.
