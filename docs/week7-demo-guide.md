# Demo bổ sung ngữ cảnh Splunk tuần 7

Demo cho thấy một cảnh báo PowerShell PS-001/4104 được triage hai lượt: chỉ với payload gốc, và với payload cộng các sự kiện liên quan lấy từ Splunk. Hai báo cáo có cùng `event_key`. Lượt có ngữ cảnh dẫn được bằng chứng tới từng dòng Splunk (`ctx-n`).

Có ba mức demo. Mức 1 không cần gì ngoài Python. Mức 2 cần lab Splunk. Mức 3 cần API key của một model.

| Mức | Splunk | LLM | Lệnh |
|---|---|---|---|
| 1. Offline | Phản hồi giả lập | Mock | `tools/export_week7_demo.py` |
| 2. Lab thật | Splunk thật, tài khoản chỉ đọc | Mock | `tools/run_week7_live_demo.py` |
| 3. Model thật (tùy chọn) | Phản hồi giả lập | DeepSeek hoặc Gemini | `tools/run_week7_llm_trial.py` |

Mọi lệnh chạy trong PowerShell, tại thư mục gốc repo, với Python 3.11 trở lên.

## 1. Cài đặt và kiểm thử

```powershell
python -m pip install -r ai-service/requirements.txt
python -B -m unittest discover -s tests -p "test_week6_*.py"
python -B -m unittest discover -s tests -p "test_week7_*.py"
```

Kết quả mong đợi: tuần 6 có `Ran 35 tests … OK`, tuần 7 có `Ran 85 tests … OK`. Toàn bộ test đã commit chạy trên GitHub Actions ở mỗi lần push ([workflow](../.github/workflows/tests.yml)).

## 2. Mức 1: demo offline

```powershell
python -B .\tools\export_week7_demo.py
```

Khi thấy `PASS_WEEK7_OFFLINE_DEMO`, mở các file vừa xuất trong `evaluation/week7_demo/`:

| File | Nội dung |
|---|---|
| `comparison.md` | **Nên mở đầu tiên.** So sánh hai báo cáo, và so sánh model nhận được gì ở từng lượt |
| `without_context.json` | Báo cáo khi tắt enrichment. Giống hệt báo cáo tuần 6 |
| `with_context.json` | Báo cáo khi bật enrichment. Có bằng chứng `Image` từ `ctx-1` và khối `enrichment` |
| `trace.json` | Số lần gọi REST (0 và 1), nguồn `simulated`, ánh xạ `ctx-n` về dòng Splunk gốc |

Script dùng [fixture tuần 7](../ai-service/tests/fixtures/week7/README.md), gồm một cảnh báo tổng hợp và một phản hồi Splunk giả lập. Script không cần Splunk hay khóa API.

Để đối chiếu file đã lưu với lần chạy lại mà không ghi file:

```powershell
python -B .\tools\export_week7_demo.py --check
```

## 3. Mức 2: lab Splunk thật

### Chuẩn bị một lần

1. Splunk đang chạy (container `splunk_siem`), và `.env` có `SPLUNK_USERNAME`/`SPLUNK_PASSWORD` của admin lab.
2. Tạo role và user chỉ đọc cho dịch vụ triage. Lệnh đầu chỉ xem trước. Lệnh sau tạo thật, và ghi mật khẩu vào `.env` mà không in ra màn hình.
   ```powershell
   python -B .\tools\week7_create_readonly_role.py --insecure-lab
   python -B .\tools\week7_create_readonly_role.py --insecure-lab --apply
   ```
   Dòng cuối phải in `"capabilities": ["search"]`. `--insecure-lab` chỉ dùng cho bước quản trị này, vì lúc đó chưa có chứng chỉ ghim.
3. Ghim chứng chỉ quản trị của Splunk:
   ```powershell
   python -B .\tools\week7_pin_splunk_cert.py
   ```
4. Kiểm tra `.env` có các dòng sau (giá trị mẫu trong [.env.example](../.env.example)):
   ```
   SPLUNK_REST_URL=https://127.0.0.1:8089
   SPLUNK_CA_FILE=.local/splunk-mgmt.pem
   SPLUNK_TLS_CHECK_HOSTNAME=false
   ```

### Chạy

```powershell
python -B .\tools\run_week7_live_demo.py
```

Script chỉ đọc và dùng tài khoản `soc_triage_reader`. Script dựng lại payload của alert demo bằng `PS-001.spl`, gọi `POST /triage` hai lượt mà không giả lập phần Splunk, rồi đối chiếu từng dòng `ctx-n` bằng một lần đọc độc lập theo `_cd`. Kết quả mong đợi:

```
  REST off/on: False/True, status: ok, rows: 2, REST latency: … ms
  independent cross-check: 2/2 rows match
  evidence refs: ['ctx-1']
PASS_WEEK7_LIVE_DEMO
```

Kết quả nằm trong `evaluation/week7_demo/live/`, gồm các file giống mức 1. Script từ chối ghi file nếu tên máy, user hoặc CommandLine thật xuất hiện trong output.

Ngay sau khi Splunk khởi động, độ trễ REST có thể lên khoảng 3 giây ở vài lượt đầu ([ghi chép ngày 5](week7-day5.md), mục 3). Nếu gặp `status: timeout` thì chạy lại sau ít phút.

## 4. Mức 3: model thật (tùy chọn)

Đặt key vào `.env`, không dán vào chat và không commit:

```
LLM_PROVIDER=deepseek
LLM_MODEL=deepseek-flash
DEEPSEEK_API_KEY=sk-...
LLM_REASONING_EFFORT=none
```

```powershell
python -B .\tools\run_week7_llm_trial.py --list-models
python -B .\tools\run_week7_llm_trial.py
```

Script chỉ chạy trên fixture tổng hợp. Splunk là phản hồi giả lập, nên không có log lab nào gửi cho provider. Mỗi lần chạy gọi model 2 lần. Kết quả nằm trong `evaluation/week7_llm_trial/`. `trial.json` ghi model thật đã trả lời, token, độ trễ và mọi bằng chứng có đúng nguồn không. Với Gemini, đặt `LLM_PROVIDER=gemini` và `GEMINI_API_KEY`. Xem [ghi chép ngày 6](week7-day6.md).

## 5. Gọi API qua HTTP trên localhost

Phần này cho thấy dịch vụ vẫn trả báo cáo khi Splunk không cho được ngữ cảnh. Khởi động dịch vụ với enrichment bật:

```powershell
$env:LLM_PROVIDER = 'mock'
$env:ENRICHMENT_ENABLED = 'true'
python -m uvicorn main:app --app-dir ai-service --host 127.0.0.1 --port 8000
```

Trong cửa sổ PowerShell thứ hai:

```powershell
$body = Get-Content -Raw -Encoding UTF8 .\ai-service\tests\fixtures\week7\ps-001-4104-enrichment.json
Invoke-RestMethod -Method Post -Uri 'http://127.0.0.1:8000/triage?mode=llm' -ContentType 'application/json' -Body $body |
    ConvertTo-Json -Depth 8
```

Fixture dùng máy `FIXTURE-HOST`, không có trong Splunk. Vì vậy phản hồi vẫn là báo cáo từ payload, kèm khối `enrichment` cho biết vì sao không có ngữ cảnh:

- `status: empty`: Splunk chạy nhưng không có sự kiện khớp;
- `status: rest_error`: không kết nối được, hoặc thiếu thông tin đăng nhập;
- `status: timeout`: Splunk không trả lời kịp.

Uvicorn chỉ đọc biến môi trường của tiến trình, không đọc file `.env`. Để Uvicorn dùng Splunk thật, đặt thêm `SPLUNK_REST_URL`, `SPLUNK_TRIAGE_USERNAME`, `SPLUNK_TRIAGE_PASSWORD`, `SPLUNK_CA_FILE` và `SPLUNK_TLS_CHECK_HOSTNAME` trong cửa sổ đầu.

Gỡ `$env:ENRICHMENT_ENABLED` hoặc đặt `'false'` thì phản hồi trở lại đúng như tuần 6. Dừng Uvicorn bằng Ctrl+C.
