# Demo offline triage SOC tuần 6

Demo dùng cùng một cảnh báo PowerShell đã làm sạch để gọi `POST /triage` ở hai chế độ. Báo cáo có cùng `event_key`, với `source` lần lượt là `baseline` và `llm-mock`.

## Chạy từ thư mục gốc repo

Dùng Python 3.11 trở lên. Cài phụ thuộc một lần, rồi chạy bộ test và xuất báo cáo trong PowerShell.

```powershell
python -m pip install -r ai-service/requirements.txt
python -B -m unittest discover -s tests -p "test_week6_*.py" -v
python -B .\tools\export_week6_demo.py
```

Bước xuất báo cáo chạy trực tiếp qua FastAPI TestClient với [fixture PS-001/4104](../ai-service/tests/fixtures/payloads/ps-001-4104.json). Không cần chạy Uvicorn, Splunk hay có khóa API. Script chọn mock và chặn lời gọi provider trong tiến trình demo.

Khi thấy `PASS_WEEK6_OFFLINE_DEMO`, mở hai file vừa được xuất:

- `evaluation/week6_demo/baseline.json`
- `evaluation/week6_demo/llm-mock.json`

Script kiểm tra schema, `event_key`, `source`, verdict và bằng chứng của cả hai phản hồi trước khi ghi. Mỗi file được báo là `created`, `updated` hoặc `unchanged`. Mỗi `summary` được in ra để đối chiếu với [báo cáo công việc](week6-work-report.md).

Để đối chiếu hai file đã lưu với kết quả chạy lại API mà không ghi file, dùng:

```powershell
python -B .\tools\export_week6_demo.py --check
```

Nếu file thiếu hoặc khác nội dung dự kiến, lệnh báo `FAIL_WEEK6_OFFLINE_DEMO` và trả mã thoát 1.

## Gọi API qua HTTP trên localhost

Nếu muốn trình bày dịch vụ đang chạy, mở PowerShell tại thư mục gốc repo và khởi động Uvicorn.

```powershell
$env:LLM_PROVIDER = 'mock'
python -m uvicorn main:app --app-dir ai-service --host 127.0.0.1 --port 8000
```

Trong cửa sổ PowerShell thứ hai, cũng tại thư mục gốc repo, gửi cùng một fixture qua hai chế độ.

```powershell
$body = Get-Content -Raw -Encoding UTF8 .\ai-service\tests\fixtures\payloads\ps-001-4104.json
foreach ($mode in 'baseline', 'llm') {
    Invoke-RestMethod -Method Post -Uri "http://127.0.0.1:8000/triage?mode=$mode" -ContentType 'application/json' -Body $body |
        ConvertTo-Json -Depth 8
}
```

Dừng Uvicorn bằng Ctrl+C sau khi xem kết quả.
