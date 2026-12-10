# Tuần 11, ngày 4: dựng lại từ clone sạch

Ngày 2026-12-08. Kế hoạch: [ke-hoach-tuan-9-10](ke-hoach-tuan-9-10.md) mục 1.3 và mục 4 (ngày 4). Theo mục 1.3, phạm vi gồm:
- clone sạch;
- chạy Splunk bằng Docker;
- chạy dịch vụ triage, demo offline và test.

**Không dựng lại VM.** Cấu hình VM đã có trong [lab/](../lab/).

**Kết quả: đạt.** Hai phần đều đã chạy và kiểm chứng trên clone sạch:
- **Phần A:** offline.
- **Phần B:** Splunk trong Docker, do người dùng chạy theo runsheet bên dưới, kết quả ở bảng B.6.

## A. Offline: đã kiểm chứng

Clone `chore/week11-packaging` (commit `fd82ca4`) vào một thư mục tạm, tạo venv mới (Python 3.14.3), và chỉ cài `ai-service/requirements.txt`:

| Bước | Lệnh | Kết quả |
|---|---|---|
| Cài thư viện | `python -m pip install -r ai-service/requirements.txt` | Đạt: fastapi 0.165.2, pydantic 2.14.4, httpx2 2.18.1, uvicorn 0.56.0 |
| Test tuần 6–9 | `python -B -m unittest discover -s tests -p "test_week[6-9]_*.py"` | 279 test, OK |
| Test tuần 10 | `python -B -m unittest discover -s tests -p "test_week10_*.py"` | 29 test, OK |
| Receiver và gói app | `python -m unittest tests.test_webhook_echo tests.test_splunk_app` | 24 test, OK |
| Demo offline | `python -B .\tools\export_week7_demo.py` | `PASS_WEEK7_OFFLINE_DEMO`. Lần đầu làm git báo 4 file bị sửa, xem A.1 |
| Dịch vụ triage | Đặt `LLM_PROVIDER=mock`, `ENRICHMENT_ENABLED=false`, rồi chạy `python -m uvicorn main:app --app-dir ai-service --host 127.0.0.1 --port 8077`. POST `ai-service/tests/fixtures/payloads/persist-review-4698.json` | `mode=baseline`: `needs_context`, 4 bằng chứng. `mode=llm` (mock): `needs_context`, `source=llm-mock` |

Không cần Splunk, VM hay khóa API cho phần này.

### A.1. Chỗ vướng và cách sửa

| Chỗ vướng | Hậu quả | Đã sửa |
|---|---|---|
| `export_week7_demo.py` ghi file JSON và md bằng CRLF trên Windows, trong khi `.gitattributes` quy định LF | Chạy demo xong, `git status` báo 4 file trong `evaluation/week7_demo/` bị sửa, dù nội dung không đổi | Script ghi với `newline="\n"`. Chạy lại trên clone sạch: chỉ còn chính file script khác bản gốc. `--check` vẫn đạt |
| Demo guide tuần 6–7 chạy dịch vụ ở cổng 8000; `.env.example` gợi ý `AI_ANALYZE_PORT=8000` | Trùng cổng Splunk Web (`127.0.0.1:8000`). Khi Splunk đang chạy, uvicorn không mở được cổng | Đổi sang 8001 ở [week6-demo-guide](week6-demo-guide.md), [week7-demo-guide](week7-demo-guide.md) và `.env.example`. Code không đọc biến này; ghi chú đã nói rõ |
| Dịch vụ không tự đọc `.env` | Làm theo README có thể tưởng cấu hình trong `.env` đã có hiệu lực | README ghi rõ: dịch vụ đọc biến môi trường của tiến trình |
| Compose dùng hai volume `external` | Trên máy mới, `docker compose up` lỗi vì không tìm thấy volume | README thêm bước `docker volume create` (mục 4) |
| Devlog ngày 1 ghi `10.6.0.5` là IP thuộc OTRF | Sai: đó là phiên bản Splunk | Đã sửa trong [devlog](devlog.md). Kết luận rà soát không đổi |

## B. Splunk trong Docker: runsheet

**Mục tiêu:** từ clone sạch, dựng một Splunk **mới** (không dùng dữ liệu lab), rồi kiểm 5 index và 4 saved search của app `soc_lab`.

**Vì sao không chạy thẳng `docker compose up`:** lab hiện tại đã dùng tên container `splunk_siem`, hai volume `splunk-lab_splunk_*` và các cổng 8000/8089/9997. Một file compose phụ đổi các thứ đó, để bản kiểm tra **không đụng vào lab**.

Các tag `!override` cần Docker Compose 2.24 trở lên. Lượt kiểm chứng dùng Docker Compose v5.5.1.

### B.1. Chuẩn bị

- Bật Docker Desktop. Không cần bật VM.
- Splunk mới cần khoảng 4 GB RAM. Nếu máy chật, tạm dừng container lab: `docker stop splunk_siem`. Lệnh này chỉ dừng container; dữ liệu nằm trong volume, không mất.

### B.2. Clone

Chạy trong PowerShell:

```powershell
git clone --branch chore/week11-packaging https://github.com/kiennn-ga/cybersecurity-ai-soc-lab.git D:\soc-clean
cd D:\soc-clean
Copy-Item .env.example .env
notepad .env
```

Trong `.env`, chỉ sửa hai dòng:
- `SPLUNK_PASSWORD`: một mật khẩu tạm, ít nhất 8 ký tự;
- `SPLUNK_VERSION=10.6.0.5`.

### B.3. File compose phụ

Tạo `D:\soc-clean\docker-compose.fresh.yml` với nội dung:

```yaml
services:
  splunk:
    container_name: splunk_fresh
    ports: !override
      - "127.0.0.1:18000:8000"
      - "127.0.0.1:18089:8089"
    volumes: !override
      - fresh_var:/opt/splunk/var
      - fresh_etc:/opt/splunk/etc
      - ./splunk-config/default:/opt/splunk/etc/apps/soc_lab_app/default

networks:
  soc-lab:
    name: soc-lab-fresh

volumes:
  fresh_var: {}
  fresh_etc: {}
```

### B.4. Chạy Splunk và cài app

```powershell
docker compose -p soc-clean -f docker-compose.yml -f docker-compose.fresh.yml up -d splunk
docker ps --filter name=splunk_fresh --format "{{.Names}} {{.Status}}"
```

- Lần đầu mất vài phút. Chạy lại lệnh `docker ps` cho tới khi trạng thái là `(healthy)`.
- Mở `http://127.0.0.1:18000` để kiểm, đăng nhập bằng `admin` và mật khẩu trong `.env`.

Cài app `soc_lab`, rồi khởi động lại container. Chờ `(healthy)` lần nữa.

```powershell
docker cp splunk-config/apps/soc_lab splunk_fresh:/opt/splunk/etc/apps/soc_lab
docker restart splunk_fresh
```

### B.5. Kiểm tra

```powershell
$pw = Read-Host "Mat khau Splunk trong .env"
curl.exe -sk -u "admin:$pw" https://127.0.0.1:18089/services/search/jobs/export -d output_mode=csv --data-urlencode "search=| rest /services/data/indexes splunk_server=local | search title IN (windows_security, windows_system, windows_powershell, windows_sysmon, external_validation) | table title"
curl.exe -sk -u "admin:$pw" https://127.0.0.1:18089/services/search/jobs/export -d output_mode=csv --data-urlencode "search=| rest /servicesNS/-/soc_lab/saved/searches splunk_server=local | search eai:acl.app=soc_lab | table title disabled"
```

Kỳ vọng:
- **Lệnh 1:** 5 dòng, là 5 index trong `splunk-config/default/indexes.conf`.
- **Lệnh 2:** 4 saved search của app `soc_lab`, đều `disabled = 1`, đúng như cấu hình trong repo.

### B.6. Kết quả (08/12/2026)

Clone mới từ GitHub, nhánh `chore/week11-packaging` (commit `f23bc35`). Splunk của lab (`splunk_siem`) tắt trong lúc kiểm tra.

| Bước | Kỳ vọng | Kết quả |
|---|---|---|
| B.4 `up -d` | Container `splunk_fresh` lên `(healthy)` | **Đạt.** Tạo mới network `soc-lab-fresh`, hai volume `soc-clean_fresh_*` và container. Dùng image `splunk/splunk:10.6.0.5` có sẵn. `(healthy)` sau khoảng 1 phút |
| B.4 Splunk Web | Đăng nhập được ở cổng 18000 | Không ghi lại riêng. Đăng nhập REST bằng `admin` ở cổng 18089 thành công (B.5) |
| B.4 cài app | `docker cp` và `restart` không lỗi; lại `(healthy)` | **Đạt.** Chép 47,9 kB; `(healthy)` lại sau khoảng 1 phút |
| B.5 index | 5 index | **Đạt:** `external_validation`, `windows_powershell`, `windows_security`, `windows_sysmon`, `windows_system` |
| B.5 saved search | 4 saved search, `disabled = 1` | **Đạt:** `SOC Lab - BF-001`, `CD-001`, `PERSIST-REVIEW`, `PS-001`, đều `disabled = 1` |

Không phải sửa tài liệu ở phần B.

### B.7. Dọn

```powershell
docker compose -p soc-clean -f docker-compose.yml -f docker-compose.fresh.yml down
docker volume rm soc-clean_fresh_var soc-clean_fresh_etc
```

- `down` không xóa volume. Lệnh thứ hai chỉ xóa hai volume của bản kiểm tra, có tiền tố `soc-clean_`. **Không** xóa `splunk-lab_splunk_var` hay `splunk-lab_splunk_etc`, vì đó là dữ liệu lab.
- Nếu đã dừng lab ở B.1, bật lại bằng `docker start splunk_siem`.
- Thư mục `D:\soc-clean` có thể xóa sau khi ghi kết quả.

## C. Ngoài phạm vi

- **Ngữ cảnh Splunk thật cho dịch vụ triage:** cần tài khoản `soc_triage_reader`, chứng chỉ ghim và dữ liệu lab. Phần này đã chạy trên lab ở [week7-day5](week7-day5.md), không lặp lại trên Splunk mới vì Splunk mới không có dữ liệu.
- **Gọi model thật:** cần khóa API và tốn phí; không cần để kiểm việc dựng lại.
- **Dựng lại VM:** đã cắt theo mục 1.3.
