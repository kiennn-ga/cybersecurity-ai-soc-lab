# Pilot OTRF cho tuần 4

Pilot đã kiểm tra tải, chuyển đổi, nạp và chạy pipeline credential v2 trên Splunk 10.6.0.5. Không chỉnh logic detection theo dữ liệu này. Đây là kiểm tra tương thích, không phải đánh giá độc lập hoặc phép đo DR/FPR.

## Nguồn và phiên bản

- Dataset: SDWIN-190518202151, Empire Mimikatz LogonPasswords, T1003.001; [metadata chính thức](https://securitydatasets.com/notebooks/atomic/windows/credential_access/SDWIN-190518202151.html).
- Repository OTRF/Security-Datasets, commit `d9d40ef123d2c87d5d3df28c96bcab4f0faccc87`.
- [Archive cố định](https://raw.githubusercontent.com/OTRF/Security-Datasets/d9d40ef123d2c87d5d3df28c96bcab4f0faccc87/datasets/atomic/windows/credential_access/host/empire_mimikatz_logonpasswords.zip), 716749 bytes.
- [Giấy phép MIT tại commit này](https://raw.githubusercontent.com/OTRF/Security-Datasets/d9d40ef123d2c87d5d3df28c96bcab4f0faccc87/LICENSE); bản sao trong cache cùng archive. Ghi công nguồn khi sử dụng/phân phối theo điều kiện giấy phép.
- Ngày tải đối chiếu từ metadata file cache: 05/11/2026 UTC+07; LastWriteTimeUtc archive là `2026-11-04T21:29:46Z`. Đây là dấu thời gian filesystem, không phải nhật ký HTTP xác thực độc lập.
- Nhãn cấp kịch bản, không có ground truth từng event. `intended_use=pilot`, `exposure_status=pilot_reviewed`; không dùng lại như holdout chưa xem.

| Đối tượng | SHA256 |
|---|---|
| Archive | bb4c057b62d781be5426e011872ba1a15070c07afbb24848a14458f4b22b06fb |
| JSON member gốc | eee28c885baa43b564ee1c123aecf0d2a5e456b5e2ff756a83180bd92e8c4ba8 |
| JSONL chuyển đổi | b75722f2154868ae417ce5f41ecf364e4f71358de18c0753f29d0b2f22ca51cf |

Manifest: [external_validation_manifest.csv](external_validation_manifest.csv). Raw/archive/JSONL trong `evaluation/cache/otrf-SDWIN-190518202151/` được Git ignore. Chỉ theo dõi manifest, code và thống kê sạch; không thực thi command/script trong dataset.

## Mapping và kết quả thực tế

`pilot_otrf.py` chuyển EventID thành EventCode, Hostname thành dataset_host, giữ Channel/SourceName để chọn Sysmon. Thời gian lấy UtcTime hoặc timestamp có timezone, lưu event_epoch; không suy timezone cho EventTime không có offset. Giữ các field cho pipeline; không đưa nhãn hoặc MITRE vào điều kiện detection.

272 Sysmon Event 10 đều thiếu User/SourceUser; không thay bằng AccountName/UserID của collector. Chúng chỉ giữ riêng dưới tên event_account_name/event_user_sid; actor chưa biết vẫn N/A.

Đã nạp **6026 events**, **3 host**, chỉ vào `external_validation`, source `otrf_SDWIN-190518202151_normalized.jsonl`, sourcetype `_json`. QC: Sysmon 10=272, Sysmon 1=1; missing EventCode/event_epoch/dataset_host đều 0. Index đã tồn tại; phiên pilot không đổi index lab hoặc cấu hình index.

| Signal sau pipeline và dedup | Dòng giữ | Ưu tiên | Review | Mask |
|---|---:|---:|---:|---|
| lsass_access_observation | 2 | 0 | 2 | 0x1000; 0x2000 |
| lsass_memory_or_handle_access | 1 | 1 | 0 | 0x1010 |

Host là WORKSTATION5.theshire.local. Các số này không phải số cuộc tấn công, true positive, DR hoặc FPR. Formal holdout, saved search/alert và độ bao phủ chung: **Chưa kiểm thử**.

Query giữ nguyên pipeline credential_dumping_candidate.spl sau base search; chỉ thay source routing, map host/_time/EventCode và thống kê output. Checksum 10 file v2 vẫn khớp. QC đầu dùng spath trên JSON đã trích xuất, gây field nhiều giá trị và tonumber không trả số. Đã bỏ spath thừa ở wrapper, không nạp lại dữ liệu, không sửa detection/config toàn cục. Tham khảo [Splunk spath](https://help.splunk.com/en/splunk-enterprise/spl-search-reference/9.1/search-commands/spath).

Bằng chứng trong [pilot_reports](pilot_reports/): `SDWIN-190518202151.json`, `-ingest.json`, `-splunk-qc.json`, `-splunk-pilot.json`. Ngày 05/11/2026 kiểm tra tiếp thì container Splunk đang dừng; số trên là kết quả đã lưu, không phải truy vấn live mới trong lượt đó.

## Kiểm tra lại khi cần

Không cần tải/nạp lại hoặc chạy attack. **Splunk Search**, khi instance chạy: dán toàn bộ `splunk-config/queries/external_pilot_raw.spl`, sau đó `external_pilot_credential.spl`. Query dùng earliest=0/latest=now vì dữ liệu nguồn năm 2020. Host nguồn ở dataset_host, khác host collector.

**WSL, tại repo**, kiểm cache/snapshot offline (không ingest):

```bash
cd /mnt/d/project1/cybersecurity-ai-soc-lab
python3 -B evaluation/pilot_otrf.py
sha256sum -c splunk-config/rules-v2.sha256
```

Chỉ dùng --fetch khi cache chưa có: script chỉ tải archive và LICENSE cố định. Preparation giữ bằng chứng Splunk trước đó khi source/normalized/rule identity khớp; không coi đó là kiểm chứng live mới.

**Windows host PowerShell**, CLI đã dùng tại máy này:

```powershell
$dockerCli = 'C:\Users\ASUS\AppData\Local\Programs\DockerDesktop\resources\bin\docker.exe'
& $dockerCli ps -a --filter name=splunk_siem
```

Helper `evaluation/splunk_pilot_api.py` có phase status/raw-check/pilot-search và ingest có guard checksum/count/reservation. Đọc credential từ environment có sẵn trong container, không argv/log; chỉ endpoint loopback, TLS self-signed exception giới hạn ở loopback lab. Không in .env hoặc docker inspect environment.

Nếu tái lập từ instance sạch, copy helper, hai query và JSONL đã xác minh vào /tmp của container; chạy bằng user splunk qua `/opt/splunk/bin/splunk cmd python3`. Ingest chỉ dành cho source chưa nạp: đủ 6026 thì skip; count khác 0 hoặc reservation chưa xác nhận thì dừng. Không xóa index/ledger để vượt guard. Chưa cần thực hiện bước này trong bàn giao hiện tại.

Review và commit manifest/snapshot trước formal validation tuần 6–8. Nguồn background dự trù riêng trong [PUBLIC-BACKGROUND-SOURCES.md](PUBLIC-BACKGROUND-SOURCES.md); chưa tải/nạp nguồn đó.
