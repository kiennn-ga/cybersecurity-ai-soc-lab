# Kiểm tra và bằng chứng tuần 4

Quyết định **giữ lateral movement**, vì manual smbexec/hostname và System 7045/Sysmon 1 đã có bằng chứng. Không thuộc nhánh bỏ kịch bản trong kế hoạch. Chưa tạo test_lateral-movement.md riêng; hướng dẫn tập trung ở [README lateral](../attacks/lateral-movement/README.md) và [evaluation](../docs/evaluation.md), tránh lặp bằng chứng. Runner mới chỉ offline; live và cleanup từ runner **Chưa kiểm thử**.

**WSL, tại repo**, kiểm các guard có ý nghĩa, không kết nối VM/Splunk:

```bash
python3 -B -m unittest discover -s tests -p 'test_lateral_runner.py' -v
python3 -B -m unittest discover -s tests -p 'test_external_pilot.py' -v
python3 -B -m unittest discover -s tests -p 'test_v2_rules.py' -v
bash -n attacks/lateral-movement/run.sh
sha256sum -c splunk-config/rules-v2.sha256
```

Lateral: 5 test về command cố định, không retry login, timeout/hostname guard, session reuse và không lộ secret. Pilot: 8 test về adapter/nhãn/actor/time, ZIP/hash, parity pipeline, bảo toàn evidence cùng identity và ingest guard không duplicate. V2: 5 test mask/regex, parity/selection/catalog. Offline không biên dịch SPL hoặc thay kết quả thực tế Windows/Splunk.

Legacy brute-force benign replay: **Chưa kiểm thử**, container splunk_siem đang dừng khi kiểm tiếp 05/11/2026. Khi mở lại Splunk, chạy bruteforce_benign_raw.spl rồi bruteforce_legacy_benign_replay.spl; chỉ đọc log cũ, không phát sinh authentication. Pilot đã có báo cáo QC/query sạch; không ingest lại để kiểm.
