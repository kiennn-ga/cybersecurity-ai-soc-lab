# Kiểm tra và bằng chứng tuần 4

Kiểm độc lập mới cho webhook tuần 5: `python3 -B -m unittest discover -s tests -p 'test_webhook_echo.py' -v`. Chỉ localhost/dữ liệu tổng hợp/SQLite tạm; không gọi VM hoặc Splunk. Kết quả và giới hạn tại [week5-validation](../docs/week5-validation.md), không thay nghiệm thu scheduled alert.

Guard app disabled tuần 5: `python3 -B -m unittest discover -s tests -p 'test_splunk_app.py' -v`; kiểm bằng file tạm và không chạy SPL. `python3 -B tools/verify_splunk_app.py` đối chiếu gói repo/checksum, không xác nhận cấu hình đã cài.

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

Legacy brute-force benign replay đã có hai ảnh người vận hành: 63 raw events/5 nhóm đều 4624, không có 4625/4740; rule v1 trả 0 dòng. Không cần chạy lại; thiếu failure/lockout nên chưa kiểm nhánh dương tính hoặc FPR chung. Evidence sạch tại evaluation/pilot_reports/legacy-bruteforce-benign-replay.json. Pilot đã có báo cáo QC/query sạch; không ingest lại để kiểm.
# THR-01 offline preparation

Run `python3 -B -m unittest discover -s tests -p test_week5_throttle_probe.py -v`
and `powershell.exe -NoProfile -ExecutionPolicy RemoteSigned -File tests/test_week5_throttle_creation.ps1`.
The Python checks fixture identity/payload/protocol and preflight mutation rejection.
The PowerShell test invokes the actual creation wrapper in an isolated copy under
`tmp/`, with mocked Docker/password input. Neither establishes native suppression.
Reproduce captured review/candidate hashes with
`python3 -B tools/review_week5_throttle_preflight.py --check` and
`python3 -B tools/prepare_week5_throttle_probe.py --check`.

Native-run preparation is checked with `python3 -B tools/prepare_week5_throttle_run.py --check`.
Run offline scheduler/ledger/restart tests with
`python3 -B -m unittest discover -s tests -p 'test_week5_throttle_*.py' -v`.
`powershell.exe -NoProfile -ExecutionPolicy RemoteSigned -File tests/test_week5_throttle_run_wrapper.ps1`
executes the actual wrapper in a temporary repo with Docker mocked: default Inspect,
failed authentication and ledger drift cannot reserve Run; a reserved Run cannot
repeat; cleanup works without a running receiver. No native acceptance follows
from these offline tests.

The observed THR arm HTTP400 is covered by `test_week5_throttle_url_fix.py`,
including the original form rejected by a model of the captured validator,
the fixed URL in the same POST, failed-evidence mutation guards, preserved idle
query inspection and the full lifecycle suite on the corrected controller.
Run the PowerShell wrapper suite with `-UrlFix` for the separate correction entry.

`test_week5_throttle_native_review.py` checks the retained native evidence and
rejects altered suppression counters, missing C, invalid expiry, wrong wire/type,
early/forced cleanup, enabled core/restarted container and changed first-event
references. Native scheduler rows2/3/3 and retained REST/CSV rows2/1/3 are distinct.
Reproduce with `python3 -B tools/review_week5_throttle_native.py --check`;
`python3 -B tools/update_week5_throttle_acceptance.py --check` verifies the narrow
THR-01 repository acceptance-record update without changing other records.
